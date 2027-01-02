package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/httpclient"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

// initHashPassword defaults to auth.HashPassword and may be overridden in
// tests to keep the wizard fast.
var initHashPassword = auth.HashPassword

// defaultInitDataDir is the documented writable container mount for the auth
// store: pass -data-dir /var/lib/upyard to upyard init in Docker and mount the
// host data directory there.
const defaultInitDataDir = "/var/lib/upyard"

func runInit(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "path for the new JSON config file (or set "+config.EnvConfigPath+")")
	dataDir := fs.String("data-dir", "", "writable directory for the auth store (e.g. "+defaultInitDataDir+" in the container); empty keeps it next to the config")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		printUsage(stderr)
		return 2
	}
	target := strings.TrimSpace(*path)
	if target == "" {
		if envPath, ok := os.LookupEnv(config.EnvConfigPath); ok && strings.TrimSpace(envPath) != "" {
			target = strings.TrimSpace(envPath)
		} else {
			target = "config.json"
		}
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Setup stopped:", err)
		return 1
	}
	target = abs
	data := strings.TrimSpace(*dataDir)
	if data != "" {
		if data, err = filepath.Abs(data); err != nil {
			_, _ = fmt.Fprintln(stderr, "Setup stopped:", err)
			return 1
		}
	}
	if err := setup(target, data, stdin, stderr); err != nil {
		if errors.Is(err, errInterrupted) {
			_, _ = fmt.Fprintln(stderr, "Setup interrupted: rolled back the files and directories it created.")
			return 1
		}
		_, _ = fmt.Fprintln(stderr, "Setup stopped:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stderr, "Saved %s — testing Kuma connections\n", target)
	code := runCheck([]string{"-config", target}, stdout, stderr)
	if code == 0 {
		_, _ = fmt.Fprintln(stderr, "All instances answered their first check. Start Upyard with:")
		_, _ = fmt.Fprintf(stderr, "  upyard serve -config %s\n", target)
	} else {
		_, _ = fmt.Fprintln(stderr, "Some instances failed their first check; the configuration is saved. Fix the URL, key or TLS settings and re-run `upyard check`.")
	}
	return code
}

// fileID identifies a file system object independently of its path.
type fileID struct{ dev, ino uint64 }

func idOf(info os.FileInfo) (fileID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

// openDirPinned opens the directory name inside the pinned open directory
// dir without following a symlink and returns it. The handle stays on the
// directory that was opened even if the path is swapped later.
func openDirPinned(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name)), nil
}

// publish creates name inside root exclusively and atomically: it writes data
// to a private temporary file in the same directory, fsyncs it, then
// hard-links it into place. The link fails when name already exists, so an
// existing config, auth store, store key, or API key file is never replaced.
// All operations are relative to root's open directory handle. The returned
// identity comes from the temporary file's descriptor (fstat) before it is
// linked, so it is the identity of exactly the file that was published.
//
// The returned file is that same descriptor, left open: while it is open the
// kernel cannot free and reuse the inode, so a different file later found at
// name necessarily has a different identity. The caller must close it.
func publish(root *os.Root, name string, data []byte) (fileID, *os.File, error) {
	if _, err := root.Lstat(name); err == nil {
		return fileID{}, nil, fmt.Errorf("refusing to overwrite existing file %s", filepath.Join(root.Name(), name))
	} else if !errors.Is(err, os.ErrNotExist) {
		return fileID{}, nil, err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fileID{}, nil, err
	}
	tmp := ".setup-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fileID{}, nil, err
	}
	defer func() { _ = root.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fileID{}, nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fileID{}, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fileID{}, nil, err
	}
	id, ok := idOf(info)
	if !ok {
		_ = f.Close()
		return fileID{}, nil, errors.New("cannot determine file identity")
	}
	if err := root.Link(tmp, name); err != nil {
		_ = f.Close()
		if errors.Is(err, os.ErrExist) {
			return fileID{}, nil, fmt.Errorf("refusing to overwrite existing file %s", filepath.Join(root.Name(), name))
		}
		return fileID{}, nil, err
	}
	return id, f, nil
}

// rollbackFile and rollbackDir record exactly what this run created, with the
// identity captured at creation and a handle on the containing directory.
type rollbackFile struct {
	path, name string
	root       *os.Root
	id         fileID
	// held is an open descriptor on the published file itself, so its inode
	// cannot be reused while the identity is compared. Nil means the file
	// could not be pinned and is left alone on rollback.
	held *os.File
}

type rollbackDir struct {
	path, name string
	parent     *os.File
	id         fileID
	// self is an open handle on the created directory itself, so its inode
	// cannot be reused. Nil means it could not be pinned and the directory
	// is left alone on rollback.
	self *os.File
}

// addDir records a directory this run created and pins it with an open
// handle, verified to be the directory that was created.
func (r *rollback) addDir(m config.CreatedDir) {
	d := rollbackDir{path: m.Path, name: m.Name, parent: m.Parent, id: fileID{dev: m.Dev, ino: m.Ino}}
	if self, err := openDirPinned(m.Parent, m.Name); err == nil {
		var st unix.Stat_t
		if err := unix.Fstat(int(self.Fd()), &st); err == nil {
			if id := (fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}); id == d.id {
				d.self = self
			}
		}
		if d.self == nil {
			_ = self.Close()
		}
	}
	r.dirs = append(r.dirs, d)
}

// rollback removes only the files and directories this run created and only
// while the same object (device, inode and type) is still at that location.
// Removal is relative to the recorded parent handle, so replacing a parent
// path with a symlink cannot redirect it. Anything replaced or recreated by
// someone else is left alone with a short note; directories are removed only
// when empty.
type rollback struct {
	files []rollbackFile
	dirs  []rollbackDir
	roots []*os.Root
	out   io.Writer
}

func (r *rollback) note(format string, args ...any) {
	if r.out != nil {
		_, _ = fmt.Fprintf(r.out, "Rollback: "+format+"\n", args...)
	}
}

// openRoot opens dir and remembers the handle for closing at the end.
func (r *rollback) openRoot(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	r.roots = append(r.roots, root)
	return root, nil
}

func (r *rollback) run() {
	for _, f := range r.files {
		info, err := f.root.Lstat(f.name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if f.held == nil {
			r.note("left %s in place: it could not be pinned for a safe identity check", f.path)
			continue
		}
		if id, ok := idOf(info); err != nil || !ok || id != f.id || !info.Mode().IsRegular() {
			r.note("left %s in place: it is no longer the file this setup created", f.path)
			continue
		}
		_ = f.root.Remove(f.name)
	}
	// Globally deepest-first, so a parent is never attempted while a
	// directory it holds that we created still exists.
	sort.SliceStable(r.dirs, func(i, j int) bool {
		return pathDepth(r.dirs[i].path) > pathDepth(r.dirs[j].path)
	})
	for _, d := range r.dirs {
		var st unix.Stat_t
		err := unix.Fstatat(int(d.parent.Fd()), d.name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if d.self == nil {
			r.note("left %s in place: it could not be pinned for a safe identity check", d.path)
			continue
		}
		if err != nil || (fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}) != d.id || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			r.note("left %s in place: it is no longer the directory this setup created", d.path)
			continue
		}
		// Remove only when empty, relative to the pinned parent handle.
		_ = unix.Unlinkat(int(d.parent.Fd()), d.name, unix.AT_REMOVEDIR)
	}
	r.close()
}

// close releases every directory handle; it never removes anything.
func (r *rollback) close() {
	for _, root := range r.roots {
		_ = root.Close()
	}
	for _, d := range r.dirs {
		if d.self != nil {
			_ = d.self.Close()
		}
		_ = d.parent.Close()
	}
	for _, f := range r.files {
		if f.held != nil {
			_ = f.held.Close()
		}
	}
	r.roots, r.dirs, r.files = nil, nil, nil
}

// installer carries the state shared by the interactive wizard and the browser
// setup: validated target directories and the rollback record.
type installer struct {
	path, dataDir, dir, storePath string
	rb                            *rollback
	// interrupted reports whether the run was interrupted by a signal, so
	// long stretches between prompts (hashing, publishing) stop before more
	// is created. Nil means interruption is not wired (tests).
	interrupted func() bool
}

// prepareInstall checks and creates the target directories and refuses any
// existing config, auth store or store key. On error it has already rolled
// back; on success the caller owns ins.rb and must call ins.rb.run() (rolls
// back unless commit succeeded and called rb.close()).
func prepareInstall(path, dataDir string, out io.Writer) (*installer, error) {
	dir := filepath.Dir(path)
	rb := &rollback{out: out}
	ok := false
	defer func() {
		if !ok {
			rb.run()
		}
	}()

	// A separate data directory must not silently bypass an existing auth
	// store beside the config. Check before creating any directory.
	legacyStore := filepath.Join(dir, "auth.json")
	checkLegacyStore := func(strict bool) error {
		if dataDir == "" || legacyStore == filepath.Join(dataDir, "auth.json") {
			return nil
		}
		if _, err := os.Lstat(legacyStore); err == nil {
			return fmt.Errorf("existing auth store %s found beside the config; nothing was changed. Restore the original configuration to keep using that auth store, or move the auth store to the data directory and keep its original store.key", legacyStore)
		} else if strict && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := checkLegacyStore(false); err != nil {
		return nil, err
	}

	ensureDir := func(target string) error {
		// Only components whose Mkdir succeeded are recorded, even when a
		// later check (for example the mode under a restrictive umask) fails.
		made, err := config.EnsurePrivateDirCreated(target)
		for _, m := range made {
			rb.addDir(m)
		}
		return err
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}

	// The auth store goes to dataDir when given (Docker's writable mount),
	// otherwise next to the config as before.
	storePath := filepath.Join(dir, "auth.json")
	if dataDir != "" {
		if err := ensureDir(dataDir); err != nil {
			return nil, err
		}
		storePath = filepath.Join(dataDir, "auth.json")
	}
	// The first pass ignores lookup errors so the directory checks can report
	// them; after those checks, fail closed on any unexpected error.
	if err := checkLegacyStore(true); err != nil {
		return nil, err
	}
	for _, p := range []string{path, storePath, filepath.Join(dir, "store.key")} {
		if _, err := os.Lstat(p); err == nil {
			return nil, fmt.Errorf("refusing to overwrite existing file %s (delete it first only if you have a private backup)", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	ok = true
	return &installer{path: path, dataDir: dataDir, dir: dir, storePath: storePath, rb: rb}, nil
}

// setupHook lets tests act between setup stages ("dirs-created",
// "files-published"); a non-nil error aborts setup and triggers rollback.
var setupHook func(stage string) error

// setup runs the interactive first-run wizard and writes the config, auth
// store, store key, and API key files. The config, store key and API key
// files always land next to path. With dataDir empty the auth store also
// lands there ("auth.json"); with dataDir set (Docker: the writable data
// mount, e.g. /var/lib/upyard) the auth store is written to dataDir and the
// generated config references it by absolute path, so a read-only config
// mount cannot block store writes. Before anything is written, each target
// directory must be a real directory owned by the current user with mode
// 0700 (missing directories are created that way; unsafe existing ones are
// refused with fix instructions, never modified). It refuses to overwrite
// any existing file, validates the result with the same loader used at
// startup, and rolls back every file and directory it created when anything
// fails. SIGINT or SIGTERM interrupts the wizard and rolls back the same
// way, instead of leaving the created files and directories behind.
func setup(path, dataDir string, in io.Reader, out io.Writer) error {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	return setupWithSignals(path, dataDir, in, out, sig)
}

// errInterrupted aborts the wizard; the deferred rollback removes whatever
// the interrupted run created.
var errInterrupted = errors.New("interrupted")

// setupWithSignals is setup with an injectable signal channel, so tests can
// simulate SIGINT/SIGTERM without signalling the test process.
func setupWithSignals(path, dataDir string, in io.Reader, out io.Writer, sig <-chan os.Signal) error {
	ins, err := prepareInstall(path, dataDir, out)
	if err != nil {
		return err
	}
	// Roll back everything this run created, by identity: files first, then
	// directories deepest-first, each only if it is still the exact object
	// this run created (and, for directories, empty).
	defer ins.rb.run()
	storePath := ins.storePath

	interrupted := make(chan struct{})
	if sig != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-sig:
				// Only record the interruption. A read already blocked in the
				// kernel on a pipe or terminal is not woken by closing the
				// descriptor, and Go retries EINTR, so prompt reads run in a
				// helper goroutine that abandons them once this fires.
				close(interrupted)
			case <-done:
			}
		}()
	}
	wasInterrupted := func() bool {
		select {
		case <-interrupted:
			return true
		default:
			return false
		}
	}
	if wasInterrupted() {
		return errInterrupted
	}
	ins.interrupted = wasInterrupted

	reader := bufio.NewReader(in)
	terminal, isFile := in.(*os.File)
	tty := isFile && term.IsTerminal(int(terminal.Fd()))
	if !tty {
		_, _ = fmt.Fprintln(out, "Reading answers from stdin (non-interactive); each secret is read as one line and never echoed.")
	}

	var inputErr error
	// ttyState saves the terminal settings so an interruption during a hidden
	// prompt can put them back: the abandoned read never returns, so it
	// cannot restore them itself and the shell would be left without echo.
	var ttyState *term.State
	if tty {
		ttyState, _ = term.GetState(int(terminal.Fd()))
	}
	// readAnswer runs one blocking input read in a goroutine so an interrupt
	// can abandon it: a pipe or terminal read already blocked in the kernel
	// is not woken by closing the descriptor, and Go retries EINTR, so there
	// is no way to cancel it from outside. The abandoned goroutine stays
	// parked on the read until the process exits; nothing reads the input
	// again after an interruption, so two reads never overlap.
	readAnswer := func(read func() (string, error)) (string, error) {
		type answer struct {
			line string
			err  error
		}
		ch := make(chan answer, 1)
		go func() {
			line, err := read()
			ch <- answer{line: line, err: err}
		}()
		select {
		case a := <-ch:
			return a.line, a.err
		case <-interrupted:
			return "", errInterrupted
		}
	}
	ask := func(prompt string, hidden bool) string {
		if inputErr != nil {
			return ""
		}
		if wasInterrupted() {
			inputErr = errInterrupted
			return ""
		}
		_, _ = fmt.Fprint(out, prompt, " ")
		if hidden && tty {
			line, err := readAnswer(func() (string, error) {
				b, rerr := term.ReadPassword(int(terminal.Fd()))
				return string(b), rerr
			})
			_, _ = fmt.Fprintln(out)
			if err != nil {
				if errors.Is(err, errInterrupted) || wasInterrupted() {
					// The abandoned read never returns, so it cannot restore
					// the terminal itself; put the saved settings back.
					if ttyState != nil {
						_ = term.Restore(int(terminal.Fd()), ttyState)
					}
					inputErr = errInterrupted
				} else {
					inputErr = err
				}
				return ""
			}
			return strings.TrimRight(line, "\r\n")
		}
		line, err := readAnswer(func() (string, error) {
			l, rerr := reader.ReadString('\n')
			return l, rerr
		})
		if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
			if errors.Is(err, errInterrupted) || wasInterrupted() {
				inputErr = errInterrupted
			} else {
				inputErr = err
			}
			return ""
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if hidden {
			return line
		}
		return strings.TrimSpace(line)
	}
	// askValidated re-asks on a terminal when the answer is rejected; with
	// piped stdin a rejected answer aborts the run so scripted input stays
	// deterministic.
	askValidated := func(prompt string, hidden bool, validate func(string) error) string {
		for {
			answer := ask(prompt, hidden)
			if inputErr != nil {
				return ""
			}
			if err := validate(answer); err != nil {
				if !tty {
					inputErr = fmt.Errorf("invalid answer to %q: %w", prompt, err)
					return ""
				}
				_, _ = fmt.Fprintln(out, "  invalid:", err)
				continue
			}
			return answer
		}
	}
	nonEmpty := func(what string) func(string) error {
		return func(answer string) error {
			if answer == "" {
				return fmt.Errorf("%s must not be empty", what)
			}
			return nil
		}
	}
	askYesNo := func(prompt string, defaultYes bool) bool {
		fallback := defaultYes
		for {
			answer := strings.ToLower(ask(prompt, false))
			if inputErr != nil {
				return false
			}
			switch answer {
			case "":
				return fallback
			case "y", "yes":
				return true
			case "n", "no":
				return false
			}
			if !tty {
				inputErr = fmt.Errorf("invalid answer to %q: expected yes or no", prompt)
				return false
			}
			_, _ = fmt.Fprintln(out, "  invalid: answer 'yes' or 'no'")
		}
	}

	_, _ = fmt.Fprintln(out, "This wizard writes a new Upyard configuration with private files next to it.")
	if dataDir != "" {
		_, _ = fmt.Fprintf(out, "The auth store goes to %s (writable by the server); store.key and the API key files stay next to the config.\n", storePath)
	}
	_, _ = fmt.Fprintln(out, "The data directory must be owned by you with mode 0700 (a missing one is created that way).")
	_, _ = fmt.Fprintln(out, "Tip: give the wizard its own directory, e.g. -config ./upyard-data/config.json, instead of a shared one.")
	_, _ = fmt.Fprintln(out, "Nothing is overwritten: an existing config, auth store or store key stops the setup.")

	listenAddr := askValidated("Listen address [127.0.0.1:8080] (use 0.0.0.0:8080 inside Docker):", false, func(answer string) error {
		if answer == "" {
			return nil
		}
		host, portStr, err := net.SplitHostPort(answer)
		if err != nil || host == "" {
			return errors.New("expected host:port, for example 127.0.0.1:8080 or 0.0.0.0:8080")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("port must be 1-65535")
		}
		return nil
	})
	if listenAddr == "" {
		listenAddr = config.DefaultListenAddr
	}

	cookieSecure := true
	if !askYesNo("Served over HTTPS or localhost?", true) {
		cookieSecure = false
		_, _ = fmt.Fprintln(out, "  cookie_secure stays disabled; session cookies travel unencrypted, which suits only plain-HTTP LAN setups.")
	}

	updateCheck := askYesNo("Enable automatic update checks (contacts api.github.com at most once a day)?", false)

	instances := []map[string]any{}
	files := map[string][]byte{}
	seenNames := map[string]struct{}{}
	for {
		inst, keyFile, keyData, err := askInstance(ask, askValidated, nonEmpty, askYesNo, &inputErr, len(instances)+1, out)
		if err != nil {
			return err
		}
		if inputErr != nil {
			return inputErr
		}
		if _, dup := seenNames[fmt.Sprint(inst["name"])]; dup {
			return fmt.Errorf("duplicate instance name %q", inst["name"])
		}
		seenNames[fmt.Sprint(inst["name"])] = struct{}{}
		instances = append(instances, inst)
		if keyFile != "" {
			files[keyFile] = keyData
		}
		if !askYesNo("Add another instance?", false) {
			break
		}
	}

	user := askValidated("Admin username [admin] (letters, digits, . _ -):", false, func(answer string) error {
		if answer == "" {
			return nil
		}
		return authstore.ValidateUsername(answer)
	})
	if user == "" {
		user = config.DefaultAuthUsername
	}
	password := askValidated("Admin password (input hidden):", true, validAdminPassword)
	confirm := ask("Confirm admin password (input hidden):", true)
	if inputErr != nil {
		return inputErr
	}
	if password != confirm {
		return errors.New("passwords do not match")
	}

	return ins.commit(installSpec{
		ListenAddr: listenAddr, CookieSecure: cookieSecure, UpdateCheck: updateCheck,
		Instances: instances, Files: files, User: user, Password: password,
	})
}

// installSpec is everything a new installation needs, gathered either by the
// wizard or by the browser setup. Files maps names relative to the config
// directory (API key files) to their contents.
type installSpec struct {
	ListenAddr   string
	CookieSecure bool
	UpdateCheck  bool
	Instances    []map[string]any
	Files        map[string][]byte
	User         string
	Password     string
}

// commit hashes the password, publishes every private file, validates the
// result with the startup loader and publishes the config last. On any error
// it rolls back everything prepareInstall and commit created.
func (ins *installer) commit(spec installSpec) error {
	defer ins.rb.run()
	if ins.interrupted != nil && ins.interrupted() {
		return errInterrupted
	}
	dir, path, dataDir, storePath, rb := ins.dir, ins.path, ins.dataDir, ins.storePath, ins.rb
	listenAddr, cookieSecure, updateCheck, instances := spec.ListenAddr, spec.CookieSecure, spec.UpdateCheck, spec.Instances
	user, password := spec.User, spec.Password
	files := map[string][]byte{}
	for name, body := range spec.Files {
		files[filepath.Join(dir, name)] = body
	}
	hash, err := initHashPassword(password)
	if err != nil {
		return err
	}
	doc, err := authstore.NewSeedDocument(user, secret.New(hash))
	if err != nil {
		return err
	}
	files[storePath], err = authstore.Encode(doc)
	if err != nil {
		return err
	}
	key := make([]byte, auth.StoreKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	files[filepath.Join(dir, "store.key")] = []byte(hex.EncodeToString(key))

	storeFile := "auth.json"
	if dataDir != "" {
		storeFile = storePath
	}
	raw := map[string]any{
		"listen_addr": listenAddr,
		"auth": map[string]any{
			"mode":           "password",
			"username":       user,
			"store_file":     storeFile,
			"store_key_file": "store.key",
			"cookie_secure":  cookieSecure,
		},
		"instances": instances,
	}
	if updateCheck {
		raw["update_check"] = true
	}
	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}

	// Publish the private files first (the config loader requires referenced
	// files such as auth.store_file to exist), then validate with the exact
	// loader used at startup — file permissions, TLS settings, API key
	// references and the seeded auth store must all hold — and only then
	// publish the config itself so a crash or validation failure never leaves
	// a config that points at missing files. On failure, the deferred cleanup
	// rolls back only files and directories created by this invocation.
	// Open each target directory once and publish relative to that handle, so
	// the recorded identities and the rollback removals refer to the same
	// directory even if a path is swapped meanwhile. A directory this run
	// created must still be the one it created.
	roots := map[string]*os.Root{}
	rootFor := func(d string) (*os.Root, error) {
		if r, ok := roots[d]; ok {
			return r, nil
		}
		r, err := rb.openRoot(d)
		if err != nil {
			return nil, err
		}
		info, err := r.Lstat(".")
		if err != nil {
			return nil, err
		}
		for _, cd := range rb.dirs {
			if cd.path == d {
				if id, ok := idOf(info); !ok || id != cd.id {
					return nil, fmt.Errorf("directory %s was replaced while setting up; nothing was kept", d)
				}
			}
		}
		roots[d] = r
		return r, nil
	}
	if setupHook != nil {
		if err := setupHook("dirs-created"); err != nil {
			return err
		}
	}
	publishFile := func(p string, body []byte) error {
		if ins.interrupted != nil && ins.interrupted() {
			return errInterrupted
		}
		r, err := rootFor(filepath.Dir(p))
		if err != nil {
			return err
		}
		id, held, err := publish(r, filepath.Base(p), body)
		if err != nil {
			return err
		}
		rb.files = append(rb.files, rollbackFile{path: p, name: filepath.Base(p), root: r, id: id, held: held})
		return nil
	}
	for p, body := range files {
		if err := publishFile(p, body); err != nil {
			return err
		}
	}
	if setupHook != nil {
		if err := setupHook("files-published"); err != nil {
			return err
		}
	}
	if _, err := config.LoadBytes(data, dir, nil); err != nil {
		return fmt.Errorf("generated configuration is invalid: %w", err)
	}
	if ins.interrupted != nil && ins.interrupted() {
		return errInterrupted
	}
	if err := publishFile(path, append(data, '\n')); err != nil {
		return err
	}
	// Success: keep everything this run created; close() releases the
	// pinning descriptors without removing anything.
	rb.close()
	return nil
}

// pathDepth counts the separators in a path; more separators mean deeper in
// the tree.
func pathDepth(dir string) int {
	return strings.Count(dir, string(os.PathSeparator))
}

// askInstance collects one instance's settings. It returns the instance config
// object plus, in file mode, the API key file name and contents to write next
// to the config (env mode stores only the variable name in the instance).
func askInstance(
	ask func(string, bool) string,
	askValidated func(string, bool, func(string) error) string,
	nonEmpty func(string) func(string) error,
	askYesNo func(string, bool) bool,
	inputErr *error,
	num int,
	out io.Writer,
) (map[string]any, string, []byte, error) {
	name := askValidated("Instance name:", false, validInstanceName)

	allowHTTP := false
	var rawURL string
	for {
		// Both schemes parse here; plain HTTP additionally requires the
		// explicit consent below so the wizard can explain the risk first.
		rawURL = askValidated("Kuma URL (https://host[:port]):", false, func(answer string) error {
			_, err := config.ValidateOriginURL(answer, true)
			return err
		})
		if *inputErr != nil || !strings.HasPrefix(strings.ToLower(rawURL), "http://") {
			break
		}
		if askYesNo("Plain HTTP exposes the API key on the network. Allow HTTP for this instance?", false) {
			allowHTTP = true
			break
		}
		_, _ = fmt.Fprintln(out, "  keep TLS: use an https:// URL, or allow HTTP explicitly.")
	}
	if *inputErr != nil {
		return nil, "", nil, *inputErr
	}

	keyFile := ""
	envName := ""
	var keyData []byte
	mode := strings.ToLower(askValidated("Store the API key in a private file or an environment variable? [file/env]:", false, func(answer string) error {
		if answer == "" {
			return nil
		}
		if answer != "file" && answer != "env" {
			return errors.New("answer 'file' or 'env'")
		}
		return nil
	}))
	if mode == "" {
		mode = "file"
	}
	switch mode {
	case "file":
		key := askValidated("Kuma API key (input hidden):", true, nonEmpty("API key"))
		keyFile = fmt.Sprintf("kuma-%d.key", num)
		keyData = []byte(key + "\n")
	case "env":
		envName = askValidated("Name of the environment variable holding the key:", false, func(answer string) error {
			if answer == "" {
				return errors.New("environment variable name must not be empty")
			}
			if _, ok := os.LookupEnv(answer); !ok {
				return fmt.Errorf("environment variable %q is not set", answer)
			}
			if strings.TrimSpace(os.Getenv(answer)) == "" {
				return fmt.Errorf("environment variable %q is empty", answer)
			}
			return nil
		})
	}

	linkURL := askValidated("Browser link_url (optional, blank to use the URL):", false, validLinkURL)

	inst := map[string]any{"name": name, "url": rawURL}
	if allowHTTP {
		inst["allow_http"] = true
	}
	if keyFile != "" {
		inst["api_key_file"] = keyFile
	} else {
		inst["api_key_env"] = envName
	}
	if linkURL != "" {
		inst["link_url"] = linkURL
	}

	if !allowHTTP {
		if ca := ask("Private CA file for this instance (blank for system trust):", false); ca != "" {
			inst["ca_file"] = ca
		} else if pin := askValidated("tls_fingerprint_sha256 certificate pin (optional, blank to skip):", false, func(answer string) error {
			if answer == "" {
				return nil
			}
			if _, err := httpclient.ParseFingerprint(answer); err != nil {
				return err
			}
			return nil
		}); pin != "" {
			inst["tls_fingerprint_sha256"] = pin
		} else if askYesNo("Last resort: tls_skip_verify disables TLS verification and lets an attacker steal the API key. Disable verification?", false) {
			inst["tls_skip_verify"] = true
			_, _ = fmt.Fprintln(out, "  warning: this instance will be flagged 'TLS not verified'.")
		}
	}
	return inst, keyFile, keyData, nil
}

// validLinkURL mirrors the link_url rules of the config loader: an absolute
// http(s) URL with a host and no userinfo, query or fragment (a path such as
// /kuma is allowed).
func validLinkURL(answer string) error {
	if answer == "" {
		return nil
	}
	u, err := url.Parse(answer)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" {
		return errors.New("link_url must be an absolute http(s) URL without credentials, query or fragment")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("link_url must start with http:// or https://")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return errors.New("link_url must not contain a query string or fragment")
	}
	return nil
}

// validInstanceName is the instance name rule shared by the wizard and the
// browser setup.
func validInstanceName(answer string) error {
	if len(answer) == 0 || len(answer) > 64 {
		return errors.New("name must be 1-64 characters")
	}
	for _, r := range answer {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return errors.New("name must match [A-Za-z0-9._-]")
		}
	}
	return nil
}

// validAdminPassword is the password rule shared by the wizard and the
// browser setup.
func validAdminPassword(answer string) error {
	if answer == "" {
		return errors.New("password must not be empty")
	}
	if len(answer) > auth.MaxPasswordBytes {
		return fmt.Errorf("password exceeds maximum length of %d bytes", auth.MaxPasswordBytes)
	}
	return nil
}
