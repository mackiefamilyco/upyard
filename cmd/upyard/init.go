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
	"path/filepath"
	"sort"
	"strconv"
	"strings"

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

// publish creates path exclusively and atomically: it writes data to a private
// temporary file in the same directory, fsyncs it, then hard-links it into
// place. The link fails when path already exists, so an existing config, auth
// store, store key, or API key file is never replaced.
func publish(path string, data []byte) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("refusing to overwrite existing file %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".setup-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %s", path)
		}
		return err
	}
	return nil
}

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
// fails.
func setup(path, dataDir string, in io.Reader, out io.Writer) error {
	dir := filepath.Dir(path)
	var created []string
	var createdDirs []string
	// Roll back everything this run created, files first, then directories
	// globally deepest-first; os.Remove only deletes empty directories, so
	// anything pre-existing or non-empty is left untouched.
	defer func() {
		for _, p := range created {
			_ = os.Remove(p)
		}
		removeCreatedDirs(createdDirs)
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
		return err
	}

	ensureDir := func(target string) error {
		// Record before creating: MkdirAll can fail partway, and a created
		// directory can then fail the mode check (for example under a
		// restrictive umask). Rollback ignores paths that were never created.
		createdDirs = append(createdDirs, missingDirs(target)...)
		return config.EnsurePrivateDir(target)
	}
	if err := ensureDir(dir); err != nil {
		return err
	}

	// The auth store goes to dataDir when given (Docker's writable mount),
	// otherwise next to the config as before.
	storePath := filepath.Join(dir, "auth.json")
	if dataDir != "" {
		if err := ensureDir(dataDir); err != nil {
			return err
		}
		storePath = filepath.Join(dataDir, "auth.json")
	}
	// The first pass ignores lookup errors so the directory checks can report
	// them; after those checks, fail closed on any unexpected error.
	if err := checkLegacyStore(true); err != nil {
		return err
	}
	for _, p := range []string{path, storePath, filepath.Join(dir, "store.key")} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("refusing to overwrite existing file %s (delete it first only if you have a private backup)", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	reader := bufio.NewReader(in)
	terminal, isFile := in.(*os.File)
	tty := isFile && term.IsTerminal(int(terminal.Fd()))
	if !tty {
		_, _ = fmt.Fprintln(out, "Reading answers from stdin (non-interactive); each secret is read as one line and never echoed.")
	}

	var inputErr error
	ask := func(prompt string, hidden bool) string {
		if inputErr != nil {
			return ""
		}
		_, _ = fmt.Fprint(out, prompt, " ")
		if hidden && tty {
			var b []byte
			b, inputErr = term.ReadPassword(int(terminal.Fd()))
			_, _ = fmt.Fprintln(out)
			return strings.TrimRight(string(b), "\r\n")
		}
		line, err := reader.ReadString('\n')
		if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
			inputErr = err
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
			files[filepath.Join(dir, keyFile)] = keyData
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
	password := askValidated("Admin password (input hidden):", true, func(answer string) error {
		if answer == "" {
			return errors.New("password must not be empty")
		}
		if len(answer) > auth.MaxPasswordBytes {
			return fmt.Errorf("password exceeds maximum length of %d bytes", auth.MaxPasswordBytes)
		}
		return nil
	})
	confirm := ask("Confirm admin password (input hidden):", true)
	if inputErr != nil {
		return inputErr
	}
	if password != confirm {
		return errors.New("passwords do not match")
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
	for p, body := range files {
		if err := publish(p, body); err != nil {
			return err
		}
		created = append(created, p)
	}
	if _, err := config.LoadBytes(data, dir, nil); err != nil {
		return fmt.Errorf("generated configuration is invalid: %w", err)
	}
	if err := publish(path, append(data, '\n')); err != nil {
		return err
	}
	created = nil
	createdDirs = nil
	return nil
}

// removeCreatedDirs removes the directories recorded as created by this run,
// globally deepest-first across all ensureDir calls, so a parent is never
// removed while a directory it still holds exists. os.Remove only deletes
// empty directories, so a recorded directory holding anything else is left
// in place; only directories the run created are ever handed in.
func removeCreatedDirs(dirs []string) {
	sort.Slice(dirs, func(i, j int) bool {
		return pathDepth(dirs[i]) > pathDepth(dirs[j])
	})
	for _, d := range dirs {
		_ = os.Remove(d)
	}
}

// pathDepth counts the separators in a path; more separators mean deeper in
// the tree.
func pathDepth(dir string) int {
	return strings.Count(dir, string(os.PathSeparator))
}

// missingDirs returns dir and its ancestors up to the first path that already
// exists, deepest first. Lstat errors other than non-existence stop the walk;
// EnsurePrivateDir reports them afterwards.
func missingDirs(dir string) []string {
	var missing []string
	for {
		if _, err := os.Lstat(dir); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			break
		}
		missing = append(missing, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return missing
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
	name := askValidated("Instance name:", false, func(answer string) error {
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
	})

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
