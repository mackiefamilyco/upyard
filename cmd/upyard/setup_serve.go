package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/secret"
	firstrun "github.com/mackiefamilyco/upyard/internal/setup"
	"github.com/mackiefamilyco/upyard/internal/web"
)

const (
	// EnvDataDir names the writable data directory browser setup uses for the
	// auth store (the serve -data-dir flag).
	EnvDataDir = "UPYARD_DATA_DIR"
	// EnvSetupExistingConfig is the operator opt-in (the serve
	// -setup-existing-config flag) that lets setup create the missing auth
	// store for a config that already asks for password sign-in.
	EnvSetupExistingConfig = "UPYARD_SETUP_EXISTING_CONFIG"
)

// adoptPlan describes a config that exists, asks for password sign-in with an
// auth store, and has neither the store nor its key. Setup may then create
// exactly those two files where the config already points; the config file is
// never touched.
type adoptPlan struct {
	user               string
	storePath, keyPath string // keyPath may be empty
	listenAddr         string
	tlsCert, tlsKey    string
	cookieSecure       bool
}

// rawAdopt is the lenient view of an existing config used only to decide
// whether it is a safe candidate. The real validation is config.LoadFile,
// run after the files exist.
type rawAdopt struct {
	ListenAddr  *string `json:"listen_addr"`
	TLSCertFile string  `json:"tls_cert_file"`
	TLSKeyFile  string  `json:"tls_key_file"`
	Auth        *struct {
		Mode             string `json:"mode"`
		Username         string `json:"username"`
		StoreFile        string `json:"store_file"`
		StoreKeyFile     string `json:"store_key_file"`
		PasswordHashFile string `json:"password_hash_file"`
		PasswordHashEnv  string `json:"password_hash_env"`
		CookieSecure     *bool  `json:"cookie_secure"`
	} `json:"auth"`
}

// planAdopt decides whether an existing config is a safe "password auth, store
// not created yet" candidate. It returns (nil, nil) when the install must just
// start normally (mode none or trusted_proxy, legacy hash file or env, auth
// store already present, unreadable or unparsable config: all handled by the
// normal loader), and an error when the state must be refused (a store key
// exists without its store, or the files cannot be inspected).
func planAdopt(path string) (*adoptPlan, error) {
	f, err := secret.OpenPrivate(path)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, nil
	}
	var raw rawAdopt
	if json.Unmarshal(data, &raw) != nil || raw.Auth == nil {
		return nil, nil
	}
	a := raw.Auth
	if strings.ToLower(strings.TrimSpace(a.Mode)) != string(config.AuthModePassword) ||
		strings.TrimSpace(a.PasswordHashFile) != "" || strings.TrimSpace(a.PasswordHashEnv) != "" ||
		strings.TrimSpace(a.StoreFile) == "" {
		return nil, nil
	}
	user := strings.TrimSpace(a.Username)
	if user == "" {
		user = config.DefaultAuthUsername
	}
	if authstore.ValidateUsername(user) != nil {
		return nil, nil
	}
	dir := filepath.Dir(path)
	rel := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	p := &adoptPlan{user: user, storePath: rel(strings.TrimSpace(a.StoreFile))}
	if k := strings.TrimSpace(a.StoreKeyFile); k != "" {
		p.keyPath = rel(k)
	}
	if _, err := os.Lstat(p.storePath); err == nil {
		return nil, nil // an auth store exists: initialized, never touched
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("cannot inspect auth store %q: %w", p.storePath, err)
	}
	if p.keyPath != "" {
		if _, err := os.Lstat(p.keyPath); err == nil {
			return nil, fmt.Errorf("store key %q exists but the auth store %q does not; refusing to create a new store for an existing key. Restore the auth store from a backup, or see docs/recovery.md", p.keyPath, p.storePath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("cannot inspect store key %q: %w", p.keyPath, err)
		}
	}
	p.listenAddr = config.DefaultListenAddr
	if raw.ListenAddr != nil && strings.TrimSpace(*raw.ListenAddr) != "" {
		p.listenAddr = strings.TrimSpace(*raw.ListenAddr)
	}
	if v, ok := os.LookupEnv(config.EnvListenAddr); ok && strings.TrimSpace(v) != "" {
		p.listenAddr = strings.TrimSpace(v)
	}
	if raw.TLSCertFile != "" && raw.TLSKeyFile != "" {
		p.tlsCert, p.tlsKey = rel(raw.TLSCertFile), rel(raw.TLSKeyFile)
	}
	if a.CookieSecure != nil {
		p.cookieSecure = *a.CookieSecure
	}
	if v, ok := os.LookupEnv(config.EnvCookieSecure); ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			p.cookieSecure = b
		}
	}
	return p, nil
}

// adoptInstall creates only the missing auth store (seeded with the config's
// own username) and, when the config names one, its store key, then checks
// with the startup loader that the config now loads and the password signs
// in. The config file is never written. Any failure rolls back what this call
// created.
func adoptInstall(path, password string, out io.Writer) error {
	plan, err := planAdopt(path)
	if err != nil {
		return err
	}
	if plan == nil {
		return errors.New("already initialized; setup is closed")
	}
	if err := validAdminPassword(password); err != nil {
		return err
	}
	rb := &rollback{out: out}
	defer rb.run()

	dirs := []string{filepath.Dir(plan.storePath)}
	if plan.keyPath != "" && filepath.Dir(plan.keyPath) != dirs[0] {
		dirs = append(dirs, filepath.Dir(plan.keyPath))
	}
	for _, d := range dirs {
		made, err := config.EnsurePrivateDirCreated(d)
		for _, m := range made {
			rb.addDir(m)
		}
		if err != nil {
			return err
		}
	}
	hash, err := initHashPassword(password)
	if err != nil {
		return err
	}
	doc, err := authstore.NewSeedDocument(plan.user, secret.New(hash))
	if err != nil {
		return err
	}
	store, err := authstore.Encode(doc)
	if err != nil {
		return err
	}
	roots := map[string]*os.Root{}
	publishFile := func(p string, body []byte) error {
		d := filepath.Dir(p)
		r, ok := roots[d]
		if !ok {
			if r, err = rb.openRoot(d); err != nil {
				return err
			}
			info, err := r.Lstat(".")
			if err != nil {
				return err
			}
			for _, cd := range rb.dirs {
				if cd.path == d {
					if id, ok := idOf(info); !ok || id != cd.id {
						return fmt.Errorf("directory %s was replaced while setting up; nothing was kept", d)
					}
				}
			}
			roots[d] = r
		}
		id, held, err := publish(r, filepath.Base(p), body)
		if err != nil {
			return err
		}
		rb.files = append(rb.files, rollbackFile{path: p, name: filepath.Base(p), root: r, id: id, held: held})
		return nil
	}
	if plan.keyPath != "" {
		key := make([]byte, auth.StoreKeyBytes)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		if err := publishFile(plan.keyPath, []byte(hex.EncodeToString(key))); err != nil {
			return err
		}
	}
	if err := publishFile(plan.storePath, store); err != nil {
		return err
	}
	cfg, err := config.LoadFile(path)
	if err != nil {
		return fmt.Errorf("the existing configuration does not load with the new auth store: %w", err)
	}
	if cfg.Auth.Mode != config.AuthModePassword || cfg.Auth.StoreFile != plan.storePath {
		return errors.New("the existing configuration does not use the new auth store")
	}
	loaded, err := authstore.LoadFile(plan.storePath)
	if err != nil {
		return err
	}
	signsIn := false
	for _, u := range loaded.Users {
		if u.Username == plan.user && u.Password != nil {
			ok, verr := auth.VerifyPassword(password, u.Password.Hash.Value())
			signsIn = verr == nil && ok
		}
	}
	if !signsIn {
		return errors.New("the new account could not be verified; nothing was kept")
	}
	rb.close()
	return nil
}

// setupRun is one setup-mode run of `upyard serve`.
type setupRun struct {
	path, dataDir string
	adopt         *adoptPlan
}

// setupListener returns the listen address, TLS files and cookie setting for
// setup mode. Without a config these follow the documented environment
// variables, exactly as the normal loader would apply them.
func (s setupRun) listener() (addr, cert, key string, cookieSecure bool) {
	if s.adopt != nil {
		return s.adopt.listenAddr, s.adopt.tlsCert, s.adopt.tlsKey, s.adopt.cookieSecure
	}
	addr = config.DefaultListenAddr
	if v, ok := os.LookupEnv(config.EnvListenAddr); ok && strings.TrimSpace(v) != "" {
		addr = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv(config.EnvCookieSecure); ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			cookieSecure = b
		}
	}
	return addr, "", "", cookieSecure
}

// serveSetup runs setup mode until it completes (done true), the context is
// cancelled (done false, nil error) or the listener fails. It serves only the
// setup page; the one-time code goes to the logs and nowhere else.
func serveSetup(ctx context.Context, logger *slog.Logger, s setupRun, stderr io.Writer) (bool, error) {
	addr, cert, key, cookieSecure := s.listener()
	gate, code, err := firstrun.NewGate(nil)
	if err != nil {
		return false, err
	}
	doneCh := make(chan struct{})
	fixed := ""
	if s.adopt != nil {
		fixed = s.adopt.user
	}
	handler, err := web.NewSetupHandler(web.SetupOptions{
		Gate: gate, FixedUsername: fixed, CookieSecure: cookieSecure, Logger: logger,
		Install: func(sub web.SetupSubmission) error {
			if s.adopt != nil {
				return adoptInstall(s.path, sub.Password, stderr)
			}
			in := webSetupInput{Username: sub.Username, Password: sub.Password, ListenAddr: addr, CookieSecure: cookieSecure}
			for _, i := range sub.Instances {
				in.Instances = append(in.Instances, webInstance{
					Name: i.Name, URL: i.URL, APIKey: i.APIKey, LinkURL: i.LinkURL, AllowHTTP: i.AllowHTTP,
					CAFile: i.CAFile, Fingerprint: i.Fingerprint, SkipVerify: i.SkipVerify,
				})
			}
			return webInstall(s.path, s.dataDir, in, stderr)
		},
		OnDone: func() { close(doneCh) },
	})
	if err != nil {
		return false, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false, fmt.Errorf("setup listener: %w", err)
	}
	srv := web.NewHTTPServer(addr, handler)
	errCh := make(chan error, 1)
	go func() {
		var err error
		if cert != "" && key != "" {
			err = srv.ServeTLS(ln, cert, key)
		} else {
			err = srv.Serve(ln)
		}
		errCh <- err
	}()
	announceSetupCode(logger, code, gate.Expires())
	logger.Info("first-run setup mode: only the setup page is served", slog.String("listen_addr", addr))

	expiry := time.NewTimer(time.Until(gate.Expires()))
	defer expiry.Stop()
	done := false
	var runErr error
	for waiting := true; waiting; {
		select {
		case <-doneCh:
			done, waiting = true, false
		case <-ctx.Done():
			waiting = false
		case <-expiry.C:
			logger.Warn("the setup code deadline has passed; finish any active form session or restart Upyard for a new code")
		case err := <-errCh:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				runErr = err
			}
			return false, runErr
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	// Drain errCh so the serve goroutine can exit; anything but the expected
	// shutdown error is worth a warning.
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Warn("setup server error during shutdown", slog.String("error", err.Error()))
	}
	return done, nil
}

// envTrue reports whether an environment variable holds a true value.
func envTrue(name string) bool {
	v, ok := os.LookupEnv(name)
	if !ok {
		return false
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	return err == nil && b
}

// decideSetup classifies the resolved config path for `serve`. It returns a
// non-nil run when setup mode must be served first, nil to start normally, or
// an error that must stop startup (fail closed).
func decideSetup(path, dataDir string, optIn bool) (*setupRun, error) {
	st, err := firstrun.Detect(path, dataDir)
	if err != nil {
		return nil, err
	}
	switch st {
	case firstrun.NeedsSetup:
		return &setupRun{path: path, dataDir: dataDir}, nil
	case firstrun.Initialized:
		if !optIn {
			return nil, nil
		}
		plan, err := planAdopt(path)
		if err != nil {
			return nil, err
		}
		if plan != nil {
			return &setupRun{path: path, adopt: plan}, nil
		}
	}
	return nil, nil
}
