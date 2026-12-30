package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

// fastInitHash keeps wizard tests quick; correctness of the real Argon2id
// parameters is covered by the auth package tests.
func fastInitHash(t *testing.T) {
	t.Helper()
	orig := initHashPassword
	initHashPassword = func(password string) (string, error) {
		return auth.HashPasswordWithParams(password, auth.Argon2Params{
			Memory: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
		})
	}
	t.Cleanup(func() { initHashPassword = orig })
}

// secureDir returns a temporary data directory that satisfies the wizard's
// directory safety rules (owned by the test user, mode 0700, no symlinks);
// t.TempDir alone may create wider directories depending on the Go version.
func secureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// One HTTPS instance, file-mode key, no TLS extras, admin/admin answers.
// Prompt order: listen, https?, update?, name, url, key mode, key, link_url,
// ca_file, pin, skip_verify, add another?, username, password, confirm.
const wizardAnswersOneHTTPSInstance = `127.0.0.1:8080
yes
no
Demo
https://kuma.example.com

s3cret-kuma-key



no
no
admin
wizard-pw-1
wizard-pw-1
`

func TestInitWizardWritesValidConfig(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	path := filepath.Join(dir, "config.json")
	var out bytes.Buffer

	if err := setup(path, "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
		t.Fatalf("setup: %v\noutput:\n%s", err, out.String())
	}

	// The generated config passes the same loader used at startup.
	cfg, err := config.LoadFile(path)
	if err != nil {
		t.Fatalf("generated config does not load: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("listen_addr = %q", cfg.ListenAddr)
	}
	if cfg.UpdateCheck {
		t.Error("update_check must default to off")
	}
	if cfg.Auth.Mode != config.AuthModePassword || cfg.Auth.Username != "admin" {
		t.Errorf("auth = %+v", cfg.Auth)
	}
	if !cfg.Auth.CookieSecure {
		t.Error("cookie_secure should be true for HTTPS/localhost answer 'yes'")
	}
	if len(cfg.Instances) != 1 || cfg.Instances[0].Name != "Demo" {
		t.Fatalf("instances = %+v", cfg.Instances)
	}
	if cfg.Instances[0].APIKey.Value() != "s3cret-kuma-key" {
		t.Errorf("api key was not loaded from the generated key file")
	}

	// Private files exist with 0600 permissions and usable contents.
	for _, name := range []string{"config.json", "auth.json", "store.key", "kuma-1.key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s missing: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s perm = %04o, want 0600", name, info.Mode().Perm())
		}
	}
	doc, err := authstore.LoadFile(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("auth store does not load: %v", err)
	}
	ok, err := doc.VerifyCredentials("admin", "wizard-pw-1")
	if err != nil || !ok {
		t.Fatalf("admin password does not verify against generated store: ok=%v err=%v", ok, err)
	}
	keySec, err := secret.LoadFile(filepath.Join(dir, "store.key"))
	if err != nil {
		t.Fatalf("store.key does not load: %v", err)
	}
	if _, err := auth.DecodeStoreKey(keySec.Value()); err != nil {
		t.Fatalf("store.key is not a decodable 32-byte key: %v", err)
	}

	// Secrets never appear in the wizard output.
	for _, leaked := range []string{"s3cret-kuma-key", "wizard-pw-1"} {
		if strings.Contains(out.String(), leaked) {
			t.Errorf("wizard output echoed secret %q", leaked)
		}
	}
}

func TestInitCreatesPrivateDataDir(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	nested := filepath.Join(dir, "fresh", "upyard")
	var out bytes.Buffer

	if err := setup(filepath.Join(nested, "config.json"), "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
		t.Fatalf("setup: %v\noutput:\n%s", err, out.String())
	}
	info, err := os.Stat(nested)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Errorf("directory created by init has mode %04o, want 0700", info.Mode().Perm())
	}
}

func TestInitPreservesExistingSafeDirectory(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	keep := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(keep, []byte("precious existing data"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := setup(filepath.Join(dir, "config.json"), "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
		t.Fatalf("setup: %v\noutput:\n%s", err, out.String())
	}
	data, err := os.ReadFile(keep)
	if err != nil || string(data) != "precious existing data" {
		t.Errorf("existing file changed: data=%q err=%v", data, err)
	}
}

func TestInitRefusesUnsafeDataDir(t *testing.T) {
	fastInitHash(t)

	// prepare builds the unsafe directory situation and returns the config
	// path to hand to setup plus the real directory whose contents must stay
	// untouched.
	type prepared struct {
		configPath string
		watchDir   string
	}
	cases := []struct {
		name    string
		prepare func(t *testing.T, base string) prepared
	}{
		{
			name: "mode 0777",
			prepare: func(t *testing.T, base string) prepared {
				dir := filepath.Join(base, "wide")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o777); err != nil {
					t.Fatal(err)
				}
				return prepared{configPath: filepath.Join(dir, "config.json"), watchDir: dir}
			},
		},
		{
			name: "mode 0755",
			prepare: func(t *testing.T, base string) prepared {
				dir := filepath.Join(base, "open")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				return prepared{configPath: filepath.Join(dir, "config.json"), watchDir: dir}
			},
		},
		{
			name: "symlink to safe directory",
			prepare: func(t *testing.T, base string) prepared {
				target := filepath.Join(base, "target")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				link := filepath.Join(base, "link")
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				return prepared{configPath: filepath.Join(link, "config.json"), watchDir: target}
			},
		},
		{
			name: "dangling symlink",
			prepare: func(t *testing.T, base string) prepared {
				link := filepath.Join(base, "dangling")
				if err := os.Symlink(filepath.Join(base, "missing"), link); err != nil {
					t.Fatal(err)
				}
				return prepared{configPath: filepath.Join(link, "config.json"), watchDir: base}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			p := tc.prepare(t, base)
			var out bytes.Buffer
			if err := setup(p.configPath, "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
				t.Fatalf("setup succeeded against unsafe data directory\noutput:\n%s", out.String())
			}
			// Nothing may be created anywhere near the refusal: neither the
			// config, auth store, store key nor key files.
			for _, name := range []string{"config.json", "auth.json", "store.key", "kuma-1.key"} {
				if _, err := os.Lstat(filepath.Join(p.watchDir, name)); !os.IsNotExist(err) {
					t.Errorf("%s was created despite refusal (err=%v)", name, err)
				}
			}
		})
	}
}

func TestInitRefusesToOverwrite(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)

	// Existing config.
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := setup(filepath.Join(dir, "config.json"), "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
		t.Fatal("expected refusal with existing config.json")
	}

	// Existing auth store (config.json removed).
	if err := os.Remove(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setup(filepath.Join(dir, "config.json"), "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
		t.Fatal("expected refusal with existing auth.json")
	}

	// Existing store key.
	if err := os.Remove(filepath.Join(dir, "auth.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "store.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setup(filepath.Join(dir, "config.json"), "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
		t.Fatal("expected refusal with existing store.key")
	}
}

func TestInitRollbackOnFailure(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	path := filepath.Join(dir, "config.json")
	var out bytes.Buffer

	// Env mode names a variable that is not set: the wizard must abort and
	// leave no files behind.
	answers := `127.0.0.1:8080
yes
no
Demo
https://kuma.example.com
env
UNSET_KUMA_KEY_VAR_WIZARD
`
	if err := setup(path, "", strings.NewReader(answers), &out); err == nil {
		t.Fatal("expected failure for unset api key env var")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("rollback left files behind: %v", names)
	}
}

func TestInitRollbackAfterPublish(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	var out bytes.Buffer

	// A CA file that does not exist passes the wizard questions but fails
	// startup validation after the private files were already published;
	// everything created by this run must be rolled back.
	answers := `127.0.0.1:8080
yes
no
Demo
https://kuma.example.com

s3cret-kuma-key

/nonexistent/ca.pem
no
admin
wizard-pw-1
wizard-pw-1
`
	if err := setup(filepath.Join(dir, "config.json"), "", strings.NewReader(answers), &out); err == nil {
		t.Fatal("expected failure for missing ca_file")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("rollback left files behind: %v", names)
	}
}

func TestInitPasswordMismatchAborts(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	var out bytes.Buffer
	answers := strings.Replace(wizardAnswersOneHTTPSInstance, "wizard-pw-1\nwizard-pw-1\n", "wizard-pw-1\nwizard-pw-2\n", 1)
	if err := setup(filepath.Join(dir, "config.json"), "", strings.NewReader(answers), &out); err == nil {
		t.Fatal("expected failure for mismatched passwords")
	}
}

func TestInitHTTPEnvKeySkipVerifyAndUpdateCheck(t *testing.T) {
	fastInitHash(t)
	t.Setenv("WIZARD_KUMA_KEY", "env-key-123")
	dir := secureDir(t)
	var out bytes.Buffer

	// Instance 1: plain HTTP with env-var key. Instance 2: HTTPS with a
	// file key, no CA, no pin, last-resort tls_skip_verify.
	answers := `0.0.0.0:8080
no
yes
Edge
http://kuma.lan:3001
yes
env
WIZARD_KUMA_KEY
https://status.example.com/kuma
yes
Edge2
https://kuma2.example.com

key2-s3cret



yes
no
ops-user
wizard-pw-1
wizard-pw-1
`
	if err := setup(filepath.Join(dir, "config.json"), "", strings.NewReader(answers), &out); err != nil {
		t.Fatalf("setup: %v\noutput:\n%s", err, out.String())
	}
	cfg, err := config.LoadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("config does not load: %v", err)
	}
	if cfg.ListenAddr != "0.0.0.0:8080" {
		t.Errorf("listen_addr = %q", cfg.ListenAddr)
	}
	if !cfg.UpdateCheck {
		t.Error("update_check should be written when enabled")
	}
	if cfg.Auth.CookieSecure {
		t.Error("cookie_secure should be false for non-HTTPS answer")
	}
	if cfg.Auth.Username != "ops-user" {
		t.Errorf("username = %q", cfg.Auth.Username)
	}
	if len(cfg.Instances) != 2 {
		t.Fatalf("instances = %+v", cfg.Instances)
	}
	inst := cfg.Instances[0]
	if !inst.AllowHTTP || inst.APIKeyEnv != "WIZARD_KUMA_KEY" || inst.APIKey.Value() != "env-key-123" {
		t.Errorf("instance 1 = %+v", inst)
	}
	if inst.LinkURL != "https://status.example.com/kuma" {
		t.Errorf("link_url = %q", inst.LinkURL)
	}
	inst2 := cfg.Instances[1]
	if !inst2.TLSSkipVerify || inst2.APIKey.Value() != "key2-s3cret" {
		t.Errorf("instance 2 = %+v", inst2)
	}
	if _, err := os.Stat(filepath.Join(dir, "kuma-1.key")); !os.IsNotExist(err) {
		t.Error("env mode must not write an api key file")
	}
	if info, err := os.Stat(filepath.Join(dir, "kuma-2.key")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("kuma-2.key missing or wrong perms: %v", err)
	}
	doc, err := authstore.LoadFile(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := doc.VerifyCredentials("ops-user", "wizard-pw-1")
	if err != nil || !ok {
		t.Fatalf("ops-user password does not verify: ok=%v err=%v", ok, err)
	}
}

func TestInitWizardEndToEndCheck(t *testing.T) {
	fastInitHash(t)
	kuma := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("monitor_status{monitor_id=\"1\",monitor_name=\"Demo\",monitor_type=\"http\"} 1\n"))
	}))
	defer kuma.Close()

	dir := secureDir(t)
	path := filepath.Join(dir, "config.json")
	answers := "127.0.0.1:8080\n" + // listen
		"no\n" + // served over HTTPS/localhost? (plain-HTTP test server)
		"no\n" + // update checks
		"Demo\n" + // name
		kuma.URL + "\n" +
		"yes\n" + // allow plain HTTP
		"\n" + // key mode: file
		"s3cret-kuma-key\n" +
		"\n" + // link_url
		"\n" + // ca
		"\n" + // pin
		"no\n" + // skip verify
		"no\n" + // add another
		"admin\n" +
		"wizard-pw-1\n" +
		"wizard-pw-1\n"

	var stdout, stderr bytes.Buffer
	code := runInit([]string{"-config", path}, strings.NewReader(answers), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runInit exit=%d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "Demo") {
		t.Errorf("check output should list the instance, got %q", stdout.String())
	}
}

func TestInitUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "extra-positional"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Errorf("expected usage on stderr, got %q", stderr.String())
	}
}

// TestInitWizardDockerDataDir covers the documented hardened Docker layout:
// with -data-dir the auth store is written into the writable data mount and
// referenced by absolute path, while store.key and the API key files stay in
// the read-only config directory (relative store_key_file still resolves
// next to config.json).
func TestInitWizardDockerDataDir(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	dataDir := secureDir(t)
	path := filepath.Join(dir, "config.json")
	storePath := filepath.Join(dataDir, "auth.json")
	var out bytes.Buffer

	if err := setup(path, dataDir, strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
		t.Fatalf("setup: %v\noutput:\n%s", err, out.String())
	}

	// The generated config passes the same loader used at startup.
	cfg, err := config.LoadFile(path)
	if err != nil {
		t.Fatalf("generated config does not load: %v", err)
	}
	if cfg.Auth.StoreFile != storePath {
		t.Errorf("auth.store_file = %q, want absolute data-dir path %q", cfg.Auth.StoreFile, storePath)
	}
	if !filepath.IsAbs(cfg.Auth.StoreFile) {
		t.Errorf("auth.store_file %q is not absolute", cfg.Auth.StoreFile)
	}
	if cfg.Auth.StoreKeyFile != filepath.Join(dir, "store.key") {
		t.Errorf("auth.store_key_file = %q, want it to stay next to the config", cfg.Auth.StoreKeyFile)
	}

	// The auth store lives only in the writable data directory...
	doc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatalf("auth store does not load from data dir: %v", err)
	}
	ok, err := doc.VerifyCredentials("admin", "wizard-pw-1")
	if err != nil || !ok {
		t.Fatalf("admin password does not verify against generated store: ok=%v err=%v", ok, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "auth.json")); !os.IsNotExist(err) {
		t.Error("auth store must not be written next to the config when -data-dir is set")
	}

	// ...and it is writable there, as the server needs it to be for password
	// changes, passkeys, TOTP, recovery codes and time zones.
	if _, err := authstore.SaveFile(storePath, doc, time.Now()); err != nil {
		t.Fatalf("auth store is not writable in the data dir: %v", err)
	}

	// Every file is mode 0600 and owned by the running user (UID 65532 in the
	// container wizard): the read-only config mount stays fully readable.
	for _, p := range []string{path, storePath, filepath.Join(dir, "store.key"), filepath.Join(dir, "kuma-1.key")} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s missing: %v", p, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s perm = %04o, want 0600", p, info.Mode().Perm())
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) {
			t.Errorf("%s is not owned by the running user (uid %d)", p, os.Geteuid())
		}
	}
	for _, leaked := range []string{"s3cret-kuma-key", "wizard-pw-1"} {
		if strings.Contains(out.String(), leaked) {
			t.Errorf("wizard output echoed secret %q", leaked)
		}
	}
}

// TestInitDefaultLayoutUnchanged proves that without -data-dir the wizard
// output is the same layout as before: relative store_file, auth store next
// to the config.
func TestInitDefaultLayoutUnchanged(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	path := filepath.Join(dir, "config.json")
	var out bytes.Buffer

	if err := setup(path, "", strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
		t.Fatalf("setup: %v\noutput:\n%s", err, out.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"store_file": "auth.json"`) {
		t.Errorf("default layout must keep the relative store_file:\n%s", raw)
	}
	if strings.Contains(string(raw), dir) {
		t.Errorf("default layout must not embed absolute paths:\n%s", raw)
	}
	cfg, err := config.LoadFile(path)
	if err != nil {
		t.Fatalf("generated config does not load: %v", err)
	}
	if cfg.Auth.StoreFile != filepath.Join(dir, "auth.json") {
		t.Errorf("auth.store_file = %q, want it next to the config", cfg.Auth.StoreFile)
	}
}

func TestInitRefusesExistingDataDirAuthStore(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	dataDir := secureDir(t)
	if err := os.WriteFile(filepath.Join(dataDir, "auth.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := setup(filepath.Join(dir, "config.json"), dataDir, strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
		t.Fatal("expected refusal with existing auth store in the data directory")
	}
	if strings.Contains(out.String(), "s3cret-kuma-key") {
		t.Error("wizard output echoed the API key despite refusing to run")
	}
	// The existing store is untouched and nothing was written anywhere.
	if data, err := os.ReadFile(filepath.Join(dataDir, "auth.json")); err != nil || string(data) != "{}" {
		t.Errorf("existing auth store changed: data=%q err=%v", data, err)
	}
	for _, p := range []string{filepath.Join(dir, "config.json"), filepath.Join(dir, "store.key"), filepath.Join(dir, "kuma-1.key")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s was created despite refusal (err=%v)", p, err)
		}
	}
}

// TestInitRefusesUnsafeDataDirMount applies the same private-directory rules
// to the -data-dir mount as to the config directory.
func TestInitRefusesUnsafeDataDirMount(t *testing.T) {
	fastInitHash(t)
	cases := []struct {
		name    string
		prepare func(t *testing.T, base string) string
	}{
		{
			name: "mode 0755",
			prepare: func(t *testing.T, base string) string {
				dir := filepath.Join(base, "open")
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				return dir
			},
		},
		{
			name: "symlink",
			prepare: func(t *testing.T, base string) string {
				target := filepath.Join(base, "target")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				link := filepath.Join(base, "link")
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				return link
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			dir := secureDir(t)
			dataDir := tc.prepare(t, base)
			var out bytes.Buffer
			if err := setup(filepath.Join(dir, "config.json"), dataDir, strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
				t.Fatal("setup succeeded against an unsafe -data-dir mount")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("refusal left files in the config directory: %d entries", len(entries))
			}
			if _, err := os.Lstat(filepath.Join(dataDir, "auth.json")); !os.IsNotExist(err) {
				t.Error("auth store was created despite refusal")
			}
		})
	}
}

// TestInitDataDirCreatesMissingDirectory shows a missing -data-dir (like a
// fresh empty volume mount) is created with mode 0700.
func TestInitDataDirCreatesMissingDirectory(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	dataDir := filepath.Join(t.TempDir(), "fresh")
	var out bytes.Buffer
	if err := setup(filepath.Join(dir, "config.json"), dataDir, strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
		t.Fatalf("setup: %v\noutput:\n%s", err, out.String())
	}
	info, err := os.Stat(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Errorf("data directory created by init has mode %04o, want 0700", info.Mode().Perm())
	}
}

// wizardAnswersMissingCAFile answers one HTTPS file-key instance with a CA
// file that does not exist: the wizard questions pass, but the startup
// validation after publishing the private files fails, so everything this
// run created must roll back.
const wizardAnswersMissingCAFile = `127.0.0.1:8080
yes
no
Demo
https://kuma.example.com

s3cret-kuma-key

/nonexistent/ca.pem


no
no
admin
wizard-pw-1
wizard-pw-1
`

// TestInitDataDirRollbackOnFailure extends the rollback guarantee to the
// directories this run created: after a failure, neither files nor the
// freshly created config/data directories remain. The config and data
// directories are siblings under one fresh parent, so rollback must remove
// directories globally deepest-first — a per-ensureDir order would try the
// parent while the sibling data directory still exists and os.Remove would
// silently leave the parent behind.
func TestInitDataDirRollbackOnFailure(t *testing.T) {
	fastInitHash(t)
	root := t.TempDir()
	cfgDir := filepath.Join(root, "fresh", "config")
	dataDir := filepath.Join(root, "fresh", "data")

	var out bytes.Buffer
	if err := setup(filepath.Join(cfgDir, "config.json"), dataDir, strings.NewReader(wizardAnswersMissingCAFile), &out); err == nil {
		t.Fatal("expected failure for missing ca_file")
	}
	for _, p := range []string{filepath.Join(cfgDir, "config.json"), filepath.Join(cfgDir, "store.key"), filepath.Join(dataDir, "auth.json")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s left behind after rollback (err=%v)", p, err)
		}
	}
	for _, d := range []string{cfgDir, dataDir, filepath.Join(root, "fresh")} {
		if _, err := os.Lstat(d); !os.IsNotExist(err) {
			t.Errorf("created directory %s left behind after rollback (err=%v)", d, err)
		}
	}
}

// TestInitRollbackKeepsPreExistingDirectories: rollback removes only what
// this run created. A pre-existing directory sitting between created ones
// (here the parent of the whole fresh subtree) and its content survive the
// rollback untouched.
func TestInitRollbackKeepsPreExistingDirectories(t *testing.T) {
	fastInitHash(t)
	root := t.TempDir()
	existing := filepath.Join(root, "existing")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	precious := filepath.Join(existing, "precious.txt")
	if err := os.WriteFile(precious, []byte("precious existing data"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(existing, "fresh", "config")
	dataDir := filepath.Join(existing, "fresh", "data")

	var out bytes.Buffer
	if err := setup(filepath.Join(cfgDir, "config.json"), dataDir, strings.NewReader(wizardAnswersMissingCAFile), &out); err == nil {
		t.Fatal("expected failure for missing ca_file")
	}
	if _, err := os.Lstat(filepath.Join(existing, "fresh")); !os.IsNotExist(err) {
		t.Errorf("created directory left behind after rollback (err=%v)", err)
	}
	if data, err := os.ReadFile(precious); err != nil || string(data) != "precious existing data" {
		t.Errorf("pre-existing content changed: data=%q err=%v", data, err)
	}
}

// TestRollbackDirsDeepestFirst: directory rollback is ordered globally
// deepest-first even when the recorded slice lists parents before children,
// and a recorded directory that still holds anything — here foreign content
// written after the run created the directories — is never removed.
func TestRollbackDirsDeepestFirst(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a")
	b := filepath.Join(root, "a", "b")
	c := filepath.Join(root, "a", "b", "c")
	d := filepath.Join(root, "a", "d")
	rb := &rollback{}
	for _, dir := range []string{c, d} {
		made, err := config.EnsurePrivateDirCreated(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range made {
			rb.dirs = append(rb.dirs, rollbackDir{path: m.Path, name: m.Name, parent: m.Parent, id: fileID{m.Dev, m.Ino}})
		}
	}
	foreign := filepath.Join(b, "keep.txt")
	if err := os.WriteFile(foreign, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	rb.run()

	for _, dir := range []string{c, d} {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Errorf("empty directory %s was not rolled back (err=%v)", dir, err)
		}
	}
	for _, dir := range []string{a, b} {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			t.Errorf("directory %s holding content must survive rollback (err=%v)", dir, err)
		}
	}
	if data, err := os.ReadFile(foreign); err != nil || string(data) != "precious" {
		t.Errorf("content of surviving directory changed: data=%q err=%v", data, err)
	}
}
