package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

	if err := setup(path, strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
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

	if err := setup(filepath.Join(nested, "config.json"), strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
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
	if err := setup(filepath.Join(dir, "config.json"), strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err != nil {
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
			if err := setup(p.configPath, strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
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
	if err := setup(filepath.Join(dir, "config.json"), strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
		t.Fatal("expected refusal with existing config.json")
	}

	// Existing auth store (config.json removed).
	if err := os.Remove(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setup(filepath.Join(dir, "config.json"), strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
		t.Fatal("expected refusal with existing auth.json")
	}

	// Existing store key.
	if err := os.Remove(filepath.Join(dir, "auth.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "store.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setup(filepath.Join(dir, "config.json"), strings.NewReader(wizardAnswersOneHTTPSInstance), &out); err == nil {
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
	if err := setup(path, strings.NewReader(answers), &out); err == nil {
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
	if err := setup(filepath.Join(dir, "config.json"), strings.NewReader(answers), &out); err == nil {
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
	if err := setup(filepath.Join(dir, "config.json"), strings.NewReader(answers), &out); err == nil {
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
	if err := setup(filepath.Join(dir, "config.json"), strings.NewReader(answers), &out); err != nil {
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
