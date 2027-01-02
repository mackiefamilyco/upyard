package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	firstrun "github.com/mackiefamilyco/upyard/internal/setup"
)

// writeAdoptConfig writes a password-mode config whose auth store and key do
// not exist yet.
func writeAdoptConfig(t *testing.T, dir string, withKeyFile bool) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "kuma-1.key"), []byte("demo-kuma-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := ""
	if withKeyFile {
		key = `"store_key_file": "store.key",`
	}
	body := `{
  "listen_addr": "127.0.0.1:18080",
  "instances": [{"name": "Demo", "url": "https://kuma.example.com", "api_key_file": "kuma-1.key"}],
  "auth": {"mode": "password", "username": "owner", ` + key + ` "store_file": "auth.json"}
}`
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDecideSetupStates(t *testing.T) {
	// nothing exists: setup
	dir := secureDir(t)
	run, err := decideSetup(filepath.Join(dir, "config.json"), "", false)
	if err != nil || run == nil || run.adopt != nil {
		t.Fatalf("empty: %v %v", run, err)
	}
	// leftover store without config: refused
	dir = secureDir(t)
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := decideSetup(filepath.Join(dir, "config.json"), "", false); err == nil {
		t.Fatal("setup over leftovers")
	}
	// existing config without opt-in: normal startup, even without auth store
	dir = secureDir(t)
	p := writeAdoptConfig(t, dir, true)
	if run, err := decideSetup(p, "", false); err != nil || run != nil {
		t.Fatalf("no opt-in: %v %v", run, err)
	}
	// with opt-in: adopt
	run, err = decideSetup(p, "", true)
	if err != nil || run == nil || run.adopt == nil || run.adopt.user != "owner" {
		t.Fatalf("opt-in: %v %v", run, err)
	}
	if run.adopt.storePath != filepath.Join(dir, "auth.json") || run.adopt.keyPath != filepath.Join(dir, "store.key") {
		t.Fatalf("paths %+v", run.adopt)
	}
}

func TestDecideSetupOptInNeverTouchesOtherInstalls(t *testing.T) {
	for name, cfg := range map[string]string{
		"none":          `"auth": {"mode": "none"}`,
		"trusted_proxy": `"auth": {"mode": "trusted_proxy", "trusted_proxies": ["10.0.0.1"], "user_header": "X-User"}`,
		"legacy hash":   `"auth": {"mode": "password", "password_hash_file": "h"}`,
		"no auth":       `"x": 1`,
	} {
		dir := secureDir(t)
		p := filepath.Join(dir, "config.json")
		if err := os.WriteFile(p, []byte("{"+cfg+"}"), 0o600); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		run, err := decideSetup(p, "", true)
		if err != nil || run != nil {
			t.Errorf("%s: %v %v", name, run, err)
		}
	}
	// existing auth store: untouched
	dir := secureDir(t)
	p := writeAdoptConfig(t, dir, false)
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if run, err := decideSetup(p, "", true); err != nil || run != nil {
		t.Fatalf("existing store: %v %v", run, err)
	}
	// store key without a store: refuse
	dir = secureDir(t)
	p = writeAdoptConfig(t, dir, true)
	if err := os.WriteFile(filepath.Join(dir, "store.key"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := decideSetup(p, "", true); err == nil {
		t.Fatal("adopted over an orphan store key")
	}
}

func TestAdoptInstallCreatesWorkingSignInWithoutTouchingConfig(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	p := writeAdoptConfig(t, dir, true)
	before, _ := os.ReadFile(p)
	if err := adoptInstall(p, "adopt-pw-demo-1", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("config changed")
	}
	for _, n := range []string{"auth.json", "store.key"} {
		info, err := os.Stat(filepath.Join(dir, n))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", n, info, err)
		}
	}
	cfg, err := config.LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := authstore.LoadFile(cfg.Auth.StoreFile)
	if err != nil || len(doc.Users) != 1 || doc.Users[0].Username != "owner" {
		t.Fatalf("store %v %v", doc, err)
	}
	// and it can never be redone
	if err := adoptInstall(p, "other-pw-demo-2", &bytes.Buffer{}); err == nil {
		t.Fatal("adopted twice")
	}
}

func TestAdoptInstallRollsBackOnFailure(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	p := writeAdoptConfig(t, dir, true)
	if err := adoptInstall(p, "", &bytes.Buffer{}); err == nil {
		t.Fatal("empty password accepted")
	}
	for _, n := range []string{"auth.json", "store.key"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			t.Fatalf("%s left behind", n)
		}
	}
	// a config that breaks after the files exist is rolled back too
	dir = secureDir(t)
	p = writeAdoptConfig(t, dir, true)
	// Removing the key file makes the config loader fail.
	if err := os.Remove(filepath.Join(dir, "kuma-1.key")); err != nil {
		t.Fatal(err)
	}
	if err := adoptInstall(p, "adopt-pw-demo-1", &bytes.Buffer{}); err == nil {
		t.Fatal("expected loader failure")
	}
	for _, n := range []string{"auth.json", "store.key"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			t.Fatalf("%s left behind after loader failure", n)
		}
	}
}

func TestHealthcheckSetupTarget(t *testing.T) {
	t.Setenv(config.EnvListenAddr, "0.0.0.0:8080")
	dir := secureDir(t)
	addr, _, ok := healthcheckSetupTarget(filepath.Join(dir, "config.json"))
	if !ok || !strings.HasSuffix(addr, ":8080") {
		t.Fatalf("%q %v", addr, ok)
	}
	p := writeAdoptConfig(t, dir, false)
	if _, _, ok := healthcheckSetupTarget(p); ok {
		t.Fatal("setup target for an existing config without opt-in")
	}
	t.Setenv(EnvSetupExistingConfig, "true")
	if addr, _, ok := healthcheckSetupTarget(p); !ok || addr != "0.0.0.0:8080" {
		t.Fatalf("%q %v", addr, ok)
	}
}

// End to end: serveSetup prints the code only to the log, serves setup over
// real HTTP, installs, and returns done so serve can switch to normal mode.
func TestServeSetupEndToEnd(t *testing.T) {
	fastInitHash(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	t.Setenv(config.EnvListenAddr, addr)
	dir := secureDir(t)
	path := filepath.Join(dir, "config.json")

	var logs syncBuf
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	type result struct {
		done bool
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		d, err := serveSetup(context.Background(), logger, setupRun{path: path}, &bytes.Buffer{})
		resCh <- result{d, err}
	}()

	var code string
	for i := 0; i < 100 && code == ""; i++ {
		time.Sleep(20 * time.Millisecond)
		if m := regexp.MustCompile(`setup_code=([A-Z2-7-]+)`).FindStringSubmatch(logs.String()); m != nil {
			code = m[1]
		}
	}
	if code == "" {
		t.Fatal("setup code never logged")
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "http://" + addr
	get := func(p string) (int, string) {
		resp, err := c.Get(base + p)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if st, _ := get("/api/status"); st != http.StatusServiceUnavailable {
		t.Fatalf("api in setup mode: %d", st)
	}
	st, page := get("/setup")
	if st != 200 || strings.Contains(page, code) {
		t.Fatalf("setup page %d (code leaked: %v)", st, strings.Contains(page, code))
	}
	csrf := func(p string) string {
		i := strings.Index(p, `name="csrf_token" value="`) + len(`name="csrf_token" value="`)
		return p[i : i+strings.Index(p[i:], `"`)]
	}
	resp, err := c.PostForm(base+"/setup/code", url.Values{"csrf_token": {csrf(page)}, "code": {code}})
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unlock %v %v", resp, err)
	}
	_, page = get("/setup")
	resp, err = c.PostForm(base+"/setup/finish", url.Values{
		"csrf_token": {csrf(page)}, "username": {"admin"}, "password": {"e2e-pw-demo-1"}, "confirm_password": {"e2e-pw-demo-1"},
		"i1_name": {"Demo"}, "i1_url": {"https://kuma.example.com"}, "i1_key": {"demo-key"},
	})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("finish %v %v", resp, err)
	}
	select {
	case r := <-resCh:
		if !r.done || r.err != nil {
			t.Fatalf("serveSetup: %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serveSetup did not return after success")
	}
	if _, err := config.LoadFile(path); err != nil {
		t.Fatalf("config after setup: %v", err)
	}
	if st, err := firstrun.Detect(path, ""); err != nil || st != firstrun.Initialized {
		t.Fatalf("detect after setup: %v %v", st, err)
	}
	if strings.Contains(logs.String(), "e2e-pw-demo-1") || strings.Contains(logs.String(), "demo-key") {
		t.Fatal("secret in logs")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }
