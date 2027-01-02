package main

import (
	"bytes"
	"encoding/json"
	firstrun "github.com/mackiefamilyco/upyard/internal/setup"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/mackiefamilyco/upyard/internal/config"
)

func demoWebInput() webSetupInput {
	return webSetupInput{
		Username: "admin", Password: "web-pw-demo-1", ListenAddr: "127.0.0.1:8080", CookieSecure: true,
		Instances: []webInstance{{Name: "Demo", URL: "https://kuma.example.com", APIKey: "s3cret-kuma-key"}},
	}
}

func readJSON(t *testing.T, p string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The browser path must produce the same files, modes and config as the wizard.
func TestWebInstallMatchesWizard(t *testing.T) {
	fastInitHash(t)
	wdir, bdir := secureDir(t), secureDir(t)
	wpath, bpath := filepath.Join(wdir, "config.json"), filepath.Join(bdir, "config.json")
	answers := strings.Replace(wizardAnswersOneHTTPSInstance, "wizard-pw-1", "web-pw-demo-1", 2)
	if err := setup(wpath, "", strings.NewReader(answers), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := webInstall(bpath, "", demoWebInput(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.json", "auth.json", "store.key", "kuma-1.key"} {
		wi, err1 := os.Lstat(filepath.Join(wdir, name))
		bi, err2 := os.Lstat(filepath.Join(bdir, name))
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: %v %v", name, err1, err2)
		}
		if wi.Mode() != bi.Mode() || bi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v vs %v", name, wi.Mode(), bi.Mode())
		}
		if bi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			t.Fatalf("%s wrong owner", name)
		}
	}
	wc, bc := readJSON(t, wpath), readJSON(t, bpath)
	if wb, bb := mustJSON(wc), mustJSON(bc); wb != bb {
		t.Fatalf("configs differ:\n%s\n%s", wb, bb)
	}
	if _, err := config.LoadFile(bpath); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestWebInstallCreatesPrivateDirsAndDataDir(t *testing.T) {
	fastInitHash(t)
	root := secureDir(t)
	cfg := filepath.Join(root, "conf", "config.json")
	data := filepath.Join(root, "data")
	if err := webInstall(cfg, data, demoWebInput(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Dir(cfg), data} {
		fi, err := os.Stat(d)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v", d, fi, err)
		}
	}
	if _, err := os.Stat(filepath.Join(data, "auth.json")); err != nil {
		t.Fatal(err)
	}
	if c, err := config.LoadFile(cfg); err != nil || c.Auth.StoreFile != filepath.Join(data, "auth.json") {
		t.Fatalf("%v", err)
	}
}

func TestWebInstallNeverReopens(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	path := filepath.Join(dir, "config.json")
	if err := webInstall(path, "", demoWebInput(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	for _, n := range []string{"config.json", "auth.json", "store.key", "kuma-1.key"} {
		before[n], _ = os.ReadFile(filepath.Join(dir, n))
	}
	in := demoWebInput()
	in.Password = "another-pw-2"
	if err := webInstall(path, "", in, &bytes.Buffer{}); err == nil {
		t.Fatal("second install succeeded")
	}
	for n, b := range before {
		got, _ := os.ReadFile(filepath.Join(dir, n))
		if !bytes.Equal(got, b) {
			t.Fatalf("%s changed", n)
		}
	}
}

func TestWebInstallRefusesExistingAuthStoreOrCorruptConfig(t *testing.T) {
	fastInitHash(t)
	dir := secureDir(t)
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte("admin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := webInstall(filepath.Join(dir, "config.json"), "", demoWebInput(), &bytes.Buffer{}); err == nil {
		t.Fatal("overwrote existing auth store")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "auth.json")); string(b) != "admin" {
		t.Fatal("auth store changed")
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err == nil {
		t.Fatal("config created")
	}
	dir2 := secureDir(t)
	if err := os.WriteFile(filepath.Join(dir2, "config.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := webInstall(filepath.Join(dir2, "config.json"), "", demoWebInput(), &bytes.Buffer{}); err == nil {
		t.Fatal("setup over corrupt config")
	}
	if b, _ := os.ReadFile(filepath.Join(dir2, "config.json")); string(b) != "{corrupt" {
		t.Fatal("corrupt config changed")
	}
}

func TestWebInstallRollsBackOnPartialFailure(t *testing.T) {
	fastInitHash(t)
	for _, stage := range []string{"dirs-created", "files-published"} {
		root := secureDir(t)
		cfgDir := filepath.Join(root, "new")
		setupHook = func(s string) error {
			if s == stage {
				return os.ErrPermission
			}
			return nil
		}
		err := webInstall(filepath.Join(cfgDir, "config.json"), "", demoWebInput(), &bytes.Buffer{})
		setupHook = nil
		if err == nil {
			t.Fatalf("%s: expected failure", stage)
		}
		if _, e := os.Lstat(cfgDir); e == nil {
			t.Fatalf("%s: half-configured directory left behind", stage)
		}
	}
}

func TestWebInstallValidation(t *testing.T) {
	fastInitHash(t)
	cases := map[string]func(*webSetupInput){
		"empty password": func(i *webSetupInput) { i.Password = "" },
		"bad username":   func(i *webSetupInput) { i.Username = "a b/c" },
		"no instances":   func(i *webSetupInput) { i.Instances = nil },
		"plain http":     func(i *webSetupInput) { i.Instances[0].URL = "http://kuma.example.com" },
		"bad name":       func(i *webSetupInput) { i.Instances[0].Name = "a b" },
		"empty key":      func(i *webSetupInput) { i.Instances[0].APIKey = " " },
		"duplicate": func(i *webSetupInput) {
			i.Instances = append(i.Instances, i.Instances[0])
		},
		"bad pin": func(i *webSetupInput) { i.Instances[0].Fingerprint = "zz" },
	}
	for name, mut := range cases {
		dir := secureDir(t)
		in := demoWebInput()
		in.Instances = append([]webInstance(nil), in.Instances...)
		mut(&in)
		if err := webInstall(filepath.Join(dir, "config.json"), "", in, &bytes.Buffer{}); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Fatalf("%s: left files behind", name)
		}
	}
	// plain HTTP with consent works
	dir := secureDir(t)
	in := demoWebInput()
	in.Instances[0].URL, in.Instances[0].AllowHTTP = "http://kuma.lan:3001", true
	if err := webInstall(filepath.Join(dir, "config.json"), "", in, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

func TestAnnounceSetupCodeGoesOnlyToLog(t *testing.T) {
	var buf bytes.Buffer
	g, code, err := firstrun.NewGate(nil)
	if err != nil {
		t.Fatal(err)
	}
	announceSetupCode(slog.New(slog.NewTextHandler(&buf, nil)), code, g.Expires())
	if !strings.Contains(buf.String(), code) || !strings.Contains(buf.String(), "trusted network") {
		t.Fatalf("log line missing code or warning: %q", buf.String())
	}
}
