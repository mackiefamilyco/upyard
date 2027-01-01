package config

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

func TestQuickStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f, e := LockVolume(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	if _, e = LockVolume(dir); e == nil {
		t.Fatal("second lock")
	}
	t.Setenv("UPYARD_INSTANCES", "[]")
	pw := rand.Text()
	c, e := QuickStart(f, func() (string, error) { return pw, nil })
	if e != nil {
		t.Fatal(e)
	}
	if c.Auth.Mode != AuthModePassword || !c.Auth.CookieSecure || len(c.Instances) != 0 {
		t.Fatal("defaults")
	}
	path := filepath.Join(dir, "auth.json")
	doc, err := authstore.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := doc.VerifyCredentials("admin", pw); err != nil || !ok || doc.MustChangePassword("admin") {
		t.Fatal("invalid admin login")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatal("unexpected bootstrap files")
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe mode")
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil || bytes.Contains(data, []byte(pw)) {
			t.Fatal("unsafe bootstrap contents")
		}
	}
	if err := seedVolume(f, rand.Text()); !errors.Is(err, os.ErrExist) {
		t.Fatal("expected exclusive create")
	}
	if _, err := QuickStart(f, nil); err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword(rand.Text())
	if err != nil {
		t.Fatal(err)
	}
	if doc.SetPasswordHash("admin", secret.New(hash)) != nil || doc.SetMustChangePassword("admin", false) != nil {
		t.Fatal("change password")
	}
	if _, err = authstore.SaveFile(path, doc, time.Now()); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UPYARD_INSTANCES", `[{"name":"demo","url":"https://demo.example.org","api_key_env":"DEMO_KEY"}]`)
	t.Setenv("DEMO_KEY", "demo")
	c, e = QuickStart(f, nil)
	if e != nil || len(c.Instances) != 1 {
		t.Fatal("restart", e)
	}
	now, _ := os.ReadFile(path)
	if !bytes.Equal(old, now) {
		t.Fatal("store changed")
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, e = QuickStart(f, nil); e == nil {
		t.Fatal("insecure store")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e = QuickStart(f, nil); e == nil {
		t.Fatal("corrupt store")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if _, e = QuickStart(f, nil); e == nil {
		t.Fatal("reseed")
	}
	if e = os.Symlink("initial-password", path); e != nil {
		t.Fatal(e)
	}
	if _, e = QuickStart(f, nil); e == nil {
		t.Fatal("symlink")
	}
}

func TestQuickStartVolumeRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := LockVolume(dir); err == nil {
		t.Fatal("world writable")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LockVolume(link); err == nil {
		t.Fatal("symlink")
	}
	f, err := LockVolume(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	t.Setenv("UPYARD_INSTANCES", "[]")
	path := filepath.Join(dir, "initial-password")
	if err := os.WriteFile(path, []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := QuickStart(f, nil); err == nil || !strings.Contains(err.Error(), "legacy quick-start") {
			t.Fatal("legacy volume")
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "legacy" {
			t.Fatal("legacy data changed")
		}
	}
}

func TestQuickValidationBeforeSeed(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := LockVolume(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatal("missing directory")
	}
	v, err := LockVolume(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	t.Setenv("UPYARD_INSTANCES", `[{"name":"Demo","api_key_env":"KEY","url":"https://user:hidden@example.org"}]`)
	_, err = QuickStart(v, func() (string, error) { t.Fatal("early prompt"); return "", nil })
	if err == nil || strings.Contains(err.Error(), "hidden") || !strings.Contains(err.Error(), "userinfo") {
		t.Fatal("unsafe diagnostic")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("unexpected writes")
	}
}

func TestInstanceLinkURL(t *testing.T) {
	t.Setenv("TEST_KUMA_KEY", "test-marker")
	const prefix = `[{"name":"Demo","url":"https://example.com","api_key_env":"TEST_KUMA_KEY"`
	for _, bad := range []string{`null`, `""`, `"//example.com"`, `"javascript:alert(1)"`, `"https://user@example.com"`, `"https://example.com/path?"`, `"https://example.com/#"`, `"https://example.com:65536"`, `"http:///path"`} {
		t.Setenv("UPYARD_INSTANCES", prefix+`,"link_url":`+bad+`}]`)
		if _, err := QuickInstances(); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for extra, want := range map[string]string{"": "https://example.com", `,"link_url":"http://example.org/sub/"`: "http://example.org/sub"} {
		t.Setenv("UPYARD_INSTANCES", prefix+extra+`}]`)
		got, err := QuickInstances()
		if err != nil || got[0].LinkURL != want || got[0].URL != "https://example.com" {
			t.Error("incorrect link or polling URL")
		}
	}
}

func TestQuickInstancePin(t *testing.T) {
	t.Setenv("KUMA_KEY", "test")
	prefix := `[{"name":"test","url":"https://kuma.example","api_key_env":"KUMA_KEY","link_url":"https://status.example/kuma","tls_skip_verify":true,"tls_fingerprint_sha256":`
	pin := strings.Repeat("aB", 32)
	for _, bad := range []string{"null", "false", `""`, `"ab"`, `"` + pin + "00" + `"`, `"` + pin[:62] + `zz"`, `":` + pin + `"`, `"` + pin[:2] + ":" + pin[2:] + `"`} {
		t.Setenv("UPYARD_INSTANCES", prefix+bad+"}]")
		if _, err := QuickInstances(); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	t.Setenv("UPYARD_INSTANCES", prefix+`"`+pin+`"}]`)
	instances, err := QuickInstances()
	if err != nil || len(instances) != 1 || !instances[0].TLSSkipVerify || instances[0].LinkURL != "https://status.example/kuma" || instances[0].TLSFingerprintSHA256 != pin {
		t.Fatal("quick TLS options", err)
	}
}
