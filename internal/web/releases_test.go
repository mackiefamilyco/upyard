package web

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/version"
)

func TestNewerStable(t *testing.T) {
	cases := []struct {
		name      string
		candidate string
		current   string
		want      bool
	}{
		{"patch newer", "v0.1.1", "0.1.0", true},
		{"numeric components not lexical", "0.1.10", "0.1.9", true},
		{"minor newer", "v0.3.0", "0.1.99", true},
		{"major newer without v prefix", "1.0.0", "v0.9.9", true},
		{"equal is not newer", "v0.1.0", "0.1.0", false},
		{"older is not newer", "0.1.0", "0.1.10", false},
		{"pre-release candidate ignored", "v0.3.0-rc1", "0.1.0", false},
		{"build metadata candidate ignored", "v0.3.0+build5", "0.1.0", false},
		{"dev current never banners", "v9.9.9", "0.1.0-dev", false},
		{"garbage candidate", "latest", "0.1.0", false},
		{"garbage current", "v0.3.0", "dev", false},
	}
	for _, tc := range cases {
		if got := newerStable(tc.candidate, tc.current); got != tc.want {
			t.Errorf("%s: newerStable(%q, %q) = %v, want %v", tc.name, tc.candidate, tc.current, got, tc.want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonReleaseResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestUpdateCheckIntervalCaching(t *testing.T) {
	var mu sync.Mutex
	var requests int
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		requests++
		mu.Unlock()
		return jsonReleaseResponse(`{"tag_name":"v0.3.0"}`), nil
	})

	var c releaseCache
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	c.checkLatestRelease(context.Background(), rt, now, "0.1.0")
	c.checkLatestRelease(context.Background(), rt, now.Add(time.Hour), "0.1.0")
	c.checkLatestRelease(context.Background(), rt, now.Add(23*time.Hour), "0.1.0")
	mu.Lock()
	if requests != 1 {
		t.Fatalf("requests within 24h = %d, want 1", requests)
	}
	mu.Unlock()
	if tag := c.tag.Load(); tag == nil || *tag != "v0.3.0" {
		t.Fatalf("cached tag = %v, want v0.3.0", tag)
	}
	c.checkLatestRelease(context.Background(), rt, now.Add(25*time.Hour), "0.1.0")
	mu.Lock()
	if requests != 2 {
		t.Fatalf("requests after 25h = %d, want 2", requests)
	}
	mu.Unlock()
}

func TestUpdateCheckStoresNothingForOlderOrInvalidReleases(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		status  int
		wantTag bool
	}{
		{"older stable", `{"tag_name":"v0.0.9"}`, 200, false},
		{"equal stable", `{"tag_name":"v0.1.0"}`, 200, false},
		{"pre-release only", `{"tag_name":"v0.3.0-rc.1"}`, 200, false},
		{"malformed json", `{`, 200, false},
		{"http error", ``, 503, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			var c releaseCache
			c.checkLatestRelease(context.Background(), rt, time.Now(), "0.1.0")
			if tag := c.tag.Load(); (tag != nil) != tc.wantTag {
				t.Fatalf("tag stored = %v, want stored=%v", tag, tc.wantTag)
			}
		})
	}
}

func TestUpdateCheckDisabledMakesNoRequest(t *testing.T) {
	var requests atomic.Int32
	orig := newUpdateTransport
	newUpdateTransport = func() http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requests.Add(1)
			return nil, errors.New("must not be called")
		})
	}
	defer func() { newUpdateTransport = orig }()

	srv := &Server{}
	ctx := context.Background()
	done := make(chan struct{})
	go func() {
		srv.RunUpdates(ctx, false)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("disabled RunUpdates must return immediately")
	}
	if requests.Load() != 0 {
		t.Fatalf("disabled update check made %d requests", requests.Load())
	}
}

func TestRunUpdatesStartupCheckUsesPlainUserAgent(t *testing.T) {
	origVersion := version.Version
	version.Version = "0.1.0"
	t.Cleanup(func() { version.Version = origVersion })

	var requests atomic.Int32
	var gotURL, gotUA string
	orig := newUpdateTransport
	newUpdateTransport = func() http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotURL = r.URL.String()
			gotUA = r.Header.Get("User-Agent")
			requests.Add(1)
			return jsonReleaseResponse(`{"tag_name":"v9.9.9"}`), nil
		})
	}
	defer func() { newUpdateTransport = orig }()

	srv := &Server{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.RunUpdates(ctx, true)

	deadline := time.Now().Add(2 * time.Second)
	for requests.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if requests.Load() != 1 {
		t.Fatalf("startup check requests = %d, want 1", requests.Load())
	}
	if gotURL != latestReleaseURL {
		t.Errorf("request URL = %q, want %q", gotURL, latestReleaseURL)
	}
	if gotUA != "upyard/0.1.0" {
		t.Errorf("User-Agent = %q, want plain version identifier", gotUA)
	}
	if tag := srv.updates.tag.Load(); tag == nil || *tag != "v9.9.9" {
		t.Fatalf("cached tag = %v, want v9.9.9", tag)
	}
}

// loginForNotices performs the CSRF-protected login flow and returns the
// session cookie.
func loginForNotices(t *testing.T, h http.Handler, username, password string) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://upyard.local/login", nil)
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", rec.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-upyard_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("no login CSRF cookie")
	}
	token := extractHiddenInput(t, rec.Body.String(), "csrf_token")

	form := url.Values{"username": {username}, "password": {password}, "csrf_token": {token}}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d body=%q", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-upyard_session" {
			return c
		}
	}
	t.Fatal("no session cookie issued")
	return nil
}

func getWithSession(t *testing.T, h http.Handler, path string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://upyard.local"+path, nil)
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// newNoticesTestServer builds a password-mode server backed by a real auth
// store file containing admin (password "admin-pw") and viewer (password
// "viewer-pw").
func newNoticesTestServer(t *testing.T, now time.Time, store *state.Store, mutate func(*authstore.Document, []byte)) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	doc, err := authstore.NewSeedDocument("admin", fastPasswordHash(t, "admin-pw"))
	if err != nil {
		t.Fatal(err)
	}
	doc.Users = append(doc.Users, authstore.User{
		Username: "viewer",
		Password: &authstore.PasswordCredential{Algo: authstore.PasswordAlgoArgon2id, Hash: fastPasswordHash(t, "viewer-pw")},
		Passkeys: json.RawMessage("[]"),
		TOTP:     json.RawMessage("null"),
	})
	key := make([]byte, auth.StoreKeyBytes)
	if mutate != nil {
		mutate(doc, key)
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{
		ListenAddr: "0.0.0.0:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			StoreFile:    storePath,
			StoreKey:     secret.New(hex.EncodeToString(key)),
			SessionTTL:   time.Hour,
			CookieSecure: true,
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv, storePath
}

func setVersion(t *testing.T, v string) {
	t.Helper()
	orig := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = orig })
}

func TestUpdateBannerAdminOnly(t *testing.T) {
	setVersion(t, "0.1.0")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	srv, _ := newNoticesTestServer(t, now, makeTestStore(t, now), nil)
	h := srv.Handler()

	tag := "v9.9.9"
	srv.updates.tag.Store(&tag)

	admin := loginForNotices(t, h, "admin", "admin-pw")
	body := getWithSession(t, h, "/", admin).Body.String()
	if !strings.Contains(body, "v9.9.9 available") {
		t.Errorf("admin dashboard should show the update banner")
	}
	if !strings.Contains(body, `rel="noopener noreferrer"`) || !strings.Contains(body, "releases/tag/v9.9.9") {
		t.Errorf("banner must link to the release notes in a new tab safely")
	}

	viewer := loginForNotices(t, h, "viewer", "viewer-pw")
	if body := getWithSession(t, h, "/", viewer).Body.String(); strings.Contains(body, "v9.9.9") {
		t.Errorf("non-admin viewer must not see the update banner")
	}

	// Unauthenticated visitors (login page) never see the banner.
	req := httptest.NewRequest(http.MethodGet, "https://upyard.local/login", nil)
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "v9.9.9") {
		t.Errorf("login page must not show the update banner")
	}
}

func TestUpdateBannerHiddenOnDevBuild(t *testing.T) {
	setVersion(t, "0.1.0-dev")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	srv, _ := newNoticesTestServer(t, now, makeTestStore(t, now), nil)
	h := srv.Handler()
	tag := "v9.9.9"
	srv.updates.tag.Store(&tag)

	admin := loginForNotices(t, h, "admin", "admin-pw")
	if body := getWithSession(t, h, "/", admin).Body.String(); strings.Contains(body, "v9.9.9") {
		t.Errorf("dev build must not show the update banner")
	}
}

func TestWhatsNewShownOncePerUserWithPersistedDismissal(t *testing.T) {
	setVersion(t, "0.1.0")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	srv, storePath := newNoticesTestServer(t, now, makeTestStore(t, now), nil)
	h := srv.Handler()

	admin := loginForNotices(t, h, "admin", "admin-pw")
	body := getWithSession(t, h, "/", admin).Body.String()
	if !strings.Contains(body, "What's new in v0.1.0") {
		t.Fatalf("dashboard should show the what's new panel, body excerpt:\n%.600s", body)
	}

	// The About page keeps the notes reachable afterwards.
	about := getWithSession(t, h, "/about", admin)
	if !strings.Contains(about.Body.String(), "What's new") {
		t.Errorf("About page should keep a what's new section")
	}

	// Wrong method and missing CSRF are rejected.
	req := httptest.NewRequest(http.MethodGet, "https://upyard.local/whats-new/dismiss", nil)
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET dismiss = %d, want 405", rec.Code)
	}
	badForm := url.Values{"csrf_token": {"wrong"}}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/whats-new/dismiss", strings.NewReader(badForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(admin)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("dismiss with bad CSRF = %d, want 403", rec.Code)
	}

	// Correct dismissal persists server-side.
	token := extractHiddenInput(t, body, "csrf_token")
	form := url.Values{"csrf_token": {token}}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/whats-new/dismiss", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(admin)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("dismiss = %d, want 303", rec.Code)
	}

	// Panel gone, session still valid (no forced re-authentication).
	rec = getWithSession(t, h, "/", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard after dismiss = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "What's new in") {
		t.Errorf("panel must stay hidden after dismissal")
	}

	// The store records the dismissal with a backup, and re-dismissing is a
	// no-op that creates no additional backup.
	doc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	i := doc.FindUser("admin")
	if i < 0 || lastSeenVersion(&doc.Users[i]) != "v0.1.0" {
		t.Fatalf("last_seen_version not persisted: %+v", doc.Users[i].Extra)
	}
	backups := func() int {
		matches, _ := filepath.Glob(storePath + ".bak-*")
		return len(matches)
	}
	if n := backups(); n != 1 {
		t.Fatalf("backups after first dismissal = %d, want 1", n)
	}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/whats-new/dismiss", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(admin)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("re-dismiss = %d, want 303", rec.Code)
	}
	if n := backups(); n != 1 {
		t.Fatalf("idempotent re-dismiss created backups: %d, want 1", n)
	}
}

func TestWhatsNewDismissalMigratesExistingStoreSafely(t *testing.T) {
	setVersion(t, "0.1.0")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	var encTOTP string
	srv, storePath := newNoticesTestServer(t, now, makeTestStore(t, now), func(doc *authstore.Document, key []byte) {
		enc, err := auth.EncryptTOTPSecret(key, "admin", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
		if err != nil {
			t.Fatal(err)
		}
		encTOTP = enc
		doc.Users[0].TOTP = json.RawMessage(`{"enabled":false,"secret_enc":"` + enc + `","last_used_step":42}`)
		doc.Users[0].RecoveryCodes = json.RawMessage(`[{"hash":"deadbeef"}]`)
		doc.Users[0].Passkeys = json.RawMessage(`[{"id":"cred-1","public_key":"cHVibGlj"}]`)
		doc.Users[0].Extra = map[string]json.RawMessage{"future_field": json.RawMessage(`{"x":1}`)}
	})
	h := srv.Handler()

	admin := loginForNotices(t, h, "admin", "admin-pw")
	body := getWithSession(t, h, "/", admin).Body.String()
	if !strings.Contains(body, "What's new") {
		t.Fatalf("panel missing before dismissal")
	}
	token := extractHiddenInput(t, body, "csrf_token")
	form := url.Values{"csrf_token": {token}}
	req := httptest.NewRequest(http.MethodPost, "https://upyard.local/whats-new/dismiss", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(admin)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("dismiss = %d, want 303", rec.Code)
	}

	// Everything that existed before the migration survives it.
	doc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if doc.FindUser("viewer") < 0 {
		t.Fatal("viewer user lost during migration")
	}
	adminIdx := doc.FindUser("admin")
	u := &doc.Users[adminIdx]
	if lastSeenVersion(u) != "v0.1.0" {
		t.Fatalf("last_seen_version = %q", lastSeenVersion(u))
	}
	if string(u.TOTP) == "" || !strings.Contains(string(u.TOTP), encTOTP) {
		t.Errorf("encrypted TOTP secret not preserved: %s", u.TOTP)
	}
	var totp struct {
		Enabled      bool   `json:"enabled"`
		SecretEnc    string `json:"secret_enc"`
		LastUsedStep int64  `json:"last_used_step"`
	}
	if err := json.Unmarshal(u.TOTP, &totp); err != nil {
		t.Fatalf("TOTP not preserved as valid JSON: %v (%s)", err, u.TOTP)
	}
	if totp.SecretEnc != encTOTP || totp.LastUsedStep != 42 {
		t.Errorf("TOTP credential changed: %+v", totp)
	}
	if !strings.Contains(string(u.RecoveryCodes), "deadbeef") {
		t.Errorf("recovery codes not preserved: %s", u.RecoveryCodes)
	}
	if !strings.Contains(string(u.Passkeys), "cred-1") {
		t.Errorf("passkeys not preserved: %s", u.Passkeys)
	}
	var future map[string]any
	if err := json.Unmarshal(u.Extra["future_field"], &future); err != nil || future["x"] != float64(1) {
		t.Errorf("unknown extra field not preserved: %s", u.Extra["future_field"])
	}
	ok, err := doc.VerifyCredentials("viewer", "viewer-pw")
	if err != nil || !ok {
		t.Fatalf("viewer password broken by migration: ok=%v err=%v", ok, err)
	}
	if matches, _ := filepath.Glob(storePath + ".bak-*"); len(matches) != 1 {
		t.Fatalf("expected exactly one 0600 backup, got %v", matches)
	} else {
		info, err := os.Stat(matches[0])
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("backup permissions wrong: %v %v", info, err)
		}
	}

	// The other user still has their own unseen panel, and dismissing it
	// changes only their record.
	viewer := loginForNotices(t, h, "viewer", "viewer-pw")
	vb := getWithSession(t, h, "/", viewer).Body.String()
	if !strings.Contains(vb, "What's new") {
		t.Fatalf("viewer should still see the panel")
	}
	vToken := extractHiddenInput(t, vb, "csrf_token")
	vForm := url.Values{"csrf_token": {vToken}}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/whats-new/dismiss", strings.NewReader(vForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(viewer)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("viewer dismiss = %d, want 303", rec.Code)
	}
	doc, err = authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	vi := doc.FindUser("viewer")
	if lastSeenVersion(&doc.Users[vi]) != "v0.1.0" {
		t.Errorf("viewer last_seen_version not persisted")
	}
}

func TestWhatsNewHiddenOnDevBuilds(t *testing.T) {
	setVersion(t, "0.1.0-dev")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	srv, _ := newNoticesTestServer(t, now, makeTestStore(t, now), nil)
	h := srv.Handler()

	admin := loginForNotices(t, h, "admin", "admin-pw")
	body := getWithSession(t, h, "/", admin).Body.String()
	if strings.Contains(body, "What's new in") {
		t.Errorf("dev builds must not show the what's new panel")
	}
}

func TestWhatsNewNotesAreEscaped(t *testing.T) {
	setVersion(t, "0.1.0")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	orig := embeddedNotes
	embeddedNotes = func(tag string) string {
		return "<script>alert(1)</script> & <img src=x onerror=alert(1)>"
	}
	t.Cleanup(func() { embeddedNotes = orig })

	srv, _ := newNoticesTestServer(t, now, makeTestStore(t, now), nil)
	h := srv.Handler()
	admin := loginForNotices(t, h, "admin", "admin-pw")
	body := getWithSession(t, h, "/", admin).Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Errorf("raw note HTML rendered unescaped")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("escaped note HTML missing")
	}
	// The dismissal affordance (CSRF-protected form) is present.
	if !strings.Contains(body, `action="/whats-new/dismiss"`) {
		t.Errorf("dismiss affordance missing")
	}
}

func TestReleaseNotesFromChangelog(t *testing.T) {
	// The compiled-in notes used by the real (non-overridden) path must come
	// from the embedded changelog for a tagged build and be empty for dev.
	orig := version.Version
	t.Cleanup(func() { version.Version = orig })
	version.Version = "0.1.0"
	if notes := releaseNotes(); notes == "" || !strings.Contains(notes, "Uptime Kuma") {
		t.Fatalf("release notes for v0.1.0 should come from the changelog, got %.200q", notes)
	}
	version.Version = "0.1.0-dev"
	if notes := releaseNotes(); notes != "" {
		t.Fatalf("dev build notes = %.200q, want empty", notes)
	}
}
