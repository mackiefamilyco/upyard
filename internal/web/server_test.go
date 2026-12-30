package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/version"
)

func fastPasswordHash(t *testing.T, pw string) secret.Secret {
	t.Helper()
	h, err := auth.HashPasswordWithParams(pw, auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatalf("HashPasswordWithParams: %v", err)
	}
	return secret.New(h)
}

func makeTestStore(t *testing.T, now time.Time) *state.Store {
	t.Helper()
	store := state.NewStore([]state.InstanceMeta{
		{Name: "prod-kuma", URL: "https://prod.example.com", PinnedExpiry: func() *time.Time { return &now }},
		{Name: "edge-kuma", URL: "http://edge.example.com", AllowHTTP: true},
		{Name: "stale-kuma", URL: "https://stale.example.com", TLSSkipVerify: true},
	}, 60*time.Second, 10)

	rt1 := 128.0
	rt2 := 45.5
	certDays := 42.0
	certValid := true
	store.RecordSuccess("prod-kuma", now.Add(-15*time.Second), []metrics.Monitor{
		{
			ID:                "1",
			Name:              "Alpha Up",
			Type:              "http",
			Status:            metrics.StatusUp,
			ResponseTimeMS:    &rt1,
			URL:               "https://alpha.example.com/health",
			CertDaysRemaining: &certDays,
			CertValid:         &certValid,
			Tags:              []metrics.Tag{{Name: "env", Value: "prod"}},
		},
		{
			ID:             "2",
			Name:           "Bravo Maint",
			Type:           "http",
			Status:         metrics.StatusMaintenance,
			ResponseTimeMS: &rt2,
			URL:            "https://bravo.example.com",
		},
		{
			ID:       "3",
			Name:     "Charlie Down",
			Type:     "port",
			Status:   metrics.StatusDown,
			Hostname: "db1.internal",
			Port:     "5432",
		},
		{
			ID:     "4",
			Name:   "Delta Pending",
			Type:   "dns",
			Status: metrics.StatusPending,
		},
	})

	// edge-kuma had an "up" monitor with response time and cert expiry, then failed polling -> must show unreachable / unknown and omit stale metrics.
	edgeRT := 77.0
	edgeCertDays := 19.0
	edgeCertValid := true
	store.RecordSuccess("edge-kuma", now.Add(-2*time.Minute), []metrics.Monitor{
		{
			ID:                "9",
			Name:              "Edge API",
			Type:              "http",
			Status:            metrics.StatusUp,
			ResponseTimeMS:    &edgeRT,
			CertDaysRemaining: &edgeCertDays,
			CertValid:         &edgeCertValid,
			URL:               "https://edge-api.example.com",
		},
	})
	store.RecordFailure("edge-kuma", now.Add(-10*time.Second), "connection_refused")

	// stale-kuma succeeded 5 minutes ago (> 3 * 60s) with response time and cert expiry -> must show unreachable / unknown and omit stale metrics.
	staleRT := 33.0
	staleCertDays := 88.0
	staleCertValid := true
	store.RecordSuccess("stale-kuma", now.Add(-5*time.Minute), []metrics.Monitor{
		{
			ID:                "10",
			Name:              "Stale Worker",
			Type:              "http",
			Status:            metrics.StatusUp,
			ResponseTimeMS:    &staleRT,
			CertDaysRemaining: &staleCertDays,
			CertValid:         &staleCertValid,
			URL:               "https://stale-worker.example.com",
		},
	})

	return store
}

func assertSecurityHeaders(t *testing.T, resp *http.Response, expectNoStore bool) {
	t.Helper()
	if got := resp.Header.Get("Content-Security-Policy"); got != ContentSecurityPolicy {
		t.Errorf("CSP = %q, want %q", got, ContentSecurityPolicy)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Errorf("Referrer-Policy = %q, want same-origin", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if expectNoStore {
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
	}
}

func extractHiddenInput(t *testing.T, htmlBody, name string) string {
	t.Helper()
	re := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("hidden input %q not found in HTML", name)
	}
	return m[1]
}

func TestStartupLoopbackAndFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)

	// Non-loopback without auth must refuse to start.
	for _, addr := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "192.168.1.5:8080"} {
		_, err := New(Options{
			ListenAddr: addr,
			Auth:       config.AuthConfig{Mode: config.AuthModeNone},
			Store:      store,
			Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err == nil {
			t.Errorf("expected refusal to start on non-loopback %q without auth", addr)
		}
	}

	// Loopback without auth succeeds and logs a warning.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       logger,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("expected loopback without auth to start: %v", err)
	}
	if !strings.Contains(logBuf.String(), "authentication is disabled on loopback") {
		t.Errorf("expected warning log for loopback no-auth, got: %q", logBuf.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	assertSecurityHeaders(t, resp, true)

	// Verify hardened http.Server settings.
	httpSrv := srv.HTTPServer()
	if httpSrv.ReadHeaderTimeout <= 0 || httpSrv.ReadTimeout <= 0 || httpSrv.WriteTimeout <= 0 || httpSrv.IdleTimeout <= 0 || httpSrv.MaxHeaderBytes <= 0 {
		t.Errorf("expected non-zero timeouts and header limits on http.Server: %+v", httpSrv)
	}
}

func TestPasswordAuthFlowRateLimitCSRFAndSecureCookie(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	pwHash := fastPasswordHash(t, "correct-horse-battery")

	var recordedDelays []time.Duration
	srv, err := New(Options{
		ListenAddr: "0.0.0.0:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			PasswordHash: pwHash,
			SessionTTL:   time.Hour,
			CookieSecure: true,
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		LoginSleep: func(_ context.Context, d time.Duration) error {
			recordedDelays = append(recordedDelays, d)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()

	// 1. Unauthenticated GET / redirects to /login.
	wall := httptest.NewRecorder()
	h.ServeHTTP(wall, httptest.NewRequest(http.MethodGet, "/?view=wall", nil))
	if wall.Code != http.StatusSeeOther || wall.Header().Get("Location") != "/login" {
		t.Fatal("wall requires login")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://upyard.local/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("unauthenticated GET /: status=%d loc=%q, want 303 /login", rec.Code, rec.Header().Get("Location"))
	}
	assertSecurityHeaders(t, rec.Result(), false)

	// 2. Unauthenticated GET /api/status returns 401 JSON.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://upyard.local/api/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/status: status=%d, want 401", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Errorf("expected application/json, got %q", rec.Header().Get("Content-Type"))
	}
	assertSecurityHeaders(t, rec.Result(), true)

	// 3. Healthz works without auth and exposes no details.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://upyard.local/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("/healthz = %d %q, want 200 ok\\n", rec.Code, rec.Body.String())
	}
	assertSecurityHeaders(t, rec.Result(), true)

	// 4. GET /login issues CSRF cookie and form token.
	getLogin := func() (*http.Cookie, string) {
		r := httptest.NewRequest(http.MethodGet, "https://upyard.local/login", nil)
		r.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /login = %d, want 200", w.Code)
		}
		assertSecurityHeaders(t, w.Result(), true)
		var csrfCookie *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == "__Host-upyard_csrf" {
				csrfCookie = c
			}
		}
		if csrfCookie == nil {
			t.Fatal("expected CSRF cookie on GET /login")
		}
		if !csrfCookie.HttpOnly || !csrfCookie.Secure || csrfCookie.SameSite != http.SameSiteStrictMode {
			t.Errorf("unexpected CSRF cookie flags: %+v", csrfCookie)
		}
		if !strings.Contains(w.Body.String(), `autocomplete="username"`) {
			t.Errorf("login page missing username field with autocomplete=\"username\"")
		}
		if !strings.Contains(w.Body.String(), `autocomplete="current-password"`) {
			t.Errorf("login page missing password field with autocomplete=\"current-password\"")
		}
		return csrfCookie, extractHiddenInput(t, w.Body.String(), "csrf_token")
	}

	csrfCookie, csrfToken := getLogin()

	// 5. Cross-site Origin on POST /login is rejected (403).
	form := url.Values{"username": {"admin"}, "password": {"correct-horse-battery"}, "csrf_token": {csrfToken}}
	req := httptest.NewRequest(http.MethodPost, "https://upyard.local/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST /login = %d, want 403", rec.Code)
	}

	// 6. Missing CSRF token on POST /login is rejected (403).
	badForm := url.Values{"username": {"admin"}, "password": {"correct-horse-battery"}}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/login", strings.NewReader(badForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://upyard.local")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF POST /login = %d, want 403", rec.Code)
	}

	// 7. Wrong password or wrong username is rejected (401) and does not set session cookie.
	postLogin := func(ip, user, pw string, cookie *http.Cookie, tok string) *httptest.ResponseRecorder {
		f := url.Values{"username": {user}, "password": {pw}, "csrf_token": {tok}}
		r := httptest.NewRequest(http.MethodPost, "https://upyard.local/login", strings.NewReader(f.Encode()))
		r.RemoteAddr = ip + ":55555"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://upyard.local")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Wrong username with correct password must fail with the same generic error.
	wWrongUser := postLogin("198.51.100.19", "not-admin", "correct-horse-battery", csrfCookie, csrfToken)
	if wWrongUser.Code != http.StatusUnauthorized {
		t.Fatalf("wrong username: status=%d, want 401", wWrongUser.Code)
	}
	if !strings.Contains(wWrongUser.Body.String(), "Invalid username or password.") {
		t.Errorf("wrong username should return generic error message")
	}

	for i := 0; i < 5; i++ {
		w := postLogin("198.51.100.20", "admin", "wrong-password", csrfCookie, csrfToken)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password attempt %d: status=%d, want 401", i+1, w.Code)
		}
		if !strings.Contains(w.Body.String(), "Invalid username or password.") {
			t.Errorf("wrong password should return generic error message")
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "__Host-upyard_session" && c.Value != "" {
				t.Fatalf("wrong password must not set session cookie")
			}
		}
		// Ensure password hash never appears in response.
		if strings.Contains(w.Body.String(), pwHash.Value()) {
			t.Fatalf("response leaked password hash")
		}
	}

	// 6th attempt from same IP after 5 failures applies 1s progressive delay
	// (NEVER a hard lockout), and a correct password STILL succeeds!
	wDelayedOK := postLogin("198.51.100.20", "admin", "correct-horse-battery", csrfCookie, csrfToken)
	if wDelayedOK.Code != http.StatusSeeOther || wDelayedOK.Header().Get("Location") != "/" {
		t.Fatalf("valid login after 5 failures should succeed after progressive delay, got status=%d loc=%q", wDelayedOK.Code, wDelayedOK.Header().Get("Location"))
	}
	if len(recordedDelays) != 1 || recordedDelays[0] != time.Second {
		t.Fatalf("expected one 1s progressive delay before 6th attempt, got %v", recordedDelays)
	}

	// 8. Correct username+password from another IP sets 256-bit HttpOnly SameSite=Strict Secure cookie.
	wOK := postLogin("198.51.100.21", "admin", "correct-horse-battery", csrfCookie, csrfToken)
	if wOK.Code != http.StatusSeeOther || wOK.Header().Get("Location") != "/" {
		t.Fatalf("valid login: status=%d loc=%q, want 303 /", wOK.Code, wOK.Header().Get("Location"))
	}
	var sessCookie *http.Cookie
	for _, c := range wOK.Result().Cookies() {
		if c.Name == "__Host-upyard_session" {
			sessCookie = c
		}
	}
	if sessCookie == nil || len(sessCookie.Value) < 40 {
		t.Fatalf("expected 256-bit session cookie, got %+v", sessCookie)
	}
	if !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie missing security flags: %+v", sessCookie)
	}

	if sessCookie.Path != "/" || sessCookie.Domain != "" || csrfCookie.Path != "/" || csrfCookie.Domain != "" || !csrfCookie.Secure {
		t.Fatal("invalid host cookie scope")
	}
	for _, name := range []string{sessionCookieName, loginCSRFCookieName} {
		c := findCookie(wOK.Result().Cookies(), name)
		if c == nil || c.MaxAge >= 0 {
			t.Fatal("legacy cookie not expired")
		}
	}
	legacy := httptest.NewRequest(http.MethodGet, "https://upyard.local/", nil)
	legacy.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessCookie.Value})
	legacyRec := httptest.NewRecorder()
	h.ServeHTTP(legacyRec, legacy)
	if legacyRec.Code == http.StatusOK {
		t.Fatal("accepted legacy session")
	}

	// 9. Authenticated GET / succeeds and includes logout CSRF token.
	req = httptest.NewRequest(http.MethodGet, "https://upyard.local/", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated GET / = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Count(body, `class="badge tone-crit">TLS not verified`) != 1 {
		t.Error("missing TLS warning")
	}
	if strings.Count(body, "Insecure HTTP") != 1 {
		t.Error("expected warning on unreachable HTTP instance")
	}
	if strings.Contains(body, pwHash.Value()) {
		t.Fatalf("dashboard HTML leaked password hash")
	}
	logoutCSRF := extractHiddenInput(t, body, "csrf_token")

	// 10. Logout with bad CSRF is rejected (403).
	badLogout := url.Values{"csrf_token": {"wrong-token"}}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/logout", strings.NewReader(badLogout.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://upyard.local")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad CSRF logout = %d, want 403", rec.Code)
	}

	// 11. Valid POST /logout revokes session.
	goodLogout := url.Values{"csrf_token": {logoutCSRF}}
	req = httptest.NewRequest(http.MethodPost, "https://upyard.local/logout", strings.NewReader(goodLogout.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://upyard.local")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("valid logout = %d loc=%q, want 303 /login", rec.Code, rec.Header().Get("Location"))
	}

	// Reusing logged-out cookie redirects back to /login.
	req = httptest.NewRequest(http.MethodGet, "https://upyard.local/", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("post-logout GET / = %d, want 303 /login", rec.Code)
	}
}

func TestFailedLoginAuditNeverStoresUnknownUsername(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash := fastPasswordHash(t, "correct-horse-battery")
	doc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(dir, "audit.log")
	auditLog, err := audit.New(audit.Options{FilePath: auditPath, Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auditLog.Close() }()

	srv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  storePath,
			SessionTTL: time.Hour,
		},
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		LoginSleep:   func(context.Context, time.Duration) error { return nil },
		Audit:        auditLog,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// A password typed into the username field must never be persisted: the
	// submitted string does not match a known account.
	junkUser := "hunter2-my-actual-password"
	rec := passwordLoginStep(t, srv, "198.51.100.60:7000", junkUser, "irrelevant-password")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown username login = %d, want 401", rec.Code)
	}
	// A known account with a wrong password IS recorded (it matches a real user).
	rec = passwordLoginStep(t, srv, "198.51.100.60:7001", "admin", "wrong-password")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password login = %d, want 401", rec.Code)
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)
	if strings.Contains(log, junkUser) {
		t.Fatalf("audit log persisted an unknown (possibly mistyped password) username: %q", junkUser)
	}
	if strings.Contains(log, "wrong-password") || strings.Contains(log, "irrelevant-password") {
		t.Fatalf("audit log persisted a submitted password")
	}
	if !strings.Contains(log, `"username":"unknown"`) {
		t.Fatalf("audit log should record \"unknown\" for unknown accounts, got:\n%s", log)
	}
	if !strings.Contains(log, `"username":"admin"`) {
		t.Fatalf("audit log should record the known account name, got:\n%s", log)
	}
}

func TestPlainHTTPLoginWithCookieSecureTrueAndCrossSiteRejection(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	pwHash := fastPasswordHash(t, "compose-example-pass")

	srv, err := New(Options{
		ListenAddr: "0.0.0.0:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			PasswordHash: pwHash,
			SessionTTL:   12 * time.Hour,
			CookieSecure: true,
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()

	// GET /login over plain HTTP (as in Docker Compose on 127.0.0.1:8080).
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/login", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", getRec.Code)
	}
	if strings.Contains(getRec.Body.String(), `autocomplete="off"`) {
		t.Errorf("login form must not set autocomplete=\"off\"")
	}
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == "__Host-upyard_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing CSRF cookie")
	}
	csrfTok := extractHiddenInput(t, getRec.Body.String(), "csrf_token")

	// Cross-site Origins must still be rejected with 403.
	for _, badOrigin := range []string{"https://evil.example", "http://evil.example", "http://127.0.0.1:9999", "null"} {
		form := url.Values{"username": {"admin"}, "password": {"compose-example-pass"}, "csrf_token": {csrfTok}}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(form.Encode()))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", badOrigin)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin %q: status = %d, want 403", badOrigin, rec.Code)
		}
	}

	// Same-host plain HTTP Origin succeeds even with cookie_secure: true.
	form := url.Values{"username": {"admin"}, "password": {"compose-example-pass"}, "csrf_token": {csrfTok}}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(form.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("plain HTTP login with cookie_secure=true: status=%d loc=%q, want 303 /", rec.Code, rec.Header().Get("Location"))
	}
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-upyard_session" {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.Secure || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected Secure HttpOnly SameSite=Strict session cookie, got %+v", sessCookie)
	}
}

func TestLoginConcurrentRateLimitAndSemaphore(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	pwHash := fastPasswordHash(t, "correct-password")

	started := make(chan struct{}, auth.MaxConcurrentDelayedRequests)
	release := make(chan struct{})
	srv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			PasswordHash: pwHash,
			SessionTTL:   time.Hour,
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		LoginSleep: func(ctx context.Context, _ time.Duration) error {
			started <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	srv.verifySem = make(chan struct{}, 2)
	h := srv.Handler()

	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/login", nil))
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == loginCSRFCookieName {
			csrfCookie = c
		}
	}
	csrfTok := extractHiddenInput(t, getRec.Body.String(), "csrf_token")

	// Trigger 5 failures so subsequent attempts enter the progressive delay path.
	for i := 0; i < 5; i++ {
		f := url.Values{"username": {"admin"}, "password": {"wrong-password"}, "csrf_token": {csrfTok}}
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(f.Encode()))
		r.Host = "127.0.0.1:8080"
		r.RemoteAddr = "198.51.100.77:55555"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://127.0.0.1:8080")
		r.AddCookie(csrfCookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("prime failure %d = %d, want 401", i+1, w.Code)
		}
	}

	// Fill all 32 concurrent delayed-request slots; the 33rd must get 429 + Retry-After.
	var wg sync.WaitGroup
	for i := 0; i < auth.MaxConcurrentDelayedRequests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := url.Values{"username": {"admin"}, "password": {"wrong-password"}, "csrf_token": {csrfTok}}
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(f.Encode()))
			r.Host = "127.0.0.1:8080"
			r.RemoteAddr = "198.51.100.77:55555"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", "http://127.0.0.1:8080")
			r.AddCookie(csrfCookie)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
		}()
	}

	for i := 0; i < auth.MaxConcurrentDelayedRequests; i++ {
		<-started
	}

	// 33rd concurrent delayed request returns 429 with Retry-After.
	f33 := url.Values{"username": {"admin"}, "password": {"wrong-password"}, "csrf_token": {csrfTok}}
	r33 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(f33.Encode()))
	r33.Host = "127.0.0.1:8080"
	r33.RemoteAddr = "198.51.100.77:55555"
	r33.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r33.Header.Set("Origin", "http://127.0.0.1:8080")
	r33.AddCookie(csrfCookie)
	w33 := httptest.NewRecorder()
	h.ServeHTTP(w33, r33)
	if w33.Code != http.StatusTooManyRequests || w33.Header().Get("Retry-After") == "" {
		t.Fatalf("33rd concurrent delayed request: code=%d retry-after=%q, want 429 with Retry-After", w33.Code, w33.Header().Get("Retry-After"))
	}

	close(release)
	wg.Wait()
}

func TestClientIPRateLimitAndAuditBehindTrustedProxy(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	pwHash := fastPasswordHash(t, "correct-horse-battery")
	pwHash2 := fastPasswordHash(t, "second-user-password")

	// Store with two known users so account buckets and IP buckets can be
	// isolated from each other.
	storePath := filepath.Join(dir, "auth.json")
	doc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	doc.Users = append(doc.Users, authstore.User{
		Username: "alice",
		Password: &authstore.PasswordCredential{Algo: authstore.PasswordAlgoArgon2id, Hash: pwHash2},
	})
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	var recorded []time.Duration
	newSrv := func(t *testing.T, auditPath string, trusted []netip.Prefix) *Server {
		t.Helper()
		auditLog, err := audit.New(audit.Options{FilePath: auditPath, Stderr: io.Discard})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = auditLog.Close() })
		srv, err := New(Options{
			ListenAddr: "127.0.0.1:8080",
			Auth: config.AuthConfig{
				Mode:           config.AuthModePassword,
				Username:       "admin",
				StoreFile:      storePath,
				SessionTTL:     time.Hour,
				TrustedProxies: trusted,
			},
			PollInterval: 60 * time.Second,
			Store:        makeTestStore(t, now),
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			Now:          func() time.Time { return now },
			LoginSleep: func(_ context.Context, d time.Duration) error {
				recorded = append(recorded, d)
				return nil
			},
			Audit: auditLog,
		})
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}
		return srv
	}

	postLogin := func(srv *Server, remoteAddr, xff, username string) {
		t.Helper()
		getReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login", nil)
		getReq.RemoteAddr = remoteAddr
		getRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(getRec, getReq)
		csrfCookie := findActiveCookie(getRec.Result().Cookies(), loginCSRFCookieName)
		if csrfCookie == nil {
			t.Fatal("missing login CSRF cookie")
		}
		form := url.Values{"csrf_token": {csrfCookie.Value}, "username": {username}, "password": {"wrong-password"}}
		postReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login", strings.NewReader(form.Encode()))
		postReq.RemoteAddr = remoteAddr
		if xff != "" {
			postReq.Header.Set("X-Forwarded-For", xff)
		}
		postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		postReq.Header.Set("Origin", "http://localhost:8080")
		postReq.Header.Set("Sec-Fetch-Site", "same-origin")
		postReq.AddCookie(csrfCookie)
		postRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(postRec, postReq)
		if postRec.Code != http.StatusUnauthorized {
			t.Fatalf("failed login = %d, want 401", postRec.Code)
		}
	}

	// 1. Without auth.trusted_proxies, X-Forwarded-For is NEVER honored: the
	//    direct peer is the client for both audit and rate limiting.
	noProxyAudit := filepath.Join(dir, "no-proxy-audit.log")
	srvNoProxy := newSrv(t, noProxyAudit, nil)
	postLogin(srvNoProxy, "192.0.2.10:4000", "203.0.113.7", "admin")
	data, err := os.ReadFile(noProxyAudit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "203.0.113.") {
		t.Fatalf("X-Forwarded-For was honored without trusted_proxies configured:\n%s", data)
	}
	if !strings.Contains(string(data), "192.0.2.0/24") {
		t.Fatalf("audit client_net should be the direct peer network:\n%s", data)
	}

	// 2. With the proxy in auth.trusted_proxies, X-Forwarded-For supplies the
	//    client IP for audit and rate limiting...
	trustedAudit := filepath.Join(dir, "trusted-audit.log")
	srvTrusted := newSrv(t, trustedAudit, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	for i := 0; i < 50; i++ {
		postLogin(srvTrusted, "192.0.2.10:4000", "203.0.113.7", "admin")
	}
	data, err = os.ReadFile(trustedAudit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "203.0.113.0/24") {
		t.Fatalf("audit client_net should come from X-Forwarded-For of the trusted proxy:\n%s", data)
	}

	// 3. ...rate limiting is keyed per resolved client IP: another client behind
	//    the SAME proxy does not inherit the first client's IP bucket (50
	//    failures -> 5s IP delay would be recorded if they shared one bucket).
	recorded = nil
	postLogin(srvTrusted, "192.0.2.10:4000", "203.0.113.8", "alice")
	if len(recorded) != 0 {
		t.Fatalf("client behind the same proxy wrongly shares the first client's IP bucket: delays=%v", recorded)
	}
	// ...while the original client IP's bucket is intact (>= 50 failures -> 5s).
	recorded = nil
	postLogin(srvTrusted, "192.0.2.10:4000", "203.0.113.7", "alice")
	if len(recorded) != 1 || recorded[0] != 5*time.Second {
		t.Fatalf("original client IP bucket not tracked separately: delays=%v", recorded)
	}

	// 4. X-Forwarded-For from an UNTRUSTED peer is still ignored entirely.
	recorded = nil
	postLogin(srvTrusted, "198.51.100.9:5000", "203.0.113.55", "alice")
	if len(recorded) != 0 {
		t.Fatalf("untrusted peer's X-Forwarded-For was honored: delays=%v", recorded)
	}
	data, err = os.ReadFile(trustedAudit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "198.51.100.0/24") || strings.Count(string(data), "203.0.113.55") != 0 {
		t.Fatalf("untrusted peer must be audited by its own IP:\n%s", data)
	}

	// 5. A client-spoofed LEFTMOST entry is ignored: with nginx
	//    $proxy_add_x_forwarded_for the proxy appends the observed client AFTER
	//    any client-supplied values, so the rightmost untrusted entry is the
	//    real client and the spoofed leftmost one must never reach audit or
	//    rate limiting.
	recorded = nil
	spoofAudit := filepath.Join(dir, "spoof-audit.log")
	srvSpoof := newSrv(t, spoofAudit, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	postLogin(srvSpoof, "192.0.2.10:4000", "198.51.100.66, 203.0.113.77", "admin")
	data, err = os.ReadFile(spoofAudit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "198.51.100.") {
		t.Fatalf("client-spoofed leftmost X-Forwarded-For entry was honored:\n%s", data)
	}
	if !strings.Contains(string(data), "203.0.113.0/24") {
		t.Fatalf("audit client_net should be the rightmost untrusted X-Forwarded-For entry:\n%s", data)
	}
}

func TestForwardedClientIPRightToLeft(t *testing.T) {
	trusted := auth.NewTrustedProxyChecker([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
	}, "")
	cases := []struct {
		name string
		xff  string
		want string
	}{
		{"empty", "", ""},
		{"only garbage", "not-an-ip", ""},
		{"single untrusted entry", "203.0.113.7", "203.0.113.7"},
		{"single ipv6 entry", "2001:db8::1", "2001:db8::1"},
		{"spoofed leftmost ignored", "198.51.100.66, 203.0.113.7", "203.0.113.7"},
		{"proxy appends observed client after spoofed values", "1.2.3.4, 198.51.100.66, 203.0.113.7", "203.0.113.7"},
		{"chained trusted proxies skipped", "203.0.113.7, 192.0.2.5, 192.0.2.10", "203.0.113.7"},
		{"all entries trusted falls back", "192.0.2.5, 192.0.2.10", ""},
		{"unparseable entries skipped", "garbage, , 203.0.113.7", "203.0.113.7"},
		{"whitespace tolerated", " 203.0.113.7 , 198.51.100.9 ", "198.51.100.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := forwardedClientIP(tc.xff, trusted.IsTrustedPeer); got != tc.want {
				t.Fatalf("forwardedClientIP(%q) = %q, want %q", tc.xff, got, tc.want)
			}
		})
	}
}

func TestClientIPMultipleXForwardedForHeaderLines(t *testing.T) {
	srv := &Server{
		clientProxy: auth.NewTrustedProxyChecker([]netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"),
		}, ""),
	}

	// A proxy may send X-Forwarded-For as multiple header lines; recipients
	// combine them into one comma-separated list before parsing. Every line
	// must be considered, not just the first.
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login", nil)
	req.RemoteAddr = "192.0.2.10:4000"
	req.Header.Add("X-Forwarded-For", "198.51.100.66, 203.0.113.7")
	req.Header.Add("X-Forwarded-For", "198.51.100.99")
	if got := srv.clientIP(req); got != "198.51.100.99" {
		t.Fatalf("clientIP with X-Forwarded-For split across header lines = %q, want %q", got, "198.51.100.99")
	}

	// An untrusted peer's X-Forwarded-For is ignored no matter how many lines
	// it sends.
	req = httptest.NewRequest(http.MethodGet, "http://localhost:8080/login", nil)
	req.RemoteAddr = "198.51.100.9:5000"
	req.Header.Add("X-Forwarded-For", "203.0.113.7")
	req.Header.Add("X-Forwarded-For", "203.0.113.8")
	if got := srv.clientIP(req); got != "198.51.100.9:5000" {
		t.Fatalf("clientIP from untrusted peer = %q, want direct peer %q", got, "198.51.100.9:5000")
	}
}

func TestTrustedProxyAuth(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)

	srv, err := New(Options{
		ListenAddr: "0.0.0.0:8080",
		Auth: config.AuthConfig{
			Mode:           config.AuthModeTrustedProxy,
			TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")},
			RequiredHeader: "Remote-User",
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()

	// Untrusted peer spoofing headers is rejected (403).
	req := httptest.NewRequest(http.MethodGet, "http://upyard.local/", nil)
	req.RemoteAddr = "203.0.113.5:12345"
	req.Header.Set("X-Forwarded-For", "10.10.1.2")
	req.Header.Set("Remote-User", "alice")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted peer GET / = %d, want 403", rec.Code)
	}

	// Untrusted peer on /api/status is rejected (403 JSON).
	req = httptest.NewRequest(http.MethodGet, "http://upyard.local/api/status", nil)
	req.RemoteAddr = "203.0.113.5:12345"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("untrusted peer /api/status = %d ct=%q, want 403 json", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Trusted peer without required header is rejected (401).
	req = httptest.NewRequest(http.MethodGet, "http://upyard.local/", nil)
	req.RemoteAddr = "10.10.1.2:44321"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("trusted peer missing header = %d, want 401", rec.Code)
	}

	// Trusted peer with required header succeeds (200).
	req = httptest.NewRequest(http.MethodGet, "http://upyard.local/", nil)
	req.RemoteAddr = "10.10.1.2:44321"
	req.Header.Set("Remote-User", "alice")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted peer with header = %d, want 200", rec.Code)
	}
	assertSecurityHeaders(t, rec.Result(), true)

	// /login is disabled (404) in trusted_proxy mode.
	req = httptest.NewRequest(http.MethodGet, "http://upyard.local/login", nil)
	req.RemoteAddr = "10.10.1.2:44321"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /login in trusted_proxy mode = %d, want 404", rec.Code)
	}
}

func TestDashboardOrderingUnreachableFilterAndNoInlineScripts(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)

	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()
	wall := httptest.NewRecorder()
	h.ServeHTTP(wall, httptest.NewRequest("GET", "/?view=wall", nil))
	if wall.Code != 200 || strings.Contains(wall.Body.String(), "<nav") || !strings.Contains(wall.Body.String(), "of 1 up") {
		t.Fatal("wall rendering")
	}
	for _, want := range []string{"TLS not verified", `Pinned certificate expiry: <time datetime="2026-12-28T12:00:00Z" title="2026-12-28T12:00:00Z">2026-12-28 12:00 UTC</time>`, "https://prod.example.com"} {
		if !strings.Contains(wall.Body.String(), want) {
			t.Errorf("wall missing %q", want)
		}
	}
	wSignals := httptest.NewRecorder()
	h.ServeHTTP(wSignals, httptest.NewRequest("GET", "/api/status?instance=edge-kuma&status=down&signals=all", nil))
	var globalView StatusPayload
	if json.Unmarshal(wSignals.Body.Bytes(), &globalView) != nil || len(globalView.Monitors) != 0 || len(globalView.Signals) < 2 || len(globalView.Instances) != 1 || !strings.Contains(globalView.Instances[0].Checked, "ago") {
		t.Fatal("missing global signals or poll age")
	}
	for _, signal := range globalView.Signals {
		if signal.Name == "" || signal.Instance != "prod-kuma" {
			t.Fatal("stale signal")
		}
	}

	for _, route := range []string{"/?status=down&instance=edge-kuma", "/api/status?status=down"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		if strings.HasPrefix(route, "/api") {
			var p StatusPayload
			if json.Unmarshal(w.Body.Bytes(), &p) != nil || len(p.Monitors) != 1 || p.Monitors[0].Status != "down" || p.Summary.InstancesUnreachable != 2 {
				t.Fatal("down filter")
			}
			for _, name := range []string{"edge-kuma", "stale-kuma"} {
				found := false
				for _, inst := range p.Instances {
					if inst.Name == name && inst.Status == "unreachable" {
						found = true
					}
				}
				if !found {
					t.Errorf("down filter hid unhealthy instance %s", name)
				}
			}
		} else {
			for _, want := range []string{"No monitors reported down", "Unreachable", `aria-current="true">Down only`, "instance=prod-kuma&amp;status=down"} {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("missing %s", want)
				}
			}
		}
	}
	// Check JSON API payload for exact ordering, summary counts, and unreachable/stale -> unknown.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d, want 200", rec.Code)
	}
	assertSecurityHeaders(t, rec.Result(), true)
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("Content-Type = %q", rec.Header().Get("Content-Type"))
	}

	var payload StatusPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}

	if payload.Summary.Down != 1 || payload.Summary.Pending != 1 || payload.Summary.Unknown != 2 || payload.Summary.Maintenance != 1 || payload.Summary.Up != 1 {
		t.Errorf("unexpected monitor counts: %+v", payload.Summary)
	}
	if payload.Summary.InstancesReachable != 1 || payload.Summary.InstancesUnreachable != 2 {
		t.Errorf("unexpected instance counts: %+v", payload.Summary)
	}

	// Verify down-first order: down, pending, unknown, unknown, maintenance, up.
	wantOrder := []string{"down", "pending", "unknown", "unknown", "maintenance", "up"}
	if len(payload.Monitors) != len(wantOrder) {
		t.Fatalf("got %d monitors, want %d", len(payload.Monitors), len(wantOrder))
	}
	for i, want := range wantOrder {
		if payload.Monitors[i].Status != want {
			t.Errorf("monitor[%d] (%s) status = %q, want %q", i, payload.Monitors[i].Name, payload.Monitors[i].Status, want)
		}
	}

	// Verify unreachable and stale instances report status "unreachable" and their monitors are "unknown", never "up",
	// and do not display stale response time or cert expiry values as current.
	for _, inst := range payload.Instances {
		if inst.Name == "edge-kuma" || inst.Name == "stale-kuma" {
			if inst.Status != "unreachable" {
				t.Errorf("instance %q status = %q, want unreachable", inst.Name, inst.Status)
			}
		}
	}
	for _, m := range payload.Monitors {
		if m.Instance == "edge-kuma" || m.Instance == "stale-kuma" {
			if m.Status != "unknown" {
				t.Errorf("stale/unreachable monitor %q status = %q, want unknown", m.Name, m.Status)
			}
			if m.ResponseTimeMS != nil || m.ResponseTimeDisplay != "—" {
				t.Errorf("stale/unreachable monitor %q leaked stale response time: ptr=%v display=%q", m.Name, m.ResponseTimeMS, m.ResponseTimeDisplay)
			}
			if m.CertDaysRemaining != nil || m.CertValid != nil || m.CertExpiryDisplay != "—" {
				t.Errorf("stale/unreachable monitor %q leaked stale cert expiry: days=%v valid=%v display=%q", m.Name, m.CertDaysRemaining, m.CertValid, m.CertExpiryDisplay)
			}
		}
	}

	// Verify instance filter (?instance=prod-kuma).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status?instance=prod-kuma", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered /api/status = %d, want 200", rec.Code)
	}
	var filtered StatusPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil {
		t.Fatal(err)
	}
	if len(filtered.Instances) != 1 || filtered.Instances[0].Name != "prod-kuma" {
		t.Errorf("unexpected filtered instances: %+v", filtered.Instances)
	}
	for _, m := range filtered.Monitors {
		if m.Instance != "prod-kuma" {
			t.Errorf("filtered monitor from wrong instance %q", m.Instance)
		}
	}

	// Invalid instance filter returns 400 and never echoes hostile value.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/?instance=%3Cscript%3Ealert(1)%3C/script%3E", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid instance filter GET / = %d, want 400", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<script>") {
		t.Errorf("invalid instance filter echoed raw script tag")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status?instance=nope", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid instance filter /api/status = %d, want 400", rec.Code)
	}

	// Verify dashboard HTML contains no inline <script> blocks or style= attributes and never links the forbidden domain.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil))
	htmlBody := rec.Body.String()
	forbiddenDomain := "upyard" + ".com"
	if strings.Contains(htmlBody, "style=") || strings.Contains(htmlBody, "<style") {
		t.Errorf("HTML must not contain inline styles")
	}
	if strings.Contains(htmlBody, forbiddenDomain) {
		t.Errorf("HTML must never reference forbidden domain")
	}
	t.Run("ProductFooter", func(t *testing.T) { checkProductFooter(t, htmlBody) })
	// Verify head icon links, pre-paint theme script before stylesheet, and light/dark header marks.
	for _, want := range []string{
		`<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48">`,
		`<link rel="icon" href="/favicon.svg" type="image/svg+xml">`,
		`<link rel="apple-touch-icon" href="/apple-touch-icon.png">`,
		`<script src="/static/theme-init.js"></script>`,
		`/static/mark.svg`,
		`/static/mark-dark.svg`,
		`class="footer-link"`,
	} {
		if !strings.Contains(htmlBody, want) {
			t.Errorf("dashboard HTML missing %q", want)
		}
	}
	themeInitIdx := strings.Index(htmlBody, `<script src="/static/theme-init.js"></script>`)
	styleIdx := strings.Index(htmlBody, `<link rel="stylesheet" href="/static/style.css">`)
	if themeInitIdx < 0 || styleIdx < 0 || themeInitIdx > styleIdx {
		t.Errorf("theme-init.js must appear before style.css in <head>")
	}
	// Only external <script src="/static/app.js" defer></script> is permitted.
	inlineScriptRE := regexp.MustCompile(`<script(?:\s+[^>]*)?>\s*[^<\s]`)
	if inlineScriptRE.MatchString(htmlBody) {
		t.Errorf("HTML must not contain inline script content")
	}
	if !strings.Contains(htmlBody, `rel="noopener noreferrer"`) {
		t.Errorf("expected rel=\"noopener noreferrer\" on safe http/https monitor links")
	}

	// Read-only method enforcement on dashboard/API routes.
	for _, target := range []string{"/", "/about", "/api/status", "/healthz", "/static/style.css"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+target, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", target, rec.Code)
		}
	}
}

func TestDashboardTimestampsCarryZoneLabelAndUTCTitle(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)

	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()

	for _, route := range []string{"http://127.0.0.1:8080/", "http://127.0.0.1:8080/?view=wall"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", route, rec.Code)
		}
		body := rec.Body.String()
		// Every absolute timestamp carries a UTC zone label and exposes the
		// exact UTC instant (RFC 3339, trailing Z) in datetime/title attributes.
		// "Last checked" shows its relative age next to the absolute UTC time so
		// the visible text itself carries the zone label.
		for _, want := range []string{
			`<time id="last-updated" datetime="2026-12-28T12:00:00Z" title="2026-12-28T12:00:00Z">2026-12-28 12:00:00 UTC</time>`,
			`<time datetime="2026-12-28T11:59:45Z" title="2026-12-28T11:59:45Z">Last checked 15s ago (2026-12-28 11:59:45 UTC)</time>`,
			`<time datetime="2026-12-28T12:00:00Z" title="2026-12-28T12:00:00Z">2026-12-28 12:00 UTC</time>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s missing %q", route, want)
			}
		}
	}
}

func TestHostileFixtureEscapingAndNoSecretLeakage(t *testing.T) {
	fixturePath := filepath.Join("..", "metrics", "testdata", "kuma_v2_hostile.prom")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read hostile fixture: %v", err)
	}
	parsed := metrics.ParseWithStats(raw)

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := state.NewStore([]state.InstanceMeta{
		{Name: "hostile-kuma", URL: "https://hostile.example.com"},
	}, 60*time.Second, 10)
	// Also append a monitor with raw javascript: URL directly to prove web-layer defense in depth.
	monitors := append(parsed.Monitors, metrics.Monitor{
		ID:     "99",
		Name:   `<script>alert("direct")</script>`,
		Type:   "http",
		Status: metrics.StatusDown,
		URL:    "javascript:alert(1)",
	})
	store.RecordSuccess("hostile-kuma", now, monitors)

	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// HTML dashboard response.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	htmlBody := rec.Body.String()

	// Hostile <script> and quotes must appear HTML-escaped, never raw.
	if strings.Contains(htmlBody, `<script>alert("xss")</script>`) || strings.Contains(htmlBody, `<script>alert("direct")</script>`) {
		t.Fatalf("unescaped <script> tag found in dashboard HTML")
	}
	if !strings.Contains(htmlBody, `&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;`) {
		t.Errorf("expected HTML-escaped hostile monitor name in dashboard HTML")
	}
	if strings.Contains(htmlBody, `<img src=x onerror=`) {
		t.Fatalf("unescaped hostile tag value found in dashboard HTML")
	}
	if strings.Contains(strings.ToLower(htmlBody), `href="javascript:`) {
		t.Fatalf("javascript: URL must never be rendered as an href")
	}

	// JSON API response.
	recJSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recJSON, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status", nil))
	if recJSON.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d, want 200", recJSON.Code)
	}
	jsonBody := recJSON.Body.String()

	// No secrets from the hostile fixture may appear in either HTML or JSON.
	forbiddenSecrets := []string{
		"s3cr3tP4ss",
		"leakme",
		"uk2_abcdefghijklmnopqrstuvwxyz123456",
		"eyJhbGciOiJIUzI1NiJ9",
		"9f8e7d6c5b4a3210fedcba",
		"my-internal-value",
	}
	for _, sec := range forbiddenSecrets {
		if strings.Contains(htmlBody, sec) {
			t.Errorf("HTML leaked secret %q", sec)
		}
		if strings.Contains(jsonBody, sec) {
			t.Errorf("JSON leaked secret %q", sec)
		}
	}
}

func TestAboutPageAndStaticAssets(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)

	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()

	// About page exact non-affiliation sentence.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/about", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /about = %d, want 200", rec.Code)
	}
	assertSecurityHeaders(t, rec.Result(), true)

	const exactNonAffiliation = "Upyard, by SteadyHarden is an independent project by Mackie Family Co. LLC. It is not affiliated with, endorsed by, or sponsored by Uptime Kuma or its maintainers."
	if !strings.Contains(rec.Body.String(), exactNonAffiliation) {
		t.Errorf("About page missing exact required non-affiliation sentence")
	}
	const exactPrivacy = "Upyard is read-only toward your Uptime Kuma instances. By default, it contacts only those instances. It also contacts api.github.com if you enable update_check, and sends messages to the Discord or ntfy destinations you configure if you enable alerts. Both are off by default."
	if !strings.Contains(rec.Body.String(), exactPrivacy) {
		t.Errorf("About page missing exact required privacy sentence")
	}
	if !strings.Contains(rec.Body.String(), "A central dashboard for Uptime Kuma.") {
		t.Errorf("About page missing subtitle")
	}
	forbiddenDomain := "upyard" + ".com"
	if strings.Contains(rec.Body.String(), forbiddenDomain) {
		t.Errorf("About page must never reference forbidden domain")
	}

	// Static and root icon assets served with security headers.
	assets := []string{
		"/favicon.ico",
		"/favicon.svg",
		"/apple-touch-icon.png",
		"/apple-touch-icon-dark.png",
		"/static/style.css",
		"/static/theme-init.js",
		"/static/app.js",
		"/static/favicon.ico",
		"/static/favicon.svg",
		"/static/favicon-light.ico",
		"/static/favicon-dark.ico",
		"/static/apple-touch-icon.png",
		"/static/apple-touch-icon-dark.png",
		"/static/mark.svg",
		"/static/mark-dark.svg",
		"/static/mark-32.png",
		"/static/mark-180.png",
		"/static/mark-192.png",
		"/static/mark-512.png",
		"/static/mark-dark-32.png",
		"/static/mark-dark-180.png",
	}
	for _, p := range assets {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", p, rec.Code)
		}
		assertSecurityHeaders(t, rec.Result(), false)
		if strings.Contains(rec.Body.String(), forbiddenDomain) {
			t.Errorf("static asset %s must never reference forbidden domain", p)
		}
	}

	// Traversal or missing static file must never serve template files.
	for _, bad := range []string{"/static/", "/static/does-not-exist.css", "/static/..%2Ftemplates/layout.html", "/templates/layout.html"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+bad, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", bad, rec.Code)
		}
	}
	// ServeMux cleans raw ".." with a redirect to /templates/layout.html (never 200).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/static/../templates/layout.html", nil))
	if rec.Code == http.StatusOK {
		t.Errorf("GET /static/../templates/layout.html must not succeed with 200")
	}
}

func TestNoWebPasswordResetRoutes(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	pwHash := fastPasswordHash(t, "test-secret")

	srv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			PasswordHash: pwHash,
			SessionTTL:   time.Hour,
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()

	// Login page must not advertise any web password reset link.
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/login", nil))
	loginHTML := strings.ToLower(loginRec.Body.String())
	for _, forbidden := range []string{"reset-password", "forgot-password", "forgot password", "password-reset", "/recover"} {
		if strings.Contains(loginHTML, forbidden) {
			t.Errorf("login page must not contain web reset text/link %q", forbidden)
		}
	}

	// Candidate web reset paths must not exist (404 on GET, 404/405 on POST).
	paths := []string{
		"/reset-password",
		"/forgot-password",
		"/password-reset",
		"/recover",
		"/recovery",
		"/admin/reset-password",
		"/api/reset-password",
		"/login/reset",
	}
	for _, p := range paths {
		getRec := httptest.NewRecorder()
		h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+p, nil))
		if getRec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404 (no web password reset route)", p, getRec.Code)
		}

		postRec := httptest.NewRecorder()
		h.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+p, strings.NewReader("username=admin&password=new")))
		if postRec.Code != http.StatusNotFound && postRec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 404 or 405 (no web password reset route)", p, postRec.Code)
		}
	}
}

func TestCredentialReloadOnFileChangeInvalidatesSessions(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")

	h1 := fastPasswordHash(t, "initial-pass")
	h2 := fastPasswordHash(t, "rotated-pass")

	doc, err := authstore.NewSeedDocument("ops", h1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:      config.AuthModePassword,
			Username:  "ops",
			StoreFile: storePath,
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	h := srv.Handler()

	loginAs := func(user, pass string) (*httptest.ResponseRecorder, *http.Cookie) {
		getRec := httptest.NewRecorder()
		h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/login", nil))
		var csrfCookie *http.Cookie
		for _, c := range getRec.Result().Cookies() {
			if c.Name == loginCSRFCookieName {
				csrfCookie = c
			}
		}
		csrfTok := extractHiddenInput(t, getRec.Body.String(), "csrf_token")
		f := url.Values{"username": {user}, "password": {pass}, "csrf_token": {csrfTok}}
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(f.Encode()))
		r.Host = "127.0.0.1:8080"
		r.RemoteAddr = "192.0.2.50:44444"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://127.0.0.1:8080")
		r.AddCookie(csrfCookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var sessCookie *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == sessionCookieName {
				sessCookie = c
			}
		}
		return w, sessCookie
	}

	// Login with initial password works.
	w1, sess1 := loginAs("ops", "initial-pass")
	if w1.Code != http.StatusSeeOther || sess1 == nil {
		t.Fatalf("initial login failed: status=%d", w1.Code)
	}

	// Rotate password on disk atomically.
	if err := doc.SetPasswordHash("ops", h2); err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	// Existing session is invalidated automatically upon credential file reload.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	req.AddCookie(sess1)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("expected old session invalidated after password reset, got status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Old password fails, new password succeeds without restarting server.
	wOld, _ := loginAs("ops", "initial-pass")
	if wOld.Code != http.StatusUnauthorized {
		t.Fatalf("old password after reset = %d, want 401", wOld.Code)
	}
	wNew, sess2 := loginAs("ops", "rotated-pass")
	if wNew.Code != http.StatusSeeOther || sess2 == nil {
		t.Fatalf("new password after reset failed: status=%d", wNew.Code)
	}
}

func checkProductFooter(t *testing.T, body string) {
	_, footer, ok := strings.Cut(body, "<footer")
	if !ok {
		t.Fatal("missing footer")
	}
	footer, _, _ = strings.Cut(footer, "</footer>")
	for _, want := range []string{
		"Upyard™ by SteadyHarden™",
		">v" + strings.TrimPrefix(strings.TrimSpace(version.Version), "v") + "<",
		"© 2026 Mackie Family Co. LLC. Released under the MIT License.",
		"Upyard, by SteadyHarden is an independent project by Mackie Family Co. LLC. It is not affiliated with, endorsed by, or sponsored by Uptime Kuma or its maintainers.",
		`href="https://github.com/mackiefamilyco/upyard#readme" target="_blank" rel="noopener noreferrer">Docs</a>`,
		`href="https://github.com/mackiefamilyco/upyard" target="_blank" rel="noopener noreferrer">GitHub</a>`,
		`href="https://github.com/mackiefamilyco/upyard/security/advisories/new" target="_blank" rel="noopener noreferrer">Report a security issue</a>`,
		`href="https://github.com/mackiefamilyco/upyard/blob/main/LICENSE" target="_blank" rel="noopener noreferrer">MIT License</a>`,
		`href="https://steadyharden.com/upyard/?utm_source=upyard&amp;utm_medium=app&amp;utm_campaign=footer" target="_blank" rel="noopener noreferrer">More from SteadyHarden →</a>`,
	} {
		if !strings.Contains(footer, want) {
			t.Errorf("footer missing %q", want)
		}
	}
}

func TestEmptyDashboardSetup(t *testing.T) {
	s, err := New(Options{ListenAddr: "localhost:8080", Auth: config.AuthConfig{Mode: config.AuthModeNone}, Store: state.NewStore(nil, time.Minute, 10), PollInterval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/?status=down", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "UPYARD_INSTANCES") {
		t.Fatal("missing empty setup instructions")
	}
}

func TestDownOnlyKeepsUnknownAndStaleInstances(t *testing.T) {
	p := StatusPayload{Instances: []InstanceView{
		{Name: "unknown", Status: "unknown"},
		{Name: "stale", Status: "unreachable", Stale: true},
	}}
	p.filterDown()
	if len(p.Instances) != 2 || p.Instances[0].Status != "unknown" || !p.Instances[1].Stale {
		t.Fatal("missing unknown or stale instance on an empty monitor list")
	}
}

func TestSignalID(t *testing.T) {
	if signalID(metrics.Monitor{ID: "42"}) != "42" {
		t.Fatal("numeric id")
	}
	for _, m := range []metrics.Monitor{{Name: "demo"}, {ID: "https://user:hidden@example.org"}} {
		if got := signalID(m); !strings.HasPrefix(got, "ref-") || strings.Contains(got, "hidden") || got != signalID(m) {
			t.Fatal("unsafe or unstable identifier")
		}
	}
}

func TestConnectionFailureTone(t *testing.T) {
	for _, class := range []string{"auth_http_401", "auth_http_403", "auth_error", "tls_error"} {
		view, _ := buildInstanceView(state.InstanceSnapshot{Status: state.InstanceStatusUnreachable, LastErrorClass: class}, time.Now(), time.UTC)
		if view.ToneClass != "tone-crit" {
			t.Errorf("%s has tone %s", class, view.ToneClass)
		}
	}
}

func TestCertificateOrder(t *testing.T) {
	later, overdue, soon := 4.5, -1.0, 4.1
	p := StatusPayload{Monitors: []MonitorView{
		{Name: "later", CertDaysRemaining: &later},
		{Name: "overdue", CertDaysRemaining: &overdue},
		{Name: "soon", CertDaysRemaining: &soon},
	}}
	p.selectCertificates(14)
	if c := p.Certificates; len(c) != 3 || c[0].Name != "overdue" || c[1].Name != "soon" || c[2].Name != "later" {
		t.Fatalf("unexpected certificate order %v", c)
	}
}

func TestDashboardFreshnessAndCertificateWindow(t *testing.T) {
	now := time.Now()
	snap := makeTestStore(t, now).Snapshot(now)
	p, _ := BuildStatusPayload(snap, "")
	for _, m := range p.Monitors {
		if m.Instance != "prod-kuma" && (len(m.History) > 0 || m.HistoryLabel != "") {
			t.Fatal("stale heartbeat")
		}
	}
	p.selectCertificates(0)
	if p.CertExpiryDays != 14 || len(p.Certificates) != 0 {
		t.Fatal("unexpected default certificate warning")
	}
	p.selectCertificates(42)
	p.filterDown()
	if len(p.Certificates) != 1 || p.Certificates[0].Name != "Alpha Up" {
		t.Fatal("inclusive certificate window or stale suppression failed")
	}
}

func TestHeartbeatUsesLatestSixtySamples(t *testing.T) {
	now := time.Now()
	store := state.NewStore([]state.InstanceMeta{{Name: "demo"}}, time.Minute, 100)
	for i := 0; i < 61; i++ {
		status := metrics.StatusUp
		if i == 0 || i >= 59 {
			status = metrics.StatusDown
		}
		store.RecordSuccess("demo", now.Add(time.Duration(i-60)*time.Minute), []metrics.Monitor{{ID: "1", Name: "Web", Status: status}})
	}
	p, _ := BuildStatusPayload(store.Snapshot(now), "demo")
	m := p.Monitors[0]
	if m.HistoryLabel != "58 of 60 up" || len(m.History) != 60 || m.History[0] != "up" || m.History[59] != "down" {
		t.Fatal("wrong history window or order")
	}
}
