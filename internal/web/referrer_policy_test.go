package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/config"
)

func referrerPolicyTestHandler(t *testing.T) http.Handler {
	t.Helper()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	srv, err := New(Options{
		ListenAddr: "0.0.0.0:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			PasswordHash: fastPasswordHash(t, "compose-example-pass"),
			SessionTTL:   12 * time.Hour,
			CookieSecure: true,
		},
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	return srv.Handler()
}

func TestWebReferrerPolicyIsSameOrigin(t *testing.T) {
	h := referrerPolicyTestHandler(t)
	for _, path := range []string{"/login", "/", "/static/style.css", "/healthz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
			t.Errorf("%s Referrer-Policy = %q, want same-origin", path, got)
		}
	}
}

func TestLoginRejectsNullAndCrossOriginPosts(t *testing.T) {
	h := referrerPolicyTestHandler(t)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/login", nil))
	csrfTok := extractHiddenInput(t, getRec.Body.String(), "csrf_token")
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == "__Host-upyard_csrf" || c.Name == "upyard_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing CSRF cookie")
	}
	for _, origin := range []string{"null", "https://evil.example", "http://127.0.0.1:9999"} {
		form := url.Values{"username": {"admin"}, "password": {"compose-example-pass"}, "csrf_token": {csrfTok}}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/login", strings.NewReader(form.Encode()))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin %q: status = %d, want 403", origin, rec.Code)
		}
	}
}
