package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/alerts"
	"github.com/mackiefamilyco/upyard/internal/config"
)

func alertServer(t *testing.T, mode config.AuthMode, status func() []alerts.DestStatus) http.Handler {
	t.Helper()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	opts := Options{
		ListenAddr: "127.0.0.1:8080", Auth: config.AuthConfig{Mode: mode},
		PollInterval: time.Minute, Store: makeTestStore(t, now),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now }, AlertStatus: status,
	}
	if mode == config.AuthModePassword {
		opts.Auth = config.AuthConfig{Mode: mode, PasswordHash: fastPasswordHash(t, "pw-correct-horse"), SessionTTL: time.Hour, CookieSecure: true}
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func TestAlertStatusShownOnlyWhenSignedIn(t *testing.T) {
	since := time.Date(2026, 12, 28, 11, 30, 0, 0, time.UTC)
	status := func() []alerts.DestStatus {
		return []alerts.DestStatus{
			{Label: "ok-one"},
			{Label: `<b>x</b>&"`, FailingSince: since, Dropped: 7},
			{Label: "gone", Stopped: true, FailingSince: since, Dropped: 2},
		}
	}
	h := alertServer(t, config.AuthModePassword, status)

	// Signed out: redirected, nothing about alerts anywhere.
	for _, p := range []string{"/", "/about", "/?view=wall", "/api/status"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://upyard.local"+p, nil))
		if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "alert") || strings.Contains(rec.Body.String(), "gone") {
			t.Fatalf("%s signed out: %d %q", p, rec.Code, rec.Body.String())
		}
	}

	cookie := loginForNotices(t, h, "admin", "pw-correct-horse")
	for _, p := range []string{"/", "/about"} {
		body := getWithSession(t, h, p, cookie).Body.String()
		if !strings.Contains(body, "alerts failing since") || !strings.Contains(body, "2026-12-28 11:30") ||
			!strings.Contains(body, "7 dropped") || !strings.Contains(body, "stopped until restart") {
			t.Fatalf("%s missing status: %s", p, body)
		}
		if strings.Contains(body, "<b>x</b>") || !strings.Contains(body, "&lt;b&gt;x&lt;/b&gt;") {
			t.Fatalf("%s label not escaped", p)
		}
		if strings.Contains(body, "ok-one") {
			t.Fatalf("%s healthy destination listed", p)
		}
	}
	// The JSON API never carries alert status.
	api := getWithSession(t, h, "/api/status", cookie).Body.String()
	if strings.Contains(api, "gone") || strings.Contains(api, "dropped") {
		t.Fatalf("api leaked alert status: %s", api)
	}
}

func TestNoAlertBannerWhenNoIssuesOrDisabled(t *testing.T) {
	for name, status := range map[string]func() []alerts.DestStatus{
		"disabled": nil,
		"healthy":  func() []alerts.DestStatus { return []alerts.DestStatus{{Label: "a"}} },
	} {
		h := alertServer(t, config.AuthModeNone, status)
		for _, p := range []string{"/", "/about"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+p, nil))
			if rec.Code != 200 || strings.Contains(rec.Body.String(), "Alert delivery") {
				t.Fatalf("%s %s: %d", name, p, rec.Code)
			}
		}
	}
}
