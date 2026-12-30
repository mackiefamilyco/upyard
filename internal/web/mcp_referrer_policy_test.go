package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/mcp"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

func TestMCPKeepsNoReferrerPolicy(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := makeTestStore(t, now)
	mcpSrv, err := mcp.NewServer(mcp.NewStoreProvider(store, []string{"prod-kuma"}, func() time.Time { return now }), logger)
	if err != nil {
		t.Fatal(err)
	}
	token := "super-secret-mcp-bearer-token-2026"
	mcpHandler, err := mcp.NewHTTPHandler(mcp.HTTPHandlerOptions{
		Server:       mcpSrv,
		BearerToken:  secret.New(token),
		AllowedHosts: []string{"127.0.0.1:8080"},
		Logger:       logger,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			PasswordHash: fastPasswordHash(t, "compose-example-pass"),
			SessionTTL:   12 * time.Hour,
		},
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       logger,
		Now:          func() time.Time { return now },
		MCPHandler:   mcpHandler,
	})
	if err != nil {
		t.Fatal(err)
	}
	handlers := map[string]http.Handler{
		"mounted":    srv.Handler(),
		"standalone": mcp.NewStandaloneHTTPServer("127.0.0.1:8080", mcpHandler).Handler,
	}
	for name, h := range handlers {
		for _, tc := range []struct {
			method, auth string
			status       int
		}{
			{http.MethodPost, token, http.StatusOK},
			{http.MethodPost, "", http.StatusUnauthorized},
			{http.MethodGet, token, http.StatusMethodNotAllowed},
		} {
			req := httptest.NewRequest(tc.method, "http://127.0.0.1:8080/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if tc.auth != "" {
				req.Header.Set("Authorization", "Bearer "+tc.auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Errorf("%s %s (auth %t): status = %d, want %d; body %s", name, tc.method, tc.auth != "", rec.Code, tc.status, rec.Body.String())
			}
			if got := rec.Header().Values("Referrer-Policy"); len(got) != 1 || got[0] != "no-referrer" {
				t.Errorf("%s %s: Referrer-Policy = %q, want [no-referrer]", name, tc.method, got)
			}
		}
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/login", nil))
	if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Errorf("/login Referrer-Policy = %q, want same-origin", got)
	}
}
