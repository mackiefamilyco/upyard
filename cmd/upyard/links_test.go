package main

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/web"
)

func TestKumaLinks(t *testing.T) {
	t.Setenv("TEST_KUMA_KEY", "test-key-marker")
	t.Setenv("UPYARD_INSTANCES", `[{"name":"Demo","url":"https://poll.example.com","link_url":"https://example.com/kuma/","api_key_env":"TEST_KUMA_KEY"}]`)
	instances, err := config.QuickInstances()
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	metas, _, clients, _, err := buildInstanceClients(&config.Config{Instances: instances, RequestTimeout: 5 * time.Second}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer clients[0].CloseIdleConnections()
	store := state.NewStore(metas, time.Minute, 10)
	store.RecordSuccess("Demo", time.Now(), []metrics.Monitor{{ID: "42", Name: "Site", Type: "http", URL: "https://target.example.com/path"}, {ID: "../bad", Name: "Other"}})
	srv, err := web.New(web.Options{ListenAddr: "127.0.0.1:8080", Auth: config.AuthConfig{Mode: config.AuthModeNone}, PollInterval: time.Minute, Store: store, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/?view=wall", "/api/status?instance=Demo"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		body := rec.Body.String()
		for _, bad := range []string{"poll.example.com", "test-key-marker", "/dashboard/.."} {
			if strings.Contains(body, bad) {
				t.Errorf("%s exposed forbidden link data", path)
			}
		}
		want := []string{"https://example.com/kuma/dashboard/42", "https://target.example.com/path"}
		if path == "/" {
			want = append(want, `aria-label="Filter by Demo"`, `href="https://example.com/kuma" target="_blank" rel="noopener noreferrer" aria-label="Open Demo in Uptime Kuma"`)
		}
		for _, v := range want {
			if !strings.Contains(body, v) {
				t.Errorf("%s missing %s", path, v)
			}
		}
	}
}
