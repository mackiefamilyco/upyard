package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/poller"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/version"
)

func makeTestStore(t *testing.T, now time.Time) *state.Store {
	t.Helper()
	store := state.NewStore([]state.InstanceMeta{
		{Name: "prod-kuma", URL: "https://prod.example.com"},
		{Name: "edge-kuma", URL: "https://edge.example.com"},
		{Name: "stale-kuma", URL: "https://stale.example.com"},
	}, 60*time.Second, 10)

	rt1 := 120.5
	rt2 := 42.0
	certDays := 30.0
	certValid := true
	store.RecordSuccess("prod-kuma", now.Add(-15*time.Second), []metrics.Monitor{
		{
			ID:                "1",
			Name:              "Alpha API",
			Type:              "http",
			Status:            metrics.StatusUp,
			ResponseTimeMS:    &rt1,
			URL:               "https://alpha.example.com/health",
			CertDaysRemaining: &certDays,
			CertValid:         &certValid,
			UptimeRatios:      map[string]float64{"24h": 0.999},
			Tags:              []metrics.Tag{{Name: "env", Value: "prod"}},
		},
		{
			ID:             "2",
			Name:           "Bravo Web",
			Type:           "http",
			Status:         metrics.StatusMaintenance,
			ResponseTimeMS: &rt2,
			URL:            "https://bravo.example.com",
		},
		{
			ID:       "3",
			Name:     "Charlie DB",
			Type:     "port",
			Status:   metrics.StatusDown,
			Hostname: "db1.internal",
			Port:     "5432",
		},
		{
			ID:     "4",
			Name:   "Delta DNS",
			Type:   "dns",
			Status: metrics.StatusPending,
		},
	})

	store.RecordSuccess("edge-kuma", now.Add(-2*time.Minute), []metrics.Monitor{
		{
			ID:     "9",
			Name:   "Edge Gateway",
			Type:   "http",
			Status: metrics.StatusUp,
			URL:    "https://edge-gw.example.com",
		},
	})
	store.RecordFailure("edge-kuma", now.Add(-10*time.Second), "connection_refused")

	store.RecordSuccess("stale-kuma", now.Add(-5*time.Minute), []metrics.Monitor{
		{
			ID:     "10",
			Name:   "Stale Worker",
			Type:   "http",
			Status: metrics.StatusUp,
			URL:    "https://stale-worker.example.com",
		},
	})

	return store
}

type parsedRPCResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *RPCError       `json:"error"`
}

func extractToolJSON(t *testing.T, rawResult json.RawMessage, dst any) bool {
	t.Helper()
	var ctr callToolResult
	if err := json.Unmarshal(rawResult, &ctr); err != nil {
		t.Fatalf("unmarshal CallToolResult: %v (raw=%s)", err, string(rawResult))
	}
	if len(ctr.Content) != 1 || ctr.Content[0].Type != "text" {
		t.Fatalf("unexpected tool content: %+v", ctr.Content)
	}
	if err := json.Unmarshal([]byte(ctr.Content[0].Text), dst); err != nil {
		t.Fatalf("unmarshal tool JSON text: %v (text=%s)", err, ctr.Content[0].Text)
	}
	return ctr.IsError
}

func TestStdioHandshakeAndAllTools(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	provider := NewStoreProvider(store, []string{"prod-kuma", "edge-kuma", "stale-kuma"}, func() time.Time { return now })
	srv, err := NewServer(provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_instances","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_monitors","arguments":{"limit":2,"offset":0}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_monitors","arguments":{"instance":"prod-kuma","status":"down","name":"charlie"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_monitor","arguments":{"instance":"prod-kuma","id":"1"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_monitor","arguments":{"instance":"prod-kuma","name":"Charlie DB"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"summary","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &stdout); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	// 10 input lines, 1 notification -> 9 responses.
	if len(lines) != 9 {
		t.Fatalf("got %d response lines, want 9:\n%s", len(lines), stdout.String())
	}

	var resps []parsedRPCResp
	for i, line := range lines {
		var r parsedRPCResp
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("line %d invalid JSON: %v (%s)", i, err, line)
		}
		if r.Error != nil {
			t.Fatalf("line %d unexpected error: %+v", i, r.Error)
		}
		resps = append(resps, r)
	}

	// 1. initialize
	var initRes struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(resps[0].Result, &initRes); err != nil {
		t.Fatal(err)
	}
	if initRes.ProtocolVersion != "2025-03-26" || initRes.ServerInfo.Name != ServerName || initRes.ServerInfo.Version != version.Version {
		t.Errorf("unexpected initialize result: %+v", initRes)
	}

	// 2. ping (id 2)
	if string(resps[1].ID) != "2" {
		t.Errorf("ping id = %s, want 2", string(resps[1].ID))
	}

	// 3. tools/list: all 4 tools present and readOnlyHint=true
	var listRes struct {
		Tools []toolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(resps[2].Result, &listRes); err != nil {
		t.Fatal(err)
	}
	if len(listRes.Tools) != 4 {
		t.Fatalf("got %d tools, want 4", len(listRes.Tools))
	}
	wantTools := map[string]bool{
		"list_instances": false,
		"list_monitors":  false,
		"get_monitor":    false,
		"summary":        false,
	}
	for _, td := range listRes.Tools {
		if !td.Annotations.ReadOnlyHint {
			t.Errorf("tool %q must set readOnlyHint=true", td.Name)
		}
		if td.Annotations.DestructiveHint {
			t.Errorf("tool %q must set destructiveHint=false", td.Name)
		}
		wantTools[td.Name] = true
	}
	for name, seen := range wantTools {
		if !seen {
			t.Errorf("missing tool %q", name)
		}
	}

	// 4. list_instances
	var instRes struct {
		Instances []mcpInstanceInfo `json:"instances"`
	}
	extractToolJSON(t, resps[3].Result, &instRes)
	if len(instRes.Instances) != 3 {
		t.Fatalf("got %d instances, want 3", len(instRes.Instances))
	}
	if instRes.Instances[0].Status != "reachable" || instRes.Instances[1].Status != "unreachable" || instRes.Instances[2].Status != "unreachable" {
		t.Errorf("unexpected instance statuses: %+v", instRes.Instances)
	}

	// 5. list_monitors pagination & down-first ordering
	var pageRes struct {
		Total    int              `json:"total"`
		Returned int              `json:"returned"`
		Monitors []mcpMonitorInfo `json:"monitors"`
	}
	extractToolJSON(t, resps[4].Result, &pageRes)
	if pageRes.Total != 6 || pageRes.Returned != 2 {
		t.Errorf("unexpected pagination: total=%d returned=%d", pageRes.Total, pageRes.Returned)
	}
	if pageRes.Monitors[0].Status != "down" || pageRes.Monitors[1].Status != "pending" {
		t.Errorf("expected down then pending first, got %q, %q", pageRes.Monitors[0].Status, pageRes.Monitors[1].Status)
	}

	// 6. list_monitors filtered by instance + status + substring
	var filteredRes struct {
		Total    int              `json:"total"`
		Monitors []mcpMonitorInfo `json:"monitors"`
	}
	extractToolJSON(t, resps[5].Result, &filteredRes)
	if filteredRes.Total != 1 || filteredRes.Monitors[0].Name != "Charlie DB" {
		t.Errorf("unexpected filtered monitors: %+v", filteredRes)
	}

	// 7. get_monitor by ID (includes history and uptime_ratios)
	var getByID struct {
		Monitor mcpMonitorDetail `json:"monitor"`
	}
	extractToolJSON(t, resps[6].Result, &getByID)
	if getByID.Monitor.ID != "1" || getByID.Monitor.Name != "Alpha API" || len(getByID.Monitor.History) == 0 {
		t.Errorf("unexpected get_monitor by id: %+v", getByID.Monitor)
	}
	if getByID.Monitor.UptimeRatios["24h"] != 0.999 {
		t.Errorf("expected uptime ratio 24h=0.999, got %+v", getByID.Monitor.UptimeRatios)
	}

	// 8. get_monitor by exact name
	var getByName struct {
		Monitor mcpMonitorDetail `json:"monitor"`
	}
	extractToolJSON(t, resps[7].Result, &getByName)
	if getByName.Monitor.ID != "3" || getByName.Monitor.Status != "down" {
		t.Errorf("unexpected get_monitor by name: %+v", getByName.Monitor)
	}

	// 9. summary
	var sumRes struct {
		Summary mcpSummaryCounts `json:"summary"`
	}
	extractToolJSON(t, resps[8].Result, &sumRes)
	if sumRes.Summary.Down != 1 || sumRes.Summary.Pending != 1 || sumRes.Summary.Unknown != 2 || sumRes.Summary.Maintenance != 1 || sumRes.Summary.Up != 1 {
		t.Errorf("unexpected summary counts: %+v", sumRes.Summary)
	}
	if sumRes.Summary.InstancesReachable != 1 || sumRes.Summary.InstancesUnreachable != 2 {
		t.Errorf("unexpected instance summary: %+v", sumRes.Summary)
	}
}

func TestInstanceURLHostPortAndPathRejection(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	provider := NewStoreProvider(store, []string{"prod-kuma"}, func() time.Time { return now })
	srv, err := NewServer(provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	badInstances := []string{
		"https://prod.example.com",
		"http://127.0.0.1:3001/metrics",
		"prod.example.com:3001",
		"127.0.0.1:3001",
		"../etc/passwd",
		"/etc/passwd",
		"prod-kuma/metrics",
		"prod-kuma?foo=bar",
		"prod-kuma#frag",
		"user@prod-kuma",
		"prod-kuma ",
		"unconfigured-instance",
	}

	for _, tool := range []string{"list_monitors", "get_monitor", "summary"} {
		for _, bad := range badInstances {
			args := map[string]any{"instance": bad}
			if tool == "get_monitor" {
				args["id"] = "1"
			}
			reqBytes, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params": map[string]any{
					"name":      tool,
					"arguments": args,
				},
			})
			respBytes := srv.HandleJSON(context.Background(), reqBytes)
			var resp parsedRPCResp
			if err := json.Unmarshal(respBytes, &resp); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if resp.Error == nil {
				t.Errorf("tool=%s instance=%q: expected invalid_arguments error, got result=%s", tool, bad, string(resp.Result))
				continue
			}
			if resp.Error.Code != CodeInvalidParams || !strings.Contains(resp.Error.Message, "invalid_arguments") {
				t.Errorf("tool=%s instance=%q: got error %+v, want -32602 with invalid_arguments", tool, bad, resp.Error)
			}
		}
	}
}

func TestMCPNoSecretLeakageWithHostileFixture(t *testing.T) {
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
	store.RecordSuccess("hostile-kuma", now, parsed.Monitors)

	provider := NewStoreProvider(store, []string{"hostile-kuma"}, func() time.Time { return now })
	srv, err := NewServer(provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_monitors","arguments":{}}}`
	resp := string(srv.HandleJSON(context.Background(), []byte(req)))

	forbiddenSecrets := []string{
		"s3cr3tP4ss",
		"leakme",
		"uk2_abcdefghijklmnopqrstuvwxyz123456",
		"eyJhbGciOiJIUzI1NiJ9",
		"9f8e7d6c5b4a3210fedcba",
		"my-internal-value",
	}
	for _, sec := range forbiddenSecrets {
		if strings.Contains(resp, sec) {
			t.Errorf("MCP response leaked secret %q", sec)
		}
	}
}

type countingFetcher struct {
	calls atomic.Int32
	body  []byte
	err   error
}

func (f *countingFetcher) FetchMetrics(_ context.Context) ([]byte, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return f.body, nil
}

func TestOnDemandProvider60SecondCache(t *testing.T) {
	currentTime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return currentTime }

	f1 := &countingFetcher{
		body: []byte("monitor_status{monitor_id=\"1\",monitor_name=\"Web\",monitor_type=\"http\"} 1\n"),
	}
	f2 := &countingFetcher{
		err: errors.New("simulated failure"),
	}

	store := state.NewStore([]state.InstanceMeta{
		{Name: "k1", URL: "https://k1.example.com"},
		{Name: "k2", URL: "https://k2.example.com"},
	}, 60*time.Second, 10)

	// Pass 5s to confirm MinOnDemandPollInterval (60s) is strictly enforced.
	provider := NewOnDemandProvider(store, []poller.Target{
		{Name: "k1", Fetcher: f1},
		{Name: "k2", Fetcher: f2},
	}, 5*time.Second, nowFn, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// First targeted call only polls k1.
	if _, err := provider.Snapshot(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	if f1.calls.Load() != 1 || f2.calls.Load() != 0 {
		t.Fatalf("after targeted poll: f1=%d f2=%d, want 1, 0", f1.calls.Load(), f2.calls.Load())
	}

	// Repeated call 30s later uses cache for k1, polls k2 for full snapshot.
	currentTime = currentTime.Add(30 * time.Second)
	if _, err := provider.Snapshot(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if f1.calls.Load() != 1 || f2.calls.Load() != 1 {
		t.Fatalf("after 30s full poll: f1=%d f2=%d, want 1, 1", f1.calls.Load(), f2.calls.Load())
	}

	// Failure on k2 must also respect the 60s cooldown (10s later -> still cached).
	currentTime = currentTime.Add(10 * time.Second)
	if _, err := provider.Snapshot(context.Background(), "k2"); err != nil {
		t.Fatal(err)
	}
	if f2.calls.Load() != 1 {
		t.Fatalf("failed instance k2 polled too soon: calls=%d, want 1", f2.calls.Load())
	}

	// At t+61s from initial k1 poll (t+31s from k2 poll), k1 refreshes while k2 remains cached.
	currentTime = currentTime.Add(21 * time.Second)
	if _, err := provider.Snapshot(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if f1.calls.Load() != 2 || f2.calls.Load() != 1 {
		t.Fatalf("after 61s: f1=%d f2=%d, want 2, 1", f1.calls.Load(), f2.calls.Load())
	}
}

func TestMCPHTTPBearerHostOriginAndBodyLimit(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)
	provider := NewStoreProvider(store, []string{"prod-kuma", "edge-kuma", "stale-kuma"}, func() time.Time { return now })
	srv, err := NewServer(provider, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewHTTPHandler(HTTPHandlerOptions{Server: srv, BearerToken: secret.New(strings.Repeat("x", 31))}); err == nil || !strings.Contains(err.Error(), "openssl rand -hex 32") {
		t.Fatal("expected token length error")
	}
	token := "super-secret-mcp-bearer-token-2026"
	currentTime := now
	handler, err := NewHTTPHandler(HTTPHandlerOptions{
		Server:         srv,
		BearerToken:    secret.New(token),
		AllowedHosts:   []string{"127.0.0.1:8080", "mcp.example.com"},
		AllowedOrigins: []string{"https://client.example.com"},
		MaxBodyBytes:   1024,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:            func() time.Time { return currentTime },
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	pingBody := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	makeReq := func(method, host, origin, authHdr, body string) *http.Request {
		r := httptest.NewRequest(method, "http://127.0.0.1:8080/mcp", strings.NewReader(body))
		r.Host = host
		if origin != "__OMIT__" {
			r.Header.Set("Origin", origin)
		}
		if authHdr != "" {
			r.Header.Set("Authorization", authHdr)
		}
		return r
	}

	// 1. Valid request without Origin header (non-browser client) succeeds.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(http.MethodPost, "127.0.0.1:8080", "__OMIT__", "Bearer "+token, pingBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid request no Origin = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("missing security headers: %+v", rec.Header())
	}

	// 2. Valid request with allowed Origin succeeds.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(http.MethodPost, "mcp.example.com", "https://client.example.com", "Bearer "+token, pingBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid request allowed Origin = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// 3. Bearer token rejections -> 401 (5 attempts trigger backoff on the 6th).
	for _, badAuth := range []string{"", "Bearer ", "Bearer wrong-token", "Basic dXNlcjpwYXNz", "Token " + token} {
		rec = httptest.NewRecorder()
		req := makeReq(http.MethodPost, "127.0.0.1:8080", "__OMIT__", badAuth, pingBody)
		req.RemoteAddr = "198.51.100.40:12345"
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("auth=%q: status=%d, want 401", badAuth, rec.Code)
		}
		if strings.Contains(rec.Body.String(), token) {
			t.Errorf("response leaked bearer token")
		}
	}

	// 3b. 6th attempt from same IP is throttled with 429 + Retry-After (even with valid token).
	rec = httptest.NewRecorder()
	throttledReq := makeReq(http.MethodPost, "127.0.0.1:8080", "__OMIT__", "Bearer "+token, pingBody)
	throttledReq.RemoteAddr = "198.51.100.40:12345"
	handler.ServeHTTP(rec, throttledReq)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After after repeated failed bearer attempts, got status=%d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}

	// 3c. Different IP is unaffected, and original IP succeeds after backoff expires.
	rec = httptest.NewRecorder()
	otherIPReq := makeReq(http.MethodPost, "127.0.0.1:8080", "__OMIT__", "Bearer "+token, pingBody)
	otherIPReq.RemoteAddr = "198.51.100.41:12345"
	handler.ServeHTTP(rec, otherIPReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("different IP should not be throttled: status=%d", rec.Code)
	}

	currentTime = currentTime.Add(5 * time.Second)
	rec = httptest.NewRecorder()
	recoveredReq := makeReq(http.MethodPost, "127.0.0.1:8080", "__OMIT__", "Bearer "+token, pingBody)
	recoveredReq.RemoteAddr = "198.51.100.40:12345"
	handler.ServeHTTP(rec, recoveredReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected IP to recover after backoff elapsed: status=%d", rec.Code)
	}

	// 4. Host allowlist rejections -> 403.
	for _, badHost := range []string{"", "evil.example.com", "127.0.0.1:9999", "localhost:8080"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, makeReq(http.MethodPost, badHost, "__OMIT__", "Bearer "+token, pingBody))
		if rec.Code != http.StatusForbidden {
			t.Errorf("host=%q: status=%d, want 403", badHost, rec.Code)
		}
	}

	// 5. Origin allowlist rejections when Origin header is present -> 403.
	for _, badOrigin := range []string{"", "null", "https://evil.example", "http://client.example.com", "https://client.example.com/path"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, makeReq(http.MethodPost, "127.0.0.1:8080", badOrigin, "Bearer "+token, pingBody))
		if rec.Code != http.StatusForbidden {
			t.Errorf("origin=%q: status=%d, want 403", badOrigin, rec.Code)
		}
	}

	// 6. Oversized body -> 413.
	bigBody := `{"jsonrpc":"2.0","id":1,"method":"ping","params":"` + strings.Repeat("a", 2048) + `"}`
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(http.MethodPost, "127.0.0.1:8080", "__OMIT__", "Bearer "+token, bigBody))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: status=%d, want 413", rec.Code)
	}

	// 7. Non-POST method -> 405.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(http.MethodGet, "127.0.0.1:8080", "__OMIT__", "Bearer "+token, ""))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /mcp: status=%d, want 405", rec.Code)
	}

	// 8. Notification -> 202 Accepted.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq(http.MethodPost, "127.0.0.1:8080", "__OMIT__", "Bearer "+token, `{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if rec.Code != http.StatusAccepted {
		t.Errorf("notification /mcp: status=%d, want 202", rec.Code)
	}
}

func TestOnDemandRejectsExcessTags(t *testing.T) {
	var body strings.Builder
	for i := range 65 {
		fmt.Fprintf(&body, "monitor_status{monitor_id=\"1\",tag%d=\"a\"} 1\n", i)
	}
	store := state.NewStore([]state.InstanceMeta{{Name: "test"}}, time.Minute, 10)
	provider := NewOnDemandProvider(store, []poller.Target{{Name: "test", Fetcher: &countingFetcher{body: []byte(body.String())}}}, time.Minute, time.Now, slog.Default())
	snap, err := provider.Snapshot(context.Background(), "test")
	if err != nil || snap.Instances[0].LastErrorClass != state.MetricsLimitError || len(snap.Instances[0].Monitors) != 0 {
		t.Fatal("expected metrics limit failure")
	}
}
