package poller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/httpclient"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/state"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestPollerUnreachableAndUnknownWithHTTPTest(t *testing.T) {
	const healthyPayload = `
monitor_status{monitor_id="1",monitor_name="API",monitor_type="http",monitor_url="https://api.example.com"} 1
monitor_response_time{monitor_id="1",monitor_name="API",monitor_type="http",monitor_url="https://api.example.com"} 25
`
	var failSecond atomic.Bool

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(healthyPayload))
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failSecond.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(healthyPayload))
	}))
	defer srv2.Close()

	c1, err := httpclient.New(httpclient.Options{
		BaseURL:   srv1.URL,
		APIKey:    secret.New("uk2_inst1_secret"),
		AllowHTTP: true,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.CloseIdleConnections()

	c2, err := httpclient.New(httpclient.Options{
		BaseURL:   srv2.URL,
		APIKey:    secret.New("uk2_inst2_secret"),
		AllowHTTP: true,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.CloseIdleConnections()

	pollInterval := 60 * time.Second
	nowVal := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return nowVal }

	store := state.NewStore([]state.InstanceMeta{
		{Name: "kuma-1", URL: srv1.URL},
		{Name: "kuma-2", URL: srv2.URL},
	}, pollInterval, 10)

	p := New(store, []Target{
		{Name: "kuma-1", Fetcher: c1},
		{Name: "kuma-2", Fetcher: c2},
	}, Options{
		Interval:      pollInterval,
		DisableJitter: true,
		Now:           nowFn,
		Logger:        discardLogger(),
	})

	// First poll: both instances succeed and report monitors as "up".
	p.PollAllOnce(context.Background())

	snap1 := store.Snapshot(nowVal)
	for _, inst := range snap1.Instances {
		if inst.Status != state.InstanceStatusHealthy {
			t.Fatalf("instance %q status = %q, want healthy", inst.Name, inst.Status)
		}
		if len(inst.Monitors) != 1 || inst.Monitors[0].Status != metrics.StatusUp {
			t.Fatalf("instance %q monitors unexpected: %+v", inst.Name, inst.Monitors)
		}
	}
	firstSuccessTime := snap1.Instances[1].LastSuccess

	// Now make kuma-2 return HTTP 502 and poll again.
	failSecond.Store(true)
	nowVal = nowVal.Add(pollInterval)
	p.PollAllOnce(context.Background())

	snap2 := store.Snapshot(nowVal)
	inst1 := snap2.Instances[0]
	inst2 := snap2.Instances[1]

	// kuma-1 remains healthy and up.
	if inst1.Status != state.InstanceStatusHealthy || inst1.Monitors[0].Status != metrics.StatusUp {
		t.Fatalf("kuma-1 should stay healthy/up, got %+v", inst1)
	}

	// kuma-2 must be unreachable with error class http_502, preserved LastSuccess,
	// and monitor status "unknown" (NEVER "up").
	if inst2.Status != state.InstanceStatusUnreachable {
		t.Fatalf("kuma-2 status = %q, want unreachable", inst2.Status)
	}
	if inst2.LastErrorClass != "http_502" {
		t.Fatalf("kuma-2 LastErrorClass = %q, want http_502", inst2.LastErrorClass)
	}
	if !inst2.LastSuccess.Equal(firstSuccessTime) {
		t.Fatalf("kuma-2 LastSuccess = %v, want %v", inst2.LastSuccess, firstSuccessTime)
	}
	if len(inst2.Monitors) != 1 || inst2.Monitors[0].Status != metrics.StatusUnknown {
		t.Fatalf("kuma-2 monitor status must be unknown when unreachable, got %+v", inst2.Monitors)
	}

	// Advance clock past 3 intervals with no further polls: kuma-1 becomes stale
	// and its monitors must also report "unknown", never "up".
	snapStale := store.Snapshot(nowVal.Add(3*pollInterval + time.Second))
	if snapStale.Instances[0].Status != state.InstanceStatusStale || !snapStale.Instances[0].Stale {
		t.Fatalf("kuma-1 should be stale, got %+v", snapStale.Instances[0])
	}
	if snapStale.Instances[0].Monitors[0].Status != metrics.StatusUnknown {
		t.Fatalf("stale kuma-1 monitor status = %q, want unknown", snapStale.Instances[0].Monitors[0].Status)
	}
}

type slowNoOverlapFetcher struct {
	delay         time.Duration
	inFlight      atomic.Int32
	maxConcurrent atomic.Int32
	calls         atomic.Int32
}

func (f *slowNoOverlapFetcher) FetchMetrics(ctx context.Context) ([]byte, error) {
	cur := f.inFlight.Add(1)
	for {
		prev := f.maxConcurrent.Load()
		if cur <= prev || f.maxConcurrent.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer f.inFlight.Add(-1)

	f.calls.Add(1)
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return []byte(`monitor_status{monitor_id="1",monitor_name="Slow",monitor_type="http"} 1` + "\n"), nil
}

func TestPollerNoOverlappingPollsAndIndependentInstances(t *testing.T) {
	slow := &slowNoOverlapFetcher{delay: 50 * time.Millisecond}
	fast := &slowNoOverlapFetcher{delay: 5 * time.Millisecond}

	store := state.NewStore([]state.InstanceMeta{
		{Name: "slow", URL: "https://slow.example.com"},
		{Name: "fast", URL: "https://fast.example.com"},
	}, 20*time.Millisecond, 20)

	p := New(store, []Target{
		{Name: "slow", Fetcher: slow},
		{Name: "fast", Fetcher: fast},
	}, Options{
		Interval:  15 * time.Millisecond,
		MaxJitter: 5 * time.Millisecond,
		Logger:    discardLogger(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	defer cancel()

	p.Run(ctx)

	if slow.maxConcurrent.Load() > 1 {
		t.Fatalf("slow instance had overlapping polls: maxConcurrent=%d", slow.maxConcurrent.Load())
	}
	if fast.maxConcurrent.Load() > 1 {
		t.Fatalf("fast instance had overlapping polls: maxConcurrent=%d", fast.maxConcurrent.Load())
	}
	if slow.calls.Load() < 2 {
		t.Fatalf("expected at least 2 polls for slow instance, got %d", slow.calls.Load())
	}
	if fast.calls.Load() <= slow.calls.Load() {
		t.Fatalf("expected fast instance (%d polls) to poll more frequently than slow instance (%d polls)", fast.calls.Load(), slow.calls.Load())
	}
}

type oversizedFetcher struct{}

func (oversizedFetcher) FetchMetrics(context.Context) ([]byte, error) {
	var body strings.Builder
	for i := range 10001 {
		fmt.Fprintf(&body, "monitor_status{monitor_id=\"%d\"} 1\n", i)
	}
	return []byte(body.String()), nil
}

func TestMetricsLimitMarksInstanceUnknown(t *testing.T) {
	store := state.NewStore([]state.InstanceMeta{{Name: "test"}}, time.Minute, 10)
	store.RecordSuccess("test", time.Now(), []metrics.Monitor{{ID: "previous", Status: metrics.StatusUp}})
	p := New(store, []Target{{Name: "test", Fetcher: oversizedFetcher{}}}, Options{})
	p.pollOne(context.Background(), p.runners[0])
	snap, _ := store.InstanceSnapshot("test", time.Now())
	if snap.Status != state.InstanceStatusUnknown || len(snap.Monitors) != 1 || snap.Monitors[0].ID != "previous" || snap.Monitors[0].Status != metrics.StatusUnknown {
		t.Fatal("overflow exposed partial or healthy state")
	}
}

type staticMetrics string

func (s staticMetrics) FetchMetrics(context.Context) ([]byte, error) { return []byte(s), nil }

func TestMetricsCompatibility(t *testing.T) {
	for body, want := range map[staticMetrics]string{
		"<html>Login</html>":               "unsupported_metrics",
		"unrelated_metric 1":               "unsupported_metrics",
		"# TYPE monitor_status gauge":      "",
		`monitor_status{monitor_id="1"} 1`: "",
	} {
		store := state.NewStore([]state.InstanceMeta{{Name: "demo"}}, time.Minute, 1)
		New(store, []Target{{Name: "demo", Fetcher: body}}, Options{}).PollAllOnce(context.Background())
		if got := store.Snapshot(time.Now()).Instances[0].LastErrorClass; got != want {
			t.Errorf("class %q want %q", got, want)
		}
	}
}

type observerFetcher struct {
	body []byte
	err  error
}

func (f observerFetcher) FetchMetrics(context.Context) ([]byte, error) { return f.body, f.err }

func TestObserverCalledOnSuccessAndFailure(t *testing.T) {
	var got []bool
	obs := func(_ string, _ time.Time, ok bool, _ []metrics.Monitor) { got = append(got, ok) }
	body := []byte("# HELP monitor_status s\n# TYPE monitor_status gauge\nmonitor_status{monitor_id=\"1\",monitor_name=\"demo\",monitor_type=\"http\"} 1\n")
	store := state.NewStore([]state.InstanceMeta{{Name: "A"}, {Name: "B"}}, time.Minute, 5)
	p := New(store, []Target{{Name: "A", Fetcher: observerFetcher{body: body}}}, Options{Observer: obs})
	p.PollAllOnce(context.Background())
	p2 := New(store, []Target{{Name: "B", Fetcher: observerFetcher{err: errors.New("boom")}}}, Options{Observer: obs})
	p2.PollAllOnce(context.Background())
	if len(got) != 2 || !got[0] || got[1] {
		t.Fatalf("observer calls = %v", got)
	}
}
