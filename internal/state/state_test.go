package state

import (
	"sync"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/metrics"
)

func floatPtr(v float64) *float64 { return &v }

func TestStoreHealthyUnreachableStaleAndRecovery(t *testing.T) {
	pollInterval := 60 * time.Second
	store := NewStore([]InstanceMeta{
		{Name: "prod", URL: "https://prod.example.com"},
	}, pollInterval, 3)

	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// Before first poll: instance status unknown, no monitors.
	snap0 := store.Snapshot(t0)
	if len(snap0.Instances) != 1 || snap0.Instances[0].Status != InstanceStatusUnknown {
		t.Fatalf("initial snapshot unexpected: %+v", snap0)
	}

	// Record 4 successful polls; history must cap at 3.
	for i := 0; i < 4; i++ {
		at := t0.Add(time.Duration(i) * pollInterval)
		store.RecordSuccess("prod", at, []metrics.Monitor{
			{
				ID:             "1",
				Name:           "Web",
				Type:           "http",
				Status:         metrics.StatusUp,
				ResponseTimeMS: floatPtr(float64(10 + i)),
				UptimeRatios:   map[string]float64{"1d": 0.99},
				Tags:           []metrics.Tag{{Name: "env", Value: "prod"}},
			},
		})
	}

	t3 := t0.Add(3 * pollInterval)
	snapHealthy, ok := store.InstanceSnapshot("prod", t3.Add(30*time.Second))
	if !ok {
		t.Fatal("InstanceSnapshot(prod) not found")
	}
	if snapHealthy.Status != InstanceStatusHealthy || snapHealthy.Stale {
		t.Fatalf("expected healthy non-stale instance, got %+v", snapHealthy)
	}
	if len(snapHealthy.Monitors) != 1 || snapHealthy.Monitors[0].Status != metrics.StatusUp {
		t.Fatalf("expected monitor up, got %+v", snapHealthy.Monitors)
	}
	if len(snapHealthy.Monitors[0].History) != 3 {
		t.Fatalf("history length = %d, want 3", len(snapHealthy.Monitors[0].History))
	}
	// Oldest retained sample should be i=1 (11ms), newest i=3 (13ms).
	if *snapHealthy.Monitors[0].History[0].ResponseTimeMS != 11 || *snapHealthy.Monitors[0].History[2].ResponseTimeMS != 13 {
		t.Fatalf("history bounds unexpected: %+v", snapHealthy.Monitors[0].History)
	}

	// Mutating the returned snapshot must NOT affect stored state.
	snapHealthy.Monitors[0].Status = metrics.StatusDown
	snapHealthy.Monitors[0].UptimeRatios["1d"] = 0.0
	snapHealthy.Monitors[0].Tags[0].Value = "mutated"
	snapCheck, _ := store.InstanceSnapshot("prod", t3.Add(30*time.Second))
	if snapCheck.Monitors[0].Status != metrics.StatusUp || snapCheck.Monitors[0].UptimeRatios["1d"] != 0.99 || snapCheck.Monitors[0].Tags[0].Value != "prod" {
		t.Fatalf("snapshot mutation leaked into store: %+v", snapCheck.Monitors[0])
	}

	// At exactly 3 intervals since last success: still NOT stale.
	snapBoundary, _ := store.InstanceSnapshot("prod", t3.Add(3*pollInterval))
	if snapBoundary.Stale || snapBoundary.Status != InstanceStatusHealthy || snapBoundary.Monitors[0].Status != metrics.StatusUp {
		t.Fatalf("at exact 3*interval boundary should not be stale yet: %+v", snapBoundary)
	}

	// Past 3 intervals since last success: STALE, monitors MUST report "unknown", never "up".
	snapStale, _ := store.InstanceSnapshot("prod", t3.Add(3*pollInterval+time.Second))
	if !snapStale.Stale || snapStale.Status != InstanceStatusStale {
		t.Fatalf("expected stale instance, got %+v", snapStale)
	}
	if snapStale.Monitors[0].Status != metrics.StatusUnknown {
		t.Fatalf("stale instance monitor status = %q, want %q", snapStale.Monitors[0].Status, metrics.StatusUnknown)
	}

	// Record a poll failure: instance becomes "unreachable", LastSuccess preserved,
	// LastErrorClass recorded, and monitors MUST report "unknown", never "up".
	tFail := t3.Add(pollInterval)
	store.RecordFailure("prod", tFail, "http_502")
	snapUnreach, _ := store.InstanceSnapshot("prod", tFail.Add(time.Second))
	if snapUnreach.Status != InstanceStatusUnreachable {
		t.Fatalf("Status = %q, want %q", snapUnreach.Status, InstanceStatusUnreachable)
	}
	if snapUnreach.LastErrorClass != "http_502" {
		t.Fatalf("LastErrorClass = %q, want http_502", snapUnreach.LastErrorClass)
	}
	if !snapUnreach.LastSuccess.Equal(t3) {
		t.Fatalf("LastSuccess = %v, want %v", snapUnreach.LastSuccess, t3)
	}
	if snapUnreach.Monitors[0].Status != metrics.StatusUnknown {
		t.Fatalf("unreachable instance monitor status = %q, want %q", snapUnreach.Monitors[0].Status, metrics.StatusUnknown)
	}
	// Latest history sample should reflect the unknown state during the failure.
	lastHist := snapUnreach.Monitors[0].History[len(snapUnreach.Monitors[0].History)-1]
	if lastHist.Status != metrics.StatusUnknown {
		t.Fatalf("last history sample status = %q, want %q", lastHist.Status, metrics.StatusUnknown)
	}

	// Recovery clears LastErrorClass and restores healthy status.
	tRecover := tFail.Add(pollInterval)
	store.RecordSuccess("prod", tRecover, []metrics.Monitor{
		{ID: "1", Name: "Web", Type: "http", Status: metrics.StatusUp},
	})
	snapRecovered, _ := store.InstanceSnapshot("prod", tRecover.Add(time.Second))
	if snapRecovered.Status != InstanceStatusHealthy || snapRecovered.LastErrorClass != "" || snapRecovered.Monitors[0].Status != metrics.StatusUp {
		t.Fatalf("recovery failed: %+v", snapRecovered)
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	store := NewStore([]InstanceMeta{
		{Name: "a", URL: "https://a.example.com"},
		{Name: "b", URL: "https://b.example.com"},
	}, 60*time.Second, 10)

	var wg sync.WaitGroup
	base := time.Now()
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				at := base.Add(time.Duration(i) * time.Second)
				if id%2 == 0 {
					store.RecordSuccess("a", at, []metrics.Monitor{
						{ID: "1", Name: "M1", Status: metrics.StatusUp},
					})
					store.RecordFailure("b", at, "timeout")
				} else {
					snap := store.Snapshot(at)
					if len(snap.Instances) != 2 {
						t.Errorf("unexpected instance count %d", len(snap.Instances))
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestConnectionLabel(t *testing.T) {
	for class, want := range map[string]string{"tls_error": "TLS error", "network_error": "Network connection failed", "timeout": "Connection timed out", "auth_http_403": "Auth failed (wrong key)", "unsupported_metrics": "Unsupported Kuma version or metrics format"} {
		if (InstanceSnapshot{Status: InstanceStatusUnreachable, LastErrorClass: class}).ConnectionLabel() != want {
			t.Error(class)
		}
	}
}
