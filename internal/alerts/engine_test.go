package alerts

import (
	"reflect"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/metrics"
)

var t0 = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func mon(id, name string, s metrics.Status) metrics.Monitor {
	return metrics.Monitor{ID: id, Name: name, Type: "http", Status: s}
}

func ok(inst string, ms ...metrics.Monitor) Observation {
	return Observation{Instance: inst, At: t0, OK: true, Monitors: ms}
}

func fail(inst string) Observation { return Observation{Instance: inst, At: t0} }

func kinds(ev []Event) []Kind {
	var k []Kind
	for _, e := range ev {
		k = append(k, e.Kind)
	}
	return k
}

func wantKinds(t *testing.T, ev []Event, want ...Kind) {
	t.Helper()
	if !reflect.DeepEqual(kinds(ev), want) {
		t.Fatalf("kinds = %v, want %v", kinds(ev), want)
	}
}

func TestFirstLoadSilentEvenWhenDown(t *testing.T) {
	e := NewEngine()
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusDown), mon("2", "db", metrics.StatusUp))))
}

func TestRestartRebaselines(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	e2 := NewEngine()
	wantKinds(t, e2.Observe(ok("A", mon("1", "web", metrics.StatusDown))))
	wantKinds(t, e2.Observe(ok("A", mon("1", "web", metrics.StatusUp))), KindMonitorUp)
}

func TestStaleIgnored(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	o := ok("A", mon("1", "web", metrics.StatusDown))
	o.Stale = true
	wantKinds(t, e.Observe(o))
	// state untouched: real down still alerts
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusDown))), KindMonitorDown)
}

func TestUnknownStatuses(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUnknown))))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.Status("weird")))))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp))))
}

func TestFlapping(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	seq := []metrics.Status{"down", "up", "down", "down", "up"}
	want := [][]Kind{{KindMonitorDown}, {KindMonitorUp}, {KindMonitorDown}, nil, {KindMonitorUp}}
	for i, s := range seq {
		ev := e.Observe(ok("A", mon("1", "web", s)))
		if !reflect.DeepEqual(kinds(ev), want[i]) {
			t.Fatalf("step %d: %v want %v", i, kinds(ev), want[i])
		}
	}
}

func TestRenameKeepsIdentity(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(ok("A", mon("1", "website", metrics.StatusUp))))
	ev := e.Observe(ok("A", mon("1", "website", metrics.StatusDown)))
	wantKinds(t, ev, KindMonitorDown)
	if ev[0].Monitor != "website" || ev[0].Instance != "A" || !ev[0].At.Equal(t0) {
		t.Fatalf("event = %+v", ev[0])
	}
	// rename and change in the same poll alerts once, with the new name
	ev = e.Observe(ok("A", mon("1", "site2", metrics.StatusUp)))
	wantKinds(t, ev, KindMonitorUp)
}

func TestRemovedAndNewMonitors(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "db", metrics.StatusDown)))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))) // removal
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("3", "new", metrics.StatusDown))))
	// removed then re-added: silent baseline again
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "db", metrics.StatusUp))))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("3", "new", metrics.StatusUp), mon("2", "db", metrics.StatusUp))))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("3", "new", metrics.StatusUp), mon("2", "db", metrics.StatusDown))), KindMonitorDown)
}

func TestPendingMaintenanceRoundTrips(t *testing.T) {
	for _, mid := range []metrics.Status{metrics.StatusPending, metrics.StatusMaintenance} {
		e := NewEngine()
		e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
		wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusDown))), KindMonitorDown)
		wantKinds(t, e.Observe(ok("A", mon("1", "web", mid))))
		wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusDown))))
		wantKinds(t, e.Observe(ok("A", mon("1", "web", mid))))
		wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp))), KindMonitorUp)
		// up -> pending -> up: nothing
		wantKinds(t, e.Observe(ok("A", mon("1", "web", mid))))
		wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp))))
	}
}

func TestNewMonitorPendingThenDownIsSilentBaseline(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "new", metrics.StatusPending))))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "new", metrics.StatusDown))))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "new", metrics.StatusUp))), KindMonitorUp)
}

func TestOutageThresholdAndRepeats(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(fail("A")))
	ev := e.Observe(fail("A"))
	wantKinds(t, ev, KindInstanceUnreachable)
	if ev[0].Monitor != "" || ev[0].Instance != "A" {
		t.Fatalf("event = %+v", ev[0])
	}
	for i := 0; i < 5; i++ {
		wantKinds(t, e.Observe(fail("A")))
	}
}

func TestSingleFailureResets(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(fail("A")))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp))))
	wantKinds(t, e.Observe(fail("A"))) // counter restarted
	// a change seen after one failure still alerts, no outage events
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusDown))), KindMonitorDown)
}

func TestFailuresWithoutBaselineSilent(t *testing.T) {
	e := NewEngine()
	for i := 0; i < 4; i++ {
		wantKinds(t, e.Observe(fail("A")))
	}
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusDown))))
}

func TestRecoveryWithoutChanges(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "db", metrics.StatusDown)))
	e.Observe(fail("A"))
	e.Observe(fail("A"))
	// db was down before and is still down: no repeat
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "db", metrics.StatusDown))), KindInstanceRecovered)
	wantKinds(t, e.Observe(fail("A")))
}

func TestRecoveryWithChangesDuringOutage(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp), mon("2", "db", metrics.StatusDown), mon("3", "api", metrics.StatusUp)))
	e.Observe(fail("A"))
	e.Observe(fail("A"))
	ev := e.Observe(ok("A", mon("1", "web", metrics.StatusDown), mon("2", "db", metrics.StatusUp), mon("3", "api", metrics.StatusUp)))
	wantKinds(t, ev, KindMonitorDown, KindInstanceRecovered, KindMonitorUp)
	if ev[0].Monitor != "web" || ev[2].Monitor != "db" {
		t.Fatalf("events = %+v", ev)
	}
}

func TestStableOrderDownBeforeRecovery(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "zeta", metrics.StatusUp), mon("2", "alpha", metrics.StatusDown), mon("3", "mid", metrics.StatusUp), mon("4", "beta", metrics.StatusUp)))
	ev := e.Observe(ok("A", mon("1", "zeta", metrics.StatusDown), mon("2", "alpha", metrics.StatusUp), mon("3", "mid", metrics.StatusDown), mon("4", "beta", metrics.StatusDown)))
	wantKinds(t, ev, KindMonitorDown, KindMonitorDown, KindMonitorDown, KindMonitorUp)
	if ev[0].Monitor != "beta" || ev[1].Monitor != "mid" || ev[2].Monitor != "zeta" {
		t.Fatalf("events = %+v", ev)
	}
}

func TestInstancesIndependent(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("1", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(ok("B", mon("1", "web", metrics.StatusDown))))
	wantKinds(t, e.Observe(ok("A", mon("1", "web", metrics.StatusDown))), KindMonitorDown)
}

func TestMissingIDFallback(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(ok("A", mon("", "web", metrics.StatusDown))), KindMonitorDown)
	// rename without an id cannot be proven: silent, new baseline
	wantKinds(t, e.Observe(ok("A", mon("", "website", metrics.StatusUp))))
	wantKinds(t, e.Observe(ok("A", mon("", "website", metrics.StatusDown))), KindMonitorDown)
	// same name, different type is a different monitor
	m := mon("", "website", metrics.StatusUp)
	m.Type = "ping"
	wantKinds(t, e.Observe(ok("A", mon("", "website", metrics.StatusDown), m)))
	// nameless and idless monitors are ignored
	wantKinds(t, e.Observe(ok("A", mon("", "", metrics.StatusDown))))
}

func TestDuplicateIdentityIgnored(t *testing.T) {
	e := NewEngine()
	e.Observe(ok("A", mon("", "web", metrics.StatusUp)))
	wantKinds(t, e.Observe(ok("A", mon("", "web", metrics.StatusDown), mon("", "web", metrics.StatusUp))))
	wantKinds(t, e.Observe(ok("A", mon("", "web", metrics.StatusDown))))
}

func TestEventCarriesNoSensitiveFields(t *testing.T) {
	rt := reflect.TypeOf(Event{})
	for i := 0; i < rt.NumField(); i++ {
		switch rt.Field(i).Name {
		case "Kind", "Instance", "Monitor", "At":
		default:
			t.Fatalf("unexpected field %s", rt.Field(i).Name)
		}
	}
}
