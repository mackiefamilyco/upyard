package alerts

import (
	"sort"
	"sync"
	"time"

	"github.com/mackiefamilyco/upyard/internal/metrics"
)

// OutageThreshold is the number of consecutive failed polls after which an
// instance is reported unreachable. A single failed poll never alerts.
const OutageThreshold = 2

// Kind is the type of an alert event. Kinds are ordered: every "down" kind
// sorts before every recovery kind in the engine's output.
type Kind string

const (
	KindInstanceUnreachable Kind = "instance_unreachable"
	KindMonitorDown         Kind = "monitor_down"
	KindInstanceRecovered   Kind = "instance_recovered"
	KindMonitorUp           Kind = "monitor_up"
)

func (k Kind) rank() int {
	switch k {
	case KindInstanceUnreachable:
		return 0
	case KindMonitorDown:
		return 1
	case KindInstanceRecovered:
		return 2
	default:
		return 3
	}
}

// Event is one alert decision. It deliberately carries only the instance
// name, the monitor name (empty for instance events), the new state (via
// Kind) and the time: never URLs, hostnames, ids or raw errors.
type Event struct {
	Kind     Kind
	Instance string
	Monitor  string
	At       time.Time
}

// Observation is one poll result for one instance. Stale marks data that is
// merely old rather than freshly polled; it is ignored entirely.
type Observation struct {
	Instance string
	At       time.Time
	OK       bool // the poll succeeded and produced parsed monitors
	Stale    bool
	Monitors []metrics.Monitor
}

type instanceState struct {
	baselined bool // at least one successful observation
	failures  int  // consecutive failed polls
	outage    bool // unreachable alert was emitted, recovery pending
	monitors  map[string]metrics.Status
}

// Engine is a pure, deterministic decision engine. It performs no I/O and
// keeps its state in memory only, so a new Engine (e.g. after restart) starts
// with silent baselines. It is safe for concurrent use.
type Engine struct {
	mu        sync.Mutex
	instances map[string]*instanceState
}

// NewEngine returns an empty Engine.
func NewEngine() *Engine {
	return &Engine{instances: make(map[string]*instanceState)}
}

// MonitorKey returns the stable identity used to track a monitor, and whether
// one exists. Uptime Kuma's monitor_id is preferred, so a rename keeps
// identity. Without an id the fallback is the monitor's type and name: a
// rename then looks like a removed monitor plus a new one, both silent, so an
// identity change that cannot be proven never alerts. A monitor with neither
// id nor name has no identity and is ignored.
func MonitorKey(m metrics.Monitor) (string, bool) {
	if m.ID != "" {
		return "id:" + m.ID, true
	}
	if m.Name == "" {
		return "", false
	}
	return "name:" + m.Type + "\x00" + m.Name, true
}

// Observe feeds one poll result and returns the resulting alert events in
// stable order (down alerts before recoveries).
func (e *Engine) Observe(o Observation) []Event {
	if o.Stale {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.instances[o.Instance]
	if st == nil {
		st = &instanceState{monitors: make(map[string]metrics.Status)}
		e.instances[o.Instance] = st
	}

	var events []Event
	if !o.OK {
		st.failures++
		// Without a baseline there is nothing to be "unreachable" relative
		// to: first load and restart stay silent.
		if st.baselined && st.failures >= OutageThreshold && !st.outage {
			st.outage = true
			events = append(events, Event{Kind: KindInstanceUnreachable, Instance: o.Instance, At: o.At})
		}
		return sortEvents(events)
	}

	st.failures = 0
	if st.outage {
		st.outage = false
		events = append(events, Event{Kind: KindInstanceRecovered, Instance: o.Instance, At: o.At})
	}

	// Count keys; ambiguous (duplicate) identities cannot be tracked safely.
	counts := make(map[string]int, len(o.Monitors))
	for _, m := range o.Monitors {
		if k, ok := MonitorKey(m); ok {
			counts[k]++
		}
	}

	seen := make(map[string]struct{}, len(o.Monitors))
	for _, m := range o.Monitors {
		k, ok := MonitorKey(m)
		if !ok || counts[k] > 1 {
			continue
		}
		seen[k] = struct{}{}
		if m.Status != metrics.StatusUp && m.Status != metrics.StatusDown {
			continue // pending, maintenance, unknown: keep last definite state
		}
		prev, had := st.monitors[k]
		st.monitors[k] = m.Status
		if !st.baselined || !had || prev == m.Status {
			continue // first sighting sets the baseline silently
		}
		kind := KindMonitorUp
		if m.Status == metrics.StatusDown {
			kind = KindMonitorDown
		}
		events = append(events, Event{Kind: kind, Instance: o.Instance, Monitor: m.Name, At: o.At})
	}
	// Forget monitors that disappeared (or became ambiguous); they never
	// alert, and a reappearance is a new monitor with a silent baseline.
	for k := range st.monitors {
		if _, ok := seen[k]; !ok {
			delete(st.monitors, k)
		}
	}
	st.baselined = true
	return sortEvents(events)
}

func sortEvents(ev []Event) []Event {
	sort.SliceStable(ev, func(i, j int) bool {
		a, b := ev[i], ev[j]
		if a.Kind.rank() != b.Kind.rank() {
			return a.Kind.rank() < b.Kind.rank()
		}
		if a.Instance != b.Instance {
			return a.Instance < b.Instance
		}
		return a.Monitor < b.Monitor
	})
	return ev
}
