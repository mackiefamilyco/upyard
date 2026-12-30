// Package state maintains thread-safe, in-memory snapshots and bounded status
// sample histories for all configured Uptime Kuma instances.
package state

import (
	"strings"
	"sync"
	"time"

	"github.com/mackiefamilyco/upyard/internal/metrics"
)

// InstanceStatus describes the health of an Uptime Kuma instance connection.
type InstanceStatus string

const (
	InstanceStatusHealthy     InstanceStatus = "healthy"
	InstanceStatusUnreachable InstanceStatus = "unreachable"
	InstanceStatusStale       InstanceStatus = "stale"
	InstanceStatusUnknown     InstanceStatus = "unknown"
)

// MetricsLimitError indicates that the source responded but its data exceeded a parser limit.
const MetricsLimitError = "metrics_limit"

// StaleMultiplier defines how many poll intervals may elapse after the last
// successful poll before an instance is considered stale.
const StaleMultiplier = 3

// InstanceMeta describes static metadata for a configured instance.
type InstanceMeta struct {
	AllowHTTP     bool
	Name          string
	URL           string // browser base URL, including optional subpath
	TLSSkipVerify bool
	PinnedExpiry  func() *time.Time
}

// StatusSample records a single point-in-time status observation for a monitor.
type StatusSample struct {
	Timestamp      time.Time      `json:"timestamp"`
	Status         metrics.Status `json:"status"`
	ResponseTimeMS *float64       `json:"response_time_ms,omitempty"`
}

// MonitorSnapshot combines a monitor's latest sanitized fields with its
// in-memory status history (oldest to newest).
type MonitorSnapshot struct {
	metrics.Monitor
	History []StatusSample `json:"history,omitempty"`
}

// InstanceSnapshot is an immutable, deep-copied view of one instance at a
// point in time.
type InstanceSnapshot struct {
	TLSSkipVerify  bool      `json:"tls_skip_verify,omitempty"`
	PinnedExpiry   string    `json:"pinned_expiry,omitempty"`
	PinnedExpiryAt time.Time `json:"pinned_expiry_at,omitempty"`

	AllowHTTP      bool              `json:"allow_http"`
	Name           string            `json:"name"`
	URL            string            `json:"url"`
	Status         InstanceStatus    `json:"status"`
	Stale          bool              `json:"stale"`
	LastPoll       time.Time         `json:"last_poll,omitempty"`
	LastSuccess    time.Time         `json:"last_success,omitempty"`
	LastErrorClass string            `json:"last_error_class,omitempty"`
	Monitors       []MonitorSnapshot `json:"monitors"`
}

// Snapshot is an immutable, deep-copied view across all configured instances.
type Snapshot struct {
	GeneratedAt time.Time          `json:"generated_at"`
	Instances   []InstanceSnapshot `json:"instances"`
}

type instanceRecord struct {
	tlsSkipVerify  bool
	pinnedExpiry   func() *time.Time
	allowHTTP      bool
	name           string
	url            string
	hasPolled      bool
	lastPollFailed bool
	lastPoll       time.Time
	lastSuccess    time.Time
	lastErrorClass string
	monitors       []metrics.Monitor
	history        map[string][]StatusSample
}

// Store holds thread-safe in-memory state for all configured instances.
type Store struct {
	mu            sync.RWMutex
	pollInterval  time.Duration
	historyLength int
	order         []string
	instances     map[string]*instanceRecord
}

// NewStore creates a Store initialized with the given instances in display order.
func NewStore(instances []InstanceMeta, pollInterval time.Duration, historyLength int) *Store {
	if pollInterval <= 0 {
		pollInterval = 60 * time.Second
	}
	if historyLength <= 0 {
		historyLength = 60
	}

	order := make([]string, 0, len(instances))
	instMap := make(map[string]*instanceRecord, len(instances))
	for _, meta := range instances {
		if _, exists := instMap[meta.Name]; exists {
			continue
		}
		order = append(order, meta.Name)
		instMap[meta.Name] = &instanceRecord{
			name:          meta.Name,
			url:           meta.URL,
			tlsSkipVerify: meta.TLSSkipVerify, pinnedExpiry: meta.PinnedExpiry, allowHTTP: meta.AllowHTTP,
			history: make(map[string][]StatusSample),
		}
	}

	return &Store{
		pollInterval:  pollInterval,
		historyLength: historyLength,
		order:         order,
		instances:     instMap,
	}
}

// RecordSuccess updates an instance with a fresh set of parsed monitors and
// appends one StatusSample per monitor to its bounded history.
func (s *Store) RecordSuccess(instanceName string, at time.Time, monitors []metrics.Monitor) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.instances[instanceName]
	if !ok {
		return
	}

	rec.hasPolled = true
	rec.lastPollFailed = false
	rec.lastPoll = at
	rec.lastSuccess = at
	rec.lastErrorClass = ""

	cloned := make([]metrics.Monitor, len(monitors))
	activeKeys := make(map[string]struct{}, len(monitors))

	for i, m := range monitors {
		mc := m.Clone()
		cloned[i] = mc

		key := monitorHistoryKey(mc)
		activeKeys[key] = struct{}{}

		sample := StatusSample{
			Timestamp:      at,
			Status:         mc.Status,
			ResponseTimeMS: cloneFloatPtr(mc.ResponseTimeMS),
		}
		rec.history[key] = appendSample(rec.history[key], sample, s.historyLength)
	}

	// Prune history for monitors that are no longer reported by this instance.
	for key := range rec.history {
		if _, active := activeKeys[key]; !active {
			delete(rec.history, key)
		}
	}

	rec.monitors = cloned
}

// RecordFailure marks an instance as unreachable with a safe error class,
// preserving its last success timestamp and recording an "unknown" status
// sample for any previously known monitors.
func (s *Store) RecordFailure(instanceName string, at time.Time, errClass string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.instances[instanceName]
	if !ok {
		return
	}

	rec.hasPolled = true
	rec.lastPollFailed = true
	rec.lastPoll = at
	rec.lastErrorClass = sanitizeErrorClass(errClass)

	for _, m := range rec.monitors {
		key := monitorHistoryKey(m)
		sample := StatusSample{
			Timestamp: at,
			Status:    metrics.StatusUnknown,
		}
		rec.history[key] = appendSample(rec.history[key], sample, s.historyLength)
	}
}

// Snapshot returns a deep-copied snapshot of all instances evaluated at now.
// Monitors belonging to an unreachable or stale instance are always reported
// with Status "unknown", never "up".
func (s *Store) Snapshot(now time.Time) Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := Snapshot{
		GeneratedAt: now,
		Instances:   make([]InstanceSnapshot, 0, len(s.order)),
	}
	for _, name := range s.order {
		out.Instances = append(out.Instances, s.buildInstanceSnapshotLocked(s.instances[name], now))
	}
	return out
}

// InstanceSnapshot returns a deep-copied snapshot of a single named instance
// evaluated at now.
func (s *Store) InstanceSnapshot(name string, now time.Time) (InstanceSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.instances[name]
	if !ok {
		return InstanceSnapshot{}, false
	}
	return s.buildInstanceSnapshotLocked(rec, now), true
}

func (s *Store) buildInstanceSnapshotLocked(rec *instanceRecord, now time.Time) InstanceSnapshot {
	staleAfter := StaleMultiplier * s.pollInterval
	stale := !rec.lastSuccess.IsZero() && now.Sub(rec.lastSuccess) > staleAfter

	var status InstanceStatus
	switch {
	case !rec.hasPolled || rec.lastErrorClass == MetricsLimitError:
		status = InstanceStatusUnknown
	case rec.lastPollFailed:
		status = InstanceStatusUnreachable
	case stale:
		status = InstanceStatusStale
	default:
		status = InstanceStatusHealthy
	}

	// Monitors of any non-healthy (unreachable, stale, or never-polled)
	// instance must always report "unknown", never "up".
	forceUnknown := status != InstanceStatusHealthy

	monitors := make([]MonitorSnapshot, len(rec.monitors))
	for i, m := range rec.monitors {
		mc := m.Clone()
		if forceUnknown {
			mc.Status = metrics.StatusUnknown
		}

		key := monitorHistoryKey(m)
		hist := cloneSamples(rec.history[key])

		monitors[i] = MonitorSnapshot{
			Monitor: mc,
			History: hist,
		}
	}

	var expiry string
	var expiryAt time.Time
	if rec.pinnedExpiry != nil {
		if t := rec.pinnedExpiry(); t != nil && !t.IsZero() {
			expiryAt = t.UTC()
			expiry = expiryAt.Format("2006-01-02 15:04 UTC")
		}
	}
	return InstanceSnapshot{
		TLSSkipVerify:  rec.tlsSkipVerify,
		PinnedExpiry:   expiry,
		PinnedExpiryAt: expiryAt,
		Name:           rec.name,
		URL:            rec.url,
		AllowHTTP:      rec.allowHTTP,
		Status:         status,
		Stale:          stale,
		LastPoll:       rec.lastPoll,
		LastSuccess:    rec.lastSuccess,
		LastErrorClass: rec.lastErrorClass,
		Monitors:       monitors,
	}
}

func monitorHistoryKey(m metrics.Monitor) string {
	if m.ID != "" {
		return "id:" + m.ID
	}
	return "fallback:" + m.Name + "\x00" + m.Type + "\x00" + m.URL + "\x00" + m.Hostname + "\x00" + m.Port
}

func appendSample(samples []StatusSample, sample StatusSample, limit int) []StatusSample {
	samples = append(samples, sample)
	if len(samples) > limit {
		trimmed := make([]StatusSample, limit)
		copy(trimmed, samples[len(samples)-limit:])
		return trimmed
	}
	return samples
}

func cloneSamples(samples []StatusSample) []StatusSample {
	if len(samples) == 0 {
		return nil
	}
	out := make([]StatusSample, len(samples))
	for i, s := range samples {
		out[i] = StatusSample{
			Timestamp:      s.Timestamp,
			Status:         s.Status,
			ResponseTimeMS: cloneFloatPtr(s.ResponseTimeMS),
		}
	}
	return out
}

func cloneFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func sanitizeErrorClass(errClass string) string {
	cleaned := metrics.SanitizeText(errClass, 64)
	if cleaned == "" {
		return "unknown_error"
	}
	// Restrict error class to safe identifier characters so no arbitrary text
	// or URL fragments can ever slip through.
	var b strings.Builder
	for _, r := range cleaned {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown_error"
	}
	return b.String()
}

// ConnectionLabel reports only fixed diagnostic strings.
func (i InstanceSnapshot) ConnectionLabel() string {
	if i.Status == InstanceStatusHealthy && !i.Stale {
		return "OK"
	}
	switch i.LastErrorClass {
	case "timeout":
		return "Connection timed out"
	case "network_error":
		return "Network connection failed"
	case "auth_http_401", "auth_http_403", "auth_error":
		return "Auth failed (wrong key)"
	case "tls_error":
		return "TLS error"
	case "unsupported_metrics":
		return "Unsupported Kuma version or metrics format"
	case MetricsLimitError:
		return "Unknown (metrics limit)"
	}
	if i.Status == InstanceStatusStale {
		return "Unreachable (stale)"
	}
	if i.Status == InstanceStatusUnknown && i.LastPoll.IsZero() {
		return "Awaiting first check"
	}
	return "Unreachable"
}
