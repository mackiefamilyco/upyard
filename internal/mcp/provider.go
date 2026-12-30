// Package mcp implements Upyard's read-only Model Context Protocol (MCP)
// server over stdio and optional authenticated HTTP.
package mcp

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/mackiefamilyco/upyard/internal/httpclient"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/poller"
	"github.com/mackiefamilyco/upyard/internal/state"
)

// MinOnDemandPollInterval is the minimum interval between on-demand polls of
// the same Uptime Kuma instance in standalone stdio mode.
const MinOnDemandPollInterval = 60 * time.Second

// SnapshotProvider supplies read-only state snapshots to the MCP server.
type SnapshotProvider interface {
	// ConfiguredInstances returns the configured instance names in display order.
	ConfiguredInstances() []string
	// Snapshot returns an immutable snapshot. If instanceName is non-empty,
	// on-demand providers only need to refresh that single instance.
	Snapshot(ctx context.Context, instanceName string) (state.Snapshot, error)
}

// StoreProvider reads directly from an existing in-memory state.Store
// populated by the background poller (used by "upyard serve").
type StoreProvider struct {
	store     *state.Store
	instances []string
	now       func() time.Time
}

// NewStoreProvider wraps store as a read-only SnapshotProvider.
func NewStoreProvider(store *state.Store, instances []string, now func() time.Time) *StoreProvider {
	if now == nil {
		now = time.Now
	}
	cp := make([]string, len(instances))
	copy(cp, instances)
	return &StoreProvider{
		store:     store,
		instances: cp,
		now:       now,
	}
}

// ConfiguredInstances returns a copy of the configured instance names.
func (p *StoreProvider) ConfiguredInstances() []string {
	out := make([]string, len(p.instances))
	copy(out, p.instances)
	return out
}

// Snapshot returns the current in-memory snapshot from the poller's store.
func (p *StoreProvider) Snapshot(_ context.Context, _ string) (state.Snapshot, error) {
	return p.store.Snapshot(p.now()), nil
}

type cachedTarget struct {
	target      poller.Target
	mu          sync.Mutex
	lastAttempt time.Time
}

// OnDemandProvider polls configured Uptime Kuma instances on demand for
// standalone "upyard mcp" stdio mode while enforcing a strict minimum cache
// interval (at least 60 seconds) per instance.
type OnDemandProvider struct {
	store       *state.Store
	order       []string
	targets     map[string]*cachedTarget
	minInterval time.Duration
	now         func() time.Time
	logger      *slog.Logger
}

// NewOnDemandProvider constructs a cached on-demand SnapshotProvider.
func NewOnDemandProvider(
	store *state.Store,
	targets []poller.Target,
	minInterval time.Duration,
	now func() time.Time,
	logger *slog.Logger,
) *OnDemandProvider {
	if minInterval < MinOnDemandPollInterval {
		minInterval = MinOnDemandPollInterval
	}
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}

	order := make([]string, 0, len(targets))
	tmap := make(map[string]*cachedTarget, len(targets))
	for _, t := range targets {
		if _, exists := tmap[t.Name]; exists {
			continue
		}
		order = append(order, t.Name)
		tmap[t.Name] = &cachedTarget{target: t}
	}

	return &OnDemandProvider{
		store:       store,
		order:       order,
		targets:     tmap,
		minInterval: minInterval,
		now:         now,
		logger:      logger,
	}
}

// ConfiguredInstances returns a copy of the configured instance names.
func (p *OnDemandProvider) ConfiguredInstances() []string {
	out := make([]string, len(p.order))
	copy(out, p.order)
	return out
}

// Snapshot refreshes either the named instance or all configured instances if
// their cache TTL has elapsed, then returns the resulting snapshot.
func (p *OnDemandProvider) Snapshot(ctx context.Context, instanceName string) (state.Snapshot, error) {
	if instanceName != "" {
		if ct, ok := p.targets[instanceName]; ok {
			p.refreshOne(ctx, ct)
		}
		return p.store.Snapshot(p.now()), nil
	}

	var wg sync.WaitGroup
	for _, name := range p.order {
		ct := p.targets[name]
		wg.Add(1)
		go func(c *cachedTarget) {
			defer wg.Done()
			p.refreshOne(ctx, c)
		}(ct)
	}
	wg.Wait()

	return p.store.Snapshot(p.now()), nil
}

func (p *OnDemandProvider) refreshOne(ctx context.Context, ct *cachedTarget) {
	ct.mu.Lock()
	defer ct.mu.Unlock()

	if ctx.Err() != nil {
		return
	}

	now := p.now()
	if !ct.lastAttempt.IsZero() && now.Sub(ct.lastAttempt) < p.minInterval {
		return
	}

	ct.lastAttempt = now
	body, err := ct.target.Fetcher.FetchMetrics(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		errClass := httpclient.ErrorClassOf(err)
		p.store.RecordFailure(ct.target.Name, p.now(), errClass)
		p.logger.Warn("mcp on-demand poll failed",
			slog.String("instance", ct.target.Name),
			slog.String("error_class", errClass),
		)
		return
	}

	parsed := metrics.ParseWithStats(body)
	if parsed.LimitExceeded {
		p.store.RecordFailure(ct.target.Name, p.now(), state.MetricsLimitError)
		return
	}
	p.store.RecordSuccess(ct.target.Name, p.now(), parsed.Monitors)
	p.logger.Debug("mcp on-demand poll succeeded",
		slog.String("instance", ct.target.Name),
		slog.Int("monitors", len(parsed.Monitors)),
	)
}
