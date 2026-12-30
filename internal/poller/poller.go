// Package poller independently polls configured Uptime Kuma instances on a
// jittered interval without overlapping polls per instance and updates state.
package poller

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/mackiefamilyco/upyard/internal/httpclient"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/state"
)

// Fetcher retrieves raw Prometheus /metrics exposition bytes for one instance.
type Fetcher interface {
	FetchMetrics(ctx context.Context) ([]byte, error)
}

// Target pairs an instance name with its Fetcher.
type Target struct {
	Name    string
	Fetcher Fetcher
}

// Options configures a Poller.
type Options struct {
	Interval       time.Duration
	MaxJitter      time.Duration // defaults to min(5s, Interval/10) unless DisableJitter is true
	DisableJitter  bool
	InitialStagger time.Duration // optional max random initial delay per instance
	Now            func() time.Time
	Logger         *slog.Logger
	// Observer, if set, is called after every recorded poll result. It is nil
	// unless alerts are enabled. ok is false for failed polls (monitors nil).
	Observer func(instance string, at time.Time, ok bool, monitors []metrics.Monitor)
}

type targetRunner struct {
	target Target
	mu     sync.Mutex // prevents overlapping polls for this instance
}

// Poller polls each configured instance independently and stores results in a
// state.Store.
type Poller struct {
	store          *state.Store
	runners        []*targetRunner
	interval       time.Duration
	maxJitter      time.Duration
	initialStagger time.Duration
	now            func() time.Time
	logger         *slog.Logger
	observer       func(instance string, at time.Time, ok bool, monitors []metrics.Monitor)
}

// New constructs a Poller for targets writing into store.
func New(store *state.Store, targets []Target, opts Options) *Poller {
	interval := opts.Interval
	if interval <= 0 {
		interval = 60 * time.Second
	}

	maxJitter := opts.MaxJitter
	if opts.DisableJitter {
		maxJitter = 0
	} else if maxJitter <= 0 {
		maxJitter = min(5*time.Second, interval/10)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	runners := make([]*targetRunner, len(targets))
	for i, t := range targets {
		runners[i] = &targetRunner{target: t}
	}

	return &Poller{
		store:          store,
		runners:        runners,
		interval:       interval,
		maxJitter:      maxJitter,
		initialStagger: max(0, opts.InitialStagger),
		now:            nowFn,
		logger:         logger,
		observer:       opts.Observer,
	}
}

// Run starts one independent polling goroutine per instance and blocks until
// ctx is canceled and all polling goroutines have exited.
func (p *Poller) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, r := range p.runners {
		wg.Add(1)
		go func(runner *targetRunner) {
			defer wg.Done()
			p.runInstanceLoop(ctx, runner)
		}(r)
	}
	wg.Wait()
}

// PollAllOnce synchronously polls every configured instance in parallel once
// and waits for all of them to finish.
func (p *Poller) PollAllOnce(ctx context.Context) {
	var wg sync.WaitGroup
	for _, r := range p.runners {
		wg.Add(1)
		go func(runner *targetRunner) {
			defer wg.Done()
			p.pollOne(ctx, runner)
		}(r)
	}
	wg.Wait()
}

func (p *Poller) runInstanceLoop(ctx context.Context, runner *targetRunner) {
	if p.initialStagger > 0 {
		delay := randomDuration(p.initialStagger)
		if !sleepContext(ctx, delay) {
			return
		}
	}

	// Poll immediately on startup so the dashboard has fresh data right away.
	p.pollOne(ctx, runner)

	for {
		delay := p.interval
		if p.maxJitter > 0 {
			delay += randomDuration(p.maxJitter)
		}
		if !sleepContext(ctx, delay) {
			return
		}
		p.pollOne(ctx, runner)
	}
}

func (p *Poller) pollOne(ctx context.Context, runner *targetRunner) {
	runner.mu.Lock()
	defer runner.mu.Unlock()

	if ctx.Err() != nil {
		return
	}

	start := p.now()
	body, err := runner.target.Fetcher.FetchMetrics(ctx)
	if err != nil {
		// Do not record a synthetic failure caused by graceful shutdown.
		if ctx.Err() != nil {
			return
		}
		errClass := httpclient.ErrorClassOf(err)
		p.recordFailure(runner.target.Name, errClass)
		p.logger.Warn("poll failed",
			slog.String("instance", runner.target.Name),
			slog.String("error_class", errClass),
			slog.Duration("duration", p.now().Sub(start)),
		)
		return
	}

	parsed := metrics.ParseWithStats(body)
	if parsed.LimitExceeded {
		p.recordFailure(runner.target.Name, state.MetricsLimitError)
		return
	}
	if !parsed.HasStatusMetric {
		p.recordFailure(runner.target.Name, "unsupported_metrics")
		return
	}
	at := p.now()
	p.store.RecordSuccess(runner.target.Name, at, parsed.Monitors)
	if p.observer != nil {
		p.observer(runner.target.Name, at, true, parsed.Monitors)
	}
	p.logger.Debug("poll succeeded",
		slog.String("instance", runner.target.Name),
		slog.Int("monitors", len(parsed.Monitors)),
		slog.Int("skipped_lines", parsed.SkippedLines),
		slog.Duration("duration", p.now().Sub(start)),
	)
}

func (p *Poller) recordFailure(instance, errClass string) {
	at := p.now()
	p.store.RecordFailure(instance, at, errClass)
	if p.observer != nil {
		p.observer(instance, at, false, nil)
	}
}

func randomDuration(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(maxDur) + 1))
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
