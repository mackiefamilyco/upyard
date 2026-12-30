package alerts

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	// MaxRetries is the number of retries after the first attempt.
	MaxRetries = 3
	// MaxRetryAfterWait caps how long a server's Retry-After is honoured.
	MaxRetryAfterWait = 5 * time.Minute
	// MaxMessageAge is how old a queued message may get before it is
	// dropped as no longer useful.
	MaxMessageAge    = 30 * time.Minute
	retryBackoffBase = 2 * time.Second
)

// DestStatus is the secret-free delivery status of one destination: its
// label only, never its address, topic or token.
type DestStatus struct {
	Label        string
	FailingSince time.Time // zero when the last delivery succeeded (or none failed)
	Dropped      uint64    // alerts dropped since start (full queue, cap, age, failure)
	Stopped      bool      // refused credentials or address (401/403/404); off until restart
}

// Issue reports whether the status deserves the user's attention.
func (s DestStatus) Issue() bool {
	return !s.FailingSince.IsZero() || s.Dropped > 0 || s.Stopped
}

// DispatcherOptions configures a Dispatcher.
type DispatcherOptions struct {
	QueueSize    int           // messages per destination
	MaxPerPeriod int           // messages per destination per Period
	Period       time.Duration // cap window
	Logger       *slog.Logger

	// Unexported hooks for this package's tests only.
	now       func() time.Time
	sleep     func(ctx context.Context, d time.Duration) error
	newPoster func(Destination) (poster, error)
	maxAge    time.Duration
}

type poster interface {
	Post(ctx context.Context, body []byte) (Result, error)
}

// Dispatcher delivers engine events to every destination from its own
// goroutines. Submit never blocks and never performs I/O.
type Dispatcher struct {
	workers []*worker
	logger  *slog.Logger
	done    chan struct{}
}

// NewDispatcher builds one worker (with a bounded queue) per destination.
func NewDispatcher(dests []Destination, opts DispatcherOptions) (*Dispatcher, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.QueueSize < 1 {
		opts.QueueSize = 1
	}
	if opts.MaxPerPeriod < 1 {
		opts.MaxPerPeriod = 1
	}
	if opts.Period <= 0 {
		opts.Period = time.Hour
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	if opts.sleep == nil {
		opts.sleep = sleepCtx
	}
	if opts.maxAge <= 0 {
		opts.maxAge = MaxMessageAge
	}
	if opts.newPoster == nil {
		opts.newPoster = func(d Destination) (poster, error) { return NewClient(d, ClientOptions{}) }
	}
	disp := &Dispatcher{logger: opts.Logger, done: make(chan struct{})}
	for _, d := range dests {
		p, err := opts.newPoster(d)
		if err != nil {
			return nil, err
		}
		disp.workers = append(disp.workers, &worker{
			dest: d, post: p, opts: opts, log: opts.Logger.With("alert_destination", d.Label()),
			wake: make(chan struct{}, 1),
		})
	}
	return disp, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Submit queues the events of one decision as one message per destination.
// It is non-blocking; a full queue drops (and counts) instead of waiting.
func (d *Dispatcher) Submit(events []Event) {
	if d == nil || len(events) == 0 {
		return
	}
	for _, w := range d.workers {
		w.enqueue(newMessage(events, w.opts.now()))
	}
}

// Run starts the workers and blocks until ctx is cancelled and every worker
// has returned. Queued messages are dropped on shutdown (alerts are
// in-memory only); in-flight requests are cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, w := range d.workers {
		wg.Add(1)
		go func(w *worker) {
			defer wg.Done()
			w.run(ctx)
		}(w)
	}
	wg.Wait()
}

// Status returns a snapshot per destination, in configuration order.
func (d *Dispatcher) Status() []DestStatus {
	if d == nil {
		return nil
	}
	out := make([]DestStatus, 0, len(d.workers))
	for _, w := range d.workers {
		w.mu.Lock()
		out = append(out, DestStatus{
			Label: w.dest.Label(), FailingSince: w.failingSince,
			Dropped: w.dropped, Stopped: w.stopped,
		})
		w.mu.Unlock()
	}
	return out
}

type worker struct {
	dest Destination
	post poster
	opts DispatcherOptions
	log  *slog.Logger
	wake chan struct{}

	mu           sync.Mutex
	downQ, upQ   []*message
	windowStart  time.Time
	sent         int
	suppressed   int // alerts not sent because of the cap, owed an "and N more"
	stopped      bool
	failingSince time.Time
	dropped      uint64
	fullLogged   bool
}

func (w *worker) notify() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *worker) qlen() int { return len(w.downQ) + len(w.upQ) }

func (w *worker) drop(n int) { w.dropped += uint64(n) }

func (w *worker) enqueue(m *message) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		w.drop(m.count())
		return
	}
	if w.qlen() >= w.opts.QueueSize {
		if m.hasDown && len(w.upQ) > 0 {
			// Down alerts go ahead of recoveries: evict the oldest recovery.
			w.drop(w.upQ[0].count())
			w.upQ = w.upQ[1:]
		} else {
			w.drop(m.count())
			if !w.fullLogged {
				w.fullLogged = true
				w.log.Warn("alert queue full; dropping alerts")
			}
			return
		}
	}
	if m.hasDown {
		w.downQ = append(w.downQ, m)
	} else {
		w.upQ = append(w.upQ, m)
	}
	w.notify()
}

// next decides what to do under the lock: a message to send (with the number
// of capped alerts it should mention), a wait, or nothing.
func (w *worker) next() (msg *message, owed int, wait time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.opts.now()
	if !w.windowStart.IsZero() && now.Sub(w.windowStart) >= w.opts.Period {
		w.windowStart, w.sent = time.Time{}, 0
	}
	for {
		var m *message
		switch {
		case len(w.downQ) > 0:
			m, w.downQ = w.downQ[0], w.downQ[1:]
		case len(w.upQ) > 0:
			m, w.upQ = w.upQ[0], w.upQ[1:]
		}
		if m == nil {
			break
		}
		if w.qlen() == 0 {
			w.fullLogged = false
		}
		if now.Sub(m.created) > w.opts.maxAge {
			w.drop(m.count()) // too old to be useful
			continue
		}
		if w.sent >= w.opts.MaxPerPeriod {
			w.suppressed += m.count() // capped: counted, summarized later
			w.drop(m.count())
			continue
		}
		return w.takeSlot(m, now)
	}
	if w.suppressed > 0 {
		if w.sent < w.opts.MaxPerPeriod {
			return w.takeSlot(&message{created: now}, now) // standalone summary
		}
		return nil, 0, w.windowStart.Add(w.opts.Period).Sub(now)
	}
	return nil, 0, 0
}

func (w *worker) takeSlot(m *message, now time.Time) (*message, int, time.Duration) {
	if w.windowStart.IsZero() {
		w.windowStart = now
	}
	w.sent++
	owed := w.suppressed
	w.suppressed = 0
	return m, owed, 0
}

func (w *worker) run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		m, owed, wait := w.next()
		if m == nil {
			var timer <-chan time.Time
			var t *time.Timer
			if wait > 0 {
				t = time.NewTimer(wait)
				timer = t.C
			}
			select {
			case <-ctx.Done():
				if t != nil {
					t.Stop()
				}
				return
			case <-w.wake:
			case <-timer:
			}
			if t != nil {
				t.Stop()
			}
			continue
		}
		w.deliver(ctx, m, owed)
	}
}

func retryable(err error) (bool, int) {
	se, ok := err.(*SendError)
	if !ok {
		return true, 0
	}
	switch se.Class {
	case ClassTimeout, ClassNetwork:
		return true, se.StatusCode
	case ClassHTTPStatus:
		return se.StatusCode == 429 || se.StatusCode >= 500, se.StatusCode
	}
	return false, se.StatusCode
}

func (w *worker) deliver(ctx context.Context, m *message, owed int) {
	title, text := renderText(w.dest, m, owed, w.opts.MaxPerPeriod)
	var body []byte
	var err error
	if w.dest.typ == TypeNtfy {
		body, err = NtfyPayload(w.dest, title, text)
	} else {
		body, err = DiscordPayload(text)
	}
	if err != nil {
		w.fail(m, owed, "invalid_request", 0, 0)
		return
	}
	attempts := 0
	for {
		attempts++
		res, err := w.post.Post(ctx, body)
		if err == nil {
			w.mu.Lock()
			w.failingSince = time.Time{}
			w.mu.Unlock()
			return
		}
		if ctx.Err() != nil {
			return // shutting down: drop quietly
		}
		_, status := retryable(err)
		switch status {
		case 401, 403, 404:
			w.mu.Lock()
			w.stopped = true
			for _, q := range append(append([]*message{}, w.downQ...), w.upQ...) {
				w.drop(q.count())
			}
			w.downQ, w.upQ = nil, nil
			w.mu.Unlock()
			w.log.Error("alert destination refused delivery; stopped until restart",
				"class", ErrorClass(err), "status", status)
			w.fail(m, owed, ErrorClass(err), status, attempts)
			return
		}
		ok, _ := retryable(err)
		if !ok || attempts > MaxRetries {
			w.fail(m, owed, ErrorClass(err), status, attempts)
			return
		}
		wait := retryBackoffBase << (attempts - 1)
		if res.RetryAfter > 0 {
			wait = res.RetryAfter
		}
		if wait > MaxRetryAfterWait {
			wait = MaxRetryAfterWait
		}
		if w.opts.now().Add(wait).Sub(m.created) > w.opts.maxAge {
			w.fail(m, owed, ErrorClass(err), status, attempts) // would be too old
			return
		}
		if w.opts.sleep(ctx, wait) != nil {
			return
		}
	}
}

// fail records a message that could not be delivered. Only the label, a safe
// class and the status code are logged, never an error string or body.
func (w *worker) fail(m *message, owed int, class string, status, attempts int) {
	w.mu.Lock()
	w.drop(m.count())
	w.suppressed += owed // the "and N more" promise was not kept; carry it on
	if w.failingSince.IsZero() {
		w.failingSince = w.opts.now()
	}
	w.mu.Unlock()
	w.log.Warn("alert delivery failed", "class", class, "status", status, "attempts", attempts)
}
