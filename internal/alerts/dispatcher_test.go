package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"log/slog"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

type fakePoster struct {
	mu     sync.Mutex
	bodies [][]byte
	script func(n int) (Result, error)
}

func (f *fakePoster) Post(_ context.Context, body []byte) (Result, error) {
	f.mu.Lock()
	f.bodies = append(f.bodies, append([]byte(nil), body...))
	n := len(f.bodies)
	f.mu.Unlock()
	if f.script != nil {
		return f.script(n)
	}
	return Result{StatusCode: 200}, nil
}

func (f *fakePoster) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.bodies) }
func (f *fakePoster) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, b := range f.bodies {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		s, _ := m["content"].(string)
		if s == "" {
			s, _ = m["message"].(string)
		}
		out = append(out, s)
	}
	return out
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

const (
	dID  = "123456789012345678"
	dTok = "FAKEdiscordTOKENunique0001"
)

func discordDest(t *testing.T, label string, names bool) Destination {
	t.Helper()
	d, err := NewDestination(Spec{Label: label, Type: TypeDiscord, IncludeMonitorNames: names,
		URL: secret.New("https://discord.com/api/webhooks/" + dID + "/" + dTok)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type rig struct {
	d      *Dispatcher
	fake   *fakePoster
	logs   *syncBuf
	sleeps []time.Duration
	smu    sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func newRig(t *testing.T, dest Destination, mod func(*DispatcherOptions), script func(int) (Result, error)) *rig {
	t.Helper()
	r := &rig{fake: &fakePoster{script: script}, logs: &syncBuf{}, done: make(chan struct{})}
	opts := DispatcherOptions{QueueSize: 10, MaxPerPeriod: 100, Period: time.Hour,
		Logger: slog.New(slog.NewTextHandler(r.logs, nil)),
		sleep: func(_ context.Context, d time.Duration) error {
			r.smu.Lock()
			r.sleeps = append(r.sleeps, d)
			r.smu.Unlock()
			return nil
		},
		newPoster: func(Destination) (poster, error) { return r.fake, nil },
	}
	if mod != nil {
		mod(&opts)
	}
	d, err := NewDispatcher([]Destination{dest}, opts)
	if err != nil {
		t.Fatal(err)
	}
	r.d = d
	return r
}

func (r *rig) start() {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.d.Run(ctx); close(r.done) }()
}

func (r *rig) stop(t *testing.T) {
	t.Helper()
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(3 * time.Second):
		t.Fatal("dispatcher did not stop")
	}
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func down(inst, mon string) Event {
	return Event{Kind: KindMonitorDown, Instance: inst, Monitor: mon, At: t0}
}
func up(inst, mon string) Event {
	return Event{Kind: KindMonitorUp, Instance: inst, Monitor: mon, At: t0}
}

func (r *rig) status() DestStatus { return r.d.Status()[0] }

func TestDeliversGroupedMessage(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), nil, nil)
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{
		{Kind: KindInstanceUnreachable, Instance: "Demo", At: t0},
		down("Demo", "Web"), up("Demo", "API"),
	})
	eventually(t, func() bool { return r.fake.count() == 1 })
	txt := r.fake.texts()[0]
	if !strings.Contains(txt, "Instance Demo is unreachable") || !strings.Contains(txt, "Monitor Web on Demo is down") ||
		!strings.Contains(txt, "is up again") || strings.Contains(txt, "http") {
		t.Fatalf("text %q", txt)
	}
	if strings.Index(txt, "is down") > strings.Index(txt, "up again") {
		t.Fatal("down must precede recovery")
	}
	var body map[string]any
	_ = json.Unmarshal(r.fake.bodies[0], &body)
	am := body["allowed_mentions"].(map[string]any)
	if p, _ := am["parse"].([]any); len(p) != 0 {
		t.Fatalf("allowed_mentions %v", am)
	}
}

func TestMonitorNamesOffAggregates(t *testing.T) {
	r := newRig(t, discordDest(t, "main", false), nil, nil)
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{down("Demo", "Secret1"), down("Demo", "Secret2"), down("Other", "Secret3")})
	eventually(t, func() bool { return r.fake.count() == 1 })
	txt := r.fake.texts()[0]
	if strings.Contains(txt, "Secret") || !strings.Contains(txt, "2 monitors on Demo are down") ||
		!strings.Contains(txt, "A monitor on Other is down") {
		t.Fatalf("text %q", txt)
	}
	// Singular form for exactly the spec'd wording.
	r2 := newRig(t, discordDest(t, "main", false), nil, nil)
	r2.start()
	defer r2.stop(t)
	r2.d.Submit([]Event{down("Demo", "X")})
	eventually(t, func() bool { return r2.fake.count() == 1 })
	if !strings.HasPrefix(r2.fake.texts()[0], "A monitor on Demo is down") {
		t.Fatalf("%q", r2.fake.texts()[0])
	}
}

func TestQueueFullDropsAndCounts(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) { o.QueueSize = 2 }, nil)
	// Not started: nothing drains.
	for i := 0; i < 5; i++ {
		r.d.Submit([]Event{down("Demo", "M")})
	}
	st := r.status()
	if st.Dropped != 3 {
		t.Fatalf("dropped %d", st.Dropped)
	}
	if n := len(r.d.workers[0].downQ); n != 2 {
		t.Fatalf("queue %d", n)
	}
	if strings.Count(r.logs.String(), "queue full") != 1 {
		t.Fatalf("logs %q", r.logs.String())
	}
}

func TestDownEvictsRecoveryWhenFull(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) { o.QueueSize = 2 }, nil)
	r.d.Submit([]Event{up("Demo", "A")})
	r.d.Submit([]Event{up("Demo", "B")})
	r.d.Submit([]Event{down("Demo", "C")})
	if r.status().Dropped != 1 {
		t.Fatalf("dropped %d", r.status().Dropped)
	}
	r.start()
	defer r.stop(t)
	eventually(t, func() bool { return r.fake.count() == 2 })
	if !strings.Contains(r.fake.texts()[0], "Monitor C on Demo is down") {
		t.Fatalf("down not first: %q", r.fake.texts())
	}
}

func TestDownBeforeRecoveries(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), nil, nil)
	r.d.Submit([]Event{up("Demo", "A")})
	r.d.Submit([]Event{up("Demo", "B")})
	r.d.Submit([]Event{down("Demo", "C")})
	r.start()
	defer r.stop(t)
	eventually(t, func() bool { return r.fake.count() == 3 })
	tx := r.fake.texts()
	if !strings.Contains(tx[0], "is down") || !strings.Contains(tx[1], "up again") {
		t.Fatalf("%q", tx)
	}
}

func TestRetryAfterHugeIsCapped(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), nil, func(n int) (Result, error) {
		if n == 1 {
			return Result{StatusCode: 429, RetryAfter: 24 * time.Hour}, &SendError{Class: ClassHTTPStatus, StatusCode: 429}
		}
		return Result{StatusCode: 200}, nil
	})
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{down("Demo", "M")})
	eventually(t, func() bool { return r.fake.count() == 2 })
	r.smu.Lock()
	defer r.smu.Unlock()
	if len(r.sleeps) != 1 || r.sleeps[0] != MaxRetryAfterWait {
		t.Fatalf("sleeps %v", r.sleeps)
	}
}

func TestRetriesExhausted(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), nil, func(int) (Result, error) {
		return Result{StatusCode: 503}, &SendError{Class: ClassHTTPStatus, StatusCode: 503}
	})
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{down("Demo", "M")})
	eventually(t, func() bool { return r.status().Dropped == 1 })
	if r.fake.count() != 1+MaxRetries {
		t.Fatalf("attempts %d", r.fake.count())
	}
	st := r.status()
	if st.FailingSince.IsZero() || st.Stopped {
		t.Fatalf("%+v", st)
	}
	// A later success clears the failing flag.
	r.fake.script = nil
	r.d.Submit([]Event{down("Demo", "N")})
	eventually(t, func() bool { return r.status().FailingSince.IsZero() })
}

func TestNonRetryableAndNetworkClasses(t *testing.T) {
	for _, tc := range []struct {
		err   error
		tries int
	}{
		{&SendError{Class: ClassHTTPStatus, StatusCode: 400}, 1},
		{&SendError{Class: ClassHTTPStatus, StatusCode: 413}, 1},
		{&SendError{Class: ClassTLS}, 1},
		{&SendError{Class: ClassBlockedAddr}, 1},
		{&SendError{Class: ClassTimeout}, 1 + MaxRetries},
		{&SendError{Class: ClassNetwork}, 1 + MaxRetries},
		{&SendError{Class: ClassHTTPStatus, StatusCode: 500}, 1 + MaxRetries},
	} {
		r := newRig(t, discordDest(t, "main", true), nil, func(int) (Result, error) { return Result{}, tc.err })
		r.start()
		r.d.Submit([]Event{down("Demo", "M")})
		eventually(t, func() bool { return r.status().Dropped == 1 })
		if r.fake.count() != tc.tries {
			t.Errorf("%v: attempts %d want %d", tc.err, r.fake.count(), tc.tries)
		}
		r.stop(t)
	}
}

func TestAuthFailuresStopDestination(t *testing.T) {
	for _, code := range []int{401, 403, 404} {
		r := newRig(t, discordDest(t, "main", true), nil, func(int) (Result, error) {
			return Result{StatusCode: code}, &SendError{Class: ClassHTTPStatus, StatusCode: code}
		})
		r.start()
		r.d.Submit([]Event{down("Demo", "A")})
		r.d.Submit([]Event{down("Demo", "B")})
		eventually(t, func() bool { return r.status().Stopped })
		n := r.fake.count()
		if n != 1 {
			t.Errorf("%d: attempts %d", code, n)
		}
		r.d.Submit([]Event{down("Demo", "C")})
		time.Sleep(30 * time.Millisecond)
		if r.fake.count() != n {
			t.Errorf("%d: sent after stop", code)
		}
		if st := r.status(); st.Dropped != 3 || st.FailingSince.IsZero() {
			t.Errorf("%d: %+v", code, st)
		}
		r.stop(t)
	}
}

func TestOldMessagesDropped(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) { o.maxAge = 40 * time.Millisecond }, nil)
	r.d.Submit([]Event{down("Demo", "A"), down("Demo", "B")})
	time.Sleep(80 * time.Millisecond)
	r.start()
	defer r.stop(t)
	eventually(t, func() bool { return r.status().Dropped == 2 })
	if r.fake.count() != 0 {
		t.Fatal("old message sent")
	}
}

func TestRetryWaitThatWouldMakeMessageTooOldDrops(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) { o.maxAge = time.Second }, func(int) (Result, error) {
		return Result{StatusCode: 429, RetryAfter: time.Minute}, &SendError{Class: ClassHTTPStatus, StatusCode: 429}
	})
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{down("Demo", "A")})
	eventually(t, func() bool { return r.status().Dropped == 1 })
	if r.fake.count() != 1 {
		t.Fatalf("attempts %d", r.fake.count())
	}
}

func TestCapSummaryAndAndNMore(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) {
		o.MaxPerPeriod = 2
		o.Period = 250 * time.Millisecond
	}, nil)
	for i := 0; i < 5; i++ {
		r.d.Submit([]Event{down("Demo", "M"+string(rune('A'+i)))})
	}
	r.start()
	defer r.stop(t)
	// 2 sent, 3 suppressed (counted as dropped), then a standalone summary
	// once the window allows.
	eventually(t, func() bool { return r.fake.count() == 3 })
	tx := r.fake.texts()
	if !strings.HasPrefix(tx[2], "and 3 more alerts were not sent") {
		t.Fatalf("%q", tx)
	}
	if r.status().Dropped != 3 {
		t.Fatalf("dropped %d", r.status().Dropped)
	}
	time.Sleep(50 * time.Millisecond)
	if r.fake.count() != 3 {
		t.Fatal("summary repeated")
	}
}

func TestCapSummaryRidesNextMessage(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) {
		o.MaxPerPeriod = 1
		o.Period = 150 * time.Millisecond
	}, nil)
	r.d.Submit([]Event{down("Demo", "A")})
	r.d.Submit([]Event{down("Demo", "B")})
	r.start()
	defer r.stop(t)
	eventually(t, func() bool { return r.fake.count() >= 1 })
	time.Sleep(20 * time.Millisecond)
	// Window rolls: a new event is sent together with the pending summary
	// (or the summary goes alone first; either way "and 1 more" appears once).
	time.Sleep(200 * time.Millisecond)
	r.d.Submit([]Event{down("Demo", "C")})
	eventually(t, func() bool { return r.fake.count() >= 2 })
	all := strings.Join(r.fake.texts(), "\n")
	if strings.Count(all, "and 1 more alert was not sent") != 1 {
		t.Fatalf("%q", all)
	}
}

func TestManyEventsInOneMessageSummarized(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), nil, nil)
	r.start()
	defer r.stop(t)
	var evs []Event
	for i := 0; i < 200; i++ {
		evs = append(evs, down("Demo", "M"))
	}
	r.d.Submit(evs)
	eventually(t, func() bool { return r.fake.count() == 1 })
	tx := r.fake.texts()[0]
	if !strings.Contains(tx, "and 190 more.") || utf8.RuneCountInString(tx) > discordMaxRunes {
		t.Fatalf("%q", tx)
	}
	if got := len(r.d.workers[0].downQ) + r.d.workers[0].qlen(); got != 0 {
		t.Fatal(got)
	}
}

func TestShutdownIsPrompt(t *testing.T) {
	block := make(chan struct{})
	r := newRig(t, discordDest(t, "main", true), nil, nil)
	r.fake.script = func(int) (Result, error) { <-block; return Result{}, &SendError{Class: ClassCanceled} }
	// A poster honouring ctx would return; emulate by closing block on cancel.
	r.start()
	r.d.Submit([]Event{down("Demo", "A")})
	eventually(t, func() bool { return r.fake.count() == 1 })
	go func() { time.Sleep(10 * time.Millisecond); close(block) }()
	r.stop(t)
	// Idle shutdown too.
	r2 := newRig(t, discordDest(t, "main", true), nil, nil)
	r2.start()
	r2.stop(t)
	// Submit after shutdown never blocks.
	r2.d.Submit([]Event{down("Demo", "A")})
}

func TestShutdownDuringRetrySleep(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) { o.sleep = sleepCtx }, func(int) (Result, error) {
		return Result{StatusCode: 503}, &SendError{Class: ClassHTTPStatus, StatusCode: 503}
	})
	r.start()
	r.d.Submit([]Event{down("Demo", "A")})
	eventually(t, func() bool { return r.fake.count() == 1 })
	r.stop(t)
}

func TestSubmitNeverBlocks(t *testing.T) {
	r := newRig(t, discordDest(t, "main", true), func(o *DispatcherOptions) { o.QueueSize = 3 }, func(int) (Result, error) {
		time.Sleep(50 * time.Millisecond)
		return Result{StatusCode: 200}, nil
	})
	r.start()
	defer r.stop(t)
	start := time.Now()
	for i := 0; i < 1000; i++ {
		r.d.Submit([]Event{down("Demo", "A")})
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("Submit blocked")
	}
}

func TestNilDispatcherInert(t *testing.T) {
	var d *Dispatcher
	d.Submit([]Event{down("Demo", "A")})
	if d.Status() != nil {
		t.Fatal("status")
	}
}

func TestNtfyPayloadAndNoMarkdownEscapes(t *testing.T) {
	d := ntfyDest(t, "http://ntfy.test:80", func(s *Spec) { s.AllowHTTP = true; s.IncludeMonitorNames = true })
	r := newRig(t, d, nil, nil)
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{down("Demo_1", "my_*mon*")})
	eventually(t, func() bool { return r.fake.count() == 1 })
	var m map[string]any
	_ = json.Unmarshal(r.fake.bodies[0], &m)
	if m["title"] != ntfyTitle || !strings.Contains(m["message"].(string), "my_*mon*") {
		t.Fatalf("%v", m)
	}
}

// ---- end to end with the real client against httptest ----

func TestEndToEndNtfyHTTPTest(t *testing.T) {
	var hits atomic.Int32
	var gotAuth, gotBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		b := make([]byte, 8192)
		n, _ := r.Body.Read(b)
		gotBody.Store(string(b[:n]))
		w.WriteHeader(200)
	}))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true; s.IncludeMonitorNames = true })
	r := newRig(t, d, func(o *DispatcherOptions) {
		o.newPoster = func(d Destination) (poster, error) {
			return NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate})
		}
	}, nil)
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{down("Demo", "Web")})
	eventually(t, func() bool { return hits.Load() == 1 })
	if gotAuth.Load() != "Bearer "+secToken || !strings.Contains(gotBody.Load().(string), "Monitor Web on Demo is down") {
		t.Fatal("unexpected request")
	}
}

// Every failure path must keep the fake secrets out of logs, status and
// error strings.
func TestSecretsNeverLeakOnFailurePaths(t *testing.T) {
	fakeSecrets := []string{dTok, dID, secTopic, secToken}
	urlErr := &url.Error{Op: "Post", URL: "https://discord.com/api/webhooks/" + dID + "/" + dTok, Err: errors.New("dial tcp: boom " + secTopic)}
	cases := map[string]func(int) (Result, error){
		"urlerror": func(int) (Result, error) { return Result{}, urlErr },
		"500": func(int) (Result, error) {
			return Result{StatusCode: 500}, &SendError{Class: ClassHTTPStatus, StatusCode: 500}
		},
		"401": func(int) (Result, error) {
			return Result{StatusCode: 401}, &SendError{Class: ClassHTTPStatus, StatusCode: 401}
		},
		"429": func(int) (Result, error) {
			return Result{StatusCode: 429, RetryAfter: time.Hour}, &SendError{Class: ClassHTTPStatus, StatusCode: 429}
		},
		"tls": func(int) (Result, error) { return Result{}, &SendError{Class: ClassTLS} },
	}
	for name, script := range cases {
		for _, dest := range []Destination{discordDest(t, "main", true), ntfyDest(t, "http://ntfy.test:80", func(s *Spec) { s.AllowHTTP = true })} {
			r := newRig(t, dest, nil, script)
			r.start()
			r.d.Submit([]Event{down("Demo", "Web")})
			eventually(t, func() bool { return r.status().Dropped >= 1 })
			r.stop(t)
			out := r.logs.String()
			st := r.d.Status()
			dump := out + "|" + strings.Join([]string{st[0].Label}, "") + "|" + dest.String()
			for _, s := range fakeSecrets {
				if strings.Contains(dump, s) {
					t.Errorf("%s: secret %q leaked: %s", name, s, dump)
				}
			}
			if strings.Contains(out, "://") || strings.Contains(out, "discord.com") {
				t.Errorf("%s: url in logs: %s", name, out)
			}
		}
	}
}

func TestNewDispatcherFailsWhenPosterFails(t *testing.T) {
	_, err := NewDispatcher([]Destination{discordDest(t, "main", true)}, DispatcherOptions{
		newPoster: func(Destination) (poster, error) { return nil, errors.New("x") }})
	if err == nil {
		t.Fatal("want error")
	}
}

func TestDispatcherUsesParsedHTTPDateRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	hdr := now.Add(45 * time.Second).Format(http.TimeFormat)
	r := newRig(t, discordDest(t, "main", true), nil, func(n int) (Result, error) {
		if n == 1 {
			return Result{StatusCode: 429, RetryAfter: parseRetryAfter(hdr, now)}, &SendError{Class: ClassHTTPStatus, StatusCode: 429}
		}
		return Result{StatusCode: 200}, nil
	})
	r.start()
	defer r.stop(t)
	r.d.Submit([]Event{down("Demo", "M")})
	eventually(t, func() bool { return r.fake.count() == 2 })
	r.smu.Lock()
	defer r.smu.Unlock()
	if len(r.sleeps) != 1 || r.sleeps[0] != 45*time.Second {
		t.Fatalf("sleeps %v", r.sleeps)
	}
}
