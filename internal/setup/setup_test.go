package setup

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newGate(t *testing.T) (*Gate, string, *clock) {
	t.Helper()
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	g, code, err := NewGate(c.now)
	if err != nil {
		t.Fatal(err)
	}
	return g, code, c
}

func TestCodeFormatAndEntropy(t *testing.T) {
	g, code, _ := newGate(t)
	_, code2, _ := newGate(t)
	if code == code2 {
		t.Fatal("codes repeat")
	}
	if n := len(strings.ReplaceAll(code, "-", "")); n != 32 { // 160 bits
		t.Fatalf("code has %d symbols", n)
	}
	// lower case and spacing are accepted
	if _, err := g.Unlock(strings.ToLower(strings.ReplaceAll(code, "-", " "))); err != nil {
		t.Fatal(err)
	}
}

func TestWrongCodeLockoutAndBurn(t *testing.T) {
	g, code, c := newGate(t)
	for i := 1; i <= MaxTotalFailures; i++ {
		want := ErrBadCode
		switch {
		case i == MaxTotalFailures:
			want = ErrExpired
		case i%MaxFailures == 0:
			want = ErrLocked
		}
		if _, err := g.Unlock("WRONG"); err != want {
			t.Fatalf("attempt %d: got %v, want %v", i, err, want)
		}
		if want == ErrLocked {
			if _, err := g.Unlock(code); err != ErrLocked {
				t.Fatalf("right code during lockout: %v", err)
			}
			c.t = c.t.Add(Lockout)
		}
	}
	if _, err := g.Unlock(code); err != ErrExpired {
		t.Fatalf("burned code still works: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	g, code, c := newGate(t)
	tok, err := g.Unlock(code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Unlock(code); err != ErrClaimed {
		t.Fatalf("reuse during session: %v", err)
	}
	c.t = c.t.Add(UnlockTTL)
	if _, err := g.Unlock(code); err != ErrClaimed {
		t.Fatalf("reuse after session: %v", err)
	}
	if g.CheckToken(tok) != ErrToken {
		t.Fatal("token outlived unlock ttl")
	}
	c.t = c.t.Add(CodeTTL)
	if _, err := g.Unlock(code); err != ErrExpired {
		t.Fatalf("got %v", err)
	}
}

func TestFinishSingleUseAndRetryAfterFailure(t *testing.T) {
	g, code, _ := newGate(t)
	tok, _ := g.Unlock(code)
	if err := g.Finish("bogus", func() error { t.Fatal("ran"); return nil }); err != ErrToken {
		t.Fatalf("got %v", err)
	}
	if err := g.Finish(tok, func() error { return os.ErrInvalid }); err != os.ErrInvalid {
		t.Fatalf("got %v", err)
	}
	if g.Done() {
		t.Fatal("failed create closed the gate")
	}
	if err := g.Finish(tok, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !g.Done() {
		t.Fatal("gate still open")
	}
	if err := g.Finish(tok, func() error { t.Fatal("ran twice"); return nil }); err != ErrUsed {
		t.Fatalf("got %v", err)
	}
	if _, err := g.Unlock(code); err != ErrUsed {
		t.Fatalf("code reusable: %v", err)
	}
}

func TestConcurrentFinishRunsOnce(t *testing.T) {
	g, code, _ := newGate(t)
	tok, _ := g.Unlock(code)
	var wg sync.WaitGroup
	var mu sync.Mutex
	runs := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = g.Finish(tok, func() error { mu.Lock(); runs++; mu.Unlock(); return nil })
		}()
	}
	wg.Wait()
	if runs != 1 {
		t.Fatalf("create ran %d times", runs)
	}
}

func TestDetect(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "cfg", "config.json")
	if st, err := Detect(cfg, ""); st != NeedsSetup || err != nil {
		t.Fatalf("empty: %v %v", st, err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	// leftovers refuse
	for _, p := range []string{filepath.Join(filepath.Dir(cfg), "auth.json"), filepath.Join(filepath.Dir(cfg), "store.key"), filepath.Join(data, "auth.json")} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if st, err := Detect(cfg, data); st != Refused || err == nil {
			t.Fatalf("%s: %v %v", p, st, err)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	// any existing config (even garbage, even a dangling symlink) is initialized
	if err := os.WriteFile(cfg, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := Detect(cfg, data); st != Initialized || err != nil {
		t.Fatalf("corrupt config: %v %v", st, err)
	}
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "nowhere"), cfg); err != nil {
		t.Fatal(err)
	}
	if st, _ := Detect(cfg, data); st != Initialized {
		t.Fatalf("dangling symlink: %v", st)
	}
	// config present, store absent: still initialized, never setup
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(`{"auth":{"mode":"password"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := Detect(cfg, data); st != Initialized {
		t.Fatal("legacy config reopened setup")
	}
	// uninspectable path refuses
	blocker := filepath.Join(root, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := Detect(filepath.Join(blocker, "config.json"), ""); st != Refused || err == nil {
		t.Fatalf("got %v %v", st, err)
	}
}

func TestLateUnlockGetsFullSession(t *testing.T) {
	g, code, c := newGate(t)
	c.t = g.Expires().Add(-time.Second)
	tok, err := g.Unlock(code)
	if err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(UnlockTTL - time.Nanosecond)
	if err := g.Finish(tok, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}
