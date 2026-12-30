package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fastTestParams() Argon2Params {
	return Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}

func TestArgon2idHashAndVerify(t *testing.T) {
	hash, err := HashPasswordWithParams("correct horse battery staple", fastTestParams())
	if err != nil {
		t.Fatalf("HashPasswordWithParams failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("unexpected PHC prefix: %q", hash)
	}
	if err := ValidatePHCHash(hash); err != nil {
		t.Fatalf("ValidatePHCHash failed: %v", err)
	}

	ok, err := VerifyPassword("correct horse battery staple", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password to verify: ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("wrong password", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to be rejected: ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("", hash)
	if err != nil || ok {
		t.Fatalf("expected empty password to be rejected: ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword(strings.Repeat("a", MaxPasswordBytes+1), hash)
	if err != nil || ok {
		t.Fatalf("expected oversized password to be rejected: ok=%v err=%v", ok, err)
	}
}

func TestValidatePHCHashRejectionsNeverLeakHash(t *testing.T) {
	cases := []string{
		"",
		"not-a-hash-secret123",
		"$argon2i$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"$argon2id$v=18$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"$argon2id$v=19$m=128,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"$argon2id$v=19$m=65536,t=0,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"$argon2id$v=19$m=65536,t=3,p=4$!!!badbase64!!!$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"$argon2id$v=19$m=65536,t=3,p=4$c2hvcnQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
	}
	for _, tc := range cases {
		err := ValidatePHCHash(tc)
		if err == nil {
			t.Errorf("expected error for invalid hash %q", tc)
			continue
		}
		if tc != "" && strings.Contains(err.Error(), tc) {
			t.Errorf("error leaked raw hash input: %q", err.Error())
		}
	}
}

func TestSessionStoreLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	store := NewSessionStore(time.Hour, 2, func() time.Time { return now })

	tok1, sess1, err := store.Create()
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if len(tok1) < 40 || len(sess1.CSRFToken) < 40 {
		t.Fatalf("expected 256-bit encoded tokens, got len %d / %d", len(tok1), len(sess1.CSRFToken))
	}

	got, ok := store.Get(tok1)
	if !ok || got.CSRFToken != sess1.CSRFToken {
		t.Fatalf("expected active session")
	}

	// Evict oldest when maxSessions (2) exceeded.
	now = now.Add(time.Minute)
	tok2, _, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	tok3, _, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Get(tok1); ok {
		t.Errorf("expected oldest session tok1 to be evicted")
	}
	if _, ok := store.Get(tok2); !ok {
		t.Errorf("expected tok2 to remain active")
	}

	// Delete works.
	store.Delete(tok2)
	if _, ok := store.Get(tok2); ok {
		t.Errorf("expected deleted session tok2 to be absent")
	}

	// Expiry works.
	now = now.Add(2 * time.Hour)
	if _, ok := store.Get(tok3); ok {
		t.Errorf("expected expired session tok3 to be rejected")
	}
}

func TestLoginLimiterBackoffAndReset(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	lim := NewLoginLimiter(func() time.Time { return now })

	ip := "192.0.2.10"
	for i := 0; i < 4; i++ {
		if ok, _ := lim.Allow(ip); !ok {
			t.Fatalf("attempt %d should be allowed before threshold", i+1)
		}
		lim.RecordFailure(ip)
	}

	// 5th failure triggers 2s backoff.
	lim.RecordFailure(ip)
	ok, retry := lim.Allow(ip)
	if ok || retry != 2*time.Second {
		t.Fatalf("after 5th failure: ok=%v retry=%s, want false, 2s", ok, retry)
	}

	// Different IP is unaffected.
	if okOther, _ := lim.Allow("192.0.2.11"); !okOther {
		t.Fatalf("other IP should not be blocked")
	}

	// Advance past backoff and fail again -> 4s backoff.
	now = now.Add(2 * time.Second)
	if ok, _ := lim.Allow(ip); !ok {
		t.Fatalf("should be allowed once backoff elapses")
	}
	lim.RecordFailure(ip)
	ok, retry = lim.Allow(ip)
	if ok || retry != 4*time.Second {
		t.Fatalf("after 6th failure: ok=%v retry=%s, want false, 4s", ok, retry)
	}

	// Success resets state.
	lim.RecordSuccess(ip)
	if ok, _ := lim.Allow(ip); !ok {
		t.Fatalf("expected reset after RecordSuccess")
	}
}

func TestLoginLimiterReserveAtomicConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	lim := NewLoginLimiter(func() time.Time { return now })

	const total = 20
	var allowed atomic.Int32
	var blocked atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, retry := lim.Reserve("192.0.2.99")
			if ok {
				allowed.Add(1)
			} else {
				if retry <= 0 {
					t.Errorf("expected positive retry duration when blocked, got %s", retry)
				}
				blocked.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if allowed.Load() != defaultFailureThreshold {
		t.Fatalf("concurrent Reserve allowed %d attempts, want %d", allowed.Load(), defaultFailureThreshold)
	}
	if blocked.Load() != total-defaultFailureThreshold {
		t.Fatalf("concurrent Reserve blocked %d attempts, want %d", blocked.Load(), total-defaultFailureThreshold)
	}

	// RecordSuccess resets the counter so subsequent attempts are allowed.
	lim.RecordSuccess("192.0.2.99")
	if ok, _ := lim.Reserve("192.0.2.99"); !ok {
		t.Fatal("expected Reserve to succeed after RecordSuccess")
	}
}

func TestTrustedProxyChecker(t *testing.T) {
	p1 := netip.MustParsePrefix("10.0.0.0/8")
	p2 := netip.MustParsePrefix("::1/128")
	checker := NewTrustedProxyChecker([]netip.Prefix{p1, p2}, "Remote-User")

	// Trusted IPv4 + header present
	req := httptest.NewRequest("GET", "http://upyard.local/", nil)
	req.RemoteAddr = "10.1.2.3:54321"
	req.Header.Set("Remote-User", "alice")
	trusted, hasHdr := checker.CheckRequest(req)
	if !trusted || !hasHdr {
		t.Fatalf("expected trusted+header, got trusted=%v hasHdr=%v", trusted, hasHdr)
	}

	// Trusted IPv4-mapped IPv6
	req2 := httptest.NewRequest("GET", "http://upyard.local/", nil)
	req2.RemoteAddr = "[::ffff:10.1.2.3]:54321"
	req2.Header.Set("Remote-User", "alice")
	trusted, hasHdr = checker.CheckRequest(req2)
	if !trusted || !hasHdr {
		t.Fatalf("expected IPv4-mapped IPv6 trusted, got trusted=%v hasHdr=%v", trusted, hasHdr)
	}

	// Trusted peer missing required header
	req3 := httptest.NewRequest("GET", "http://upyard.local/", nil)
	req3.RemoteAddr = "[::1]:4444"
	trusted, hasHdr = checker.CheckRequest(req3)
	if !trusted || hasHdr {
		t.Fatalf("expected trusted without header, got trusted=%v hasHdr=%v", trusted, hasHdr)
	}

	// Untrusted peer spoofing X-Forwarded-For and Remote-User must be rejected
	req4 := httptest.NewRequest("GET", "http://upyard.local/", nil)
	req4.RemoteAddr = "198.51.100.7:12345"
	req4.Header.Set("X-Forwarded-For", "10.1.2.3")
	req4.Header.Set("Remote-User", "admin")
	trusted, hasHdr = checker.CheckRequest(req4)
	if trusted || hasHdr {
		t.Fatalf("untrusted peer must be rejected, got trusted=%v hasHdr=%v", trusted, hasHdr)
	}
}

func TestCheckSameOrigin(t *testing.T) {
	req := httptest.NewRequest("POST", "http://localhost:8080/login", nil)
	req.Host = "localhost:8080"
	req.Header.Set("Origin", "http://localhost:8080")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if !CheckSameOrigin(req) {
		t.Fatal("expected same-origin http request to pass")
	}

	// HTTPS Origin matching Host also passes
	reqHTTPS := httptest.NewRequest("POST", "https://upyard.example/login", nil)
	reqHTTPS.Host = "upyard.example"
	reqHTTPS.Header.Set("Origin", "https://upyard.example")
	if !CheckSameOrigin(reqHTTPS) {
		t.Fatal("expected same-origin https request to pass")
	}

	// HTTP Origin matching Host passes (e.g. plain HTTP loopback with cookie_secure: true)
	reqHTTP := httptest.NewRequest("POST", "http://127.0.0.1:8080/login", nil)
	reqHTTP.Host = "127.0.0.1:8080"
	reqHTTP.Header.Set("Origin", "http://127.0.0.1:8080")
	if !CheckSameOrigin(reqHTTP) {
		t.Fatal("expected matching-host http Origin to pass")
	}

	// Cross-site Sec-Fetch-Site rejected
	req2 := httptest.NewRequest("POST", "http://localhost:8080/login", nil)
	req2.Host = "localhost:8080"
	req2.Header.Set("Sec-Fetch-Site", "cross-site")
	if CheckSameOrigin(req2) {
		t.Fatal("expected cross-site Sec-Fetch-Site to fail")
	}

	// Mismatched Origin rejected
	req3 := httptest.NewRequest("POST", "http://localhost:8080/login", nil)
	req3.Host = "localhost:8080"
	req3.Header.Set("Origin", "https://evil.example")
	if CheckSameOrigin(req3) {
		t.Fatal("expected foreign Origin to fail")
	}

	// Cross-port Origin rejected
	reqPort := httptest.NewRequest("POST", "http://127.0.0.1:8080/login", nil)
	reqPort.Host = "127.0.0.1:8080"
	reqPort.Header.Set("Origin", "http://127.0.0.1:9999")
	if CheckSameOrigin(reqPort) {
		t.Fatal("expected cross-port Origin to fail")
	}

	// Null Origin rejected
	reqNull := httptest.NewRequest("POST", "http://127.0.0.1:8080/login", nil)
	reqNull.Host = "127.0.0.1:8080"
	reqNull.Header.Set("Origin", "null")
	if CheckSameOrigin(reqNull) {
		t.Fatal("expected null Origin to fail")
	}
}

func TestLoginProtectorProgressivePolicy(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var slept []time.Duration
	prot := NewLoginProtector(
		func() time.Time { return now },
		func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		},
	)

	// Per-account progressive schedule:
	// 0..4 failures -> 0s, 5 -> 1s, 6 -> 2s, 7 -> 4s, 8 -> 8s, 9 -> 16s, 10+ -> 30s.
	wantAcct := []time.Duration{
		0, 0, 0, 0, 0, // 0..4 failures
		1 * time.Second,  // 5
		2 * time.Second,  // 6
		4 * time.Second,  // 7
		8 * time.Second,  // 8
		16 * time.Second, // 9
		30 * time.Second, // 10
		30 * time.Second, // 11
	}
	for failures, want := range wantAcct {
		got := prot.DelayFor("admin", "192.0.2.1:1000")
		if got != want {
			t.Fatalf("after %d account failures: DelayFor = %s, want %s", failures, got, want)
		}
		d, err := prot.WaitBeforeVerify(context.Background(), "admin", "192.0.2.1:1000")
		if err != nil || d != want {
			t.Fatalf("WaitBeforeVerify(%d): d=%s err=%v, want (%s, nil)", failures, d, err, want)
		}
		prot.RecordFailure("admin", "192.0.2.1:1000")
	}
	if len(slept) != 7 {
		t.Fatalf("expected 7 non-zero sleeps, got %d (%v)", len(slept), slept)
	}

	// Success clears account failures (never a hard lockout).
	prot.RecordSuccess("admin")
	if got := prot.DelayFor("admin", "192.0.2.1:1000"); got != 0 {
		t.Fatalf("after RecordSuccess, account delay = %s, want 0s", got)
	}

	// Per-IP schedule over IPv6 /64 bucket: different host bits in same /64 share failures.
	// <50 -> 0s, 50 -> 5s, 51 -> 6s, ..., 75+ -> 30s ceiling.
	protIP := NewLoginProtector(func() time.Time { return now }, func(context.Context, time.Duration) error { return nil })
	for i := 0; i < 49; i++ {
		protIP.RecordFailure("acct-spray", "[2001:db8:1111:2222::1]:1234")
		if d := protIP.DelayFor("fresh-user", "[2001:db8:1111:2222::9999]:5678"); d != 0 {
			t.Fatalf("at %d IP failures: got %s, want 0s", i+1, d)
		}
	}
	// 50th failure -> 5s.
	protIP.RecordFailure("acct-spray", "[2001:db8:1111:2222::2]:1234")
	if d := protIP.DelayFor("fresh-user", "[2001:db8:1111:2222::abcd]:5678"); d != 5*time.Second {
		t.Fatalf("at 50 IP failures: got %s, want 5s", d)
	}
	// 51st failure -> 6s.
	protIP.RecordFailure("acct-spray", "[2001:db8:1111:2222::3]:1234")
	if d := protIP.DelayFor("fresh-user", "[2001:db8:1111:2222::abcd]:5678"); d != 6*time.Second {
		t.Fatalf("at 51 IP failures: got %s, want 6s", d)
	}
	// Different /64 is unaffected.
	if d := protIP.DelayFor("fresh-user", "[2001:db8:1111:3333::1]:5678"); d != 0 {
		t.Fatalf("different IPv6 /64 should be 0s, got %s", d)
	}
	// Push IP past 75 failures -> capped at 30s.
	for i := 0; i < 30; i++ {
		protIP.RecordFailure("acct-spray", "[2001:db8:1111:2222::4]:1234")
	}
	if d := protIP.DelayFor("fresh-user", "[2001:db8:1111:2222::5]:1234"); d != 30*time.Second {
		t.Fatalf("at 81 IP failures: got %s, want 30s ceiling", d)
	}

	// Effective delay = max(account, IP).
	protMax := NewLoginProtector(func() time.Time { return now }, func(context.Context, time.Duration) error { return nil })
	for i := 0; i < 50; i++ {
		protMax.RecordFailure("other", "198.51.100.5:1000")
	}
	for i := 0; i < 8; i++ {
		protMax.RecordFailure("target", "198.51.100.99:1000") // 8 account failures => 8s
	}
	// target from IP with 50 failures (5s) vs account 8s => max(8s, 5s) = 8s.
	if d := protMax.DelayFor("target", "198.51.100.5:1000"); d != 8*time.Second {
		t.Fatalf("effective max(8s, 5s) = %s, want 8s", d)
	}

	// Rolling 15-minute window expiration.
	now = now.Add(15*time.Minute + time.Second)
	if d := protMax.DelayFor("target", "198.51.100.5:1000"); d != 0 {
		t.Fatalf("after 15m rolling window elapsed, delay = %s, want 0s", d)
	}
}

func TestLoginProtectorConcurrentDelayedCap32(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	started := make(chan struct{}, MaxConcurrentDelayedRequests)
	release := make(chan struct{})

	prot := NewLoginProtector(
		func() time.Time { return now },
		func(ctx context.Context, _ time.Duration) error {
			started <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	)

	// Trigger 5 failures so DelayFor == 1s (> 0).
	for i := 0; i < 5; i++ {
		prot.RecordFailure("admin", "192.0.2.50:1000")
	}

	var wg sync.WaitGroup
	for i := 0; i < MaxConcurrentDelayedRequests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := prot.WaitBeforeVerify(context.Background(), "admin", "192.0.2.50:1000"); err != nil {
				t.Errorf("expected slot %d to succeed, got %v", i, err)
			}
		}()
	}

	for i := 0; i < MaxConcurrentDelayedRequests; i++ {
		<-started
	}

	// 33rd concurrent delayed request must be rejected with ErrTooManyDelayedRequests.
	d, err := prot.WaitBeforeVerify(context.Background(), "admin", "192.0.2.50:1000")
	if !errors.Is(err, ErrTooManyDelayedRequests) || d != time.Second {
		t.Fatalf("33rd delayed request: d=%s err=%v, want (1s, ErrTooManyDelayedRequests)", d, err)
	}

	// Unthrottled account (0s delay) is NOT blocked even when 32 delayed slots are full!
	if d0, err0 := prot.WaitBeforeVerify(context.Background(), "clean-user", "192.0.2.51:1000"); err0 != nil || d0 != 0 {
		t.Fatalf("0s-delay request should not be blocked: d=%s err=%v", d0, err0)
	}

	close(release)
	wg.Wait()
}

func TestLoginProtectorUnknownAccountsShareBucketAndCannotEvictKnownAccounts(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// Unknown usernames fold into ONE shared bucket that follows the
	// progressive schedule and never evicts known-account buckets.
	now := start
	p := NewLoginProtector(func() time.Time { return now }, nil)
	p.maxBuckets = 4
	p.SetAccountKnownFunc(func(u string) bool { return u == "admin" || u == "alice" })

	for i := 0; i < 5; i++ {
		p.RecordFailure("admin", "198.51.100.10:1000")
		now = now.Add(time.Second)
	}
	if d := p.DelayFor("admin", "198.51.100.10:1000"); d != time.Second {
		t.Fatalf("admin delay after 5 failures = %v, want 1s", d)
	}

	// Flood with far more distinct unknown usernames than bucket slots, each
	// from its own IP so the IP schedule does not contribute delay.
	for i := 0; i < 64; i++ {
		p.RecordFailure(fmt.Sprintf("junk-%03d", i), fmt.Sprintf("203.0.113.%d:1234", i%250+1))
		now = now.Add(time.Second)
	}
	if len(p.acctFailures) > p.maxBuckets {
		t.Fatalf("account bucket map exceeded bound: %d > %d", len(p.acctFailures), p.maxBuckets)
	}
	if _, ok := p.acctFailures["admin"]; !ok {
		t.Fatal("known account bucket was evicted by the unknown-username flood")
	}
	if d := p.DelayFor("admin", "198.51.100.10:1000"); d != time.Second {
		t.Fatalf("known account delay changed after unknown flood: %v", d)
	}
	shared, ok := p.acctFailures[unknownAccountBucketKey]
	if !ok {
		t.Fatal("unknown usernames must fold into the single shared bucket")
	}
	// The shared bucket follows the same progressive schedule.
	if got, want := AccountFailureDelay(len(shared.timestamps)), 30*time.Second; got != want {
		t.Fatalf("shared bucket schedule: %d failures -> %v, want %v (ceiling)", len(shared.timestamps), got, want)
	}
	// A brand-new unknown name observes the same shared delay...
	if d := p.DelayFor("never-seen-before", "198.51.100.99:1000"); d != 30*time.Second {
		t.Fatalf("fresh unknown name should observe the shared bucket delay, got %v", d)
	}
	// ...and RecordSuccess for an unknown name must not wipe the shared bucket.
	p.RecordSuccess("not-a-user")
	if _, ok := p.acctFailures[unknownAccountBucketKey]; !ok {
		t.Fatal("RecordSuccess for an unknown username cleared the shared bucket")
	}
	// A known account without failures stays on its own (0s) schedule.
	if d := p.DelayFor("alice", "198.51.100.10:1000"); d != 0 {
		t.Fatalf("alice (no failures) delay = %v, want 0s", d)
	}

	// Known vs known buckets still bound the map by eviction (memory cap), but
	// the shared unknown bucket alone never forces an eviction.
	now = start
	p2 := NewLoginProtector(func() time.Time { return now }, nil)
	p2.maxBuckets = 2
	p2.SetAccountKnownFunc(func(u string) bool { return u == "admin" || u == "alice" })
	p2.RecordFailure("admin", "198.51.100.10:1000")
	for i := 0; i < 8; i++ {
		now = now.Add(time.Second)
		p2.RecordFailure(fmt.Sprintf("junk-%d", i), fmt.Sprintf("203.0.113.%d:1234", i+1))
	}
	if _, ok := p2.acctFailures["admin"]; !ok {
		t.Fatal("shared unknown bucket must not evict known-account buckets")
	}
	// A second known account can still evict the oldest known bucket (map stays bounded).
	now = now.Add(time.Second)
	p2.RecordFailure("alice", "198.51.100.11:1000")
	if _, ok := p2.acctFailures["alice"]; !ok {
		t.Fatal("known account bucket should have been tracked")
	}
	if len(p2.acctFailures) > p2.maxBuckets {
		t.Fatalf("account bucket map exceeded bound: %d > %d", len(p2.acctFailures), p2.maxBuckets)
	}
}

func TestSessionPasswordChangeRequiredAndReauth(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := NewSessionStore(time.Hour, 10, func() time.Time { return now })

	// Forced password change session is NOT authenticated.
	tokPW, sessPW, err := store.CreateForUser("admin", SessionStatePasswordChangeRequired, "password")
	if err != nil {
		t.Fatal(err)
	}
	if sessPW.IsAuthenticated() || !sessPW.IsPasswordChangeRequired() {
		t.Fatalf("unexpected forced-password-change session: %+v", sessPW)
	}
	if store.MarkReauthenticated(tokPW) {
		t.Fatal("MarkReauthenticated should fail on non-authenticated session")
	}

	// Authenticated session starts without fresh re-auth; MarkReauthenticated grants ReauthTTL window.
	tokAuth, sessAuth, err := store.CreateForUser("admin", SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	if sessAuth.HasFreshReauth(now) {
		t.Fatal("freshly logged-in session must not automatically have step-up reauth")
	}
	if !store.MarkReauthenticated(tokAuth) {
		t.Fatal("MarkReauthenticated failed")
	}
	got, ok := store.Get(tokAuth)
	if !ok || !got.HasFreshReauth(now) {
		t.Fatal("expected HasFreshReauth=true immediately after MarkReauthenticated")
	}
	if got.HasFreshReauth(now.Add(ReauthTTL + time.Second)) {
		t.Fatal("expected HasFreshReauth=false after ReauthTTL")
	}
}

func TestCheckSameOriginScheme(t *testing.T) {
	mk := func(origin string) *http.Request {
		r := httptest.NewRequest("POST", "http://upyard.example.com/login", nil)
		r.Host = "upyard.example.com"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return r
	}
	for _, tc := range []struct {
		origin, scheme string
		want           bool
	}{
		{"", "https", true},
		{"", "", true},
		{"https://upyard.example.com", "https", true},
		{"http://upyard.example.com", "https", false},
		{"https://upyard.example.com", "http", false},
		{"http://upyard.example.com", "", true},
		{"https://upyard.example.com", "", true},
		{"null", "", false},
		{"https://other.example.com", "https", false},
	} {
		if got := CheckSameOriginScheme(mk(tc.origin), tc.scheme); got != tc.want {
			t.Errorf("origin %q scheme %q = %v, want %v", tc.origin, tc.scheme, got, tc.want)
		}
	}
}
