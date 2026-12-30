package auth

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultFailureThreshold = 5
	defaultBaseBackoff      = 2 * time.Second
	defaultMaxBackoff       = 5 * time.Minute
	defaultEntryTTL         = 15 * time.Minute
	defaultMaxTrackedIPs    = 4096

	// Progressive login-protection policy constants.
	LoginFailureWindow           = 15 * time.Minute
	LoginDelayCeiling            = 30 * time.Second
	AccountDelayThreshold        = 5
	IPDelayThreshold             = 50
	IPBaseDelay                  = 5 * time.Second
	MaxConcurrentDelayedRequests = 32
	defaultMaxTrackedBuckets     = 4096

	// unknownAccountBucketKey folds failures for submitted usernames that do
	// not match a known account into ONE shared bucket, so an attacker cannot
	// mint unlimited per-account buckets, evict real users' failure history
	// (resetting their progressive delay), or exhaust bucket memory. The key
	// can never collide with a real username (NUL prefix is rejected by
	// authstore.ValidateUsername).
	unknownAccountBucketKey = "\x00unknown-account"
)

// ErrTooManyDelayedRequests is returned when MaxConcurrentDelayedRequests (32)
// requests are already sleeping in progressive login delay.
var ErrTooManyDelayedRequests = errors.New("auth: too many concurrent delayed login requests")

// AccountFailureDelay returns the progressive delay for an account
// with failures recorded in the rolling 15-minute window:
//   - 0..4 failures: 0s
//   - 5th: 1s
//   - 6th: 2s
//   - 7th: 4s
//   - 8th: 8s
//   - 9th: 16s
//   - 10th+: 30s ceiling
func AccountFailureDelay(failures int) time.Duration {
	if failures < AccountDelayThreshold {
		return 0
	}
	shift := failures - AccountDelayThreshold
	if shift >= 5 {
		return LoginDelayCeiling
	}
	d := time.Duration(1<<shift) * time.Second
	if d > LoginDelayCeiling {
		return LoginDelayCeiling
	}
	return d
}

// IPFailureDelay returns the progressive delay for an IP bucket
// (/32 for IPv4, /64 for IPv6) with failures recorded in the rolling 15-minute
// window:
//   - < 50 failures: 0s
//   - 50 failures: 5s
//   - +1s per additional failure up to 30s ceiling
func IPFailureDelay(failures int) time.Duration {
	if failures < IPDelayThreshold {
		return 0
	}
	d := IPBaseDelay + time.Duration(failures-IPDelayThreshold)*time.Second
	if d > LoginDelayCeiling {
		return LoginDelayCeiling
	}
	return d
}

// IPBucketKey normalizes remoteAddr to an IPv4 /32 or IPv6 /64 prefix key.
func IPBucketKey(remoteAddr string) string {
	addr, err := PeerIP(remoteAddr)
	if err != nil {
		return "unknown"
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32).Masked().String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

type rollingFailureBucket struct {
	timestamps []time.Time
	lastSeen   time.Time
}

// LoginProtector implements the progressive login-delay policy:
//   - Never performs a hard lockout; a valid credential always eventually succeeds.
//   - Tracks failures in a rolling 15-minute window per account and per IP (/32 or /64).
//   - Computes effective delay = max(accountDelay, ipDelay), capped at 30s.
//   - Applies the delay BEFORE Argon2id verification.
//   - Caps concurrent delayed (sleeping) requests at 32, returning
//     ErrTooManyDelayedRequests (HTTP 429 + Retry-After) only when all 32 delay
//     slots are occupied.
type LoginProtector struct {
	mu           sync.Mutex
	window       time.Duration
	maxBuckets   int
	now          func() time.Time
	sleep        func(ctx context.Context, d time.Duration) error
	delaySem     chan struct{}
	acctFailures map[string]*rollingFailureBucket
	ipFailures   map[string]*rollingFailureBucket
	accountKnown func(string) bool
}

// NewLoginProtector constructs a LoginProtector with the progressive delay policy.
// If sleepFn is nil, a context-aware time.NewTimer sleep is used.
func NewLoginProtector(now func() time.Time, sleepFn func(ctx context.Context, d time.Duration) error) *LoginProtector {
	if now == nil {
		now = time.Now
	}
	if sleepFn == nil {
		sleepFn = defaultContextSleep
	}
	return &LoginProtector{
		window:       LoginFailureWindow,
		maxBuckets:   defaultMaxTrackedBuckets,
		now:          now,
		sleep:        sleepFn,
		delaySem:     make(chan struct{}, MaxConcurrentDelayedRequests),
		acctFailures: make(map[string]*rollingFailureBucket),
		ipFailures:   make(map[string]*rollingFailureBucket),
	}
}

// SetAccountKnownFunc configures the lookup that decides whether a submitted
// username tracks its own per-account failure bucket. Usernames for which the
// function returns false are folded into a single shared "unknown" bucket that
// never evicts known-account buckets when the bucket map is full. When no
// function is set, every non-empty username keeps its own bucket (previous
// behavior). The function is consulted on the hot login path, so it must be
// cheap and must not call back into the LoginProtector.
func (p *LoginProtector) SetAccountKnownFunc(f func(string) bool) {
	p.mu.Lock()
	p.accountKnown = f
	p.mu.Unlock()
}

// accountBucketKey maps a submitted username to its failure-tracking key:
// the username itself for known accounts, one shared key for everything else,
// and "" for empty submissions (which are then tracked by IP bucket only).
func (p *LoginProtector) accountBucketKey(account string) string {
	acct := normalizeAccountKey(account)
	if acct == "" {
		return ""
	}
	p.mu.Lock()
	f := p.accountKnown
	p.mu.Unlock()
	if f == nil || f(acct) {
		return acct
	}
	return unknownAccountBucketKey
}

func defaultContextSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DelayFor returns the current effective progressive delay (max of account
// delay and IP bucket delay, capped at 30s) for the rolling 15-minute window.
func (p *LoginProtector) DelayFor(account, remoteAddr string) time.Duration {
	now := p.now()
	acctKey := p.accountBucketKey(account)
	ipKey := IPBucketKey(remoteAddr)

	p.mu.Lock()
	defer p.mu.Unlock()

	var acctCount, ipCount int
	if acctKey != "" {
		acctCount = p.countBucketLocked(p.acctFailures, acctKey, now)
	}
	ipCount = p.countBucketLocked(p.ipFailures, ipKey, now)

	acctDelay := AccountFailureDelay(acctCount)
	ipDelay := IPFailureDelay(ipCount)
	eff := acctDelay
	if ipDelay > eff {
		eff = ipDelay
	}
	if eff > LoginDelayCeiling {
		eff = LoginDelayCeiling
	}
	return eff
}

// WaitBeforeVerify enforces the progressive delay BEFORE credential
// verification (such as Argon2id). If delay == 0 it returns immediately without
// occupying a delayed-request slot. If delay > 0 and all 32 concurrent delayed
// slots are occupied, it returns (delay, ErrTooManyDelayedRequests) so the
// caller can respond with 429 Too Many Requests and Retry-After.
func (p *LoginProtector) WaitBeforeVerify(ctx context.Context, account, remoteAddr string) (time.Duration, error) {
	delay := p.DelayFor(account, remoteAddr)
	if delay <= 0 {
		return 0, nil
	}
	select {
	case p.delaySem <- struct{}{}:
		defer func() { <-p.delaySem }()
	default:
		return delay, ErrTooManyDelayedRequests
	}
	if err := p.sleep(ctx, delay); err != nil {
		return delay, err
	}
	return delay, nil
}

// RecordFailure records a failed authentication attempt in the rolling
// 15-minute window for both account (if non-empty) and the client's IP bucket.
// Unknown account names share a single bucket that never evicts
// known-account buckets when the map is full.
func (p *LoginProtector) RecordFailure(account, remoteAddr string) {
	now := p.now()
	acctKey := p.accountBucketKey(account)
	ipKey := IPBucketKey(remoteAddr)

	p.mu.Lock()
	defer p.mu.Unlock()

	if acctKey != "" {
		p.addFailureLocked(p.acctFailures, acctKey, now, acctKey != unknownAccountBucketKey)
	}
	p.addFailureLocked(p.ipFailures, ipKey, now, true)
}

// RecordSuccess clears account-level failure history after successful
// authentication. IP-level failure tracking continues to age out naturally over
// the rolling 15-minute window.
func (p *LoginProtector) RecordSuccess(account string) {
	acctKey := p.accountBucketKey(account)
	if acctKey == "" || acctKey == unknownAccountBucketKey {
		return
	}
	p.mu.Lock()
	delete(p.acctFailures, acctKey)
	p.mu.Unlock()
}

func normalizeAccountKey(account string) string {
	return strings.TrimSpace(account)
}

func (p *LoginProtector) countBucketLocked(m map[string]*rollingFailureBucket, key string, now time.Time) int {
	b, ok := m[key]
	if !ok {
		return 0
	}
	cutoff := now.Add(-p.window)
	pruned := pruneTimestamps(b.timestamps, cutoff)
	if len(pruned) == 0 {
		delete(m, key)
		return 0
	}
	b.timestamps = pruned
	return len(pruned)
}

// addFailureLocked records one failure. When allowEvict is false and the map is
// full, the failure is dropped instead of evicting another bucket; this keeps
// the shared unknown-account bucket from evicting known-account buckets.
func (p *LoginProtector) addFailureLocked(m map[string]*rollingFailureBucket, key string, now time.Time, allowEvict bool) {
	cutoff := now.Add(-p.window)
	b, ok := m[key]
	if !ok {
		if len(m) >= p.maxBuckets {
			p.pruneMapLocked(m, cutoff)
		}
		if len(m) >= p.maxBuckets {
			if !allowEvict {
				return
			}
			evictOldestBucketLocked(m)
		}
		b = &rollingFailureBucket{}
		m[key] = b
	} else {
		b.timestamps = pruneTimestamps(b.timestamps, cutoff)
	}
	b.timestamps = append(b.timestamps, now)
	b.lastSeen = now
}

func (p *LoginProtector) pruneMapLocked(m map[string]*rollingFailureBucket, cutoff time.Time) {
	for k, b := range m {
		b.timestamps = pruneTimestamps(b.timestamps, cutoff)
		if len(b.timestamps) == 0 {
			delete(m, k)
		}
	}
}

func evictOldestBucketLocked(m map[string]*rollingFailureBucket) {
	var oldestKey string
	var oldest time.Time
	first := true
	for k, b := range m {
		if first || b.lastSeen.Before(oldest) {
			oldestKey = k
			oldest = b.lastSeen
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}

func pruneTimestamps(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && !ts[idx].After(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	if idx >= len(ts) {
		return nil
	}
	copy(ts, ts[idx:])
	return ts[:len(ts)-idx]
}

type ipAttemptRecord struct {
	failures     int
	blockedUntil time.Time
	lastSeen     time.Time
}

// LoginLimiter applies bounded per-IP exponential backoff after repeated failed
// login attempts.
type LoginLimiter struct {
	mu          sync.Mutex
	threshold   int
	baseBackoff time.Duration
	maxBackoff  time.Duration
	entryTTL    time.Duration
	maxEntries  int
	now         func() time.Time
	records     map[string]*ipAttemptRecord
}

// NewLoginLimiter constructs a LoginLimiter with safe defaults.
func NewLoginLimiter(now func() time.Time) *LoginLimiter {
	if now == nil {
		now = time.Now
	}
	return &LoginLimiter{
		threshold:   defaultFailureThreshold,
		baseBackoff: defaultBaseBackoff,
		maxBackoff:  defaultMaxBackoff,
		entryTTL:    defaultEntryTTL,
		maxEntries:  defaultMaxTrackedIPs,
		now:         now,
		records:     make(map[string]*ipAttemptRecord),
	}
}

// Allow reports whether a login attempt from ip is currently permitted, and if
// not, how long the caller must wait.
func (l *LoginLimiter) Allow(ip string) (bool, time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	rec, ok := l.records[ip]
	if !ok {
		return true, 0
	}
	if now.Sub(rec.lastSeen) > l.entryTTL && !now.Before(rec.blockedUntil) {
		delete(l.records, ip)
		return true, 0
	}
	if now.Before(rec.blockedUntil) {
		return false, rec.blockedUntil.Sub(now)
	}
	return true, 0
}

// Reserve atomically checks whether an authentication attempt from ip is
// currently permitted and, if so, immediately counts the attempt (applying
// exponential backoff once the failure threshold is reached) before expensive
// credential verification runs. Callers must call RecordSuccess(ip) when the
// attempt succeeds, and must not also call RecordFailure(ip) for a reserved
// attempt.
func (l *LoginLimiter) Reserve(ip string) (bool, time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	rec, ok := l.records[ip]
	if ok {
		if now.Before(rec.blockedUntil) {
			return false, rec.blockedUntil.Sub(now)
		}
		if now.Sub(rec.lastSeen) > l.entryTTL {
			rec.failures = 0
			rec.blockedUntil = time.Time{}
		}
	} else {
		if len(l.records) >= l.maxEntries {
			l.pruneLocked(now)
		}
		if len(l.records) >= l.maxEntries {
			l.evictOldestLocked()
		}
		rec = &ipAttemptRecord{}
		l.records[ip] = rec
	}

	l.incrementFailureLocked(rec, now)
	return true, 0
}

// ReservePair atomically checks two independent rate-limit keys (for example,
// a peer IP key and a username key on the TOTP verification step). If either
// key is currently blocked, neither key is incremented and the maximum retry
// duration is returned. If both keys are allowed, both are reserved atomically.
func (l *LoginLimiter) ReservePair(key1, key2 string) (bool, time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	blocked1, wait1 := l.checkBlockedLocked(key1, now)
	blocked2, wait2 := l.checkBlockedLocked(key2, now)
	if blocked1 || blocked2 {
		if wait2 > wait1 {
			return false, wait2
		}
		return false, wait1
	}

	l.reserveKeyLocked(key1, now)
	if key2 != key1 {
		l.reserveKeyLocked(key2, now)
	}
	return true, 0
}

// RecordSuccessPair clears failure tracking for two keys after verification succeeds.
func (l *LoginLimiter) RecordSuccessPair(key1, key2 string) {
	l.mu.Lock()
	delete(l.records, key1)
	delete(l.records, key2)
	l.mu.Unlock()
}

func (l *LoginLimiter) checkBlockedLocked(key string, now time.Time) (bool, time.Duration) {
	rec, ok := l.records[key]
	if !ok {
		return false, 0
	}
	if now.Before(rec.blockedUntil) {
		return true, rec.blockedUntil.Sub(now)
	}
	if now.Sub(rec.lastSeen) > l.entryTTL {
		rec.failures = 0
		rec.blockedUntil = time.Time{}
	}
	return false, 0
}

func (l *LoginLimiter) reserveKeyLocked(key string, now time.Time) {
	rec, ok := l.records[key]
	if !ok {
		if len(l.records) >= l.maxEntries {
			l.pruneLocked(now)
		}
		if len(l.records) >= l.maxEntries {
			l.evictOldestLocked()
		}
		rec = &ipAttemptRecord{}
		l.records[key] = rec
	} else if now.Sub(rec.lastSeen) > l.entryTTL {
		rec.failures = 0
		rec.blockedUntil = time.Time{}
	}
	l.incrementFailureLocked(rec, now)
}

// RecordFailure increments the failure count for ip and applies exponential
// backoff once the threshold is reached.
func (l *LoginLimiter) RecordFailure(ip string) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	rec, ok := l.records[ip]
	if !ok {
		if len(l.records) >= l.maxEntries {
			l.pruneLocked(now)
		}
		if len(l.records) >= l.maxEntries {
			l.evictOldestLocked()
		}
		rec = &ipAttemptRecord{}
		l.records[ip] = rec
	} else if now.Sub(rec.lastSeen) > l.entryTTL {
		rec.failures = 0
		rec.blockedUntil = time.Time{}
	}

	l.incrementFailureLocked(rec, now)
}

func (l *LoginLimiter) incrementFailureLocked(rec *ipAttemptRecord, now time.Time) {
	rec.failures++
	rec.lastSeen = now

	if rec.failures >= l.threshold {
		shift := rec.failures - l.threshold
		if shift > 10 {
			shift = 10
		}
		delay := l.baseBackoff << shift
		if delay > l.maxBackoff {
			delay = l.maxBackoff
		}
		rec.blockedUntil = now.Add(delay)
	}
}

// RecordSuccess clears failure tracking for ip after a successful login.
func (l *LoginLimiter) RecordSuccess(ip string) {
	l.mu.Lock()
	delete(l.records, ip)
	l.mu.Unlock()
}

func (l *LoginLimiter) pruneLocked(now time.Time) {
	for ip, rec := range l.records {
		if now.Sub(rec.lastSeen) > l.entryTTL && !now.Before(rec.blockedUntil) {
			delete(l.records, ip)
		}
	}
}

func (l *LoginLimiter) evictOldestLocked() {
	var oldestIP string
	var oldest time.Time
	first := true
	for ip, rec := range l.records {
		if first || rec.lastSeen.Before(oldest) {
			oldestIP = ip
			oldest = rec.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.records, oldestIP)
	}
}
