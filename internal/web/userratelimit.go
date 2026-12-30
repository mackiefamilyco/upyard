package web

import (
	"sync"
	"time"
)

const (
	// accountTimezoneRateLimit is the number of POST /account/timezone
	// requests one user may make per accountTimezoneRateWindow.
	accountTimezoneRateLimit  = 10
	accountTimezoneRateWindow = time.Minute
	// userRateMaxTracked bounds limiter memory: at most this many users are
	// tracked at once; the oldest window is evicted when the map is full.
	userRateMaxTracked = 1024
)

type userRateBucket struct {
	start time.Time
	count int
}

// userRateLimiter is a small fixed-window per-key limiter. The zero value is
// ready to use. Each key has its own window, so one user never affects
// another user's limit.
type userRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*userRateBucket
}

// allow records one request for key at now. When the limit is exceeded it
// returns false and the time until the key's window resets.
func (l *userRateLimiter) allow(key string, now time.Time, limit int, window time.Duration) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = make(map[string]*userRateBucket)
	}
	b := l.buckets[key]
	if b != nil && (now.Before(b.start) || now.Sub(b.start) >= window) {
		b = nil
		delete(l.buckets, key)
	}
	if b == nil {
		if len(l.buckets) >= userRateMaxTracked {
			l.evictLocked(now, window)
		}
		b = &userRateBucket{start: now}
		l.buckets[key] = b
	}
	if b.count >= limit {
		return false, b.start.Add(window).Sub(now)
	}
	b.count++
	return true, 0
}

// evictLocked drops expired windows, and if none expired the oldest one.
func (l *userRateLimiter) evictLocked(now time.Time, window time.Duration) {
	var oldestKey string
	var oldest time.Time
	removed := false
	for k, b := range l.buckets {
		if now.Sub(b.start) >= window {
			delete(l.buckets, k)
			removed = true
			continue
		}
		if oldestKey == "" || b.start.Before(oldest) {
			oldestKey, oldest = k, b.start
		}
	}
	if !removed && oldestKey != "" {
		delete(l.buckets, oldestKey)
	}
}
