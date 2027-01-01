// Package setup implements the server-side rules of browser first-run setup:
// deciding whether an installation may enter setup mode and guarding it with a
// one-time, expiring, rate-limited setup code. The code exists only in memory
// (as a SHA-256 digest) and is printed once to the logs by the caller.
package setup

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	// CodeBytes is the entropy of a setup code: 160 bits from crypto/rand.
	CodeBytes = 20
	// CodeTTL is how long a setup code (and the whole setup mode) stays valid.
	CodeTTL = 60 * time.Minute
	// UnlockTTL bounds how long a correctly entered code keeps the form open.
	UnlockTTL = 15 * time.Minute
	// MaxFailures wrong attempts in a row start a lockout.
	MaxFailures = 5
	// Lockout is the pause after MaxFailures wrong attempts.
	Lockout = 15 * time.Minute
	// MaxTotalFailures wrong attempts burn the code; only a restart issues a new one.
	MaxTotalFailures = 20
)

var (
	ErrBadCode = errors.New("setup code is not correct")
	ErrLocked  = errors.New("too many wrong setup codes; try again later")
	ErrExpired = errors.New("setup code has expired; restart Upyard to get a new one")
	ErrUsed    = errors.New("setup is already complete")
	ErrToken   = errors.New("setup session is missing or expired; enter the setup code again")
	// ErrClaimed: the code was already used to open a session that is still
	// valid. The code is single-use, so it cannot open a second session.
	ErrClaimed = errors.New("the setup code has already been used in another session; that session must finish or expire first")
)

var codeEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// Gate is the in-memory state of one setup mode run.
type Gate struct {
	mu          sync.Mutex
	now         func() time.Time
	digest      [sha256.Size]byte
	expires     time.Time
	done        bool
	failures    int
	totalFail   int
	lockedUntil time.Time
	tokDigest   [sha256.Size]byte
	tokExpires  time.Time
	hasToken    bool
}

// NewGate creates a gate and returns the readable setup code (groups of four
// letters and digits). The caller must print it to the logs and nowhere else.
// A nil now uses time.Now.
func NewGate(now func() time.Time) (*Gate, string, error) {
	if now == nil {
		now = time.Now
	}
	raw := make([]byte, CodeBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	code := codeEnc.EncodeToString(raw)
	g := &Gate{now: now, digest: sha256.Sum256([]byte(code)), expires: now().Add(CodeTTL)}
	return g, formatCode(code), nil
}

func formatCode(c string) string {
	var b strings.Builder
	for i := 0; i < len(c); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(c[i:min(i+4, len(c))])
	}
	return b.String()
}

func normalizeCode(c string) string {
	c = strings.ToUpper(c)
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, c)
}

// Expires reports when this setup mode ends.
func (g *Gate) Expires() time.Time { return g.expires }

// Done reports whether setup has completed (or the gate was closed).
func (g *Gate) Done() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.done
}

// Unlock checks the code in constant time. On success it returns a random
// session token (hold it in an HttpOnly cookie) that authorises Finish. Wrong
// codes count towards a lockout whichever client sends them.
func (g *Gate) Unlock(code string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.done {
		return "", ErrUsed
	}
	if !now.Before(g.expires) {
		return "", ErrExpired
	}
	if g.totalFail >= MaxTotalFailures {
		return "", ErrExpired
	}
	if now.Before(g.lockedUntil) {
		return "", ErrLocked
	}
	sum := sha256.Sum256([]byte(normalizeCode(code)))
	if subtle.ConstantTimeCompare(sum[:], g.digest[:]) != 1 {
		g.failures++
		g.totalFail++
		if g.failures >= MaxFailures {
			g.failures = 0
			g.lockedUntil = now.Add(Lockout)
		}
		return "", ErrBadCode
	}
	if g.hasToken && now.Before(g.tokExpires) {
		// Single use: a correct code must not open a second session while the
		// first one is still valid. It is not a wrong guess, so it is not
		// counted against the lockout.
		return "", ErrClaimed
	}
	g.failures = 0
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := codeEnc.EncodeToString(raw)
	g.tokDigest = sha256.Sum256([]byte(tok))
	g.tokExpires = minTime(now.Add(UnlockTTL), g.expires)
	g.hasToken = true
	return tok, nil
}

// CheckToken reports whether token is the current unlocked session.
func (g *Gate) CheckToken(token string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.checkTokenLocked(token)
}

func (g *Gate) checkTokenLocked(token string) error {
	if g.done {
		return ErrUsed
	}
	now := g.now()
	if !now.Before(g.expires) {
		return ErrExpired
	}
	sum := sha256.Sum256([]byte(token))
	if !g.hasToken || !now.Before(g.tokExpires) || subtle.ConstantTimeCompare(sum[:], g.tokDigest[:]) != 1 {
		return ErrToken
	}
	return nil
}

// Finish runs create while holding the gate, so concurrent submissions are
// serialised. If create succeeds the gate closes permanently (the code is
// single-use); if it fails the gate stays open so the operator can correct
// the input, since create rolls back everything it wrote.
func (g *Gate) Finish(token string, create func() error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkTokenLocked(token); err != nil {
		return err
	}
	if err := create(); err != nil {
		return err
	}
	g.done = true
	g.hasToken = false
	return nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
