package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

const (
	// SessionTokenBytes is 32 bytes (256 bits) of cryptographic randomness.
	SessionTokenBytes = 32
	// DefaultSessionTTL is the default lifetime of an authenticated session.
	DefaultSessionTTL = 12 * time.Hour
	// Pending2FATTL is the maximum lifetime of a short-lived pending-2FA state.
	Pending2FATTL = 5 * time.Minute
	// ReauthTTL is the maximum lifetime of a fresh step-up re-authentication grant.
	ReauthTTL = 5 * time.Minute
	// DefaultMaxSessions bounds in-memory session storage.
	DefaultMaxSessions = 1024
)

// SessionState tracks whether a session is fully authenticated, awaiting a
// second factor, or forced to change a CLI-reset password before dashboard access.
type SessionState string

const (
	// SessionStateAuthenticated indicates a fully authenticated session.
	SessionStateAuthenticated SessionState = "authenticated"
	// SessionStatePending2FA indicates primary authentication succeeded and
	// a second factor (such as TOTP) is still required before granting access.
	SessionStatePending2FA SessionState = "pending_2fa"
	// SessionStatePasswordChangeRequired indicates the user logged in with a
	// CLI-reset temporary password and must set a new password before accessing
	// the dashboard, API, or account routes.
	SessionStatePasswordChangeRequired SessionState = "must_change_password"
)

// Session holds metadata for a validated in-memory session.
type Session struct {
	ID         string
	Username   string
	State      SessionState
	AuthMethod string
	CSRFToken  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ReauthAt   time.Time
}

// IsAuthenticated reports whether the session is fully authenticated and may
// access protected dashboard, API, and account routes.
func (s Session) IsAuthenticated() bool {
	return s.State == "" || s.State == SessionStateAuthenticated
}

// IsPending2FA reports whether the session is awaiting second-factor
// verification before full access is granted.
func (s Session) IsPending2FA() bool {
	return s.State == SessionStatePending2FA
}

// IsPasswordChangeRequired reports whether the session must complete a forced
// password change before gaining dashboard access.
func (s Session) IsPasswordChangeRequired() bool {
	return s.State == SessionStatePasswordChangeRequired
}

// HasFreshReauth reports whether this session has completed an explicit
// step-up re-authentication within ReauthTTL of now.
func (s Session) HasFreshReauth(now time.Time) bool {
	if s.ReauthAt.IsZero() {
		return false
	}
	return now.Before(s.ReauthAt.Add(ReauthTTL))
}

// SessionStore manages ephemeral in-memory authenticated sessions.
// Raw session IDs are hashed with SHA-256 before being stored as map keys.
type SessionStore struct {
	mu          sync.Mutex
	ttl         time.Duration
	maxSessions int
	now         func() time.Time
	sessions    map[[32]byte]Session
}

// NewSessionStore constructs a bounded in-memory SessionStore.
func NewSessionStore(ttl time.Duration, maxSessions int, now func() time.Time) *SessionStore {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	if now == nil {
		now = time.Now
	}
	return &SessionStore{
		ttl:         ttl,
		maxSessions: maxSessions,
		now:         now,
		sessions:    make(map[[32]byte]Session),
	}
}

// GenerateRandomToken returns a URL-safe base64-encoded 256-bit random token.
func GenerateRandomToken() (string, error) {
	buf := make([]byte, SessionTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Create allocates a new authenticated session with a random 256-bit ID and CSRF token.
func (s *SessionStore) Create() (string, Session, error) {
	return s.CreateForUser("", SessionStateAuthenticated, "password")
}

// CreateForUser allocates a new session bound to username with the given
// authentication state and method ("password" or "passkey").
func (s *SessionStore) CreateForUser(username string, state SessionState, authMethod string) (string, Session, error) {
	token, err := GenerateRandomToken()
	if err != nil {
		return "", Session{}, err
	}
	csrfToken, err := GenerateRandomToken()
	if err != nil {
		return "", Session{}, err
	}

	if state == "" {
		state = SessionStateAuthenticated
	}

	key := hashSessionToken(token)
	now := s.now()
	ttl := s.ttl
	if state == SessionStatePending2FA && (ttl <= 0 || ttl > Pending2FATTL) {
		ttl = Pending2FATTL
	}
	sess := Session{
		ID:         hex.EncodeToString(key[:]),
		Username:   username,
		State:      state,
		AuthMethod: authMethod,
		CSRFToken:  csrfToken,
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(now)
	if len(s.sessions) >= s.maxSessions {
		s.evictOldestLocked()
	}
	s.sessions[key] = sess
	return token, sess, nil
}

// Get validates a raw session token and returns its Session if active.
func (s *SessionStore) Get(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	key := hashSessionToken(token)
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[key]
	if !ok {
		return Session{}, false
	}
	if !now.Before(sess.ExpiresAt) {
		delete(s.sessions, key)
		return Session{}, false
	}
	return sess, true
}

// ConsumePending2FA atomically validates and deletes a single-use pending-2FA
// session token. It returns false if the token is missing, expired, already
// consumed, or not in SessionStatePending2FA.
func (s *SessionStore) ConsumePending2FA(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	key := hashSessionToken(token)
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[key]
	if !ok {
		return Session{}, false
	}
	if !now.Before(sess.ExpiresAt) {
		delete(s.sessions, key)
		return Session{}, false
	}
	if !sess.IsPending2FA() {
		return Session{}, false
	}
	delete(s.sessions, key)
	return sess, true
}

// MarkReauthenticated records a fresh step-up re-authentication timestamp on
// the active authenticated session identified by token.
func (s *SessionStore) MarkReauthenticated(token string) bool {
	if token == "" {
		return false
	}
	key := hashSessionToken(token)
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[key]
	if !ok {
		return false
	}
	if !now.Before(sess.ExpiresAt) {
		delete(s.sessions, key)
		return false
	}
	if !sess.IsAuthenticated() {
		return false
	}
	sess.ReauthAt = now
	s.sessions[key] = sess
	return true
}

// Delete removes the session associated with token.
func (s *SessionStore) Delete(token string) {
	if token == "" {
		return
	}
	key := hashSessionToken(token)
	s.mu.Lock()
	delete(s.sessions, key)
	s.mu.Unlock()
}

// Clear revokes all active sessions (for example after an on-disk credential reload).
func (s *SessionStore) Clear() {
	s.mu.Lock()
	clear(s.sessions)
	s.mu.Unlock()
}

// TTL returns the configured session lifetime.
func (s *SessionStore) TTL() time.Duration {
	return s.ttl
}

func (s *SessionStore) pruneExpiredLocked(now time.Time) {
	for k, v := range s.sessions {
		if !now.Before(v.ExpiresAt) {
			delete(s.sessions, k)
		}
	}
}

func (s *SessionStore) evictOldestLocked() {
	var oldestKey [32]byte
	var oldestTime time.Time
	first := true
	for k, v := range s.sessions {
		if first || v.CreatedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.CreatedAt
			first = false
		}
	}
	if !first {
		delete(s.sessions, oldestKey)
	}
}

func hashSessionToken(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}
