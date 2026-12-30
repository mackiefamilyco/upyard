package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

const (
	// TOTPSecretBytes is 20 bytes (160 bits), the RFC 4226 / RFC 6238 minimum
	// recommended secret length for HMAC-SHA1 TOTP.
	TOTPSecretBytes = 20
	// TOTPDigits is the number of decimal digits in generated TOTP codes.
	TOTPDigits = 6
	// TOTPPeriodSeconds is the RFC 6238 time-step duration in seconds.
	TOTPPeriodSeconds = 30
	// TOTPSkewSteps accepts +/- 1 time step of clock skew (+/- 30s) and rejects +/- 2+.
	TOTPSkewSteps = 1
	// TOTPIssuer is the default issuer label embedded in otpauth:// URIs.
	TOTPIssuer = "Upyard"
	// TOTPAlgorithm is the standard HMAC algorithm name for RFC 6238 TOTP.
	TOTPAlgorithm = "SHA1"
	// TOTPEnrollmentTTL is how long an unconfirmed TOTP enrollment stays active in memory.
	TOTPEnrollmentTTL = 10 * time.Minute

	maxTOTPEnrollments   = 256
	maxTOTPReplayEntries = 4096
)

var (
	// ErrInvalidTOTPSecret is returned when a TOTP base32 secret is malformed or too short.
	ErrInvalidTOTPSecret = errors.New("auth: invalid TOTP secret")
	// ErrTOTPEnrollmentExpired is returned when a pending enrollment is missing or expired.
	ErrTOTPEnrollmentExpired = errors.New("auth: TOTP enrollment session expired or not found")

	base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// GenerateTOTPSecret generates a cryptographically random 160-bit (20-byte)
// TOTP secret encoded as unpadded uppercase base32.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate TOTP secret: %w", err)
	}
	return base32NoPad.EncodeToString(buf), nil
}

// ValidateTOTPSecret normalizes and decodes a base32-encoded TOTP secret,
// enforcing at least 160 bits (20 bytes) of key material.
func ValidateTOTPSecret(secretB32 string) ([]byte, error) {
	cleaned := normalizeBase32Secret(secretB32)
	if cleaned == "" {
		return nil, ErrInvalidTOTPSecret
	}
	raw, err := base32NoPad.DecodeString(cleaned)
	if err != nil {
		return nil, ErrInvalidTOTPSecret
	}
	if len(raw) < TOTPSecretBytes || len(raw) > 64 {
		return nil, ErrInvalidTOTPSecret
	}
	return raw, nil
}

func normalizeBase32Secret(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' || c == '=' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// FormatTOTPSecretForDisplay splits a base32 secret into 4-character groups
// separated by spaces for easier manual entry into authenticator apps.
func FormatTOTPSecretForDisplay(secretB32 string) string {
	cleaned := normalizeBase32Secret(secretB32)
	if cleaned == "" {
		return ""
	}
	var parts []string
	for i := 0; i < len(cleaned); i += 4 {
		end := i + 4
		if end > len(cleaned) {
			end = len(cleaned)
		}
		parts = append(parts, cleaned[i:end])
	}
	return strings.Join(parts, " ")
}

// BuildOTPAuthURI constructs a standard otpauth://totp/... URI for RFC 6238
// HMAC-SHA1, 6-digit, 30-second TOTP enrollment.
func BuildOTPAuthURI(issuer, account, secretB32 string) (string, error) {
	if _, err := ValidateTOTPSecret(secretB32); err != nil {
		return "", err
	}
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = TOTPIssuer
	}
	account = strings.TrimSpace(account)
	if account == "" {
		return "", errors.New("auth: TOTP account name is required")
	}

	cleanedSecret := normalizeBase32Secret(secretB32)
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)

	params := url.Values{}
	params.Set("secret", cleanedSecret)
	params.Set("issuer", issuer)
	params.Set("algorithm", TOTPAlgorithm)
	params.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	params.Set("period", fmt.Sprintf("%d", TOTPPeriodSeconds))

	return "otpauth://totp/" + label + "?" + params.Encode(), nil
}

// TOTPTimeStep returns the RFC 6238 counter step for time at.
func TOTPTimeStep(at time.Time) int64 {
	return at.UTC().Unix() / TOTPPeriodSeconds
}

// GenerateTOTPCode computes the 6-digit RFC 6238 TOTP code for secretB32 at time at.
func GenerateTOTPCode(secretB32 string, at time.Time) (string, error) {
	key, err := ValidateTOTPSecret(secretB32)
	if err != nil {
		return "", err
	}
	return generateTOTPAtStep(key, TOTPTimeStep(at)), nil
}

func generateTOTPAtStep(key []byte, step int64) string {
	if step < 0 {
		step = 0
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	code := truncated % 1000000
	return fmt.Sprintf("%06d", code)
}

// NormalizeTOTPCode strips whitespace and hyphens and checks that the result
// is exactly 6 ASCII digits.
func NormalizeTOTPCode(input string) (string, bool) {
	var b strings.Builder
	b.Grow(TOTPDigits)
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return "", false
		}
		b.WriteByte(c)
		if b.Len() > TOTPDigits {
			return "", false
		}
	}
	if b.Len() != TOTPDigits {
		return "", false
	}
	return b.String(), true
}

// VerifyTOTPCode verifies a 6-digit TOTP code against secretB32 at time at,
// accepting +/- 1 time step of clock skew (+/- 30s) and rejecting +/- 2 or more.
// On success it returns the matched time step so callers can prevent replay.
func VerifyTOTPCode(secretB32, code string, at time.Time) (matchedStep int64, ok bool) {
	normalized, validFormat := NormalizeTOTPCode(code)
	if !validFormat {
		return 0, false
	}
	key, err := ValidateTOTPSecret(secretB32)
	if err != nil {
		return 0, false
	}

	baseStep := TOTPTimeStep(at)
	codeBytes := []byte(normalized)

	var foundStep int64
	found := false
	for delta := int64(-TOTPSkewSteps); delta <= TOTPSkewSteps; delta++ {
		step := baseStep + delta
		if step < 0 {
			continue
		}
		expected := generateTOTPAtStep(key, step)
		if subtle.ConstantTimeCompare(codeBytes, []byte(expected)) == 1 {
			if !found {
				found = true
				foundStep = step
			}
		}
	}
	return foundStep, found
}

// TOTPReplayGuard tracks the highest accepted TOTP time step per user so a
// valid TOTP code cannot be replayed within its acceptance window (or with an
// earlier skewed step) per RFC 6238 Section 5.2.
type TOTPReplayGuard struct {
	mu       sync.Mutex
	lastStep map[string]int64
}

// NewTOTPReplayGuard constructs a new TOTPReplayGuard.
func NewTOTPReplayGuard() *TOTPReplayGuard {
	return &TOTPReplayGuard{
		lastStep: make(map[string]int64),
	}
}

// VerifyAndConsume verifies code against secretB32 at time at and atomically
// checks/updates the user's last accepted time step to reject replays.
// Returns (step, true, false) on fresh match; (step, false, true) on replay;
// (0, false, false) on invalid code.
func (g *TOTPReplayGuard) VerifyAndConsume(username, secretB32, code string, at time.Time) (step int64, ok bool, replayed bool) {
	matchedStep, valid := VerifyTOTPCode(secretB32, code, at)
	if !valid {
		return 0, false, false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if prev, exists := g.lastStep[username]; exists && matchedStep <= prev {
		return matchedStep, false, true
	}
	if len(g.lastStep) >= maxTOTPReplayEntries {
		clear(g.lastStep)
	}
	g.lastStep[username] = matchedStep
	return matchedStep, true, false
}

// MarkStepUsed records step as used for username (for example, when enrollment
// is confirmed so the enrollment code cannot immediately be replayed at login).
func (g *TOTPReplayGuard) MarkStepUsed(username string, step int64) {
	if username == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	if prev, exists := g.lastStep[username]; !exists || step > prev {
		if len(g.lastStep) >= maxTOTPReplayEntries {
			clear(g.lastStep)
		}
		g.lastStep[username] = step
	}
}

// ResetUser clears replay tracking for username (e.g. when 2FA is disabled or re-enrolled).
func (g *TOTPReplayGuard) ResetUser(username string) {
	g.mu.Lock()
	delete(g.lastStep, username)
	g.mu.Unlock()
}

// LoadLastSteps seeds the guard from persisted per-user highest accepted
// steps (read from the auth store) so replay protection survives auth-store
// reloads and process restarts. Entries already in memory are kept at the
// maximum (the marker is monotonic); empty usernames and negative steps are
// ignored.
func (g *TOTPReplayGuard) LoadLastSteps(steps map[string]int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for username, step := range steps {
		acct := normalizeAccountKey(username)
		if acct == "" || step < 0 {
			continue
		}
		if prev, exists := g.lastStep[acct]; !exists || step > prev {
			g.lastStep[acct] = step
		}
	}
}

// Clear clears all tracked replay entries.
func (g *TOTPReplayGuard) Clear() {
	g.mu.Lock()
	clear(g.lastStep)
	g.mu.Unlock()
}

// PendingTOTPEnrollment holds an unconfirmed TOTP secret bound to an
// authenticated browser session until the user confirms with a valid code.
type PendingTOTPEnrollment struct {
	Username  string
	Secret    secret.Secret
	URI       secret.Secret
	CreatedAt time.Time
	ExpiresAt time.Time
}

// TOTPEnrollmentStore manages bounded, short-lived pending TOTP enrollments in
// memory, keyed by authenticated session ID.
type TOTPEnrollmentStore struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	now        func() time.Time
	entries    map[string]PendingTOTPEnrollment
}

// NewTOTPEnrollmentStore creates an in-memory pending TOTP enrollment store.
func NewTOTPEnrollmentStore(ttl time.Duration, now func() time.Time) *TOTPEnrollmentStore {
	if ttl <= 0 {
		ttl = TOTPEnrollmentTTL
	}
	if now == nil {
		now = time.Now
	}
	return &TOTPEnrollmentStore{
		ttl:        ttl,
		maxEntries: maxTOTPEnrollments,
		now:        now,
		entries:    make(map[string]PendingTOTPEnrollment),
	}
}

// Start generates a new pending TOTP secret and otpauth URI bound to sessionID
// and username.
func (s *TOTPEnrollmentStore) Start(sessionID, username string) (PendingTOTPEnrollment, error) {
	if sessionID == "" || username == "" {
		return PendingTOTPEnrollment{}, ErrTOTPEnrollmentExpired
	}
	secB32, err := GenerateTOTPSecret()
	if err != nil {
		return PendingTOTPEnrollment{}, err
	}
	uri, err := BuildOTPAuthURI(TOTPIssuer, username, secB32)
	if err != nil {
		return PendingTOTPEnrollment{}, err
	}

	now := s.now()
	entry := PendingTOTPEnrollment{
		Username:  username,
		Secret:    secret.New(secB32),
		URI:       secret.New(uri),
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(now)
	if len(s.entries) >= s.maxEntries {
		s.evictOldestLocked()
	}
	s.entries[sessionID] = entry
	return entry, nil
}

// Get returns the active pending enrollment for sessionID and username if not expired.
func (s *TOTPEnrollmentStore) Get(sessionID, username string) (PendingTOTPEnrollment, bool) {
	if sessionID == "" || username == "" {
		return PendingTOTPEnrollment{}, false
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[sessionID]
	if !ok {
		return PendingTOTPEnrollment{}, false
	}
	if !now.Before(entry.ExpiresAt) {
		delete(s.entries, sessionID)
		return PendingTOTPEnrollment{}, false
	}
	if entry.Username != username {
		return PendingTOTPEnrollment{}, false
	}
	return entry, true
}

// Delete removes the pending enrollment for sessionID.
func (s *TOTPEnrollmentStore) Delete(sessionID string) {
	s.mu.Lock()
	delete(s.entries, sessionID)
	s.mu.Unlock()
}

// ClearUser removes all pending enrollments for username.
func (s *TOTPEnrollmentStore) ClearUser(username string) {
	s.mu.Lock()
	for id, e := range s.entries {
		if e.Username == username {
			delete(s.entries, id)
		}
	}
	s.mu.Unlock()
}

// Clear removes all pending enrollments.
func (s *TOTPEnrollmentStore) Clear() {
	s.mu.Lock()
	clear(s.entries)
	s.mu.Unlock()
}

func (s *TOTPEnrollmentStore) pruneExpiredLocked(now time.Time) {
	for id, e := range s.entries {
		if !now.Before(e.ExpiresAt) {
			delete(s.entries, id)
		}
	}
}

func (s *TOTPEnrollmentStore) evictOldestLocked() {
	var oldestID string
	var oldest time.Time
	first := true
	for id, e := range s.entries {
		if first || e.CreatedAt.Before(oldest) {
			oldestID = id
			oldest = e.CreatedAt
			first = false
		}
	}
	if !first {
		delete(s.entries, oldestID)
	}
}
