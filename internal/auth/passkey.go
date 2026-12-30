package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	// PasskeyChallengeTTL is the maximum lifetime of a WebAuthn ceremony challenge.
	PasskeyChallengeTTL = 5 * time.Minute
	// DefaultPasskeyRPDisplayName is the default Relying Party display name.
	DefaultPasskeyRPDisplayName = "Upyard"
	// DefaultMaxPasskeyChallenges bounds in-memory pending WebAuthn challenges.
	DefaultMaxPasskeyChallenges = 512

	// PasskeyKindRegister identifies a passkey registration ceremony.
	PasskeyKindRegister = "register"
	// PasskeyKindLogin identifies a passkey login (assertion) ceremony.
	PasskeyKindLogin = "login"
	// PasskeyKindReauth identifies a step-up passkey re-authentication ceremony.
	PasskeyKindReauth = "reauth"
)

// Sentinel errors for WebAuthn passkey configuration and ceremonies.
var (
	ErrPasskeyNotConfigured  = errors.New("auth: passkeys are not configured")
	ErrInvalidPasskeyConfig  = errors.New("auth: invalid passkey configuration")
	ErrPasskeyChallenge      = errors.New("auth: passkey challenge is invalid, expired, or already used")
	ErrPasskeyOriginMismatch = errors.New("auth: browser origin does not match configured passkey RP origins")
	ErrPasskeyRPIDMismatch   = errors.New("auth: authenticator RP ID hash does not match configured RP ID")
	ErrPasskeyLocalhostOnly  = errors.New("auth: passkeys are only available on localhost (localhost, 127.0.0.1, ::1) until public_url or auth.passkeys.rp_id/rp_origins is configured")
	ErrPasskeyVerification   = errors.New("auth: passkey verification failed")
	ErrPasskeyUserVerified   = errors.New("auth: passkey user verification is required")
	ErrPasskeyCloned         = errors.New("auth: passkey authenticator sign count rollback detected")
	ErrPasskeyNotFound       = errors.New("auth: passkey not found")
)

// PasskeyConfig pins Relying Party ID, allowed origins, and display name
// strictly from server configuration. RP ID and origins are NEVER derived
// from HTTP Host headers. When LocalhostOnly is true (no public_url and no
// explicit rp_id/rp_origins configured), passkeys work exclusively on the
// three fixed localhost hostnames (localhost, 127.0.0.1, ::1).
type PasskeyConfig struct {
	RPID          string
	RPOrigins     []string
	RPDisplayName string
	LocalhostOnly bool
}

// IsLocalhostHostname reports whether hostname (without port or IPv6 brackets)
// is localhost, 127.0.0.1, or ::1.
func IsLocalhostHostname(hostname string) bool {
	_, ok := canonicalLocalhostRPID(hostname)
	return ok
}

// canonicalLocalhostRPID returns the fixed constant RP ID ("localhost",
// "127.0.0.1", or "::1") iff hostname is one of the three localhost addresses.
func canonicalLocalhostRPID(hostname string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(hostname))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if h == "localhost" {
		return "localhost", true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if addr == netip.MustParseAddr("127.0.0.1") {
		return "127.0.0.1", true
	}
	if addr == netip.MustParseAddr("::1") {
		return "::1", true
	}
	return "", false
}

// ExtractHostname strips an optional port and IPv6 brackets from a Host header
// or host:port string.
func ExtractHostname(hostport string) string {
	trimmed := strings.TrimSpace(hostport)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(trimmed, "[]"))
}

// DerivePasskeyFromPublicURL validates a configured public_url (e.g.
// "https://upyard.example.com" or "http://localhost:8080") and derives the
// canonical WebAuthn RP ID and allowed origin from it.
func DerivePasskeyFromPublicURL(raw string) (rpID string, origin string, err error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimSuffix(trimmed, "/")
	normOrigin, hostname, err := normalizeAndValidatePasskeyOrigin(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid public_url: %w", err)
	}
	if addr, perr := netip.ParseAddr(hostname); perr == nil {
		addr = addr.Unmap()
		if addr != netip.MustParseAddr("127.0.0.1") && addr != netip.MustParseAddr("::1") {
			return "", "", fmt.Errorf("invalid public_url %q: passkeys require a domain name (only loopback IP 127.0.0.1 or ::1 is allowed for local testing)", raw)
		}
		hostname = addr.String()
	} else if !isValidDomainName(hostname) {
		return "", "", fmt.Errorf("invalid public_url %q: hostname %q is not a valid domain name", raw, hostname)
	}
	return hostname, normOrigin, nil
}

// ValidatePasskeyConfig validates and normalizes cfg.
//   - If LocalhostOnly is true, RPID and RPOrigins must be empty and passkeys
//     are restricted strictly to localhost, 127.0.0.1, and ::1.
//   - Otherwise, RPID must be a bare domain/hostname (or loopback IP 127.0.0.1 / ::1),
//     RPOrigins must be non-empty full origins (scheme://host[:port]), origins
//     must use https:// (except http://localhost, http://127.0.0.1, http://[::1]),
//     and every origin's hostname must equal RPID or be a subdomain of RPID.
func ValidatePasskeyConfig(cfg PasskeyConfig) (PasskeyConfig, error) {
	displayName := strings.TrimSpace(cfg.RPDisplayName)
	if displayName == "" {
		displayName = DefaultPasskeyRPDisplayName
	}
	if len([]rune(displayName)) > 64 {
		return PasskeyConfig{}, fmt.Errorf("%w: rp_display_name must be at most 64 characters", ErrInvalidPasskeyConfig)
	}
	for _, r := range displayName {
		if unicode.IsControl(r) {
			return PasskeyConfig{}, fmt.Errorf("%w: rp_display_name must not contain control characters", ErrInvalidPasskeyConfig)
		}
	}

	if cfg.LocalhostOnly {
		if strings.TrimSpace(cfg.RPID) != "" || len(cfg.RPOrigins) > 0 {
			return PasskeyConfig{}, fmt.Errorf("%w: localhost-only mode must not be combined with explicit rp_id or rp_origins", ErrInvalidPasskeyConfig)
		}
		return PasskeyConfig{
			RPDisplayName: displayName,
			LocalhostOnly: true,
		}, nil
	}

	rpID := strings.ToLower(strings.TrimSpace(cfg.RPID))
	if rpID == "" || len(rpID) > 253 {
		return PasskeyConfig{}, fmt.Errorf("%w: rp_id is required and must be a bare domain or hostname", ErrInvalidPasskeyConfig)
	}
	if strings.ContainsAny(rpID, "/ \t\r\n?#@[]") || strings.Contains(rpID, "://") {
		return PasskeyConfig{}, fmt.Errorf("%w: rp_id %q must be a bare domain or hostname without scheme, port, or path", ErrInvalidPasskeyConfig, cfg.RPID)
	}

	rpIDIsIP := false
	if addr, err := netip.ParseAddr(rpID); err == nil {
		addr = addr.Unmap()
		if addr != netip.MustParseAddr("127.0.0.1") && addr != netip.MustParseAddr("::1") {
			return PasskeyConfig{}, fmt.Errorf("%w: rp_id %q must be a domain name (only loopback IP 127.0.0.1 or ::1 is allowed for local testing)", ErrInvalidPasskeyConfig, cfg.RPID)
		}
		rpID = addr.String()
		rpIDIsIP = true
	} else {
		if strings.Contains(rpID, ":") {
			return PasskeyConfig{}, fmt.Errorf("%w: rp_id %q must not include a port", ErrInvalidPasskeyConfig, cfg.RPID)
		}
		if !isValidDomainName(rpID) {
			return PasskeyConfig{}, fmt.Errorf("%w: rp_id %q is not a valid domain or hostname", ErrInvalidPasskeyConfig, cfg.RPID)
		}
	}

	if len(cfg.RPOrigins) == 0 {
		return PasskeyConfig{}, fmt.Errorf("%w: rp_origins must contain at least one origin", ErrInvalidPasskeyConfig)
	}

	seen := make(map[string]struct{}, len(cfg.RPOrigins))
	origins := make([]string, 0, len(cfg.RPOrigins))
	for i, raw := range cfg.RPOrigins {
		norm, hostname, err := normalizeAndValidatePasskeyOrigin(raw)
		if err != nil {
			return PasskeyConfig{}, fmt.Errorf("%w: rp_origins[%d]: %v", ErrInvalidPasskeyConfig, i, err)
		}
		if !originHostMatchesRPID(hostname, rpID, rpIDIsIP) {
			return PasskeyConfig{}, fmt.Errorf("%w: rp_origins[%d] (%q) host %q does not equal or belong to a subdomain of rp_id %q", ErrInvalidPasskeyConfig, i, raw, hostname, rpID)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		origins = append(origins, norm)
	}

	return PasskeyConfig{
		RPID:          rpID,
		RPOrigins:     origins,
		RPDisplayName: displayName,
		LocalhostOnly: false,
	}, nil
}

func normalizeAndValidatePasskeyOrigin(raw string) (normalized string, hostname string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("origin must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid origin URL %q", raw)
	}
	if u.User != nil || u.Opaque != "" {
		return "", "", fmt.Errorf("origin %q must be scheme://host[:port] with no userinfo", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", "", fmt.Errorf("origin %q must include a host", raw)
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", "", fmt.Errorf("origin %q must not include a path, query, or fragment", raw)
	}
	if portStr := u.Port(); portStr != "" {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("origin %q has invalid port %q", raw, portStr)
		}
	}

	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	switch scheme {
	case "https":
		// Always allowed.
	case "http":
		if !IsLocalhostHostname(host) {
			return "", "", fmt.Errorf("plain http:// origin %q is rejected (passkeys require https://, except http://localhost, http://127.0.0.1, or http://[::1] for local testing)", raw)
		}
	default:
		return "", "", fmt.Errorf("unsupported origin scheme %q: must be https (or http for localhost/127.0.0.1/[::1])", u.Scheme)
	}

	normHost := strings.ToLower(u.Host)
	return scheme + "://" + normHost, host, nil
}

func normalizeLocalhostOrigin(raw string) (normOrigin string, rpID string, ok bool) {
	norm, hostname, err := normalizeAndValidatePasskeyOrigin(raw)
	if err != nil {
		return "", "", false
	}
	fixedRPID, isLocal := canonicalLocalhostRPID(hostname)
	if !isLocal {
		return "", "", false
	}
	return norm, fixedRPID, true
}

func originHostMatchesRPID(originHost, rpID string, rpIDIsIP bool) bool {
	if originHost == rpID {
		return true
	}
	if rpIDIsIP {
		return false
	}
	if _, err := netip.ParseAddr(originHost); err == nil {
		return false
	}
	return strings.HasSuffix(originHost, "."+rpID)
}

func isValidDomainName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// WebAuthnUserHandle derives a stable, opaque 32-byte WebAuthn user handle
// for username without exposing raw PII in authenticator storage.
func WebAuthnUserHandle(username string) []byte {
	sum := sha256.Sum256([]byte("upyard-webauthn-user-v1:" + username))
	return sum[:]
}

type webAuthnUserAdapter struct {
	username string
	creds    []webauthn.Credential
}

func (u webAuthnUserAdapter) WebAuthnID() []byte                         { return WebAuthnUserHandle(u.username) }
func (u webAuthnUserAdapter) WebAuthnName() string                       { return u.username }
func (u webAuthnUserAdapter) WebAuthnDisplayName() string                { return u.username }
func (u webAuthnUserAdapter) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// PasskeyChallenge holds an ephemeral, single-use in-memory WebAuthn ceremony
// challenge bound to its ceremony kind, RP ID, allowed origin (when localhost-only),
// and session/login binding.
type PasskeyChallenge struct {
	Kind          string
	Username      string
	BindingID     string
	RPID          string
	AllowedOrigin string // non-empty in LocalhostOnly mode to pin exact ceremony origin
	SessionData   webauthn.SessionData
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// PasskeyChallengeStore manages bounded, single-use, short-TTL in-memory
// WebAuthn challenges keyed by SHA-256 of the opaque challenge token.
type PasskeyChallengeStore struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	now        func() time.Time
	entries    map[[32]byte]PasskeyChallenge
}

// NewPasskeyChallengeStore creates an in-memory challenge store.
func NewPasskeyChallengeStore(ttl time.Duration, maxEntries int, now func() time.Time) *PasskeyChallengeStore {
	if ttl <= 0 {
		ttl = PasskeyChallengeTTL
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxPasskeyChallenges
	}
	if now == nil {
		now = time.Now
	}
	return &PasskeyChallengeStore{
		ttl:        ttl,
		maxEntries: maxEntries,
		now:        now,
		entries:    make(map[[32]byte]PasskeyChallenge),
	}
}

// Store records a new single-use challenge and returns its random opaque token.
func (s *PasskeyChallengeStore) Store(kind, username, bindingID, rpID, allowedOrigin string, data webauthn.SessionData) (string, error) {
	token, err := GenerateRandomToken()
	if err != nil {
		return "", err
	}
	// Clear library wall-clock expiry; we enforce expiry using our injected clock.
	data.Expires = time.Time{}
	data.UserVerification = protocol.VerificationRequired

	now := s.now()
	entry := PasskeyChallenge{
		Kind:          kind,
		Username:      username,
		BindingID:     bindingID,
		RPID:          rpID,
		AllowedOrigin: allowedOrigin,
		SessionData:   data,
		CreatedAt:     now,
		ExpiresAt:     now.Add(s.ttl),
	}
	key := sha256.Sum256([]byte(token))

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(now)
	if len(s.entries) >= s.maxEntries {
		s.evictOldestLocked()
	}
	s.entries[key] = entry
	return token, nil
}

// Consume atomically retrieves and deletes the challenge identified by token.
// It returns false if the token is unknown, expired, of the wrong kind, or
// does not match expectedBindingID. The entry is always deleted once matched
// by key so a challenge can never be replayed.
func (s *PasskeyChallengeStore) Consume(kind, token, expectedBindingID string) (PasskeyChallenge, bool) {
	if strings.TrimSpace(token) == "" {
		return PasskeyChallenge{}, false
	}
	key := sha256.Sum256([]byte(token))
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[key]
	if !ok {
		return PasskeyChallenge{}, false
	}
	// Always delete on first lookup to guarantee single-use semantics.
	delete(s.entries, key)

	if !now.Before(entry.ExpiresAt) {
		return PasskeyChallenge{}, false
	}
	if entry.Kind != kind {
		return PasskeyChallenge{}, false
	}
	if entry.BindingID != "" || expectedBindingID != "" {
		if !ConstantTimeEqual(entry.BindingID, expectedBindingID) {
			return PasskeyChallenge{}, false
		}
	}
	entry.SessionData.UserVerification = protocol.VerificationRequired
	entry.SessionData.Expires = time.Time{}
	return entry, true
}

// Clear deletes all pending challenges.
func (s *PasskeyChallengeStore) Clear() {
	s.mu.Lock()
	clear(s.entries)
	s.mu.Unlock()
}

func (s *PasskeyChallengeStore) pruneExpiredLocked(now time.Time) {
	for k, v := range s.entries {
		if !now.Before(v.ExpiresAt) {
			delete(s.entries, k)
		}
	}
}

func (s *PasskeyChallengeStore) evictOldestLocked() {
	var oldestKey [32]byte
	var oldestTime time.Time
	first := true
	for k, v := range s.entries {
		if first || v.CreatedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.CreatedAt
			first = false
		}
	}
	if !first {
		delete(s.entries, oldestKey)
	}
}

// PasskeyManager orchestrates WebAuthn passkey registration, discoverable
// login, and step-up re-authentication ceremonies pinned strictly to validated
// server configuration (or strictly localhost when LocalhostOnly is enabled).
type PasskeyManager struct {
	cfg           PasskeyConfig
	wa            *webauthn.WebAuthn // nil when cfg.LocalhostOnly is true
	allowedOrigin map[string]struct{}
	allowedHosts  map[string]struct{}
	challenges    *PasskeyChallengeStore
	now           func() time.Time
}

func newWebAuthnInstance(rpID, displayName string, origins []string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: displayName,
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
}

// NewPasskeyManager validates cfg, initializes go-webauthn with
// UserVerificationRequired, and creates an in-memory challenge store.
func NewPasskeyManager(cfg PasskeyConfig, now func() time.Time) (*PasskeyManager, error) {
	validated, err := ValidatePasskeyConfig(cfg)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}

	if validated.LocalhostOnly {
		return &PasskeyManager{
			cfg:        validated,
			challenges: NewPasskeyChallengeStore(PasskeyChallengeTTL, DefaultMaxPasskeyChallenges, now),
			now:        now,
		}, nil
	}

	wa, err := newWebAuthnInstance(validated.RPID, validated.RPDisplayName, validated.RPOrigins)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPasskeyConfig, err)
	}

	originMap := make(map[string]struct{}, len(validated.RPOrigins))
	hostMap := make(map[string]struct{}, len(validated.RPOrigins))
	for _, o := range validated.RPOrigins {
		originMap[o] = struct{}{}
		if u, perr := url.Parse(o); perr == nil {
			hostMap[strings.ToLower(u.Host)] = struct{}{}
			if u.Port() == "" {
				if u.Scheme == "https" {
					hostMap[strings.ToLower(u.Host)+":443"] = struct{}{}
				} else if u.Scheme == "http" {
					hostMap[strings.ToLower(u.Host)+":80"] = struct{}{}
				}
			}
		}
	}

	return &PasskeyManager{
		cfg:           validated,
		wa:            wa,
		allowedOrigin: originMap,
		allowedHosts:  hostMap,
		challenges:    NewPasskeyChallengeStore(PasskeyChallengeTTL, DefaultMaxPasskeyChallenges, now),
		now:           now,
	}, nil
}

// Config returns the validated, normalized PasskeyConfig.
func (m *PasskeyManager) Config() PasskeyConfig {
	return m.cfg
}

// LocalhostOnly reports whether this manager is operating in localhost-only mode
// because no public_url or explicit rp_id/rp_origins was configured.
func (m *PasskeyManager) LocalhostOnly() bool {
	return m.cfg.LocalhostOnly
}

// IsAllowedOrigin reports whether origin matches one of the configured
// auth.passkeys.rp_origins (or, in LocalhostOnly mode, is a valid localhost,
// 127.0.0.1, or ::1 origin).
func (m *PasskeyManager) IsAllowedOrigin(origin string) bool {
	if m.cfg.LocalhostOnly {
		_, _, ok := normalizeLocalhostOrigin(origin)
		return ok
	}
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	norm := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	_, ok := m.allowedOrigin[norm]
	return ok
}

// HostMatchesAllowedOrigin reports whether an HTTP Host header matches the
// host[:port] of at least one configured origin (or, in LocalhostOnly mode,
// is strictly localhost, 127.0.0.1, or ::1).
func (m *PasskeyManager) HostMatchesAllowedOrigin(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if m.cfg.LocalhostOnly {
		return IsLocalhostHostname(ExtractHostname(h))
	}
	_, ok := m.allowedHosts[h]
	return ok
}

// ClearChallenges drops all pending in-memory passkey challenges.
func (m *PasskeyManager) ClearChallenges() {
	m.challenges.Clear()
}

func (m *PasskeyManager) resolveCeremonyWA(requestOrigin string) (wa *webauthn.WebAuthn, rpID, pinnedOrigin string, err error) {
	if !m.cfg.LocalhostOnly {
		return m.wa, m.cfg.RPID, "", nil
	}
	normOrigin, fixedRPID, ok := normalizeLocalhostOrigin(requestOrigin)
	if !ok {
		return nil, "", "", ErrPasskeyLocalhostOnly
	}
	inst, err := newWebAuthnInstance(fixedRPID, m.cfg.RPDisplayName, []string{normOrigin})
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: %v", ErrInvalidPasskeyConfig, err)
	}
	return inst, fixedRPID, normOrigin, nil
}

func (m *PasskeyManager) verifyOriginAndRPIDHash(chal PasskeyChallenge, clientOrigin string, rpIDHash []byte) (*webauthn.WebAuthn, error) {
	normClientOrigin := strings.ToLower(strings.TrimSpace(clientOrigin))
	if m.cfg.LocalhostOnly {
		if chal.AllowedOrigin == "" || normClientOrigin != chal.AllowedOrigin {
			return nil, ErrPasskeyOriginMismatch
		}
	} else {
		if !m.IsAllowedOrigin(clientOrigin) {
			return nil, ErrPasskeyOriginMismatch
		}
	}

	expectedRPID := chal.RPID
	if expectedRPID == "" {
		expectedRPID = m.cfg.RPID
	}
	expectedHash := sha256.Sum256([]byte(expectedRPID))
	if len(rpIDHash) != len(expectedHash) || subtle.ConstantTimeCompare(rpIDHash, expectedHash[:]) != 1 {
		return nil, ErrPasskeyRPIDMismatch
	}

	if !m.cfg.LocalhostOnly {
		return m.wa, nil
	}
	return newWebAuthnInstance(expectedRPID, m.cfg.RPDisplayName, []string{chal.AllowedOrigin})
}

// BeginRegistration starts a passkey registration ceremony bound to username
// and sessionID using the configured RP ID and origins.
func (m *PasskeyManager) BeginRegistration(username, sessionID string, existingCreds []webauthn.Credential) (string, *protocol.CredentialCreation, error) {
	return m.BeginRegistrationForOrigin(username, sessionID, existingCreds, "")
}

// BeginRegistrationForOrigin starts a passkey registration ceremony. When explicit
// RP config is set, requestOrigin is never used to derive RP ID. When LocalhostOnly
// is true, requestOrigin must be a localhost/127.0.0.1/::1 origin.
func (m *PasskeyManager) BeginRegistrationForOrigin(username, sessionID string, existingCreds []webauthn.Credential, requestOrigin string) (string, *protocol.CredentialCreation, error) {
	if username == "" || sessionID == "" {
		return "", nil, ErrPasskeyChallenge
	}
	wa, rpID, pinnedOrigin, err := m.resolveCeremonyWA(requestOrigin)
	if err != nil {
		return "", nil, err
	}

	waUser := webAuthnUserAdapter{username: username, creds: existingCreds}
	exclusions := make([]protocol.CredentialDescriptor, 0, len(existingCreds))
	for _, c := range existingCreds {
		exclusions = append(exclusions, c.Descriptor())
	}

	creation, sessionData, err := wa.BeginRegistration(
		waUser,
		webauthn.WithExclusions(exclusions),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
	)
	if err != nil {
		return "", nil, err
	}
	sessionData.UserVerification = protocol.VerificationRequired

	tok, err := m.challenges.Store(PasskeyKindRegister, username, sessionID, rpID, pinnedOrigin, *sessionData)
	if err != nil {
		return "", nil, err
	}
	return tok, creation, nil
}

// FinishRegistration atomically consumes the single-use registration challenge
// bound to username and sessionID, verifies origin, RP ID hash, and user
// verification, and validates the WebAuthn attestation response.
func (m *PasskeyManager) FinishRegistration(username, sessionID, challengeToken string, existingCreds []webauthn.Credential, responseJSON []byte) (*webauthn.Credential, error) {
	if username == "" || sessionID == "" {
		return nil, ErrPasskeyChallenge
	}
	chal, ok := m.challenges.Consume(PasskeyKindRegister, challengeToken, sessionID)
	if !ok || chal.Username != username {
		return nil, ErrPasskeyChallenge
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(responseJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyVerification, err)
	}
	wa, err := m.verifyOriginAndRPIDHash(chal, parsed.Response.CollectedClientData.Origin, parsed.Response.AttestationObject.AuthData.RPIDHash)
	if err != nil {
		return nil, err
	}
	if !parsed.Response.AttestationObject.AuthData.Flags.HasUserVerified() {
		return nil, ErrPasskeyUserVerified
	}

	waUser := webAuthnUserAdapter{username: username, creds: existingCreds}
	cred, err := wa.CreateCredential(waUser, chal.SessionData, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyVerification, err)
	}
	return cred, nil
}

// BeginLogin starts a discoverable (usernameless) passkey assertion ceremony
// requiring user verification and bound to bindingID (such as the login CSRF token).
func (m *PasskeyManager) BeginLogin(bindingID string) (string, *protocol.CredentialAssertion, error) {
	return m.BeginLoginForOrigin(bindingID, "")
}

// BeginLoginForOrigin starts a discoverable passkey assertion ceremony.
// In explicit-config mode requestOrigin is never used to derive RP ID; in
// LocalhostOnly mode requestOrigin must be a localhost/127.0.0.1/::1 origin.
func (m *PasskeyManager) BeginLoginForOrigin(bindingID, requestOrigin string) (string, *protocol.CredentialAssertion, error) {
	wa, rpID, pinnedOrigin, err := m.resolveCeremonyWA(requestOrigin)
	if err != nil {
		return "", nil, err
	}
	assertion, sessionData, err := wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return "", nil, err
	}
	sessionData.UserVerification = protocol.VerificationRequired

	tok, err := m.challenges.Store(PasskeyKindLogin, "", bindingID, rpID, pinnedOrigin, *sessionData)
	if err != nil {
		return "", nil, err
	}
	return tok, assertion, nil
}

// PasskeyLookupFunc resolves a credential ID and optional user handle during
// discoverable passkey login, returning the matching username and that user's
// registered WebAuthn credentials.
type PasskeyLookupFunc func(rawID, userHandle []byte) (username string, creds []webauthn.Credential, err error)

// FinishLogin atomically consumes the single-use login challenge, validates the
// assertion (origin, RP ID hash, user verification, signature, and sign-count
// clone detection), and returns the authenticated username and updated credential.
// On ErrPasskeyCloned, matchedUser is still returned so callers can log and audit
// the affected account while rejecting the assertion.
func (m *PasskeyManager) FinishLogin(bindingID, challengeToken string, responseJSON []byte, lookup PasskeyLookupFunc) (string, *webauthn.Credential, error) {
	if lookup == nil {
		return "", nil, ErrPasskeyNotFound
	}
	chal, ok := m.challenges.Consume(PasskeyKindLogin, challengeToken, bindingID)
	if !ok {
		return "", nil, ErrPasskeyChallenge
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(responseJSON)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrPasskeyVerification, err)
	}
	wa, err := m.verifyOriginAndRPIDHash(chal, parsed.Response.CollectedClientData.Origin, parsed.Response.AuthenticatorData.RPIDHash)
	if err != nil {
		return "", nil, err
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return "", nil, ErrPasskeyUserVerified
	}

	var matchedUser string
	var storedSignCount uint32
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		username, creds, err := lookup(rawID, userHandle)
		if err != nil {
			return nil, err
		}
		if len(userHandle) > 0 {
			expected := WebAuthnUserHandle(username)
			if subtle.ConstantTimeCompare(userHandle, expected) != 1 {
				return nil, ErrPasskeyVerification
			}
		}
		for _, c := range creds {
			if subtle.ConstantTimeCompare(c.ID, rawID) == 1 {
				storedSignCount = c.Authenticator.SignCount
				break
			}
		}
		matchedUser = username
		return webAuthnUserAdapter{username: username, creds: creds}, nil
	}

	_, cred, err := wa.ValidatePasskeyLogin(handler, chal.SessionData, parsed)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrPasskeyVerification, err)
	}
	newSignCount := parsed.Response.AuthenticatorData.Counter
	if cred.Authenticator.CloneWarning || (storedSignCount > 0 && newSignCount <= storedSignCount) {
		return matchedUser, nil, ErrPasskeyCloned
	}
	return matchedUser, cred, nil
}

// BeginReauthForOrigin starts a step-up passkey assertion ceremony for an
// already signed-in user to re-authenticate before sensitive account actions.
func (m *PasskeyManager) BeginReauthForOrigin(username, sessionID string, creds []webauthn.Credential, requestOrigin string) (string, *protocol.CredentialAssertion, error) {
	if username == "" || sessionID == "" {
		return "", nil, ErrPasskeyChallenge
	}
	if len(creds) == 0 {
		return "", nil, ErrPasskeyNotFound
	}
	wa, rpID, pinnedOrigin, err := m.resolveCeremonyWA(requestOrigin)
	if err != nil {
		return "", nil, err
	}
	waUser := webAuthnUserAdapter{username: username, creds: creds}
	assertion, sessionData, err := wa.BeginLogin(
		waUser,
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return "", nil, err
	}
	sessionData.UserVerification = protocol.VerificationRequired

	tok, err := m.challenges.Store(PasskeyKindReauth, username, sessionID, rpID, pinnedOrigin, *sessionData)
	if err != nil {
		return "", nil, err
	}
	return tok, assertion, nil
}

// FinishReauth validates a step-up passkey assertion for username/sessionID,
// checking single-use challenge, origin, RP ID hash, user verification,
// signature, and sign-count regression.
func (m *PasskeyManager) FinishReauth(username, sessionID, challengeToken string, creds []webauthn.Credential, responseJSON []byte) (*webauthn.Credential, error) {
	if username == "" || sessionID == "" {
		return nil, ErrPasskeyChallenge
	}
	chal, ok := m.challenges.Consume(PasskeyKindReauth, challengeToken, sessionID)
	if !ok || chal.Username != username {
		return nil, ErrPasskeyChallenge
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(responseJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyVerification, err)
	}
	wa, err := m.verifyOriginAndRPIDHash(chal, parsed.Response.CollectedClientData.Origin, parsed.Response.AuthenticatorData.RPIDHash)
	if err != nil {
		return nil, err
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, ErrPasskeyUserVerified
	}

	var storedSignCount uint32
	for _, c := range creds {
		if subtle.ConstantTimeCompare(c.ID, parsed.RawID) == 1 {
			storedSignCount = c.Authenticator.SignCount
			break
		}
	}

	waUser := webAuthnUserAdapter{username: username, creds: creds}
	cred, err := wa.ValidateLogin(waUser, chal.SessionData, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyVerification, err)
	}
	newSignCount := parsed.Response.AuthenticatorData.Counter
	if cred.Authenticator.CloneWarning || (storedSignCount > 0 && newSignCount <= storedSignCount) {
		return nil, ErrPasskeyCloned
	}
	return cred, nil
}
