package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"
)

// virtualAuthenticator simulates an ECDSA P-256 FIDO2/WebAuthn authenticator
// producing valid CBOR/COSE attestation objects and signed assertions.
type virtualAuthenticator struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	aaguid     [16]byte
	signCount  uint32
	backupElig bool
	backupStat bool
}

func newVirtualAuthenticator(t *testing.T, username string, initialSignCount uint32) *virtualAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &virtualAuthenticator{
		key:        key,
		credID:     credID,
		userHandle: WebAuthnUserHandle(username),
		signCount:  initialSignCount,
		backupElig: true,
		backupStat: true,
	}
}

func (v *virtualAuthenticator) makeRegistrationResponse(t *testing.T, challengeB64, rpID, origin string, userVerified bool) []byte {
	t.Helper()
	pubBytes, err := v.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		t.Fatalf("unexpected P-256 public key encoding length %d", len(pubBytes))
	}
	coseKey := map[int]any{
		1:  2,  // kty: EC2
		3:  -7, // alg: ES256
		-1: 1,  // crv: P-256
		-2: pubBytes[1:33],
		-3: pubBytes[33:65],
	}
	coseBytes, err := cbor.Marshal(coseKey)
	if err != nil {
		t.Fatal(err)
	}

	rpHash := sha256.Sum256([]byte(rpID))
	var flags byte = 0x01 | 0x40 // UP | AT
	if userVerified {
		flags |= 0x04 // UV
	}
	if v.backupElig {
		flags |= 0x08 // BE
	}
	if v.backupStat {
		flags |= 0x10 // BS
	}

	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], v.signCount)
	authData = append(authData, sc[:]...)
	authData = append(authData, v.aaguid[:]...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(v.credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, v.credID...)
	authData = append(authData, coseBytes...)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	if err != nil {
		t.Fatal(err)
	}
	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   challengeB64,
		"origin":      origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(v.credID)
	body, err := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"transports":        []string{"internal"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func (v *virtualAuthenticator) makeAssertionResponse(t *testing.T, challengeB64, rpID, origin string, signCount uint32, userVerified bool) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	var flags byte = 0x01 // UP
	if userVerified {
		flags |= 0x04 // UV
	}
	if v.backupElig {
		flags |= 0x08 // BE
	}
	if v.backupStat {
		flags |= 0x10 // BS
	}

	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData = append(authData, sc[:]...)

	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challengeB64,
		"origin":      origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, v.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(v.credID)
	body, err := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString(v.userHandle),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestValidatePasskeyConfig(t *testing.T) {
	validCases := []PasskeyConfig{
		{
			RPID:      "upyard.example.com",
			RPOrigins: []string{"https://upyard.example.com"},
		},
		{
			RPID:          "example.com",
			RPOrigins:     []string{"https://upyard.example.com", "https://status.example.com:8443"},
			RPDisplayName: "Upyard Prod",
		},
		{
			RPID:      "localhost",
			RPOrigins: []string{"http://localhost:8080"},
		},
		{
			RPID:      "127.0.0.1",
			RPOrigins: []string{"http://127.0.0.1:8080"},
		},
		{
			RPID:      "::1",
			RPOrigins: []string{"http://[::1]:8080"},
		},
	}

	for _, tc := range validCases {
		got, err := ValidatePasskeyConfig(tc)
		if err != nil {
			t.Errorf("ValidatePasskeyConfig(%+v) unexpected error: %v", tc, err)
			continue
		}
		if got.RPDisplayName == "" {
			t.Errorf("expected default RPDisplayName for %+v", tc)
		}
	}

	invalidCases := []struct {
		name string
		cfg  PasskeyConfig
	}{
		{"empty rp_id", PasskeyConfig{RPID: "", RPOrigins: []string{"https://upyard.example.com"}}},
		{"rp_id with scheme", PasskeyConfig{RPID: "https://upyard.example.com", RPOrigins: []string{"https://upyard.example.com"}}},
		{"rp_id with port", PasskeyConfig{RPID: "localhost:8080", RPOrigins: []string{"http://localhost:8080"}}},
		{"empty origins", PasskeyConfig{RPID: "upyard.example.com", RPOrigins: nil}},
		{"plain http non-localhost domain", PasskeyConfig{RPID: "upyard.example.com", RPOrigins: []string{"http://upyard.example.com"}}},
		{"plain http non-localhost ip", PasskeyConfig{RPID: "192.168.1.5", RPOrigins: []string{"http://192.168.1.5:8080"}}},
		{"origin host mismatch", PasskeyConfig{RPID: "upyard.example.com", RPOrigins: []string{"https://other.example.com"}}},
		{"origin lookalike suffix mismatch", PasskeyConfig{RPID: "upyard.example.com", RPOrigins: []string{"https://evil-upyard.example.com"}}},
		{"origin with path", PasskeyConfig{RPID: "upyard.example.com", RPOrigins: []string{"https://upyard.example.com/login"}}},
		{"origin with userinfo", PasskeyConfig{RPID: "upyard.example.com", RPOrigins: []string{"https://user@upyard.example.com"}}},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidatePasskeyConfig(tc.cfg); !errors.Is(err, ErrInvalidPasskeyConfig) {
				t.Errorf("ValidatePasskeyConfig(%s): got %v, want ErrInvalidPasskeyConfig", tc.name, err)
			}
		})
	}
}

func TestPasskeyManagerRegistrationAssertionChallengesOriginAndCloneDetection(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	const rpID = "upyard.example.com"
	const origin = "https://upyard.example.com"

	mgr, err := NewPasskeyManager(PasskeyConfig{
		RPID:          rpID,
		RPOrigins:     []string{origin},
		RPDisplayName: "Upyard",
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewPasskeyManager: %v", err)
	}

	dev := newVirtualAuthenticator(t, "admin", 5)

	// 1. Origin mismatch during registration -> ErrPasskeyOriginMismatch, and challenge consumed (single-use).
	tok1, opts1, err := mgr.BeginRegistration("admin", "sess-1", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	badOriginAtt := dev.makeRegistrationResponse(t, opts1.Response.Challenge.String(), rpID, "https://phish.example.com", true)
	if _, err := mgr.FinishRegistration("admin", "sess-1", tok1, nil, badOriginAtt); !errors.Is(err, ErrPasskeyOriginMismatch) {
		t.Fatalf("wrong origin registration: got %v, want ErrPasskeyOriginMismatch", err)
	}
	goodAttReuse := dev.makeRegistrationResponse(t, opts1.Response.Challenge.String(), rpID, origin, true)
	if _, err := mgr.FinishRegistration("admin", "sess-1", tok1, nil, goodAttReuse); !errors.Is(err, ErrPasskeyChallenge) {
		t.Fatalf("challenge reuse after failure: got %v, want ErrPasskeyChallenge", err)
	}

	// 2. Session binding enforced: another session cannot consume tok2.
	tok2, opts2, err := mgr.BeginRegistration("admin", "sess-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	goodAtt2 := dev.makeRegistrationResponse(t, opts2.Response.Challenge.String(), rpID, origin, true)
	if _, err := mgr.FinishRegistration("admin", "sess-OTHER", tok2, nil, goodAtt2); !errors.Is(err, ErrPasskeyChallenge) {
		t.Fatalf("wrong session binding: got %v, want ErrPasskeyChallenge", err)
	}

	// 3. Missing user verification rejected.
	tokUV, optsUV, err := mgr.BeginRegistration("admin", "sess-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	noUVAtt := dev.makeRegistrationResponse(t, optsUV.Response.Challenge.String(), rpID, origin, false)
	if _, err := mgr.FinishRegistration("admin", "sess-1", tokUV, nil, noUVAtt); !errors.Is(err, ErrPasskeyUserVerified) {
		t.Fatalf("no-UV registration: got %v, want ErrPasskeyUserVerified", err)
	}

	// 4. Expired challenge (> 5 min) rejected.
	tokExp, optsExp, err := mgr.BeginRegistration("admin", "sess-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(PasskeyChallengeTTL + time.Second)
	expAtt := dev.makeRegistrationResponse(t, optsExp.Response.Challenge.String(), rpID, origin, true)
	if _, err := mgr.FinishRegistration("admin", "sess-1", tokExp, nil, expAtt); !errors.Is(err, ErrPasskeyChallenge) {
		t.Fatalf("expired challenge: got %v, want ErrPasskeyChallenge", err)
	}

	// 5. Valid registration succeeds.
	tokOK, optsOK, err := mgr.BeginRegistration("admin", "sess-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	attOK := dev.makeRegistrationResponse(t, optsOK.Response.Challenge.String(), rpID, origin, true)
	cred, err := mgr.FinishRegistration("admin", "sess-1", tokOK, nil, attOK)
	if err != nil {
		t.Fatalf("FinishRegistration failed: %v", err)
	}
	if cred.Authenticator.SignCount != 5 {
		t.Fatalf("initial SignCount = %d, want 5", cred.Authenticator.SignCount)
	}

	storedCreds := []webauthn.Credential{*cred}
	lookup := func(rawID, _ []byte) (string, []webauthn.Credential, error) {
		return "admin", storedCreds, nil
	}

	// 6. Assertion with mismatched origin rejected with ErrPasskeyOriginMismatch.
	lTokBadOrigin, lOptsBadOrigin, err := mgr.BeginLogin("csrf-1")
	if err != nil {
		t.Fatal(err)
	}
	assertBadOrigin := dev.makeAssertionResponse(t, lOptsBadOrigin.Response.Challenge.String(), rpID, "https://wrong.example.com", 6, true)
	if _, _, err := mgr.FinishLogin("csrf-1", lTokBadOrigin, assertBadOrigin, lookup); !errors.Is(err, ErrPasskeyOriginMismatch) {
		t.Fatalf("wrong origin assertion: got %v, want ErrPasskeyOriginMismatch", err)
	}

	// 7. Valid assertion with increasing sign count (6 > 5) succeeds.
	lTokOK, lOptsOK, err := mgr.BeginLogin("csrf-1")
	if err != nil {
		t.Fatal(err)
	}
	assertOK := dev.makeAssertionResponse(t, lOptsOK.Response.Challenge.String(), rpID, origin, 6, true)
	user, updatedCred, err := mgr.FinishLogin("csrf-1", lTokOK, assertOK, lookup)
	if err != nil {
		t.Fatalf("FinishLogin failed: %v", err)
	}
	if user != "admin" || updatedCred.Authenticator.SignCount != 6 {
		t.Fatalf("unexpected login result: user=%q signCount=%d", user, updatedCred.Authenticator.SignCount)
	}
	storedCreds[0] = *updatedCred

	// 8. Replaying the same login challenge fails.
	if _, _, err := mgr.FinishLogin("csrf-1", lTokOK, assertOK, lookup); !errors.Is(err, ErrPasskeyChallenge) {
		t.Fatalf("replaying login challenge: got %v, want ErrPasskeyChallenge", err)
	}

	// 9. Sign count rollback (5 < 6) or equal (6 == 6) triggers ErrPasskeyCloned and still returns matchedUser for auditing.
	for _, badCount := range []uint32{0, 5, 6} {
		lt, lo, err := mgr.BeginLogin("csrf-2")
		if err != nil {
			t.Fatal(err)
		}
		a := dev.makeAssertionResponse(t, lo.Response.Challenge.String(), rpID, origin, badCount, true)
		clonedUser, _, err := mgr.FinishLogin("csrf-2", lt, a, lookup)
		if !errors.Is(err, ErrPasskeyCloned) || clonedUser != "admin" {
			t.Fatalf("sign count %d (stored 6): user=%q err=%v, want (admin, ErrPasskeyCloned)", badCount, clonedUser, err)
		}
	}

	// 10. Wrong RP ID hash is explicitly rejected on BOTH registration and assertion.
	tokBadRP, optsBadRP, err := mgr.BeginRegistration("admin", "sess-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	attBadRP := dev.makeRegistrationResponse(t, optsBadRP.Response.Challenge.String(), "evil.example.com", origin, true)
	if _, err := mgr.FinishRegistration("admin", "sess-1", tokBadRP, nil, attBadRP); !errors.Is(err, ErrPasskeyRPIDMismatch) {
		t.Fatalf("wrong RP ID hash registration: got %v, want ErrPasskeyRPIDMismatch", err)
	}

	ltBadRP, loBadRP, err := mgr.BeginLogin("csrf-rp")
	if err != nil {
		t.Fatal(err)
	}
	assertBadRP := dev.makeAssertionResponse(t, loBadRP.Response.Challenge.String(), "evil.example.com", origin, 7, true)
	if _, _, err := mgr.FinishLogin("csrf-rp", ltBadRP, assertBadRP, lookup); !errors.Is(err, ErrPasskeyRPIDMismatch) {
		t.Fatalf("wrong RP ID hash assertion: got %v, want ErrPasskeyRPIDMismatch", err)
	}

	// 11. Step-up passkey re-authentication verifies origin, RP ID hash, UV, and sign count.
	rTok, rOpts, err := mgr.BeginReauthForOrigin("admin", "sess-1", storedCreds, origin)
	if err != nil {
		t.Fatalf("BeginReauthForOrigin: %v", err)
	}
	reauthAssert := dev.makeAssertionResponse(t, rOpts.Response.Challenge.String(), rpID, origin, 7, true)
	reauthCred, err := mgr.FinishReauth("admin", "sess-1", rTok, storedCreds, reauthAssert)
	if err != nil || reauthCred.Authenticator.SignCount != 7 {
		t.Fatalf("FinishReauth: cred=%v err=%v", reauthCred, err)
	}
}

func TestDerivePasskeyFromPublicURLAndLocalhostOnlyMode(t *testing.T) {
	rpID, origin, err := DerivePasskeyFromPublicURL("https://Upyard.Example.com:8443/")
	if err != nil || rpID != "upyard.example.com" || origin != "https://upyard.example.com:8443" {
		t.Fatalf("DerivePasskeyFromPublicURL(https): rpID=%q origin=%q err=%v", rpID, origin, err)
	}
	rpID, origin, err = DerivePasskeyFromPublicURL("http://localhost:8080")
	if err != nil || rpID != "localhost" || origin != "http://localhost:8080" {
		t.Fatalf("DerivePasskeyFromPublicURL(localhost): rpID=%q origin=%q err=%v", rpID, origin, err)
	}
	if _, _, err := DerivePasskeyFromPublicURL("http://upyard.example.com"); err == nil {
		t.Fatal("expected plain http non-localhost public_url to fail")
	}
	if _, _, err := DerivePasskeyFromPublicURL("https://upyard.example.com/subpath"); err == nil {
		t.Fatal("expected public_url with path to fail")
	}

	// LocalhostOnly mode allows localhost, 127.0.0.1, and ::1, and rejects any other origin.
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	mgr, err := NewPasskeyManager(PasskeyConfig{LocalhostOnly: true}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewPasskeyManager(LocalhostOnly): %v", err)
	}
	if !mgr.LocalhostOnly() {
		t.Fatal("expected LocalhostOnly() == true")
	}
	for _, allowed := range []string{"http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "https://localhost"} {
		if !mgr.IsAllowedOrigin(allowed) {
			t.Errorf("LocalhostOnly IsAllowedOrigin(%q) = false, want true", allowed)
		}
	}
	for _, denied := range []string{"https://upyard.example.com", "http://192.168.1.10:8080", "https://evil.local"} {
		if mgr.IsAllowedOrigin(denied) {
			t.Errorf("LocalhostOnly IsAllowedOrigin(%q) = true, want false", denied)
		}
		if _, _, err := mgr.BeginLoginForOrigin("csrf", denied); !errors.Is(err, ErrPasskeyLocalhostOnly) {
			t.Errorf("BeginLoginForOrigin(%q): got %v, want ErrPasskeyLocalhostOnly", denied, err)
		}
	}

	// Full registration + login ceremony works on http://localhost:8080 in LocalhostOnly mode.
	dev := newVirtualAuthenticator(t, "admin", 1)
	tok, opts, err := mgr.BeginRegistrationForOrigin("admin", "sess-local", nil, "http://localhost:8080")
	if err != nil {
		t.Fatalf("BeginRegistrationForOrigin(localhost): %v", err)
	}
	if opts.Response.RelyingParty.ID != "localhost" {
		t.Fatalf("RP ID = %q, want localhost", opts.Response.RelyingParty.ID)
	}
	att := dev.makeRegistrationResponse(t, opts.Response.Challenge.String(), "localhost", "http://localhost:8080", true)
	cred, err := mgr.FinishRegistration("admin", "sess-local", tok, nil, att)
	if err != nil {
		t.Fatalf("FinishRegistration(localhost): %v", err)
	}
	lt, lo, err := mgr.BeginLoginForOrigin("csrf-local", "http://localhost:8080")
	if err != nil {
		t.Fatalf("BeginLoginForOrigin(localhost): %v", err)
	}
	assertion := dev.makeAssertionResponse(t, lo.Response.Challenge.String(), "localhost", "http://localhost:8080", 2, true)
	user, _, err := mgr.FinishLogin("csrf-local", lt, assertion, func(_, _ []byte) (string, []webauthn.Credential, error) {
		return "admin", []webauthn.Credential{*cred}, nil
	})
	if err != nil || user != "admin" {
		t.Fatalf("FinishLogin(localhost): user=%q err=%v", user, err)
	}
}

func TestSessionPending2FAHook(t *testing.T) {
	store := NewSessionStore(time.Hour, 10, nil)
	tok, sess, err := store.CreateForUser("admin", SessionStatePending2FA, "passkey")
	if err != nil {
		t.Fatal(err)
	}
	if sess.IsAuthenticated() || !sess.IsPending2FA() {
		t.Fatalf("expected pending_2fa session state, got %+v", sess)
	}
	got, ok := store.Get(tok)
	if !ok || got.Username != "admin" || !got.IsPending2FA() || got.ID == "" {
		t.Fatalf("unexpected stored pending_2fa session: ok=%v sess=%+v", ok, got)
	}
}
