package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
)

type webVirtualAuth struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	signCount  uint32
}

func newWebVirtualAuth(t *testing.T, username string, initialSignCount uint32) *webVirtualAuth {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &webVirtualAuth{
		key:        key,
		credID:     credID,
		userHandle: auth.WebAuthnUserHandle(username),
		signCount:  initialSignCount,
	}
}

func pad32Bytes(b []byte) []byte {
	out := make([]byte, 32)
	if len(b) >= 32 {
		copy(out, b[len(b)-32:])
	} else {
		copy(out[32-len(b):], b)
	}
	return out
}

func (v *webVirtualAuth) registrationJSON(t *testing.T, challengeB64, rpID, origin string, uv bool) json.RawMessage {
	t.Helper()
	coseKey := map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: pad32Bytes(v.key.PublicKey.X.Bytes()),
		-3: pad32Bytes(v.key.PublicKey.Y.Bytes()),
	}
	coseBytes, err := cbor.Marshal(coseKey)
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(rpID))
	var flags byte = 0x01 | 0x40 | 0x08 | 0x10
	if uv {
		flags |= 0x04
	}
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], v.signCount)
	authData = append(authData, sc[:]...)
	authData = append(authData, make([]byte, 16)...)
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
	return json.RawMessage(body)
}

func (v *webVirtualAuth) assertionJSON(t *testing.T, challengeB64, rpID, origin string, signCount uint32, uv bool) json.RawMessage {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	var flags byte = 0x01 | 0x08 | 0x10
	if uv {
		flags |= 0x04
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
	return json.RawMessage(body)
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func doPasswordLogin(t *testing.T, h http.Handler, host, origin, username, password string) (sessionCookie *http.Cookie, accountCSRF string) {
	t.Helper()
	getReq := httptest.NewRequest(http.MethodGet, origin+"/login", nil)
	getReq.Host = host
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", getRec.Code)
	}
	loginCSRF := extractHiddenInput(t, getRec.Body.String(), "csrf_token")
	csrfCookie := findCookie(getRec.Result().Cookies(), cookieName(loginCSRFCookieName, getReq.TLS != nil))
	if csrfCookie == nil {
		t.Fatal("missing login CSRF cookie")
	}

	form := url.Values{}
	form.Set("csrf_token", loginCSRF)
	form.Set("username", username)
	form.Set("password", password)
	postReq := httptest.NewRequest(http.MethodPost, origin+"/login", strings.NewReader(form.Encode()))
	postReq.Host = host
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", origin)
	postReq.Header.Set("Sec-Fetch-Site", "same-origin")
	postReq.AddCookie(csrfCookie)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, body=%s", postRec.Code, postRec.Body.String())
	}
	sessCookie := findCookie(postRec.Result().Cookies(), cookieName(sessionCookieName, getReq.TLS != nil))
	if sessCookie == nil || sessCookie.Value == "" {
		t.Fatal("missing session cookie after login")
	}

	acctReq := httptest.NewRequest(http.MethodGet, origin+"/account", nil)
	acctReq.Host = host
	acctReq.AddCookie(sessCookie)
	acctRec := httptest.NewRecorder()
	h.ServeHTTP(acctRec, acctReq)
	if acctRec.Code != http.StatusOK {
		t.Fatalf("GET /account = %d", acctRec.Code)
	}
	acctCSRF := extractHiddenInput(t, acctRec.Body.String(), "csrf_token")
	return sessCookie, acctCSRF
}

func TestPasskeyEndToEndRegistrationLoginSignCountAndRemoval(t *testing.T) {
	now := time.Date(2026, 12, 28, 18, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash := fastPasswordHash(t, "test-pass-123")
	seedDoc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, seedDoc, now); err != nil {
		t.Fatal(err)
	}

	const rpID = "upyard.example.com"
	const origin = "https://upyard.example.com"
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			StoreFile:    storePath,
			SessionTTL:   time.Hour,
			CookieSecure: true,
			Passkeys: config.PasskeysConfig{
				Enabled:       true,
				RPID:          rpID,
				RPOrigins:     []string{origin},
				RPDisplayName: "Upyard",
			},
		},
	})
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	h := srv.Handler()

	// 1. Unauthenticated registration and account access must be rejected.
	for _, endpoint := range []string{"/account/passkeys/register/begin", "/account/passkeys/register/finish", "/account/passkeys/remove"} {
		req := httptest.NewRequest(http.MethodPost, origin+endpoint, strings.NewReader(`{}`))
		req.Host = rpID
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated POST %s = %d, want 401", endpoint, rec.Code)
		}
	}
	acctUnauth := httptest.NewRecorder()
	h.ServeHTTP(acctUnauth, httptest.NewRequest(http.MethodGet, origin+"/account", nil))
	if acctUnauth.Code != http.StatusSeeOther || acctUnauth.Header().Get("Location") != "/login" {
		t.Errorf("unauthenticated GET /account = %d loc=%q, want 303 /login", acctUnauth.Code, acctUnauth.Header().Get("Location"))
	}

	// 2. Log in with username + password to obtain an authenticated session.
	sessCookie, acctCSRF := doPasswordLogin(t, h, rpID, origin, "admin", "test-pass-123")

	// 3. Begin registration (CSRF enforced).
	badCSRFReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/begin", strings.NewReader(`{}`))
	badCSRFReq.Host = rpID
	badCSRFReq.Header.Set("Origin", origin)
	badCSRFReq.Header.Set("X-CSRF-Token", "wrong-token")
	badCSRFReq.AddCookie(sessCookie)
	badCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(badCSRFRec, badCSRFReq)
	if badCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("register/begin wrong CSRF = %d, want 403", badCSRFRec.Code)
	}

	crossOriginReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/begin", strings.NewReader(`{}`))
	crossOriginReq.Host = rpID
	crossOriginReq.Header.Set("Origin", "https://evil.example.com")
	crossOriginReq.Header.Set("X-CSRF-Token", acctCSRF)
	crossOriginReq.AddCookie(sessCookie)
	crossOriginRec := httptest.NewRecorder()
	h.ServeHTTP(crossOriginRec, crossOriginReq)
	if crossOriginRec.Code != http.StatusForbidden {
		t.Fatalf("register/begin cross-origin = %d, want 403", crossOriginRec.Code)
	}

	// 3. Begin registration requires re-authentication even within an existing session.
	noReauthReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/begin", strings.NewReader(`{}`))
	noReauthReq.Host = rpID
	noReauthReq.Header.Set("Origin", origin)
	noReauthReq.Header.Set("Sec-Fetch-Site", "same-origin")
	noReauthReq.Header.Set("X-CSRF-Token", acctCSRF)
	noReauthReq.AddCookie(sessCookie)
	noReauthRec := httptest.NewRecorder()
	h.ServeHTTP(noReauthRec, noReauthReq)
	if noReauthRec.Code != http.StatusUnauthorized || !strings.Contains(noReauthRec.Body.String(), "reauth_required") {
		t.Fatalf("register/begin without reauth = %d body=%s, want 401 reauth_required", noReauthRec.Code, noReauthRec.Body.String())
	}

	regBeginReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/begin", strings.NewReader(`{"password":"test-pass-123"}`))
	regBeginReq.Host = rpID
	regBeginReq.Header.Set("Content-Type", "application/json")
	regBeginReq.Header.Set("Origin", origin)
	regBeginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	regBeginReq.Header.Set("X-CSRF-Token", acctCSRF)
	regBeginReq.AddCookie(sessCookie)
	regBeginRec := httptest.NewRecorder()
	h.ServeHTTP(regBeginRec, regBeginReq)
	if regBeginRec.Code != http.StatusOK {
		t.Fatalf("register/begin = %d, body=%s", regBeginRec.Code, regBeginRec.Body.String())
	}
	assertSecurityHeaders(t, regBeginRec.Result(), true)

	var regBeginResp struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	if err := json.Unmarshal(regBeginRec.Body.Bytes(), &regBeginResp); err != nil {
		t.Fatalf("unmarshal register/begin: %v", err)
	}

	dev := newWebVirtualAuth(t, "admin", 10)
	attJSON := dev.registrationJSON(t, regBeginResp.Options.PublicKey.Challenge, rpID, origin, true)
	finBody, _ := json.Marshal(map[string]any{
		"challenge_token": regBeginResp.ChallengeToken,
		"name":            "Work YubiKey",
		"credential":      attJSON,
	})
	regFinReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/finish", bytes.NewReader(finBody))
	regFinReq.Host = rpID
	regFinReq.Header.Set("Content-Type", "application/json")
	regFinReq.Header.Set("Origin", origin)
	regFinReq.Header.Set("Sec-Fetch-Site", "same-origin")
	regFinReq.Header.Set("X-CSRF-Token", acctCSRF)
	regFinReq.AddCookie(sessCookie)
	regFinRec := httptest.NewRecorder()
	h.ServeHTTP(regFinRec, regFinReq)
	if regFinRec.Code != http.StatusOK {
		t.Fatalf("register/finish = %d, body=%s", regFinRec.Code, regFinRec.Body.String())
	}

	// Verify active session was NOT logged out by Upyard's own store write, and /account lists the passkey.
	acctAfterReq := httptest.NewRequest(http.MethodGet, origin+"/account", nil)
	acctAfterReq.Host = rpID
	acctAfterReq.AddCookie(sessCookie)
	acctAfterRec := httptest.NewRecorder()
	h.ServeHTTP(acctAfterRec, acctAfterReq)
	if acctAfterRec.Code != http.StatusOK {
		t.Fatalf("GET /account after register = %d", acctAfterRec.Code)
	}
	if !strings.Contains(acctAfterRec.Body.String(), "Work YubiKey") || !strings.Contains(acctAfterRec.Body.String(), "2026-12-28 18:00 UTC") {
		t.Errorf("account page missing registered passkey name or created date")
	}
	if !strings.Contains(acctAfterRec.Body.String(), `datetime="2026-12-28T18:00:00Z" title="2026-12-28T18:00:00Z"`) {
		t.Errorf("account page passkey created date missing exact UTC title")
	}

	// Verify backup created before rewrite and store file permissions are 0600.
	info, err := os.Stat(storePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}
	backups, _ := filepath.Glob(storePath + ".bak-*")
	if len(backups) < 1 {
		t.Fatalf("expected backup file before rewrite, found none")
	}

	// 4. Discoverable passkey login (without username/password!).
	loginGetReq := httptest.NewRequest(http.MethodGet, origin+"/login", nil)
	loginGetReq.Host = rpID
	loginGetRec := httptest.NewRecorder()
	h.ServeHTTP(loginGetRec, loginGetReq)
	if loginGetRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", loginGetRec.Code)
	}
	if !strings.Contains(loginGetRec.Body.String(), "Sign in with a passkey") || !strings.Contains(loginGetRec.Body.String(), "/static/passkeys.js") {
		t.Fatalf("login page missing passkey button or script")
	}
	loginCSRF := extractHiddenInput(t, loginGetRec.Body.String(), "csrf_token")
	loginCSRFCookie := findCookie(loginGetRec.Result().Cookies(), "__Host-upyard_csrf")

	// CSRF rejection on passkey login/begin.
	pkBadCSRF := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/begin", strings.NewReader(`{}`))
	pkBadCSRF.Host = rpID
	pkBadCSRF.Header.Set("Origin", origin)
	pkBadCSRF.Header.Set("X-CSRF-Token", "bad")
	pkBadCSRF.AddCookie(loginCSRFCookie)
	pkBadCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(pkBadCSRFRec, pkBadCSRF)
	if pkBadCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("login/passkey/begin bad CSRF = %d, want 403", pkBadCSRFRec.Code)
	}

	pkBeginReq := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/begin", strings.NewReader(`{}`))
	pkBeginReq.Host = rpID
	pkBeginReq.Header.Set("Origin", origin)
	pkBeginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	pkBeginReq.Header.Set("X-CSRF-Token", loginCSRF)
	pkBeginReq.AddCookie(loginCSRFCookie)
	pkBeginRec := httptest.NewRecorder()
	h.ServeHTTP(pkBeginRec, pkBeginReq)
	if pkBeginRec.Code != http.StatusOK {
		t.Fatalf("login/passkey/begin = %d, body=%s", pkBeginRec.Code, pkBeginRec.Body.String())
	}

	var pkBeginResp struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	if err := json.Unmarshal(pkBeginRec.Body.Bytes(), &pkBeginResp); err != nil {
		t.Fatal(err)
	}

	now = now.Add(time.Minute)
	assertJSON := dev.assertionJSON(t, pkBeginResp.Options.PublicKey.Challenge, rpID, origin, 11, true)
	pkFinBody, _ := json.Marshal(map[string]any{
		"challenge_token": pkBeginResp.ChallengeToken,
		"credential":      assertJSON,
	})
	pkFinReq := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/finish", bytes.NewReader(pkFinBody))
	pkFinReq.Host = rpID
	pkFinReq.Header.Set("Content-Type", "application/json")
	pkFinReq.Header.Set("Origin", origin)
	pkFinReq.Header.Set("Sec-Fetch-Site", "same-origin")
	pkFinReq.Header.Set("X-CSRF-Token", loginCSRF)
	pkFinReq.AddCookie(loginCSRFCookie)
	pkFinRec := httptest.NewRecorder()
	h.ServeHTTP(pkFinRec, pkFinReq)
	if pkFinRec.Code != http.StatusOK {
		t.Fatalf("login/passkey/finish = %d, body=%s", pkFinRec.Code, pkFinRec.Body.String())
	}
	pkSession := findCookie(pkFinRec.Result().Cookies(), "__Host-upyard_session")
	if pkSession == nil || pkSession.Value == "" || !pkSession.HttpOnly || !pkSession.Secure {
		t.Fatalf("expected hardened session cookie after passkey login, got %+v", pkSession)
	}

	// Verify dashboard is accessible with the passkey-issued session.
	dashReq := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	dashReq.Host = rpID
	dashReq.AddCookie(pkSession)
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("GET / with passkey session = %d", dashRec.Code)
	}

	// Verify sign_count was persisted to disk as 11.
	diskDoc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	pks, err := diskDoc.ListPasskeys("admin")
	if err != nil || len(pks) != 1 || pks[0].SignCount != 11 {
		t.Fatalf("expected persisted sign_count=11, got %+v (err=%v)", pks, err)
	}

	// 5. Replaying the exact same login challenge must be rejected.
	pkReplayReq := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/finish", bytes.NewReader(pkFinBody))
	pkReplayReq.Host = rpID
	pkReplayReq.Header.Set("Content-Type", "application/json")
	pkReplayReq.Header.Set("Origin", origin)
	pkReplayReq.Header.Set("X-CSRF-Token", loginCSRF)
	pkReplayReq.AddCookie(loginCSRFCookie)
	pkReplayRec := httptest.NewRecorder()
	h.ServeHTTP(pkReplayRec, pkReplayReq)
	if pkReplayRec.Code != http.StatusBadRequest {
		t.Fatalf("replayed challenge = %d, want 400", pkReplayRec.Code)
	}

	// 6. Cloned authenticator (sign count rollback 10 < 11) rejected.
	cloneBeginReq := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/begin", strings.NewReader(`{}`))
	cloneBeginReq.Host = rpID
	cloneBeginReq.Header.Set("Origin", origin)
	cloneBeginReq.Header.Set("X-CSRF-Token", loginCSRF)
	cloneBeginReq.AddCookie(loginCSRFCookie)
	cloneBeginRec := httptest.NewRecorder()
	h.ServeHTTP(cloneBeginRec, cloneBeginReq)
	var cloneBeginResp struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(cloneBeginRec.Body.Bytes(), &cloneBeginResp)
	cloneAssert := dev.assertionJSON(t, cloneBeginResp.Options.PublicKey.Challenge, rpID, origin, 10, true)
	cloneBody, _ := json.Marshal(map[string]any{
		"challenge_token": cloneBeginResp.ChallengeToken,
		"credential":      cloneAssert,
	})
	cloneFinReq := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/finish", bytes.NewReader(cloneBody))
	cloneFinReq.Host = rpID
	cloneFinReq.Header.Set("Content-Type", "application/json")
	cloneFinReq.Header.Set("Origin", origin)
	cloneFinReq.Header.Set("X-CSRF-Token", loginCSRF)
	cloneFinReq.AddCookie(loginCSRFCookie)
	cloneFinRec := httptest.NewRecorder()
	h.ServeHTTP(cloneFinRec, cloneFinReq)
	if cloneFinRec.Code != http.StatusUnauthorized || !strings.Contains(cloneFinRec.Body.String(), "cloned_authenticator") {
		t.Fatalf("cloned assertion = %d body=%s, want 401 cloned_authenticator", cloneFinRec.Code, cloneFinRec.Body.String())
	}

	// 7. Remove passkey requires re-authentication even within an existing session.
	acctForRemove := httptest.NewRequest(http.MethodGet, origin+"/account", nil)
	acctForRemove.Host = rpID
	acctForRemove.AddCookie(pkSession)
	acctForRemoveRec := httptest.NewRecorder()
	h.ServeHTTP(acctForRemoveRec, acctForRemove)
	pkCSRF := extractHiddenInput(t, acctForRemoveRec.Body.String(), "csrf_token")

	rmNoReauthForm := url.Values{}
	rmNoReauthForm.Set("csrf_token", pkCSRF)
	rmNoReauthForm.Set("credential_id", pks[0].ID)
	rmNoReauthReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/remove", strings.NewReader(rmNoReauthForm.Encode()))
	rmNoReauthReq.Host = rpID
	rmNoReauthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rmNoReauthReq.Header.Set("Origin", origin)
	rmNoReauthReq.AddCookie(pkSession)
	rmNoReauthRec := httptest.NewRecorder()
	h.ServeHTTP(rmNoReauthRec, rmNoReauthReq)
	if rmNoReauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /account/passkeys/remove without reauth = %d, want 401", rmNoReauthRec.Code)
	}

	rmForm := url.Values{}
	rmForm.Set("csrf_token", pkCSRF)
	rmForm.Set("credential_id", pks[0].ID)
	rmForm.Set("password", "test-pass-123")
	rmReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/remove", strings.NewReader(rmForm.Encode()))
	rmReq.Host = rpID
	rmReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rmReq.Header.Set("Origin", origin)
	rmReq.AddCookie(pkSession)
	rmRec := httptest.NewRecorder()
	h.ServeHTTP(rmRec, rmReq)
	if rmRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /account/passkeys/remove with password reauth = %d, want 303", rmRec.Code)
	}
	diskDoc2, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if pks2, _ := diskDoc2.ListPasskeys("admin"); len(pks2) != 0 {
		t.Fatalf("expected 0 passkeys after removal, got %d", len(pks2))
	}
}

func TestPasskeyOriginMismatchPlainHTTPAndRateLimiting(t *testing.T) {
	now := time.Date(2026, 12, 28, 19, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash := fastPasswordHash(t, "test-pass-456")
	seedDoc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, seedDoc, now); err != nil {
		t.Fatal(err)
	}

	const rpID = "upyard.example.com"
	const origin = "https://upyard.example.com"
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			StoreFile:    storePath,
			SessionTTL:   time.Hour,
			CookieSecure: false, // simulates plain HTTP deployment without TLS
			Passkeys: config.PasskeysConfig{
				Enabled:       true,
				RPID:          rpID,
				RPOrigins:     []string{origin},
				RPDisplayName: "Upyard",
			},
		},
	})
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	h := srv.Handler()

	// 1. Plain HTTP on non-localhost host shows clear message linking docs/reverse-proxy.md.
	plainReq := httptest.NewRequest(http.MethodGet, "http://upyard.example.com/login", nil)
	plainReq.Host = rpID
	plainRec := httptest.NewRecorder()
	h.ServeHTTP(plainRec, plainReq)
	if plainRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", plainRec.Code)
	}
	body := plainRec.Body.String()
	for _, want := range []string{"auth.passkeys.rp_id", "auth.passkeys.rp_origins", "HTTPS", "docs/reverse-proxy.md"} {
		if !strings.Contains(body, want) {
			t.Errorf("plain-HTTP login warning missing %q", want)
		}
	}

	// 2. Same-host plain HTTP Origin on passkey begin returns 400 with clear origin_mismatch message.
	loginCSRF := extractHiddenInput(t, body, "csrf_token")
	csrfCookie := findCookie(plainRec.Result().Cookies(), loginCSRFCookieName)

	badOriginReq := httptest.NewRequest(http.MethodPost, "http://upyard.example.com/login/passkey/begin", strings.NewReader(`{}`))
	badOriginReq.Host = rpID
	badOriginReq.Header.Set("Origin", "http://upyard.example.com")
	badOriginReq.Header.Set("X-CSRF-Token", loginCSRF)
	badOriginReq.AddCookie(csrfCookie)
	badOriginRec := httptest.NewRecorder()
	h.ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusBadRequest {
		t.Fatalf("plain-HTTP origin begin = %d, want 400", badOriginRec.Code)
	}
	for _, want := range []string{"origin_mismatch", "auth.passkeys.rp_id", "auth.passkeys.rp_origins", "docs/reverse-proxy.md"} {
		if !strings.Contains(badOriginRec.Body.String(), want) {
			t.Errorf("origin mismatch JSON missing %q: %s", want, badOriginRec.Body.String())
		}
	}

	// 3. Progressive delay on passkey finish (IP delay activates at 50 failures; never hard lockout).
	var delays []time.Duration
	srvTLS, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		LoginSleep: func(_ context.Context, d time.Duration) error {
			delays = append(delays, d)
			return nil
		},
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			StoreFile:    storePath,
			SessionTTL:   time.Hour,
			CookieSecure: true,
			Passkeys: config.PasskeysConfig{
				Enabled:       true,
				RPID:          rpID,
				RPOrigins:     []string{origin},
				RPDisplayName: "Upyard",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hTLS := srvTLS.Handler()

	lg := httptest.NewRequest(http.MethodGet, origin+"/login", nil)
	lg.Host = rpID
	lgRec := httptest.NewRecorder()
	hTLS.ServeHTTP(lgRec, lg)
	tok := extractHiddenInput(t, lgRec.Body.String(), "csrf_token")
	c := findCookie(lgRec.Result().Cookies(), "__Host-upyard_csrf")

	for i := 0; i < 50; i++ {
		r := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/finish", strings.NewReader(`{"challenge_token":"bogus","credential":{"id":"a"}}`))
		r.Host = rpID
		r.RemoteAddr = "198.51.100.77:5000"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", tok)
		r.AddCookie(c)
		rec := httptest.NewRecorder()
		hTLS.ServeHTTP(rec, r)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d hit hard lockout unexpectedly", i+1)
		}
	}
	// 51st attempt incurs 5s IP progressive delay (never hard lockout).
	r51 := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/finish", strings.NewReader(`{"challenge_token":"bogus","credential":{"id":"a"}}`))
	r51.Host = rpID
	r51.RemoteAddr = "198.51.100.77:5000"
	r51.Header.Set("Content-Type", "application/json")
	r51.Header.Set("Origin", origin)
	r51.Header.Set("X-CSRF-Token", tok)
	r51.AddCookie(c)
	rec51 := httptest.NewRecorder()
	hTLS.ServeHTTP(rec51, r51)
	if len(delays) != 1 || delays[0] != 5*time.Second {
		t.Fatalf("expected 5s IP progressive delay on 51st passkey attempt, got %v", delays)
	}
}

func TestPasskeyHTTPExpiredChallengeAndClientDataOriginMismatch(t *testing.T) {
	now := time.Date(2026, 12, 28, 21, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash := fastPasswordHash(t, "test-pass-789")
	seedDoc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, seedDoc, now); err != nil {
		t.Fatal(err)
	}

	const rpID = "upyard.example.com"
	const origin = "https://upyard.example.com"
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			StoreFile:    storePath,
			SessionTTL:   time.Hour,
			CookieSecure: true,
			Passkeys: config.PasskeysConfig{
				Enabled:       true,
				RPID:          rpID,
				RPOrigins:     []string{origin},
				RPDisplayName: "Upyard",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	sessCookie, acctCSRF := doPasswordLogin(t, h, rpID, origin, "admin", "test-pass-789")
	dev := newWebVirtualAuth(t, "admin", 0)

	// 1. ClientDataJSON origin mismatch rejected with clear origin_mismatch error even when HTTP Origin header matches.
	beginReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/begin", strings.NewReader(`{"password":"test-pass-789"}`))
	beginReq.Host = rpID
	beginReq.Header.Set("Content-Type", "application/json")
	beginReq.Header.Set("Origin", origin)
	beginReq.Header.Set("X-CSRF-Token", acctCSRF)
	beginReq.AddCookie(sessCookie)
	beginRec := httptest.NewRecorder()
	h.ServeHTTP(beginRec, beginReq)
	var bResp struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(beginRec.Body.Bytes(), &bResp)

	badAtt := dev.registrationJSON(t, bResp.Options.PublicKey.Challenge, rpID, "https://other.example.com", true)
	finBody, _ := json.Marshal(map[string]any{
		"challenge_token": bResp.ChallengeToken,
		"name":            "Bad Origin Key",
		"credential":      badAtt,
	})
	finReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/finish", bytes.NewReader(finBody))
	finReq.Host = rpID
	finReq.Header.Set("Content-Type", "application/json")
	finReq.Header.Set("Origin", origin)
	finReq.Header.Set("X-CSRF-Token", acctCSRF)
	finReq.AddCookie(sessCookie)
	finRec := httptest.NewRecorder()
	h.ServeHTTP(finRec, finReq)
	if finRec.Code != http.StatusBadRequest || !strings.Contains(finRec.Body.String(), "origin_mismatch") || !strings.Contains(finRec.Body.String(), "docs/reverse-proxy.md") {
		t.Fatalf("clientData origin mismatch = %d body=%s, want 400 origin_mismatch with reverse-proxy.md", finRec.Code, finRec.Body.String())
	}

	// 2. Expired challenge (> 5m) rejected at HTTP layer.
	beginReq2 := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/begin", strings.NewReader(`{"password":"test-pass-789"}`))
	beginReq2.Host = rpID
	beginReq2.Header.Set("Content-Type", "application/json")
	beginReq2.Header.Set("Origin", origin)
	beginReq2.Header.Set("X-CSRF-Token", acctCSRF)
	beginReq2.AddCookie(sessCookie)
	beginRec2 := httptest.NewRecorder()
	h.ServeHTTP(beginRec2, beginReq2)
	var bResp2 struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(beginRec2.Body.Bytes(), &bResp2)

	now = now.Add(auth.PasskeyChallengeTTL + time.Second)
	// Refresh session reauth so we specifically exercise the expired passkey challenge path.
	srv.sessions.MarkReauthenticated(sessCookie.Value)
	expAtt := dev.registrationJSON(t, bResp2.Options.PublicKey.Challenge, rpID, origin, true)
	finBody2, _ := json.Marshal(map[string]any{
		"challenge_token": bResp2.ChallengeToken,
		"name":            "Expired Key",
		"credential":      expAtt,
	})
	finReq2 := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/finish", bytes.NewReader(finBody2))
	finReq2.Host = rpID
	finReq2.Header.Set("Content-Type", "application/json")
	finReq2.Header.Set("Origin", origin)
	finReq2.Header.Set("X-CSRF-Token", acctCSRF)
	finReq2.AddCookie(sessCookie)
	finRec2 := httptest.NewRecorder()
	h.ServeHTTP(finRec2, finReq2)
	if finRec2.Code != http.StatusBadRequest || !strings.Contains(finRec2.Body.String(), "invalid_challenge") {
		t.Fatalf("expired registration challenge = %d body=%s, want 400 invalid_challenge", finRec2.Code, finRec2.Body.String())
	}
}
