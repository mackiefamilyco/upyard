package web

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/state"
)

var (
	reHiddenCSRF   = regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)
	reRecoveryCode = regexp.MustCompile(`class="recovery-code-item"><code class="mono">([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})</code>`)
	reManualSecret = regexp.MustCompile(`class="totp-secret-box"><code class="mono">([A-Z2-7 ]+)</code>`)
)

func extractHiddenCSRF(t *testing.T, html string) string {
	t.Helper()
	m := reHiddenCSRF.FindStringSubmatch(html)
	if len(m) < 2 {
		t.Fatalf("could not find csrf_token in HTML")
	}
	return m[1]
}

func findActiveCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name && c.Value != "" && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

func newTOTPTestServer(t *testing.T, withStoreKey, withPasskeys bool, clock *time.Time) (*Server, string, string) {
	t.Helper()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash, err := auth.HashPasswordWithParams("correct-password", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := authstore.NewSeedDocument("admin", secret.New(pwHash))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, *clock); err != nil {
		t.Fatal(err)
	}

	authCfg := config.AuthConfig{
		Mode:         config.AuthModePassword,
		Username:     "admin",
		StoreFile:    storePath,
		SessionTTL:   time.Hour,
		CookieSecure: false,
	}
	var hexKey string
	if withStoreKey {
		hexKey = hex.EncodeToString(bytes.Repeat([]byte{0xA5}, 32))
		authCfg.StoreKey = secret.New(hexKey)
	}
	if withPasskeys {
		authCfg.Passkeys = config.PasskeysConfig{
			Enabled:       true,
			RPID:          "localhost",
			RPOrigins:     []string{"http://localhost:8080"},
			RPDisplayName: "Upyard",
		}
	}

	st := state.NewStore([]state.InstanceMeta{{Name: "prod-kuma"}}, 60*time.Second, 10)
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         authCfg,
		PollInterval: 60 * time.Second,
		Store:        st,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return *clock },
		LoginSleep:   func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	return srv, storePath, hexKey
}

func passwordLoginStep(t *testing.T, srv *Server, remoteAddr, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	getReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login", nil)
	getReq.RemoteAddr = remoteAddr
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", getRec.Code)
	}
	csrfCookie := findActiveCookie(getRec.Result().Cookies(), loginCSRFCookieName)
	if csrfCookie == nil {
		t.Fatal("missing login CSRF cookie")
	}

	form := url.Values{
		"csrf_token": {csrfCookie.Value},
		"username":   {username},
		"password":   {password},
	}
	postReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login", strings.NewReader(form.Encode()))
	postReq.RemoteAddr = remoteAddr
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", "http://localhost:8080")
	postReq.Header.Set("Sec-Fetch-Site", "same-origin")
	postReq.AddCookie(csrfCookie)
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, postReq)
	return postRec
}

func enrollTOTPForTest(t *testing.T, srv *Server, sessionCookie *http.Cookie, now time.Time) (secretB32 string, recoveryCodes []string, acctCSRF string) {
	t.Helper()
	// 1. GET /account to obtain CSRF token.
	acctReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account", nil)
	acctReq.RemoteAddr = "127.0.0.1:41000"
	acctReq.AddCookie(sessionCookie)
	acctRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(acctRec, acctReq)
	if acctRec.Code != http.StatusOK {
		t.Fatalf("GET /account = %d", acctRec.Code)
	}
	acctCSRF = extractHiddenCSRF(t, acctRec.Body.String())

	// 2. POST /account/2fa/enroll.
	enrollForm := url.Values{"csrf_token": {acctCSRF}}
	enrollReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/enroll", strings.NewReader(enrollForm.Encode()))
	enrollReq.RemoteAddr = "127.0.0.1:41000"
	enrollReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	enrollReq.Header.Set("Origin", "http://localhost:8080")
	enrollReq.AddCookie(sessionCookie)
	enrollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /account/2fa/enroll = %d, want 303", enrollRec.Code)
	}

	// 3. GET /account shows base32 manual secret and links to same-origin /account/2fa/qr.svg.
	acctRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(acctRec2, acctReq)
	body := acctRec2.Body.String()
	if !strings.Contains(body, `src="/account/2fa/qr.svg"`) {
		t.Fatalf("expected same-origin QR SVG image on /account")
	}
	m := reManualSecret.FindStringSubmatch(body)
	if len(m) < 2 {
		t.Fatalf("could not find manual base32 secret on /account")
	}
	secretB32 = strings.ReplaceAll(m[1], " ", "")

	// 4. GET /account/2fa/qr.svg returns valid SVG with strict CSP and no-store.
	qrReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account/2fa/qr.svg", nil)
	qrReq.AddCookie(sessionCookie)
	qrRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(qrRec, qrReq)
	if qrRec.Code != http.StatusOK {
		t.Fatalf("GET /account/2fa/qr.svg = %d, want 200", qrRec.Code)
	}
	if !strings.Contains(qrRec.Header().Get("Content-Type"), "image/svg+xml") {
		t.Errorf("QR Content-Type = %q", qrRec.Header().Get("Content-Type"))
	}
	if qrRec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("QR Cache-Control = %q, want no-store", qrRec.Header().Get("Cache-Control"))
	}
	if qrRec.Header().Get("Content-Security-Policy") != ContentSecurityPolicy {
		t.Errorf("QR CSP mismatch")
	}
	if !strings.HasPrefix(qrRec.Body.String(), "<svg ") {
		t.Errorf("QR response is not SVG")
	}

	// 5. Wrong confirmation code is rejected and does not enable TOTP.
	badConfirm := url.Values{"csrf_token": {acctCSRF}, "code": {"000000"}}
	badReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/confirm", strings.NewReader(badConfirm.Encode()))
	badReq.RemoteAddr = "127.0.0.1:41000"
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.Header.Set("Origin", "http://localhost:8080")
	badReq.AddCookie(sessionCookie)
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong confirm code status = %d, want 401", badRec.Code)
	}

	// 6. Valid confirmation code enables 2FA and returns 10 recovery codes ONCE.
	validCode, err := auth.GenerateTOTPCode(secretB32, now)
	if err != nil {
		t.Fatal(err)
	}
	okConfirm := url.Values{"csrf_token": {acctCSRF}, "code": {validCode}}
	okReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/confirm", strings.NewReader(okConfirm.Encode()))
	okReq.RemoteAddr = "127.0.0.1:41000"
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okReq.Header.Set("Origin", "http://localhost:8080")
	okReq.AddCookie(sessionCookie)
	okRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid confirm code status = %d, want 200", okRec.Code)
	}
	if okRec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("confirm Cache-Control = %q, want no-store", okRec.Header().Get("Cache-Control"))
	}

	matches := reRecoveryCode.FindAllStringSubmatch(okRec.Body.String(), -1)
	if len(matches) != auth.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes displayed once, found %d", auth.RecoveryCodeCount, len(matches))
	}
	for _, rm := range matches {
		recoveryCodes = append(recoveryCodes, rm[1])
	}

	// 7. Subsequent GET /account MUST NOT show any plaintext recovery codes again.
	acctRecAfter := httptest.NewRecorder()
	srv.Handler().ServeHTTP(acctRecAfter, acctReq)
	afterBody := acctRecAfter.Body.String()
	for _, rc := range recoveryCodes {
		if strings.Contains(afterBody, rc) {
			t.Fatalf("recovery code %q was shown again on subsequent GET /account", rc)
		}
	}
	return secretB32, recoveryCodes, acctCSRF
}

func TestTOTPAccountPageShowsEnabledTimeWithZoneLabelAndUTCTitle(t *testing.T) {
	now := time.Date(2026, 12, 28, 18, 0, 10, 0, time.UTC)
	srv, _, _ := newTOTPTestServer(t, true, false, &now)

	loginRec := passwordLoginStep(t, srv, "127.0.0.1:41000", "admin", "correct-password")
	if loginRec.Code != http.StatusSeeOther {
		t.Fatalf("initial login = %d, want 303", loginRec.Code)
	}
	sessCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	if sessCookie == nil {
		t.Fatal("missing session cookie after initial login")
	}
	enrollTOTPForTest(t, srv, sessCookie, now)

	acctReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account", nil)
	acctReq.AddCookie(sessCookie)
	acctRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(acctRec, acctReq)
	if acctRec.Code != http.StatusOK {
		t.Fatalf("GET /account = %d, want 200", acctRec.Code)
	}
	body := acctRec.Body.String()
	want := `Enabled: <time datetime="2026-12-28T18:00:10Z" title="2026-12-28T18:00:10Z">2026-12-28 18:00 UTC</time>`
	if !strings.Contains(body, want) {
		t.Errorf("account page missing TOTP enabled time with UTC zone label and exact title, want %q", want)
	}
}

func TestTOTPEnrollmentLoginReplayRecoveryRegenerateDisable(t *testing.T) {
	now := time.Date(2026, 12, 28, 18, 0, 10, 0, time.UTC)
	srv, storePath, _ := newTOTPTestServer(t, true, false, &now)

	// Initial password login (2FA not yet enabled) grants full session immediately.
	loginRec := passwordLoginStep(t, srv, "127.0.0.1:41000", "admin", "correct-password")
	if loginRec.Code != http.StatusSeeOther || loginRec.Header().Get("Location") != "/" {
		t.Fatalf("initial login = %d loc=%q, want 303 /", loginRec.Code, loginRec.Header().Get("Location"))
	}
	sessCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	if sessCookie == nil {
		t.Fatal("missing session cookie after initial login")
	}

	// Enroll TOTP and confirm.
	totpSec, recoveryCodes, acctCSRF := enrollTOTPForTest(t, srv, sessCookie, now)

	// Verify auth.json on disk has encrypted secret (not plaintext) and hashed recovery codes (not plaintext).
	storeBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	storeStr := string(storeBytes)
	if strings.Contains(storeStr, totpSec) {
		t.Fatal("plaintext TOTP secret must not be stored in auth.json when store_key_file is configured")
	}
	for _, rc := range recoveryCodes {
		if strings.Contains(storeStr, rc) {
			t.Fatalf("plaintext recovery code %q must not be stored in auth.json", rc)
		}
	}

	// Now login again with password -> must NOT create a full session; must redirect to /login/2fa with pending cookie.
	step1Rec := passwordLoginStep(t, srv, "127.0.0.1:41001", "admin", "correct-password")
	if step1Rec.Code != http.StatusSeeOther || step1Rec.Header().Get("Location") != "/login/2fa" {
		t.Fatalf("password login with TOTP enabled = %d loc=%q, want 303 /login/2fa", step1Rec.Code, step1Rec.Header().Get("Location"))
	}
	if full := findActiveCookie(step1Rec.Result().Cookies(), sessionCookieName); full != nil {
		t.Fatal("full session cookie must NOT be issued before 2FA verification")
	}
	pendingCookie := findActiveCookie(step1Rec.Result().Cookies(), pending2FACookieName)
	if pendingCookie == nil {
		t.Fatal("expected upyard_pending_2fa cookie")
	}

	// Using the pending cookie as upyard_session on / MUST NOT authenticate.
	bypassReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
	bypassReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: pendingCookie.Value})
	bypassRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bypassRec, bypassReq)
	if bypassRec.Code != http.StatusSeeOther || bypassRec.Header().Get("Location") != "/login" {
		t.Fatalf("pending token accepted as full session: status=%d loc=%q", bypassRec.Code, bypassRec.Header().Get("Location"))
	}

	// GET /login/2fa renders verification form.
	get2FA := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login/2fa", nil)
	get2FA.AddCookie(pendingCookie)
	get2FARec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(get2FARec, get2FA)
	if get2FARec.Code != http.StatusOK {
		t.Fatalf("GET /login/2fa = %d, want 200", get2FARec.Code)
	}
	totpCSRF := extractHiddenCSRF(t, get2FARec.Body.String())

	// Replaying the enrollment confirmation code in the same time step must be rejected!
	enrollStepCode, _ := auth.GenerateTOTPCode(totpSec, now)
	replayForm := url.Values{"csrf_token": {totpCSRF}, "code": {enrollStepCode}}
	replayReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(replayForm.Encode()))
	replayReq.RemoteAddr = "127.0.0.1:41001"
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.Header.Set("Origin", "http://localhost:8080")
	replayReq.AddCookie(pendingCookie)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replay of enrollment TOTP code = %d, want 401", replayRec.Code)
	}

	// Advance 30s to next window -> valid TOTP code succeeds and grants full session.
	now = now.Add(30 * time.Second)
	nextCode, _ := auth.GenerateTOTPCode(totpSec, now)
	ok2FAForm := url.Values{"csrf_token": {totpCSRF}, "code": {nextCode}}
	ok2FAReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(ok2FAForm.Encode()))
	ok2FAReq.RemoteAddr = "127.0.0.1:41001"
	ok2FAReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ok2FAReq.Header.Set("Origin", "http://localhost:8080")
	ok2FAReq.AddCookie(pendingCookie)
	ok2FARec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ok2FARec, ok2FAReq)
	if ok2FARec.Code != http.StatusSeeOther || ok2FARec.Header().Get("Location") != "/" {
		t.Fatalf("POST /login/2fa valid code = %d loc=%q, want 303 /", ok2FARec.Code, ok2FARec.Header().Get("Location"))
	}
	authedCookie := findActiveCookie(ok2FARec.Result().Cookies(), sessionCookieName)
	if authedCookie == nil {
		t.Fatal("expected full session cookie after 2FA verification")
	}

	// Pending-2FA token is single-use: re-submitting with the same pending cookie fails.
	reusePendingReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(ok2FAForm.Encode()))
	reusePendingReq.RemoteAddr = "127.0.0.1:41001"
	reusePendingReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reusePendingReq.Header.Set("Origin", "http://localhost:8080")
	reusePendingReq.AddCookie(pendingCookie)
	reusePendingRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reusePendingRec, reusePendingReq)
	if reusePendingRec.Code != http.StatusUnauthorized {
		t.Fatalf("reusing consumed pending-2FA token = %d, want 401", reusePendingRec.Code)
	}

	// Replay of nextCode on a brand-new login in the same window must be rejected!
	step1Again := passwordLoginStep(t, srv, "127.0.0.1:41002", "admin", "correct-password")
	pending2 := findActiveCookie(step1Again.Result().Cookies(), pending2FACookieName)
	get2FA2 := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login/2fa", nil)
	get2FA2.AddCookie(pending2)
	get2FARec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(get2FARec2, get2FA2)
	csrf2 := extractHiddenCSRF(t, get2FARec2.Body.String())

	replay2Form := url.Values{"csrf_token": {csrf2}, "code": {nextCode}}
	replay2Req := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(replay2Form.Encode()))
	replay2Req.RemoteAddr = "127.0.0.1:41002"
	replay2Req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replay2Req.Header.Set("Origin", "http://localhost:8080")
	replay2Req.AddCookie(pending2)
	replay2Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replay2Rec, replay2Req)
	if replay2Rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code on new login = %d, want 401", replay2Rec.Code)
	}

	// Recovery code one-time use: login using recoveryCodes[0] succeeds and removes it from auth store.
	recForm := url.Values{"csrf_token": {csrf2}, "code": {recoveryCodes[0]}}
	recReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(recForm.Encode()))
	recReq.RemoteAddr = "127.0.0.1:41002"
	recReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recReq.Header.Set("Origin", "http://localhost:8080")
	recReq.AddCookie(pending2)
	recRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRec, recReq)
	if recRec.Code != http.StatusSeeOther || recRec.Header().Get("Location") != "/" {
		t.Fatalf("recovery code login = %d loc=%q, want 303 /", recRec.Code, recRec.Header().Get("Location"))
	}

	// Verify 9 recovery codes remain and reusing recoveryCodes[0] fails.
	diskDoc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if cnt, _ := diskDoc.RecoveryCodeCount("admin"); cnt != 9 {
		t.Fatalf("remaining recovery codes = %d, want 9", cnt)
	}

	step1Third := passwordLoginStep(t, srv, "127.0.0.1:41003", "admin", "correct-password")
	pending3 := findActiveCookie(step1Third.Result().Cookies(), pending2FACookieName)
	get2FA3 := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login/2fa", nil)
	get2FA3.AddCookie(pending3)
	get2FARec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(get2FARec3, get2FA3)
	csrf3 := extractHiddenCSRF(t, get2FARec3.Body.String())

	reuseRecForm := url.Values{"csrf_token": {csrf3}, "code": {recoveryCodes[0]}}
	reuseRecReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(reuseRecForm.Encode()))
	reuseRecReq.RemoteAddr = "127.0.0.1:41003"
	reuseRecReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reuseRecReq.Header.Set("Origin", "http://localhost:8080")
	reuseRecReq.AddCookie(pending3)
	reuseRecRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reuseRecRec, reuseRecReq)
	if reuseRecRec.Code != http.StatusUnauthorized {
		t.Fatalf("reused recovery code status = %d, want 401", reuseRecRec.Code)
	}

	// Regenerate recovery codes requires re-authentication; rejected without it.
	noReauthRegen := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/recovery/regenerate", strings.NewReader(url.Values{"csrf_token": {acctCSRF}}.Encode()))
	noReauthRegen.RemoteAddr = "127.0.0.1:41000"
	noReauthRegen.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noReauthRegen.Header.Set("Origin", "http://localhost:8080")
	noReauthRegen.AddCookie(sessCookie)
	noReauthRegenRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noReauthRegenRec, noReauthRegen)
	if noReauthRegenRec.Code != http.StatusUnauthorized {
		t.Fatalf("regenerate recovery codes without reauth = %d, want 401", noReauthRegenRec.Code)
	}

	// Regenerate recovery codes with current password: old codes invalidated, 10 new codes shown once.
	regenForm := url.Values{"csrf_token": {acctCSRF}, "password": {"correct-password"}}
	regenReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/recovery/regenerate", strings.NewReader(regenForm.Encode()))
	regenReq.RemoteAddr = "127.0.0.1:41000"
	regenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	regenReq.Header.Set("Origin", "http://localhost:8080")
	regenReq.AddCookie(sessCookie)
	regenRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(regenRec, regenReq)
	if regenRec.Code != http.StatusOK {
		t.Fatalf("regenerate recovery codes status = %d, want 200", regenRec.Code)
	}
	newMatches := reRecoveryCode.FindAllStringSubmatch(regenRec.Body.String(), -1)
	if len(newMatches) != auth.RecoveryCodeCount {
		t.Fatalf("expected %d regenerated codes, got %d", auth.RecoveryCodeCount, len(newMatches))
	}
	newCode0 := newMatches[0][1]

	// Old recoveryCodes[1] must now fail, while newCode0 succeeds.
	oldRecReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(url.Values{"csrf_token": {csrf3}, "code": {recoveryCodes[1]}}.Encode()))
	oldRecReq.RemoteAddr = "127.0.0.1:41003"
	oldRecReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	oldRecReq.Header.Set("Origin", "http://localhost:8080")
	oldRecReq.AddCookie(pending3)
	oldRecRes := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oldRecRes, oldRecReq)
	if oldRecRes.Code != http.StatusUnauthorized {
		t.Fatalf("old recovery code after regenerate = %d, want 401", oldRecRes.Code)
	}

	newRecReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(url.Values{"csrf_token": {csrf3}, "code": {newCode0}}.Encode()))
	newRecReq.RemoteAddr = "127.0.0.1:41003"
	newRecReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	newRecReq.Header.Set("Origin", "http://localhost:8080")
	newRecReq.AddCookie(pending3)
	newRecRes := httptest.NewRecorder()
	srv.Handler().ServeHTTP(newRecRes, newRecReq)
	if newRecRes.Code != http.StatusSeeOther || newRecRes.Header().Get("Location") != "/" {
		t.Fatalf("new recovery code after regenerate = %d loc=%q, want 303 /", newRecRes.Code, newRecRes.Header().Get("Location"))
	}

	// Disable 2FA on /account REQUIRES BOTH password AND current TOTP or recovery code.
	passwordOnlyDisable := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/disable", strings.NewReader(url.Values{"csrf_token": {acctCSRF}, "password": {"correct-password"}}.Encode()))
	passwordOnlyDisable.RemoteAddr = "127.0.0.1:41000"
	passwordOnlyDisable.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	passwordOnlyDisable.Header.Set("Origin", "http://localhost:8080")
	passwordOnlyDisable.AddCookie(sessCookie)
	passwordOnlyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(passwordOnlyRec, passwordOnlyDisable)
	if passwordOnlyRec.Code != http.StatusBadRequest {
		t.Fatalf("disable 2FA with password only = %d, want 400", passwordOnlyRec.Code)
	}

	now = now.Add(30 * time.Second)
	disableCode, _ := auth.GenerateTOTPCode(totpSec, now)
	badDisable := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/disable", strings.NewReader(url.Values{"csrf_token": {acctCSRF}, "password": {"wrong"}, "code": {disableCode}}.Encode()))
	badDisable.RemoteAddr = "127.0.0.1:41000"
	badDisable.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badDisable.Header.Set("Origin", "http://localhost:8080")
	badDisable.AddCookie(sessCookie)
	badDisableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badDisableRec, badDisable)
	if badDisableRec.Code != http.StatusUnauthorized {
		t.Fatalf("disable 2FA with wrong password + valid TOTP = %d, want 401", badDisableRec.Code)
	}

	okDisable := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/disable", strings.NewReader(url.Values{"csrf_token": {acctCSRF}, "password": {"correct-password"}, "code": {disableCode}}.Encode()))
	okDisable.RemoteAddr = "127.0.0.1:41000"
	okDisable.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okDisable.Header.Set("Origin", "http://localhost:8080")
	okDisable.AddCookie(sessCookie)
	okDisableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okDisableRec, okDisable)
	if okDisableRec.Code != http.StatusSeeOther || !strings.Contains(okDisableRec.Header().Get("Location"), "totp_disabled") {
		t.Fatalf("disable 2FA with valid password + valid TOTP = %d loc=%q", okDisableRec.Code, okDisableRec.Header().Get("Location"))
	}

	// After disable, password login goes directly to /.
	directRec := passwordLoginStep(t, srv, "127.0.0.1:41004", "admin", "correct-password")
	if directRec.Code != http.StatusSeeOther || directRec.Header().Get("Location") != "/" {
		t.Fatalf("login after disabling 2FA = %d loc=%q, want 303 /", directRec.Code, directRec.Header().Get("Location"))
	}
}

func TestPending2FAExpiryAndRateLimitingPerIPAndPerUser(t *testing.T) {
	now := time.Date(2026, 12, 28, 19, 0, 10, 0, time.UTC)
	srv, _, _ := newTOTPTestServer(t, true, false, &now)

	// Enroll TOTP first.
	loginRec := passwordLoginStep(t, srv, "127.0.0.1:42000", "admin", "correct-password")
	sessCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	totpSec, _, _ := enrollTOTPForTest(t, srv, sessCookie, now)

	// 1. Pending-2FA expiry after 5 minutes.
	step1 := passwordLoginStep(t, srv, "127.0.0.1:42001", "admin", "correct-password")
	pending := findActiveCookie(step1.Result().Cookies(), pending2FACookieName)
	get2FA := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login/2fa", nil)
	get2FA.AddCookie(pending)
	get2FARec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(get2FARec, get2FA)
	totpCSRF := extractHiddenCSRF(t, get2FARec.Body.String())

	// Advance clock past Pending2FATTL (5m + 1s).
	now = now.Add(auth.Pending2FATTL + time.Second)
	codeAfterExpiry, _ := auth.GenerateTOTPCode(totpSec, now)

	getExpired := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login/2fa", nil)
	getExpired.AddCookie(pending)
	getExpiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getExpiredRec, getExpired)
	if getExpiredRec.Code != http.StatusSeeOther || !strings.Contains(getExpiredRec.Header().Get("Location"), "/login?notice=2fa_expired") {
		t.Fatalf("GET expired /login/2fa = %d loc=%q", getExpiredRec.Code, getExpiredRec.Header().Get("Location"))
	}

	postExpired := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(url.Values{"csrf_token": {totpCSRF}, "code": {codeAfterExpiry}}.Encode()))
	postExpired.RemoteAddr = "127.0.0.1:42001"
	postExpired.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postExpired.Header.Set("Origin", "http://localhost:8080")
	postExpired.AddCookie(pending)
	postExpiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postExpiredRec, postExpired)
	if postExpiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("POST expired /login/2fa = %d, want 401", postExpiredRec.Code)
	}

	// 2. Per-account progressive delay across DIFFERENT client IPs (never hard lockout — valid code succeeds after delay!).
	step2 := passwordLoginStep(t, srv, "10.0.0.1:50000", "admin", "correct-password")
	pending2 := findActiveCookie(step2.Result().Cookies(), pending2FACookieName)
	get2FA2 := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login/2fa", nil)
	get2FA2.AddCookie(pending2)
	get2FARec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(get2FARec2, get2FA2)
	csrf2 := extractHiddenCSRF(t, get2FARec2.Body.String())

	// 5 failed TOTP attempts from 5 DIFFERENT IPs trigger 1s account delay on the 6th attempt from a 6th IP.
	ips := []string{"10.0.0.10:1", "10.0.0.11:1", "10.0.0.12:1", "10.0.0.13:1", "10.0.0.14:1"}
	for i, ip := range ips {
		req := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(url.Values{"csrf_token": {csrf2}, "code": {"999999"}}.Encode()))
		req.RemoteAddr = ip
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost:8080")
		req.AddCookie(pending2)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d from %s: got %d, want 401", i+1, ip, rec.Code)
		}
	}
	if d := srv.loginProtector.DelayFor("admin", "10.0.0.99:1"); d != time.Second {
		t.Fatalf("expected 1s per-account delay after 5 TOTP failures across IPs, got %s", d)
	}
	// A valid TOTP code STILL succeeds after the progressive delay (never hard lockout).
	validReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(url.Values{"csrf_token": {csrf2}, "code": {codeAfterExpiry}}.Encode()))
	validReq.RemoteAddr = "10.0.0.99:1"
	validReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	validReq.Header.Set("Origin", "http://localhost:8080")
	validReq.AddCookie(pending2)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, validReq)
	if validRec.Code != http.StatusSeeOther || validRec.Header().Get("Location") != "/" {
		t.Fatalf("valid TOTP after 5 failures should succeed (303 /), got %d loc=%q", validRec.Code, validRec.Header().Get("Location"))
	}
}

func TestCSRFRejectionOnAllAuthForms(t *testing.T) {
	now := time.Date(2026, 12, 28, 20, 0, 0, 0, time.UTC)
	srv, _, _ := newTOTPTestServer(t, true, false, &now)

	// Sign in and enroll TOTP so we have both an authenticated session and a pending-2FA session.
	loginRec := passwordLoginStep(t, srv, "127.0.0.1:43000", "admin", "correct-password")
	sessCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	_, _, acctCSRF := enrollTOTPForTest(t, srv, sessCookie, now)

	step1 := passwordLoginStep(t, srv, "127.0.0.1:43001", "admin", "correct-password")
	pendingCookie := findActiveCookie(step1.Result().Cookies(), pending2FACookieName)

	// Get a login CSRF cookie for /login tests.
	loginGet := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login", nil)
	loginGetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginGetRec, loginGet)
	loginCSRFCookie := findActiveCookie(loginGetRec.Result().Cookies(), loginCSRFCookieName)

	endpoints := []struct {
		path   string
		cookie *http.Cookie
		csrf   string
	}{
		{"/login", loginCSRFCookie, loginCSRFCookie.Value},
		{"/logout", sessCookie, acctCSRF},
		{"/login/2fa", pendingCookie, "wrong-csrf"},
		{"/login/2fa/cancel", pendingCookie, "wrong-csrf"},
		{"/account/timezone", sessCookie, acctCSRF},
		{"/account/2fa/enroll", sessCookie, acctCSRF},
		{"/account/2fa/cancel", sessCookie, acctCSRF},
		{"/account/2fa/confirm", sessCookie, acctCSRF},
		{"/account/2fa/recovery/regenerate", sessCookie, acctCSRF},
		{"/account/2fa/disable", sessCookie, acctCSRF},
	}

	for _, ep := range endpoints {
		t.Run("missing-csrf-"+ep.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://localhost:8080"+ep.path, strings.NewReader("code=123456"))
			req.RemoteAddr = "127.0.0.1:43100"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "http://localhost:8080")
			req.AddCookie(ep.cookie)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("POST %s without csrf_token = %d, want 403", ep.path, rec.Code)
			}
		})

		t.Run("cross-origin-"+ep.path, func(t *testing.T) {
			form := url.Values{"csrf_token": {ep.csrf}, "code": {"123456"}}
			req := httptest.NewRequest(http.MethodPost, "http://localhost:8080"+ep.path, strings.NewReader(form.Encode()))
			req.RemoteAddr = "127.0.0.1:43100"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "https://evil.example.com")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			req.AddCookie(ep.cookie)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("cross-origin POST %s = %d, want 403", ep.path, rec.Code)
			}
		})
	}
}

func TestPasskeyWithUserVerificationCompletesLoginWhenTOTPEnabled(t *testing.T) {
	now := time.Date(2026, 12, 28, 21, 0, 10, 0, time.UTC)
	srv, _, _ := newTOTPTestServer(t, true, true, &now)

	// Log in with password and enroll BOTH a passkey and TOTP.
	loginRec := passwordLoginStep(t, srv, "127.0.0.1:44000", "admin", "correct-password")
	sessCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	_, _, acctCSRF := enrollTOTPForTest(t, srv, sessCookie, now)

	// Register passkey (requires re-authentication with password).
	va := newWebVirtualAuth(t, "admin", 1)
	beginReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/passkeys/register/begin", strings.NewReader(`{"password":"correct-password"}`))
	beginReq.RemoteAddr = "127.0.0.1:44000"
	beginReq.Header.Set("Content-Type", "application/json")
	beginReq.Header.Set("Origin", "http://localhost:8080")
	beginReq.Header.Set("X-CSRF-Token", acctCSRF)
	beginReq.AddCookie(sessCookie)
	beginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(beginRec, beginReq)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("passkey register begin = %d: %s", beginRec.Code, beginRec.Body.String())
	}
	var beginOut struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	if err := json.Unmarshal(beginRec.Body.Bytes(), &beginOut); err != nil {
		t.Fatal(err)
	}
	finPayload, _ := json.Marshal(map[string]any{
		"challenge_token": beginOut.ChallengeToken,
		"name":            "Test Key",
		"credential":      va.registrationJSON(t, beginOut.Options.PublicKey.Challenge, "localhost", "http://localhost:8080", true),
	})
	finReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/passkeys/register/finish", bytes.NewReader(finPayload))
	finReq.RemoteAddr = "127.0.0.1:44000"
	finReq.Header.Set("Content-Type", "application/json")
	finReq.Header.Set("Origin", "http://localhost:8080")
	finReq.Header.Set("X-CSRF-Token", acctCSRF)
	finReq.AddCookie(sessCookie)
	finRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(finRec, finReq)
	if finRec.Code != http.StatusOK {
		t.Fatalf("passkey register finish = %d: %s", finRec.Code, finRec.Body.String())
	}

	// Sign in with passkey (UV=true) -> completes full login directly without TOTP prompt.
	loginGet := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login", nil)
	loginGetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginGetRec, loginGet)
	csrfCookie := findActiveCookie(loginGetRec.Result().Cookies(), loginCSRFCookieName)

	pkBeginReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/passkey/begin", strings.NewReader("{}"))
	pkBeginReq.RemoteAddr = "127.0.0.1:44001"
	pkBeginReq.Header.Set("Content-Type", "application/json")
	pkBeginReq.Header.Set("Origin", "http://localhost:8080")
	pkBeginReq.Header.Set("X-CSRF-Token", csrfCookie.Value)
	pkBeginReq.AddCookie(csrfCookie)
	pkBeginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pkBeginRec, pkBeginReq)
	if pkBeginRec.Code != http.StatusOK {
		t.Fatalf("passkey login begin = %d", pkBeginRec.Code)
	}
	var pkBeginOut struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	if err := json.Unmarshal(pkBeginRec.Body.Bytes(), &pkBeginOut); err != nil {
		t.Fatal(err)
	}

	va.signCount++
	pkFinPayload, _ := json.Marshal(map[string]any{
		"challenge_token": pkBeginOut.ChallengeToken,
		"credential":      va.assertionJSON(t, pkBeginOut.Options.PublicKey.Challenge, "localhost", "http://localhost:8080", va.signCount, true),
	})
	pkFinReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/passkey/finish", bytes.NewReader(pkFinPayload))
	pkFinReq.RemoteAddr = "127.0.0.1:44001"
	pkFinReq.Header.Set("Content-Type", "application/json")
	pkFinReq.Header.Set("Origin", "http://localhost:8080")
	pkFinReq.Header.Set("X-CSRF-Token", csrfCookie.Value)
	pkFinReq.AddCookie(csrfCookie)
	pkFinRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pkFinRec, pkFinReq)
	if pkFinRec.Code != http.StatusOK {
		t.Fatalf("passkey login finish = %d: %s", pkFinRec.Code, pkFinRec.Body.String())
	}
	fullCookie := findActiveCookie(pkFinRec.Result().Cookies(), sessionCookieName)
	if fullCookie == nil {
		t.Fatal("passkey login with UV should issue full session cookie directly")
	}

	dashReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
	dashReq.AddCookie(fullCookie)
	dashRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("GET / with passkey session = %d, want 200", dashRec.Code)
	}
}

func TestDisable2FAWithCurrentTOTPCode(t *testing.T) {
	now := time.Date(2026, 12, 28, 22, 0, 10, 0, time.UTC)
	srv, storePath, _ := newTOTPTestServer(t, true, false, &now)

	loginRec := passwordLoginStep(t, srv, "127.0.0.1:45000", "admin", "correct-password")
	sessCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	totpSec, recoveryCodes, acctCSRF := enrollTOTPForTest(t, srv, sessCookie, now)

	// Advance one 30s window so the code is fresh (not the enrollment confirmation step).
	now = now.Add(30 * time.Second)
	freshCode, err := auth.GenerateTOTPCode(totpSec, now)
	if err != nil {
		t.Fatal(err)
	}

	// Blank password & blank code rejected with 400.
	blankReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/disable", strings.NewReader(url.Values{"csrf_token": {acctCSRF}}.Encode()))
	blankReq.RemoteAddr = "127.0.0.1:45000"
	blankReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	blankReq.Header.Set("Origin", "http://localhost:8080")
	blankReq.AddCookie(sessCookie)
	blankRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(blankRec, blankReq)
	if blankRec.Code != http.StatusBadRequest {
		t.Fatalf("disable 2FA with blank credentials = %d, want 400", blankRec.Code)
	}

	// TOTP code ALONE (without password) MUST be rejected with 400.
	codeOnlyReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/disable", strings.NewReader(url.Values{"csrf_token": {acctCSRF}, "code": {freshCode}}.Encode()))
	codeOnlyReq.RemoteAddr = "127.0.0.1:45000"
	codeOnlyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	codeOnlyReq.Header.Set("Origin", "http://localhost:8080")
	codeOnlyReq.AddCookie(sessCookie)
	codeOnlyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(codeOnlyRec, codeOnlyReq)
	if codeOnlyRec.Code != http.StatusBadRequest {
		t.Fatalf("disable 2FA with TOTP code only (no password) = %d, want 400", codeOnlyRec.Code)
	}

	// Password + recovery code succeeds!
	recoveryDisableReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/disable", strings.NewReader(url.Values{"csrf_token": {acctCSRF}, "password": {"correct-password"}, "code": {recoveryCodes[0]}}.Encode()))
	recoveryDisableReq.RemoteAddr = "127.0.0.1:45000"
	recoveryDisableReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recoveryDisableReq.Header.Set("Origin", "http://localhost:8080")
	recoveryDisableReq.AddCookie(sessCookie)
	recoveryDisableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recoveryDisableRec, recoveryDisableReq)
	if recoveryDisableRec.Code != http.StatusSeeOther || !strings.Contains(recoveryDisableRec.Header().Get("Location"), "totp_disabled") {
		t.Fatalf("disable 2FA with password + recovery code = %d loc=%q", recoveryDisableRec.Code, recoveryDisableRec.Header().Get("Location"))
	}

	doc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if doc.HasTOTPEnabled("admin") {
		t.Fatal("TOTP should be disabled on disk")
	}
	if cnt, _ := doc.RecoveryCodeCount("admin"); cnt != 0 {
		t.Fatalf("expected 0 recovery codes on disk, got %d", cnt)
	}
}

// TestTOTPReplayPersistsAcrossRestartAndReload proves the per-user last
// accepted TOTP time step survives process restarts (server rebuild) and
// auth-store reloads: a code consumed before the restart/reload is still
// rejected as a replay afterwards, while the next valid code succeeds.
func TestTOTPReplayPersistsAcrossRestartAndReload(t *testing.T) {
	now := time.Date(2026, 12, 29, 9, 0, 10, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash, err := auth.HashPasswordWithParams("correct-password", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := authstore.NewSeedDocument("admin", secret.New(pwHash))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}
	hexKey := hex.EncodeToString(bytes.Repeat([]byte{0xA5}, 32))

	newSrv := func() *Server {
		t.Helper()
		st := state.NewStore([]state.InstanceMeta{{Name: "prod-kuma"}}, 60*time.Second, 10)
		srv, err := New(Options{
			ListenAddr: "127.0.0.1:8080",
			Auth: config.AuthConfig{
				Mode:         config.AuthModePassword,
				Username:     "admin",
				StoreFile:    storePath,
				SessionTTL:   time.Hour,
				CookieSecure: false,
				StoreKey:     secret.New(hexKey),
			},
			PollInterval: 60 * time.Second,
			Store:        st,
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			Now:          func() time.Time { return now },
			LoginSleep:   func(context.Context, time.Duration) error { return nil },
		})
		if err != nil {
			t.Fatalf("web.New: %v", err)
		}
		return srv
	}

	login2FAWithCode := func(srv *Server, remoteAddr string, pendingCookie *http.Cookie, code string) *httptest.ResponseRecorder {
		t.Helper()
		get2FA := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login/2fa", nil)
		get2FA.AddCookie(pendingCookie)
		get2FARec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(get2FARec, get2FA)
		if get2FARec.Code != http.StatusOK {
			t.Fatalf("GET /login/2fa = %d, want 200", get2FARec.Code)
		}
		csrf := extractHiddenCSRF(t, get2FARec.Body.String())
		form := url.Values{"csrf_token": {csrf}, "code": {code}}
		req := httptest.NewRequest(http.MethodPost, "http://localhost:8080/login/2fa", strings.NewReader(form.Encode()))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost:8080")
		req.AddCookie(pendingCookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Enroll TOTP (the enrollment confirm persists its consumed step).
	srv := newSrv()
	loginRec := passwordLoginStep(t, srv, "127.0.0.1:43000", "admin", "correct-password")
	sessCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	totpSec, _, _ := enrollTOTPForTest(t, srv, sessCookie, now)

	// Login #1: advance one step and consume a fresh code.
	step1 := passwordLoginStep(t, srv, "127.0.0.1:43001", "admin", "correct-password")
	pending1 := findActiveCookie(step1.Result().Cookies(), pending2FACookieName)
	if pending1 == nil {
		t.Fatal("expected pending-2FA cookie")
	}
	now = now.Add(30 * time.Second)
	code1, err := auth.GenerateTOTPCode(totpSec, now)
	if err != nil {
		t.Fatal(err)
	}
	if rec := login2FAWithCode(srv, "127.0.0.1:43001", pending1, code1); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login #1 2FA = %d loc=%q, want 303 /", rec.Code, rec.Header().Get("Location"))
	}

	// The consumed step must be persisted in the auth store on disk.
	diskDoc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	idx := diskDoc.FindUser("admin")
	if idx < 0 {
		t.Fatal("admin missing from store")
	}
	savedStep, ok := diskDoc.Users[idx].TOTPLastUsedStep()
	if !ok || savedStep != auth.TOTPTimeStep(now) {
		t.Fatalf("persisted last_used_step = (%d, %v), want (%d, true)", savedStep, ok, auth.TOTPTimeStep(now))
	}

	// --- Restart: a brand-new server over the same store must still reject code1. ---
	srv2 := newSrv()
	reLogin := passwordLoginStep(t, srv2, "127.0.0.1:43002", "admin", "correct-password")
	pending2 := findActiveCookie(reLogin.Result().Cookies(), pending2FACookieName)
	if pending2 == nil {
		t.Fatal("expected pending-2FA cookie after restart")
	}
	if rec := login2FAWithCode(srv2, "127.0.0.1:43002", pending2, code1); rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code after restart = %d, want 401", rec.Code)
	}

	// A fresh code at the next step succeeds on the restarted server.
	now = now.Add(30 * time.Second)
	code2, err := auth.GenerateTOTPCode(totpSec, now)
	if err != nil {
		t.Fatal(err)
	}
	reLogin2 := passwordLoginStep(t, srv2, "127.0.0.1:43003", "admin", "correct-password")
	pending3 := findActiveCookie(reLogin2.Result().Cookies(), pending2FACookieName)
	if rec := login2FAWithCode(srv2, "127.0.0.1:43003", pending3, code2); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login with fresh code after restart = %d loc=%q, want 303 /", rec.Code, rec.Header().Get("Location"))
	}

	// --- Reload: an external auth-store change must re-seed the replay guard
	// from the persisted steps instead of dropping protection. Clear the
	// in-memory guard (the pre-fix reload behavior) and bump the store mtime
	// so the next request takes the reload path.
	srv2.totpReplay.Clear()
	future := now.Add(2 * time.Second)
	if err := os.Chtimes(storePath, future, future); err != nil {
		t.Fatal(err)
	}
	reloadProbe := httptest.NewRequest(http.MethodGet, "http://localhost:8080/login", nil)
	reloadProbe.RemoteAddr = "127.0.0.1:43004"
	reloadProbeRec := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(reloadProbeRec, reloadProbe)

	reLogin3 := passwordLoginStep(t, srv2, "127.0.0.1:43005", "admin", "correct-password")
	pending4 := findActiveCookie(reLogin3.Result().Cookies(), pending2FACookieName)
	if pending4 == nil {
		t.Fatal("expected pending-2FA cookie after reload")
	}
	if rec := login2FAWithCode(srv2, "127.0.0.1:43005", pending4, code2); rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code after auth-store reload = %d, want 401", rec.Code)
	}

	// And the next fresh code still works after the reload.
	now = now.Add(30 * time.Second)
	code3, err := auth.GenerateTOTPCode(totpSec, now)
	if err != nil {
		t.Fatal(err)
	}
	reLogin4 := passwordLoginStep(t, srv2, "127.0.0.1:43006", "admin", "correct-password")
	pending5 := findActiveCookie(reLogin4.Result().Cookies(), pending2FACookieName)
	if rec := login2FAWithCode(srv2, "127.0.0.1:43006", pending5, code3); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login with fresh code after reload = %d loc=%q, want 303 /", rec.Code, rec.Header().Get("Location"))
	}
}
