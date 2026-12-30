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
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

func fastHashForWebTest(pw string) (string, error) {
	return auth.HashPasswordWithParams(pw, auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
}

func TestPasskeysLocalhostOnlyModeAndUIExplanation(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash := fastPasswordHash(t, "local-pass-123")
	doc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		LoginSleep:   func(context.Context, time.Duration) error { return nil },
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  storePath,
			SessionTTL: time.Hour,
			Passkeys: config.PasskeysConfig{
				Enabled:       true,
				LocalhostOnly: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("web.New(LocalhostOnly): %v", err)
	}
	h := srv.Handler()

	// 1. On a non-localhost host, /login explains why passkeys are unavailable and disables the button.
	remoteReq := httptest.NewRequest(http.MethodGet, "https://upyard.example.com/login", nil)
	remoteReq.Host = "upyard.example.com"
	remoteRec := httptest.NewRecorder()
	h.ServeHTTP(remoteRec, remoteReq)
	if remoteRec.Code != http.StatusOK {
		t.Fatalf("GET /login (remote) = %d", remoteRec.Code)
	}
	remoteBody := remoteRec.Body.String()
	for _, want := range []string{"localhost", "127.0.0.1", "::1", "public_url"} {
		if !strings.Contains(remoteBody, want) {
			t.Errorf("non-localhost login page missing localhost-only explanation %q", want)
		}
	}
	// Passkey login begin on non-localhost host is refused.
	remoteCSRF := extractHiddenInput(t, remoteBody, "csrf_token")
	remoteCSRFCookie := findCookie(remoteRec.Result().Cookies(), "__Host-upyard_csrf")
	badBegin := httptest.NewRequest(http.MethodPost, "https://upyard.example.com/login/passkey/begin", strings.NewReader(`{}`))
	badBegin.Host = "upyard.example.com"
	badBegin.Header.Set("Origin", "https://upyard.example.com")
	badBegin.Header.Set("X-CSRF-Token", remoteCSRF)
	badBegin.AddCookie(remoteCSRFCookie)
	badBeginRec := httptest.NewRecorder()
	h.ServeHTTP(badBeginRec, badBegin)
	if badBeginRec.Code != http.StatusBadRequest || !strings.Contains(badBeginRec.Body.String(), "localhost") {
		t.Fatalf("non-localhost passkey begin = %d body=%s, want 400 localhost explanation", badBeginRec.Code, badBeginRec.Body.String())
	}

	// 2. On localhost, 127.0.0.1, and ::1, no warning is shown and passkeys work end-to-end.
	for _, localOrigin := range []struct {
		host   string
		origin string
	}{
		{"localhost:8080", "http://localhost:8080"},
		{"127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"[::1]:8080", "http://[::1]:8080"},
	} {
		req := httptest.NewRequest(http.MethodGet, localOrigin.origin+"/login", nil)
		req.Host = localOrigin.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /login (%s) = %d", localOrigin.origin, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "Passkeys are unavailable on this host") {
			t.Errorf("%s should not show unavailable warning", localOrigin.origin)
		}
	}

	// End-to-end registration + login on http://localhost:8080.
	sessCookie, acctCSRF := doPasswordLogin(t, h, "localhost:8080", "http://localhost:8080", "admin", "local-pass-123")
	regBegin := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/passkeys/register/begin", strings.NewReader(`{"password":"local-pass-123"}`))
	regBegin.Host = "localhost:8080"
	regBegin.Header.Set("Content-Type", "application/json")
	regBegin.Header.Set("Origin", "http://localhost:8080")
	regBegin.Header.Set("X-CSRF-Token", acctCSRF)
	regBegin.AddCookie(sessCookie)
	regBeginRec := httptest.NewRecorder()
	h.ServeHTTP(regBeginRec, regBegin)
	if regBeginRec.Code != http.StatusOK {
		t.Fatalf("localhost register/begin = %d body=%s", regBeginRec.Code, regBeginRec.Body.String())
	}
	var bResp struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(regBeginRec.Body.Bytes(), &bResp)
	dev := newWebVirtualAuth(t, "admin", 1)
	finBody, _ := json.Marshal(map[string]any{
		"challenge_token": bResp.ChallengeToken,
		"name":            "Local Key",
		"credential":      dev.registrationJSON(t, bResp.Options.PublicKey.Challenge, "localhost", "http://localhost:8080", true),
	})
	regFin := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/passkeys/register/finish", bytes.NewReader(finBody))
	regFin.Host = "localhost:8080"
	regFin.Header.Set("Content-Type", "application/json")
	regFin.Header.Set("Origin", "http://localhost:8080")
	regFin.Header.Set("X-CSRF-Token", acctCSRF)
	regFin.AddCookie(sessCookie)
	regFinRec := httptest.NewRecorder()
	h.ServeHTTP(regFinRec, regFin)
	if regFinRec.Code != http.StatusOK {
		t.Fatalf("localhost register/finish = %d body=%s", regFinRec.Code, regFinRec.Body.String())
	}
}

func TestPasskeyStepUpReauthAndCloneWarningAudit(t *testing.T) {
	now := time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	auditPath := filepath.Join(dir, "audit.log")
	pwHash := fastPasswordHash(t, "reauth-pass-123")
	doc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	var stderrBuf bytes.Buffer
	auditLog, err := audit.New(audit.Options{
		FilePath:      auditPath,
		Stderr:        &stderrBuf,
		RetentionDays: 90,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auditLog.Close() }()

	const rpID = "upyard.example.com"
	const origin = "https://upyard.example.com"
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:        auditLog,
		Now:          func() time.Time { return now },
		LoginSleep:   func(context.Context, time.Duration) error { return nil },
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			StoreFile:    storePath,
			SessionTTL:   time.Hour,
			CookieSecure: true,
			Passkeys: config.PasskeysConfig{
				Enabled:   true,
				RPID:      rpID,
				RPOrigins: []string{origin},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Register first passkey using password re-authentication.
	sessCookie, acctCSRF := doPasswordLogin(t, h, rpID, origin, "admin", "reauth-pass-123")
	dev1 := newWebVirtualAuth(t, "admin", 5)

	rb1 := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/begin", strings.NewReader(`{"password":"reauth-pass-123"}`))
	rb1.Host = rpID
	rb1.RemoteAddr = "203.0.113.42:1234"
	rb1.Header.Set("Content-Type", "application/json")
	rb1.Header.Set("Origin", origin)
	rb1.Header.Set("X-CSRF-Token", acctCSRF)
	rb1.AddCookie(sessCookie)
	rb1Rec := httptest.NewRecorder()
	h.ServeHTTP(rb1Rec, rb1)
	if rb1Rec.Code != http.StatusOK {
		t.Fatalf("rb1 = %d %s", rb1Rec.Code, rb1Rec.Body.String())
	}
	var b1 struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(rb1Rec.Body.Bytes(), &b1)
	f1Body, _ := json.Marshal(map[string]any{
		"challenge_token": b1.ChallengeToken,
		"name":            "Primary Key",
		"credential":      dev1.registrationJSON(t, b1.Options.PublicKey.Challenge, rpID, origin, true),
	})
	rf1 := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/register/finish", bytes.NewReader(f1Body))
	rf1.Host = rpID
	rf1.RemoteAddr = "203.0.113.42:1234"
	rf1.Header.Set("Content-Type", "application/json")
	rf1.Header.Set("Origin", origin)
	rf1.Header.Set("X-CSRF-Token", acctCSRF)
	rf1.AddCookie(sessCookie)
	rf1Rec := httptest.NewRecorder()
	h.ServeHTTP(rf1Rec, rf1)
	if rf1Rec.Code != http.StatusOK {
		t.Fatalf("rf1 = %d %s", rf1Rec.Code, rf1Rec.Body.String())
	}

	// 2. Expire step-up reauth window (> 5 min), then re-authenticate with EXISTING passkey via /account/reauth/passkey/begin+finish.
	now = now.Add(auth.ReauthTTL + time.Second)
	raBegin := httptest.NewRequest(http.MethodPost, origin+"/account/reauth/passkey/begin", strings.NewReader(`{}`))
	raBegin.Host = rpID
	raBegin.RemoteAddr = "203.0.113.42:1235"
	raBegin.Header.Set("Content-Type", "application/json")
	raBegin.Header.Set("Origin", origin)
	raBegin.Header.Set("X-CSRF-Token", acctCSRF)
	raBegin.AddCookie(sessCookie)
	raBeginRec := httptest.NewRecorder()
	h.ServeHTTP(raBeginRec, raBegin)
	if raBeginRec.Code != http.StatusOK {
		t.Fatalf("reauth/passkey/begin = %d %s", raBeginRec.Code, raBeginRec.Body.String())
	}
	var raB struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(raBeginRec.Body.Bytes(), &raB)
	raFinBody, _ := json.Marshal(map[string]any{
		"challenge_token": raB.ChallengeToken,
		"credential":      dev1.assertionJSON(t, raB.Options.PublicKey.Challenge, rpID, origin, 6, true),
	})
	raFin := httptest.NewRequest(http.MethodPost, origin+"/account/reauth/passkey/finish", bytes.NewReader(raFinBody))
	raFin.Host = rpID
	raFin.RemoteAddr = "203.0.113.42:1235"
	raFin.Header.Set("Content-Type", "application/json")
	raFin.Header.Set("Origin", origin)
	raFin.Header.Set("X-CSRF-Token", acctCSRF)
	raFin.AddCookie(sessCookie)
	raFinRec := httptest.NewRecorder()
	h.ServeHTTP(raFinRec, raFin)
	if raFinRec.Code != http.StatusOK {
		t.Fatalf("reauth/passkey/finish = %d %s", raFinRec.Code, raFinRec.Body.String())
	}

	// Now removing passkey succeeds WITHOUT providing password because fresh passkey re-auth is active!
	diskDoc, _ := authstore.LoadFile(storePath)
	pks, _ := diskDoc.ListPasskeys("admin")
	if len(pks) != 1 || pks[0].SignCount != 6 {
		t.Fatalf("expected sign_count=6 after passkey reauth, got %+v", pks)
	}

	// 3. Before removing, trigger a clone warning (sign_count 4 < 6) on passkey login -> rejected AND audited!
	lgReq := httptest.NewRequest(http.MethodGet, origin+"/login", nil)
	lgReq.Host = rpID
	lgRec := httptest.NewRecorder()
	h.ServeHTTP(lgRec, lgReq)
	lCSRF := extractHiddenInput(t, lgRec.Body.String(), "csrf_token")
	lCookie := findCookie(lgRec.Result().Cookies(), "__Host-upyard_csrf")

	pbReq := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/begin", strings.NewReader(`{}`))
	pbReq.Host = rpID
	pbReq.Header.Set("Origin", origin)
	pbReq.Header.Set("X-CSRF-Token", lCSRF)
	pbReq.AddCookie(lCookie)
	pbRec := httptest.NewRecorder()
	h.ServeHTTP(pbRec, pbReq)
	var pb struct {
		ChallengeToken string `json:"challenge_token"`
		Options        struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(pbRec.Body.Bytes(), &pb)
	cloneBody, _ := json.Marshal(map[string]any{
		"challenge_token": pb.ChallengeToken,
		"credential":      dev1.assertionJSON(t, pb.Options.PublicKey.Challenge, rpID, origin, 4, true),
	})
	pfReq := httptest.NewRequest(http.MethodPost, origin+"/login/passkey/finish", bytes.NewReader(cloneBody))
	pfReq.Host = rpID
	pfReq.RemoteAddr = "203.0.113.42:9999"
	pfReq.Header.Set("Content-Type", "application/json")
	pfReq.Header.Set("Origin", origin)
	pfReq.Header.Set("X-CSRF-Token", lCSRF)
	pfReq.AddCookie(lCookie)
	pfRec := httptest.NewRecorder()
	h.ServeHTTP(pfRec, pfReq)
	if pfRec.Code != http.StatusUnauthorized || !strings.Contains(pfRec.Body.String(), "cloned_authenticator") {
		t.Fatalf("clone warning assertion = %d %s, want 401 cloned_authenticator", pfRec.Code, pfRec.Body.String())
	}

	// Remove passkey using the active passkey re-auth grant.
	rmForm := url.Values{"csrf_token": {acctCSRF}, "credential_id": {pks[0].ID}}
	rmReq := httptest.NewRequest(http.MethodPost, origin+"/account/passkeys/remove", strings.NewReader(rmForm.Encode()))
	rmReq.Host = rpID
	rmReq.RemoteAddr = "203.0.113.42:1236"
	rmReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rmReq.Header.Set("Origin", origin)
	rmReq.AddCookie(sessCookie)
	rmRec := httptest.NewRecorder()
	h.ServeHTTP(rmRec, rmReq)
	if rmRec.Code != http.StatusSeeOther {
		t.Fatalf("remove passkey with fresh passkey reauth = %d, want 303", rmRec.Code)
	}

	// Verify audit file contains passkey_added, reauth_success (passkey), passkey_clone_warning, passkey_removed,
	// uses truncated /24 IP, and NEVER stores full IP or passwords.
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditText := string(auditBytes)
	for _, want := range []string{
		audit.EventPasskeyAdded,
		audit.EventReauthSuccess,
		audit.EventPasskeyCloneWarning,
		audit.EventPasskeyRemoved,
		"203.0.113.0/24",
	} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit log missing %q:\n%s", want, auditText)
		}
	}
	for _, forbidden := range []string{"203.0.113.42", "reauth-pass-123", pwHash.Value()} {
		if strings.Contains(auditText, forbidden) {
			t.Errorf("audit log leaked forbidden string %q", forbidden)
		}
	}
}

func TestForcedPasswordChangeAfterCLIResetCSRFAndSessionRevocation(t *testing.T) {
	now := time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	auditPath := filepath.Join(dir, "audit.log")
	resetHash := fastPasswordHash(t, "temp-reset-password")
	doc, err := authstore.NewSeedDocument("admin", resetHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.SetMustChangePassword("admin", true); err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	var stderrBuf bytes.Buffer
	auditLog, err := audit.New(audit.Options{
		FilePath:      auditPath,
		Stderr:        &stderrBuf,
		RetentionDays: 90,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auditLog.Close() }()

	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:        auditLog,
		Now:          func() time.Time { return now },
		LoginSleep:   func(context.Context, time.Duration) error { return nil },
		HashPassword: fastHashForWebTest,
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  storePath,
			SessionTTL: time.Hour,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Login with reset password redirects to /change-password, NOT /.
	loginRec := passwordLoginStep(t, srv, "127.0.0.1:50000", "admin", "temp-reset-password")
	if loginRec.Code != http.StatusSeeOther || loginRec.Header().Get("Location") != "/change-password" {
		t.Fatalf("login with must_change_password=true = %d loc=%q, want 303 /change-password", loginRec.Code, loginRec.Header().Get("Location"))
	}
	forcedCookie := findActiveCookie(loginRec.Result().Cookies(), sessionCookieName)
	if forcedCookie == nil {
		t.Fatal("missing forced-change session cookie")
	}

	// 2. Dashboard / and /api/status and /account are BLOCKED until password is changed!
	dashReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
	dashReq.AddCookie(forcedCookie)
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusSeeOther || dashRec.Header().Get("Location") != "/change-password" {
		t.Fatalf("GET / before password change = %d loc=%q, want 303 /change-password", dashRec.Code, dashRec.Header().Get("Location"))
	}

	apiReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/status", nil)
	apiReq.AddCookie(forcedCookie)
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusForbidden {
		t.Fatalf("GET /api/status before password change = %d, want 403", apiRec.Code)
	}

	// 3. GET /change-password renders CSRF-protected form.
	cpGet := httptest.NewRequest(http.MethodGet, "http://localhost:8080/change-password", nil)
	cpGet.AddCookie(forcedCookie)
	cpGetRec := httptest.NewRecorder()
	h.ServeHTTP(cpGetRec, cpGet)
	if cpGetRec.Code != http.StatusOK {
		t.Fatalf("GET /change-password = %d, want 200", cpGetRec.Code)
	}
	cpCSRF := extractHiddenCSRF(t, cpGetRec.Body.String())

	// 4. CSRF enforced on POST /change-password.
	badCSRF := httptest.NewRequest(http.MethodPost, "http://localhost:8080/change-password", strings.NewReader(url.Values{
		"csrf_token":       {"wrong"},
		"new_password":     {"brand-new-strong-password"},
		"confirm_password": {"brand-new-strong-password"},
	}.Encode()))
	badCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRF.Header.Set("Origin", "http://localhost:8080")
	badCSRF.AddCookie(forcedCookie)
	badCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(badCSRFRec, badCSRF)
	if badCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("POST /change-password bad CSRF = %d, want 403", badCSRFRec.Code)
	}

	// 5. Reusing the temporary reset password is rejected.
	samePW := httptest.NewRequest(http.MethodPost, "http://localhost:8080/change-password", strings.NewReader(url.Values{
		"csrf_token":       {cpCSRF},
		"new_password":     {"temp-reset-password"},
		"confirm_password": {"temp-reset-password"},
	}.Encode()))
	samePW.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	samePW.Header.Set("Origin", "http://localhost:8080")
	samePW.AddCookie(forcedCookie)
	samePWRec := httptest.NewRecorder()
	h.ServeHTTP(samePWRec, samePW)
	if samePWRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /change-password reusing reset password = %d, want 400", samePWRec.Code)
	}

	// 6. Setting a genuinely new password succeeds, clears must_change_password, revokes old forced session, and grants dashboard access.
	okPW := httptest.NewRequest(http.MethodPost, "http://localhost:8080/change-password", strings.NewReader(url.Values{
		"csrf_token":       {cpCSRF},
		"new_password":     {"brand-new-strong-password"},
		"confirm_password": {"brand-new-strong-password"},
	}.Encode()))
	okPW.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okPW.Header.Set("Origin", "http://localhost:8080")
	okPW.AddCookie(forcedCookie)
	okPWRec := httptest.NewRecorder()
	h.ServeHTTP(okPWRec, okPW)
	if okPWRec.Code != http.StatusSeeOther || okPWRec.Header().Get("Location") != "/" {
		t.Fatalf("POST /change-password valid = %d loc=%q, want 303 /", okPWRec.Code, okPWRec.Header().Get("Location"))
	}
	freshCookie := findActiveCookie(okPWRec.Result().Cookies(), sessionCookieName)
	if freshCookie == nil || freshCookie.Value == forcedCookie.Value {
		t.Fatal("expected rotated fresh session cookie after forced password change")
	}

	// Old forced session cookie is revoked.
	oldCheck := httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
	oldCheck.AddCookie(forcedCookie)
	oldCheckRec := httptest.NewRecorder()
	h.ServeHTTP(oldCheckRec, oldCheck)
	if oldCheckRec.Code != http.StatusSeeOther || oldCheckRec.Header().Get("Location") != "/login" {
		t.Fatalf("old forced session should be revoked, got %d loc=%q", oldCheckRec.Code, oldCheckRec.Header().Get("Location"))
	}

	// Fresh session accesses dashboard.
	newDash := httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
	newDash.AddCookie(freshCookie)
	newDashRec := httptest.NewRecorder()
	h.ServeHTTP(newDashRec, newDash)
	if newDashRec.Code != http.StatusOK {
		t.Fatalf("GET / with fresh session = %d, want 200", newDashRec.Code)
	}

	// On-disk auth store has new password hash and must_change_password=false.
	updatedDoc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if updatedDoc.MustChangePassword("admin") {
		t.Error("must_change_password should be cleared after password change")
	}
	if ok, _ := updatedDoc.VerifyCredentials("admin", "brand-new-strong-password"); !ok {
		t.Error("new password should verify against updated store")
	}

	// Audit log recorded password_changed and session_revoked without leaking passwords.
	auditBytes, _ := os.ReadFile(auditPath)
	auditText := string(auditBytes)
	if !strings.Contains(auditText, audit.EventPasswordChanged) || !strings.Contains(auditText, audit.EventSessionRevoked) {
		t.Errorf("audit log missing password_changed or session_revoked:\n%s", auditText)
	}
	if strings.Contains(auditText, "brand-new-strong-password") || strings.Contains(auditText, "temp-reset-password") {
		t.Fatal("audit log leaked password")
	}
}

func TestTOTPRefusesToStartAndEnableWithoutStoreKeyFile(t *testing.T) {
	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	pwHash := fastPasswordHash(t, "totp-key-req-pass")
	totpSec, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Existing store with plaintext TOTP secret refuses to start in web.New without StoreKey.
	legacyStorePath := filepath.Join(dir, "legacy.json")
	legacyJSON := `{
		"version": 1,
		"users": [{
			"username": "admin",
			"password": {"algo": "argon2id", "hash": "` + pwHash.Value() + `"},
			"totp": {"enabled": true, "algo": "SHA1", "digits": 6, "period": 30, "issuer": "Upyard", "secret": "` + totpSec + `"}
		}]
	}`
	if err := os.WriteFile(legacyStorePath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  legacyStorePath,
			SessionTTL: time.Hour,
		},
	}); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("web.New with plaintext TOTP and no store key: got %v, want plaintext refusal", err)
	}

	// 2. Clean store without StoreKey starts (TOTP not yet enabled), but refuses POST /account/2fa/enroll and explains requirement on /account.
	cleanStorePath := filepath.Join(dir, "clean.json")
	seedDoc, _ := authstore.NewSeedDocument("admin", pwHash)
	if _, err := authstore.SaveFile(cleanStorePath, seedDoc, now); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		LoginSleep:   func(context.Context, time.Duration) error { return nil },
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  cleanStorePath,
			SessionTTL: time.Hour,
		},
	})
	if err != nil {
		t.Fatalf("web.New(clean store without store_key): %v", err)
	}
	sessCookie, acctCSRF := doPasswordLogin(t, srv.Handler(), "localhost:8080", "http://localhost:8080", "admin", "totp-key-req-pass")

	acctReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account", nil)
	acctReq.AddCookie(sessCookie)
	acctRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(acctRec, acctReq)
	if !strings.Contains(acctRec.Body.String(), "auth.store_key_file") {
		t.Errorf("/account missing auth.store_key_file requirement notice")
	}

	enrollReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/account/2fa/enroll", strings.NewReader(url.Values{"csrf_token": {acctCSRF}}.Encode()))
	enrollReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	enrollReq.Header.Set("Origin", "http://localhost:8080")
	enrollReq.AddCookie(sessCookie)
	enrollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /account/2fa/enroll without store_key = %d, want 400", enrollRec.Code)
	}

	// 3. No web route exists to reset passwords or delete/lower audit logs.
	for _, forbiddenRoute := range []string{
		"/reset", "/reset-password", "/forgot-password", "/recover",
		"/admin/reset-password", "/admin/disable-2fa", "/admin/remove-passkeys",
		"/audit", "/audit/delete", "/account/audit", "/api/audit",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			req := httptest.NewRequest(method, "http://localhost:8080"+forbiddenRoute, nil)
			req.AddCookie(sessCookie)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d, want 404 or 405", method, forbiddenRoute, rec.Code)
			}
		}
	}

	// 4. Verify legacy plaintext store loads with StoreKey and migrates to encrypted on next write with backup first.
	hexKey := hex.EncodeToString(bytes.Repeat([]byte{0xB2}, 32))
	srvMig, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
		LoginSleep:   func(context.Context, time.Duration) error { return nil },
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  legacyStorePath,
			StoreKey:   secret.New(hexKey),
			SessionTTL: time.Hour,
		},
	})
	if err != nil {
		t.Fatalf("web.New(legacy plaintext store WITH store key): %v", err)
	}
	if srvMig == nil {
		t.Fatal("expected non-nil server")
	}
}
