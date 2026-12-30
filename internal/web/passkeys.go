package web

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

const (
	maxPasskeyBodyBytes = 64 << 10 // 64 KiB

	reverseProxyDocsURL = "https://github.com/mackiefamilyco/upyard/blob/main/docs/reverse-proxy.md"

	passkeyOriginMismatchMessage = "Passkeys cannot be used from this address because the browser origin does not match the configured public_url or auth.passkeys.rp_id / auth.passkeys.rp_origins, or the connection is not HTTPS. Passkeys require HTTPS (or http://localhost / http://127.0.0.1 / http://[::1] for local testing). Check public_url or auth.passkeys in your config and see docs/reverse-proxy.md for HTTPS reverse proxy setup."

	passkeyLocalhostOnlyMessage = "Passkeys are unavailable on this host because no public_url or auth.passkeys.rp_id / auth.passkeys.rp_origins is configured. Without explicit RP configuration, passkeys work only on localhost (localhost, 127.0.0.1, ::1). Configure public_url (or auth.passkeys.rp_id and auth.passkeys.rp_origins) with HTTPS to use passkeys here. See docs/reverse-proxy.md."
)

func secretNew(v string) secret.Secret {
	return secret.New(v)
}

type passkeyViewItem struct {
	ID                string
	Name              string
	CreatedAtDisplay  string
	CreatedAtTitle    string
	LastUsedAtDisplay string
	LastUsedAtTitle   string
}

// passkeyRequestOriginError checks whether a passkey request's Origin header,
// Host header, or plain-HTTP non-localhost transport is incompatible with the
// configured passkey RP settings (explicit public_url/rp_id/rp_origins or
// localhost-only fallback).
func (s *Server) passkeyRequestOriginError(r *http.Request) (string, bool) {
	if s.passkeys == nil {
		return "", false
	}

	if s.passkeys.LocalhostOnly() {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !s.passkeys.IsAllowedOrigin(origin) {
				return passkeyLocalhostOnlyMessage, true
			}
		}
		if strings.TrimSpace(r.Host) != "" && !s.passkeys.HostMatchesAllowedOrigin(r.Host) {
			return passkeyLocalhostOnlyMessage, true
		}
		return "", false
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !s.passkeys.IsAllowedOrigin(origin) {
			return passkeyOriginMismatchMessage, true
		}
	}

	hostname := auth.ExtractHostname(r.Host)
	if hostname != "" && !auth.IsLocalhostHostname(hostname) {
		xfProto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
		if xfProto == "http" {
			return passkeyOriginMismatchMessage, true
		}
		if r.TLS == nil && !s.tlsEnabled && !s.authCfg.CookieSecure {
			return passkeyOriginMismatchMessage, true
		}
	}

	if strings.TrimSpace(r.Host) != "" && !s.passkeys.HostMatchesAllowedOrigin(r.Host) {
		return passkeyOriginMismatchMessage, true
	}

	return "", false
}

func writeJSONCodeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeJSON(w, r, status, map[string]string{
		"error": message,
		"code":  code,
	})
}

func decodePasskeyJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}

	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to load credentials for account page", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	var statusMessage string
	switch r.URL.Query().Get("notice") {
	case "passkey_removed":
		statusMessage = "Passkey removed."
	case "passkey_added":
		statusMessage = "Passkey added."
	case "totp_disabled":
		statusMessage = "Two-factor authentication has been disabled."
	case "reauth_verified":
		statusMessage = "Passkey re-authentication verified."
	case "timezone_updated":
		statusMessage = "Display time zone updated."
	case "timezone_cleared":
		statusMessage = "Display time zone reset to the instance default."
	}

	s.renderAccountPage(w, r, http.StatusOK, sess, authDoc, statusMessage, nil, "")
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword || s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	if !auth.CheckSameOrigin(r) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_origin", "Cross-origin passkey request rejected.")
		return
	}

	csrfCookie, err := r.Cookie(cookieName(loginCSRFCookieName, s.isSecureRequest(r)))
	headerCSRF := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if err != nil || !auth.ConstantTimeEqual(csrfCookie.Value, headerCSRF) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_token", "Missing or invalid CSRF token. Reload the login page and try again.")
		return
	}

	if msg, bad := s.passkeyRequestOriginError(r); bad {
		writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", msg)
		return
	}

	if _, err := s.syncCredentials(); err != nil {
		s.logger.Error("failed to reload credentials before passkey login", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "authentication error")
		return
	}

	chalTok, options, err := s.passkeys.BeginLoginForOrigin(csrfCookie.Value, r.Header.Get("Origin"))
	if err != nil {
		if errors.Is(err, auth.ErrPasskeyLocalhostOnly) {
			writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", passkeyLocalhostOnlyMessage)
			return
		}
		s.logger.Error("failed to start passkey login", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to start passkey login")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"challenge_token": chalTok,
		"options":         options,
	})
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword || s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	if !auth.CheckSameOrigin(r) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_origin", "Cross-origin passkey request rejected.")
		return
	}

	csrfCookie, err := r.Cookie(cookieName(loginCSRFCookieName, s.isSecureRequest(r)))
	headerCSRF := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if err != nil || !auth.ConstantTimeEqual(csrfCookie.Value, headerCSRF) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_token", "Missing or invalid CSRF token. Reload the login page and try again.")
		return
	}

	if msg, bad := s.passkeyRequestOriginError(r); bad {
		writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", msg)
		return
	}

	clientNet := s.clientNet(r)
	proceed, tooMany, retrySecs := s.waitLoginDelay(r, "")
	if tooMany {
		w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		writeJSONCodeError(w, r, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("Too many concurrent login requests. Try again in %d seconds.", retrySecs))
		return
	}
	if !proceed {
		return
	}

	var reqBody struct {
		ChallengeToken string          `json:"challenge_token"`
		Credential     json.RawMessage `json:"credential"`
	}
	if err := decodePasskeyJSONBody(w, r, &reqBody); err != nil || len(reqBody.Credential) == 0 {
		writeJSONCodeError(w, r, http.StatusBadRequest, "bad_request", "Invalid passkey login request.")
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials for passkey login", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "authentication error")
		return
	}

	lookup := func(rawID, _ []byte) (string, []webauthn.Credential, error) {
		credIDB64 := base64.RawURLEncoding.EncodeToString(rawID)
		username, _, found, err := authDoc.FindPasskeyByID(credIDB64)
		if err != nil {
			return "", nil, err
		}
		if !found {
			return "", nil, auth.ErrPasskeyNotFound
		}
		creds, err := authDoc.WebAuthnCredentials(username)
		if err != nil {
			return "", nil, err
		}
		return username, creds, nil
	}

	matchedUser, cred, err := s.passkeys.FinishLogin(csrfCookie.Value, reqBody.ChallengeToken, reqBody.Credential, lookup)
	if err != nil {
		s.loginProtector.RecordFailure(matchedUser, s.clientIP(r))
		switch {
		case errors.Is(err, auth.ErrPasskeyOriginMismatch), errors.Is(err, auth.ErrPasskeyLocalhostOnly):
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "passkey", "reason": "origin_mismatch"},
			})
			writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", passkeyOriginMismatchMessage)
		case errors.Is(err, auth.ErrPasskeyRPIDMismatch):
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "passkey", "reason": "rpid_mismatch"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "rpid_mismatch", "Passkey RP ID does not match configured Relying Party.")
		case errors.Is(err, auth.ErrPasskeyChallenge):
			writeJSONCodeError(w, r, http.StatusBadRequest, "invalid_challenge", "Passkey sign-in challenge expired or was already used. Please try again.")
		case errors.Is(err, auth.ErrPasskeyUserVerified):
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "passkey", "reason": "uv_required"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "uv_required", "Passkey user verification (biometrics or PIN) is required.")
		case errors.Is(err, auth.ErrPasskeyCloned):
			s.logger.Warn("passkey sign count regression (clone warning) detected; rejecting assertion",
				slog.String("username", matchedUser),
				slog.String("client_net", clientNet),
			)
			s.auditEvent(audit.Event{
				Event:     audit.EventPasskeyCloneWarning,
				Outcome:   "warning",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"action": "passkey_login_rejected", "reason": "sign_count_regression"},
			})
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "passkey", "reason": "clone_warning"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "cloned_authenticator", "Passkey sign-in rejected: authenticator sign-count regression (possible cloned authenticator) detected.")
		default:
			s.logger.Warn("failed passkey login attempt", slog.String("client_net", clientNet))
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "passkey"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "verification_failed", "Passkey sign-in failed. Try again or sign in with your password.")
		}
		return
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	flags := authstore.PasskeyFlags{
		UserPresent:    cred.Flags.UserPresent,
		UserVerified:   cred.Flags.UserVerified,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
	}
	_, externalReload, err := s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		return doc.UpdatePasskeyUsage(matchedUser, credIDB64, cred.Authenticator.SignCount, flags, s.now())
	})
	if err != nil {
		if errors.Is(err, authstore.ErrPasskeySignCountRollback) {
			s.loginProtector.RecordFailure(matchedUser, s.clientIP(r))
			s.logger.Warn("passkey sign count regression (clone warning) detected during store update; rejecting assertion",
				slog.String("username", matchedUser),
				slog.String("client_net", clientNet),
			)
			s.auditEvent(audit.Event{
				Event:     audit.EventPasskeyCloneWarning,
				Outcome:   "warning",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"action": "passkey_login_rejected", "reason": "sign_count_regression"},
			})
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  matchedUser,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "passkey", "reason": "clone_warning"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "cloned_authenticator", "Passkey sign-in rejected: authenticator sign-count regression (possible cloned authenticator) detected.")
			return
		}
		s.logger.Error("failed to update passkey sign count", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to update passkey state")
		return
	}
	if externalReload {
		s.sessions.Clear()
	}

	s.loginProtector.RecordSuccess(matchedUser)

	token, sess, err := s.createLoginSession(authDoc, matchedUser, "passkey")
	if err != nil {
		s.logger.Error("failed to create passkey session", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "internal error")
		return
	}

	isSecure := s.isSecureRequest(r)
	clearLegacyCookies(w, isSecure)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(sessionCookieName, isSecure),
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(s.sessions.TTL().Seconds()),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(loginCSRFCookieName, isSecure),
		Value:    "",
		Path:     loginCSRFPath(isSecure),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})

	s.logger.Info("passkey login succeeded",
		slog.String("action", "passkey-login"),
		slog.String("username", matchedUser),
		slog.String("client_net", clientNet),
	)
	s.auditEvent(audit.Event{
		Event:     audit.EventLoginSuccess,
		Outcome:   "success",
		Username:  matchedUser,
		ClientNet: clientNet,
		Details: map[string]any{
			"method":               "passkey",
			"must_change_password": sess.IsPasswordChangeRequired(),
		},
	})

	redirectTo := "/"
	if sess.IsPasswordChangeRequired() {
		redirectTo = "/change-password"
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": redirectTo,
	})
}

func (s *Server) handlePasskeyReauthBegin(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword || s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, true)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_origin", "Cross-origin passkey re-authentication request rejected.")
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, strings.TrimSpace(r.Header.Get("X-CSRF-Token"))) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_token", "Missing or invalid CSRF token. Reload the page and try again.")
		return
	}
	if msg, bad := s.passkeyRequestOriginError(r); bad {
		writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", msg)
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before passkey re-auth", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "authentication error")
		return
	}
	creds, err := authDoc.WebAuthnCredentials(sess.Username)
	if err != nil {
		s.logger.Error("failed to load passkeys for re-auth", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to load passkeys")
		return
	}
	if len(creds) == 0 {
		writeJSONCodeError(w, r, http.StatusBadRequest, "no_passkeys", "No passkeys registered for this account.")
		return
	}

	chalTok, options, err := s.passkeys.BeginReauthForOrigin(sess.Username, sess.ID, creds, r.Header.Get("Origin"))
	if err != nil {
		if errors.Is(err, auth.ErrPasskeyLocalhostOnly) {
			writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", passkeyLocalhostOnlyMessage)
			return
		}
		s.logger.Error("failed to start passkey re-auth", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to start passkey re-authentication")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"challenge_token": chalTok,
		"options":         options,
	})
}

func (s *Server) handlePasskeyReauthFinish(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword || s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, true)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_origin", "Cross-origin passkey re-authentication request rejected.")
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, strings.TrimSpace(r.Header.Get("X-CSRF-Token"))) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_token", "Missing or invalid CSRF token. Reload the page and try again.")
		return
	}
	if msg, bad := s.passkeyRequestOriginError(r); bad {
		writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", msg)
		return
	}

	clientNet := s.clientNet(r)
	proceed, tooMany, retrySecs := s.waitLoginDelay(r, sess.Username)
	if tooMany {
		w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		writeJSONCodeError(w, r, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("Too many concurrent authentication requests. Try again in %d seconds.", retrySecs))
		return
	}
	if !proceed {
		return
	}

	var reqBody struct {
		ChallengeToken string          `json:"challenge_token"`
		Credential     json.RawMessage `json:"credential"`
	}
	if err := decodePasskeyJSONBody(w, r, &reqBody); err != nil || len(reqBody.Credential) == 0 {
		writeJSONCodeError(w, r, http.StatusBadRequest, "bad_request", "Invalid passkey re-authentication payload.")
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials for passkey re-auth", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "authentication error")
		return
	}
	creds, err := authDoc.WebAuthnCredentials(sess.Username)
	if err != nil {
		writeJSONError(w, r, http.StatusInternalServerError, "failed to load passkeys")
		return
	}

	cred, err := s.passkeys.FinishReauth(sess.Username, sess.ID, reqBody.ChallengeToken, creds, reqBody.Credential)
	if err != nil {
		s.loginProtector.RecordFailure(sess.Username, s.clientIP(r))
		switch {
		case errors.Is(err, auth.ErrPasskeyOriginMismatch), errors.Is(err, auth.ErrPasskeyLocalhostOnly):
			writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", passkeyOriginMismatchMessage)
		case errors.Is(err, auth.ErrPasskeyRPIDMismatch):
			writeJSONCodeError(w, r, http.StatusUnauthorized, "rpid_mismatch", "Passkey RP ID does not match configured Relying Party.")
		case errors.Is(err, auth.ErrPasskeyChallenge):
			writeJSONCodeError(w, r, http.StatusBadRequest, "invalid_challenge", "Passkey re-authentication challenge expired or was already used.")
		case errors.Is(err, auth.ErrPasskeyUserVerified):
			writeJSONCodeError(w, r, http.StatusUnauthorized, "uv_required", "Passkey user verification (biometrics or PIN) is required.")
		case errors.Is(err, auth.ErrPasskeyCloned):
			s.logger.Warn("passkey sign count regression (clone warning) detected during re-auth",
				slog.String("username", sess.Username),
				slog.String("client_net", clientNet),
			)
			s.auditEvent(audit.Event{
				Event:     audit.EventPasskeyCloneWarning,
				Outcome:   "warning",
				Username:  sess.Username,
				ClientNet: clientNet,
				Details:   map[string]any{"action": "passkey_reauth_rejected", "reason": "sign_count_regression"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "cloned_authenticator", "Passkey verification rejected: authenticator sign-count regression detected.")
		default:
			s.auditEvent(audit.Event{
				Event:     audit.EventReauthFailure,
				Outcome:   "failure",
				Username:  sess.Username,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "passkey"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "verification_failed", "Passkey re-authentication failed.")
		}
		return
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	flags := authstore.PasskeyFlags{
		UserPresent:    cred.Flags.UserPresent,
		UserVerified:   cred.Flags.UserVerified,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
	}
	_, _, updErr := s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		return doc.UpdatePasskeyUsage(sess.Username, credIDB64, cred.Authenticator.SignCount, flags, s.now())
	})
	if updErr != nil {
		if errors.Is(updErr, authstore.ErrPasskeySignCountRollback) {
			s.auditEvent(audit.Event{
				Event:     audit.EventPasskeyCloneWarning,
				Outcome:   "warning",
				Username:  sess.Username,
				ClientNet: clientNet,
				Details:   map[string]any{"action": "passkey_reauth_rejected", "reason": "sign_count_regression"},
			})
			writeJSONCodeError(w, r, http.StatusUnauthorized, "cloned_authenticator", "Passkey verification rejected: authenticator sign-count regression detected.")
			return
		}
		writeJSONError(w, r, http.StatusInternalServerError, "failed to update passkey state")
		return
	}

	if c, err := r.Cookie(cookieName(sessionCookieName, s.isSecureRequest(r))); err == nil && c.Value != "" {
		s.sessions.MarkReauthenticated(c.Value)
	}
	s.loginProtector.RecordSuccess(sess.Username)
	s.auditEvent(audit.Event{
		Event:     audit.EventReauthSuccess,
		Outcome:   "success",
		Username:  sess.Username,
		ClientNet: clientNet,
		Details:   map[string]any{"method": "passkey"},
	})

	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword || s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, true)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_origin", "Cross-origin passkey registration request rejected.")
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, strings.TrimSpace(r.Header.Get("X-CSRF-Token"))) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_token", "Missing or invalid CSRF token. Reload the page and try again.")
		return
	}

	if msg, bad := s.passkeyRequestOriginError(r); bad {
		writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", msg)
		return
	}

	var reqBody struct {
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
		Code            string `json:"code"`
	}
	if err := decodePasskeyJSONBody(w, r, &reqBody); err != nil && !errors.Is(err, io.EOF) {
		writeJSONCodeError(w, r, http.StatusBadRequest, "bad_request", "Invalid passkey registration request.")
		return
	}
	password := reqBody.Password
	if password == "" {
		password = reqBody.CurrentPassword
	}
	totpCode := reqBody.TOTPCode
	if totpCode == "" {
		totpCode = reqBody.Code
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before passkey registration", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "authentication error")
		return
	}

	// Adding a passkey ALWAYS requires re-authentication (current password,
	// fresh TOTP code, or fresh passkey re-auth) even within an existing session.
	if reauthOK, status, retrySecs, msg := s.verifyStepUpReauth(r, sess, authDoc, password, totpCode); !reauthOK {
		if retrySecs > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		}
		code := "reauth_required"
		if status == http.StatusTooManyRequests {
			code = "rate_limited"
		}
		writeJSONCodeError(w, r, status, code, msg)
		return
	}

	existing, err := authDoc.WebAuthnCredentials(sess.Username)
	if err != nil {
		s.logger.Error("failed to load existing passkeys", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to load passkeys")
		return
	}

	chalTok, options, err := s.passkeys.BeginRegistrationForOrigin(sess.Username, sess.ID, existing, r.Header.Get("Origin"))
	if err != nil {
		if errors.Is(err, auth.ErrPasskeyLocalhostOnly) {
			writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", passkeyLocalhostOnlyMessage)
			return
		}
		s.logger.Error("failed to start passkey registration", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to start passkey registration")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"challenge_token": chalTok,
		"options":         options,
	})
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword || s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, true)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_origin", "Cross-origin passkey registration request rejected.")
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, strings.TrimSpace(r.Header.Get("X-CSRF-Token"))) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_token", "Missing or invalid CSRF token. Reload the page and try again.")
		return
	}

	if msg, bad := s.passkeyRequestOriginError(r); bad {
		writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", msg)
		return
	}

	// Ensure re-authentication is still fresh on the session before persisting a new passkey.
	if !sess.HasFreshReauth(s.now()) {
		writeJSONCodeError(w, r, http.StatusUnauthorized, "reauth_required", "Re-authentication expired or missing. Re-authenticate and try again.")
		return
	}

	clientNet := s.clientNet(r)
	proceed, tooMany, retrySecs := s.waitLoginDelay(r, sess.Username)
	if tooMany {
		w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		writeJSONCodeError(w, r, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("Too many concurrent authentication requests. Try again in %d seconds.", retrySecs))
		return
	}
	if !proceed {
		return
	}

	var reqBody struct {
		ChallengeToken string          `json:"challenge_token"`
		Name           string          `json:"name"`
		Credential     json.RawMessage `json:"credential"`
	}
	if err := decodePasskeyJSONBody(w, r, &reqBody); err != nil || len(reqBody.Credential) == 0 {
		writeJSONCodeError(w, r, http.StatusBadRequest, "bad_request", "Invalid passkey registration payload.")
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials for passkey registration", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "authentication error")
		return
	}

	existing, err := authDoc.WebAuthnCredentials(sess.Username)
	if err != nil {
		s.logger.Error("failed to load existing passkeys", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to load passkeys")
		return
	}

	cred, err := s.passkeys.FinishRegistration(sess.Username, sess.ID, reqBody.ChallengeToken, existing, reqBody.Credential)
	if err != nil {
		s.loginProtector.RecordFailure(sess.Username, s.clientIP(r))
		switch {
		case errors.Is(err, auth.ErrPasskeyOriginMismatch), errors.Is(err, auth.ErrPasskeyLocalhostOnly):
			writeJSONCodeError(w, r, http.StatusBadRequest, "origin_mismatch", passkeyOriginMismatchMessage)
		case errors.Is(err, auth.ErrPasskeyRPIDMismatch):
			writeJSONCodeError(w, r, http.StatusBadRequest, "rpid_mismatch", "Passkey RP ID does not match configured Relying Party.")
		case errors.Is(err, auth.ErrPasskeyChallenge):
			writeJSONCodeError(w, r, http.StatusBadRequest, "invalid_challenge", "Passkey registration challenge expired or was already used. Please try again.")
		case errors.Is(err, auth.ErrPasskeyUserVerified):
			writeJSONCodeError(w, r, http.StatusBadRequest, "uv_required", "Passkey user verification (biometrics or PIN) is required.")
		default:
			writeJSONCodeError(w, r, http.StatusBadRequest, "verification_failed", "Passkey registration verification failed.")
		}
		return
	}

	storedCred := authstore.PasskeyFromWebAuthn(reqBody.Name, cred, s.now())
	_, externalReload, err := s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		return doc.AddPasskey(sess.Username, storedCred)
	})
	if err != nil {
		if errors.Is(err, authstore.ErrPasskeyExists) {
			writeJSONCodeError(w, r, http.StatusConflict, "duplicate_passkey", "This passkey is already registered.")
			return
		}
		s.logger.Error("failed to persist registered passkey", slog.String("error", err.Error()))
		writeJSONError(w, r, http.StatusInternalServerError, "failed to save passkey")
		return
	}
	if externalReload {
		s.logger.Info("auth store reloaded prior to passkey registration write")
	}

	s.loginProtector.RecordSuccess(sess.Username)

	s.logger.Info("passkey registered",
		slog.String("action", "passkey-register"),
		slog.String("username", sess.Username),
		slog.String("name", storedCred.Name),
	)
	s.auditEvent(audit.Event{
		Event:     audit.EventPasskeyAdded,
		Outcome:   "success",
		Username:  sess.Username,
		ClientNet: clientNet,
		Details:   map[string]any{"name": storedCred.Name},
	})

	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok": true,
		"passkey": map[string]any{
			"id":         storedCred.ID,
			"name":       storedCred.Name,
			"created_at": storedCred.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
		},
	})
}

func (s *Server) handlePasskeyRemove(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword || s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, true)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		writeJSONCodeError(w, r, http.StatusForbidden, "csrf_origin", "Cross-origin passkey removal request rejected.")
		return
	}

	contentType := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	wantsJSON := strings.HasPrefix(contentType, "application/json") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")

	var credID, csrfTok, password, totpCode string
	if strings.HasPrefix(contentType, "application/json") {
		var body struct {
			CredentialID    string `json:"credential_id"`
			CSRFToken       string `json:"csrf_token"`
			Password        string `json:"password"`
			CurrentPassword string `json:"current_password"`
			TOTPCode        string `json:"totp_code"`
			Code            string `json:"code"`
		}
		if err := decodePasskeyJSONBody(w, r, &body); err != nil {
			writeJSONCodeError(w, r, http.StatusBadRequest, "bad_request", "Invalid passkey removal request.")
			return
		}
		credID = strings.TrimSpace(body.CredentialID)
		csrfTok = strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
		if csrfTok == "" {
			csrfTok = strings.TrimSpace(body.CSRFToken)
		}
		password = body.Password
		if password == "" {
			password = body.CurrentPassword
		}
		totpCode = body.TOTPCode
		if totpCode == "" {
			totpCode = body.Code
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
		if err := r.ParseForm(); err != nil {
			s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid passkey removal request.", sess)
			return
		}
		credID = strings.TrimSpace(r.PostForm.Get("credential_id"))
		csrfTok = strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
		if csrfTok == "" {
			csrfTok = strings.TrimSpace(r.PostForm.Get("csrf_token"))
		}
		password = r.PostForm.Get("password")
		if password == "" {
			password = r.PostForm.Get("current_password")
		}
		totpCode = r.PostForm.Get("totp_code")
		if totpCode == "" {
			totpCode = r.PostForm.Get("code")
		}
	}

	if !auth.ConstantTimeEqual(sess.CSRFToken, csrfTok) {
		if wantsJSON {
			writeJSONCodeError(w, r, http.StatusForbidden, "csrf_token", "Missing or invalid CSRF token.")
		} else {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", sess)
		}
		return
	}

	if credID == "" {
		if wantsJSON {
			writeJSONCodeError(w, r, http.StatusBadRequest, "bad_request", "Missing passkey credential_id.")
		} else {
			s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Missing passkey identifier.", sess)
		}
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before passkey removal", slog.String("error", err.Error()))
		if wantsJSON {
			writeJSONError(w, r, http.StatusInternalServerError, "authentication error")
		} else {
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	// Removing a passkey ALWAYS requires re-authentication (current password,
	// fresh TOTP code, or fresh passkey re-auth) even within an existing session.
	if reauthOK, status, retrySecs, msg := s.verifyStepUpReauth(r, sess, authDoc, password, totpCode); !reauthOK {
		if retrySecs > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		}
		if wantsJSON {
			code := "reauth_required"
			if status == http.StatusTooManyRequests {
				code = "rate_limited"
			}
			writeJSONCodeError(w, r, status, code, msg)
		} else {
			s.renderAccountPage(w, r, status, sess, authDoc, "", nil, msg)
		}
		return
	}

	var removed bool
	_, _, err = s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		var rerr error
		removed, rerr = doc.RemovePasskey(sess.Username, credID)
		return rerr
	})
	if err != nil {
		s.logger.Error("failed to remove passkey", slog.String("error", err.Error()))
		if wantsJSON {
			writeJSONError(w, r, http.StatusInternalServerError, "failed to remove passkey")
		} else {
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}
	if !removed {
		if wantsJSON {
			writeJSONCodeError(w, r, http.StatusNotFound, "not_found", "Passkey not found.")
		} else {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
		}
		return
	}

	s.logger.Info("passkey removed",
		slog.String("action", "passkey-remove"),
		slog.String("username", sess.Username),
	)
	s.auditEvent(audit.Event{
		Event:     audit.EventPasskeyRemoved,
		Outcome:   "success",
		Username:  sess.Username,
		ClientNet: s.clientNet(r),
	})

	if wantsJSON {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
		return
	}
	http.Redirect(w, r, "/account?notice=passkey_removed", http.StatusSeeOther)
}
