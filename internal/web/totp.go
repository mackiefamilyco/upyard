package web

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
)

const pending2FACookieName = "upyard_pending_2fa"

type totpAccountView struct {
	StoreConfigured      bool
	StoreKeyConfigured   bool
	CanEnable            bool
	Enabled              bool
	EnabledAtDisplay     string
	EnabledAtTitle       string
	RemainingCodes       int
	PendingActive        bool
	PendingSecretDisplay string
	PendingIssuer        string
	OneTimeRecoveryCodes []string
	ErrorMessage         string
}

func (s *Server) setPending2FACookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     pending2FACookieName,
		Value:    token,
		Path:     "/login/2fa",
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.Pending2FATTL.Seconds()),
	})
}

func (s *Server) clearPending2FACookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     pending2FACookieName,
		Value:    "",
		Path:     "/login/2fa",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (s *Server) canEnableTOTP() bool {
	return strings.TrimSpace(s.authCfg.StoreFile) != "" && len(s.storeKey) == auth.StoreKeyBytes
}

func (s *Server) buildTOTPAccountView(authDoc *authstore.Document, sess *auth.Session, loc *time.Location, oneTimeCodes []string, errMsg string) totpAccountView {
	storeConfigured := strings.TrimSpace(s.authCfg.StoreFile) != ""
	keyConfigured := len(s.storeKey) == auth.StoreKeyBytes
	v := totpAccountView{
		StoreConfigured:      storeConfigured,
		StoreKeyConfigured:   keyConfigured,
		CanEnable:            storeConfigured && keyConfigured,
		PendingIssuer:        auth.TOTPIssuer,
		OneTimeRecoveryCodes: oneTimeCodes,
		ErrorMessage:         errMsg,
	}
	if authDoc != nil && sess != nil {
		if cred, err := authDoc.GetTOTP(sess.Username); err == nil && cred != nil && cred.Enabled {
			v.Enabled = true
			if cred.EnabledAt != nil && !cred.EnabledAt.IsZero() {
				v.EnabledAtDisplay, v.EnabledAtTitle = formatDisplayTime(*cred.EnabledAt, loc, displayTimeMinuteLayout)
			}
		}
		if cnt, err := authDoc.RecoveryCodeCount(sess.Username); err == nil {
			v.RemainingCodes = cnt
		}
	}
	if !v.Enabled && v.CanEnable && s.totpEnrollments != nil && sess != nil {
		if pending, ok := s.totpEnrollments.Get(sess.ID, sess.Username); ok {
			v.PendingActive = true
			v.PendingSecretDisplay = auth.FormatTOTPSecretForDisplay(pending.Secret.Value())
		}
	}
	return v
}

func (s *Server) renderAccountPage(w http.ResponseWriter, r *http.Request, status int, sess *auth.Session, authDoc *authstore.Document, noticeMsg string, oneTimeCodes []string, totpErrMsg string) {
	s.renderAccountPageWithTimezoneError(w, r, status, sess, authDoc, noticeMsg, oneTimeCodes, totpErrMsg, "")
}

func (s *Server) renderAccountPageWithTimezoneError(w http.ResponseWriter, r *http.Request, status int, sess *auth.Session, authDoc *authstore.Document, noticeMsg string, oneTimeCodes []string, totpErrMsg, tzErrMsg string) {
	loc := s.effectiveTimezone(sess, authDoc)
	var items []passkeyViewItem
	if authDoc != nil {
		if stored, err := authDoc.ListPasskeys(sess.Username); err == nil {
			items = make([]passkeyViewItem, 0, len(stored))
			for _, p := range stored {
				created := "—"
				createdTitle := ""
				if !p.CreatedAt.IsZero() {
					created, createdTitle = formatDisplayTime(p.CreatedAt, loc, displayTimeMinuteLayout)
				}
				lastUsed := ""
				lastUsedTitle := ""
				if p.LastUsedAt != nil && !p.LastUsedAt.IsZero() {
					lastUsed, lastUsedTitle = formatDisplayTime(*p.LastUsedAt, loc, displayTimeMinuteLayout)
				}
				name := p.Name
				if strings.TrimSpace(name) == "" {
					name = authstore.DefaultPasskeyName
				}
				items = append(items, passkeyViewItem{
					ID:                p.ID,
					Name:              name,
					CreatedAtDisplay:  created,
					CreatedAtTitle:    createdTitle,
					LastUsedAtDisplay: lastUsed,
					LastUsedAtTitle:   lastUsedTitle,
				})
			}
		}
	}

	base := s.newBasePageData("Account & Security", "account", 0, false, sess)
	passkeysEnabled := s.passkeys != nil
	var passkeyWarning string
	if passkeysEnabled {
		base.LoadPasskeysJS = true
		if msg, bad := s.passkeyRequestOriginError(r); bad {
			passkeyWarning = msg
		}
	}

	data := struct {
		basePageData
		Username        string
		CSRFToken       string
		ReauthActive    bool
		PasskeysEnabled bool
		PasskeyWarning  string
		StatusMessage   string
		Passkeys        []passkeyViewItem
		TOTP            totpAccountView
		Timezone        timezoneAccountView
		ReverseProxyURL string
	}{
		basePageData:    base,
		Username:        sess.Username,
		CSRFToken:       sess.CSRFToken,
		ReauthActive:    sess.HasFreshReauth(s.now()),
		PasskeysEnabled: passkeysEnabled,
		PasskeyWarning:  passkeyWarning,
		StatusMessage:   noticeMsg,
		Passkeys:        items,
		TOTP:            s.buildTOTPAccountView(authDoc, sess, loc, oneTimeCodes, totpErrMsg),
		Timezone:        s.buildTimezoneAccountView(authDoc, sess, tzErrMsg),
		ReverseProxyURL: reverseProxyDocsURL,
	}

	s.renderHTML(w, r, status, s.accountTmpl, data)
}

func (s *Server) renderLogin2FAPage(w http.ResponseWriter, r *http.Request, status int, csrfToken, errMsg string) {
	data := struct {
		basePageData
		CSRFToken    string
		ErrorMessage string
	}{
		basePageData: s.newBasePageData("Two-Factor Verification", "", 0, true, nil),
		CSRFToken:    csrfToken,
		ErrorMessage: errMsg,
	}
	s.renderHTML(w, r, status, s.login2FATmpl, data)
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if _, ok := s.currentSession(r); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if s.authReloader != nil {
			if _, err := s.syncCredentials(); err != nil {
				s.logger.Error("failed to reload credentials before 2FA page", slog.String("error", err.Error()))
				http.Error(w, "authentication error", http.StatusInternalServerError)
				return
			}
		}
		c, err := r.Cookie(pending2FACookieName)
		if err != nil || c.Value == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		pendingSess, ok := s.sessions.Get(c.Value)
		if !ok || !pendingSess.IsPending2FA() {
			s.clearPending2FACookie(w, s.isSecureRequest(r))
			http.Redirect(w, r, "/login?notice=2fa_expired", http.StatusSeeOther)
			return
		}
		s.renderLogin2FAPage(w, r, http.StatusOK, pendingSess.CSRFToken, "")

	case http.MethodPost:
		isSecure := s.isSecureRequest(r)
		if !auth.CheckSameOrigin(r) {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin two-factor verification request rejected.", nil)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
		if err := r.ParseForm(); err != nil {
			s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid two-factor verification submission.", nil)
			return
		}

		c, err := r.Cookie(pending2FACookieName)
		if err != nil || c.Value == "" {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing two-factor verification session. Please sign in again.", nil)
			return
		}

		pendingSess, ok := s.sessions.Get(c.Value)
		if !ok || !pendingSess.IsPending2FA() {
			s.clearPending2FACookie(w, isSecure)
			s.renderErrorPage(w, r, http.StatusUnauthorized, "Verification Expired", "Your two-factor verification session has expired or was already used. Please sign in again.", nil)
			return
		}

		if !auth.ConstantTimeEqual(pendingSess.CSRFToken, r.PostForm.Get("csrf_token")) {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token. Reload the verification page and try again.", nil)
			return
		}

		clientNet := s.clientNet(r)
		// Apply progressive delay (never a hard lockout).
		proceed, tooMany, retrySecs := s.waitLoginDelay(r, pendingSess.Username)
		if tooMany {
			w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
			s.renderLogin2FAPage(w, r, http.StatusTooManyRequests, pendingSess.CSRFToken, fmt.Sprintf("Too many concurrent verification requests. Try again in %d seconds.", retrySecs))
			return
		}
		if !proceed {
			return
		}

		authDoc, err := s.syncCredentials()
		if err != nil {
			s.logger.Error("failed to reload credentials for 2FA verification", slog.String("error", err.Error()))
			http.Error(w, "authentication error", http.StatusInternalServerError)
			return
		}

		// Re-check pending session in case external credential reload cleared sessions.
		if curPending, stillOK := s.sessions.Get(c.Value); !stillOK || !curPending.IsPending2FA() {
			s.clearPending2FACookie(w, isSecure)
			s.renderErrorPage(w, r, http.StatusUnauthorized, "Verification Expired", "Authentication credentials changed. Please sign in again.", nil)
			return
		}

		totpSecret, err := authDoc.ResolveTOTPSecret(pendingSess.Username, s.storeKey)
		if err != nil {
			if errors.Is(err, authstore.ErrTOTPNotEnabled) {
				s.clearPending2FACookie(w, isSecure)
				s.sessions.Delete(c.Value)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			s.logger.Error("failed to load TOTP secret for verification",
				slog.String("username", pendingSess.Username),
				slog.String("error", err.Error()),
			)
			http.Error(w, "authentication error", http.StatusInternalServerError)
			return
		}

		submitted := strings.TrimSpace(r.PostForm.Get("code"))
		authMethod := ""

		// 1. Try 6-digit TOTP code with +/-1 step skew and replay rejection.
		if _, isTOTPFormat := auth.NormalizeTOTPCode(submitted); isTOTPFormat {
			matchedStep, verified, replayed := s.totpReplay.VerifyAndConsume(pendingSess.Username, totpSecret, submitted, s.now())
			if verified {
				if err := s.persistTOTPStepUsed(pendingSess.Username, matchedStep); err != nil {
					if errors.Is(err, errAuthStoreChanged) {
						s.clearPending2FACookie(w, isSecure)
						s.renderErrorPage(w, r, http.StatusUnauthorized, "Verification Expired", "Authentication credentials changed. Please sign in again.", nil)
						return
					}
					s.logger.Error("failed to persist TOTP replay state",
						slog.String("username", pendingSess.Username),
						slog.String("error", err.Error()),
					)
					http.Error(w, "authentication error", http.StatusInternalServerError)
					return
				}
				authMethod = "password+totp"
			} else if replayed {
				s.loginProtector.RecordFailure(pendingSess.Username, s.clientIP(r))
				s.logger.Warn("replayed TOTP code rejected",
					slog.String("action", "totp-replay"),
					slog.String("username", pendingSess.Username),
					slog.String("client_net", clientNet),
				)
				s.auditEvent(audit.Event{
					Event:     audit.EventLoginFailure,
					Outcome:   "failure",
					Username:  pendingSess.Username,
					ClientNet: clientNet,
					Details:   map[string]any{"method": "totp", "reason": "replay"},
				})
				s.renderLogin2FAPage(w, r, http.StatusUnauthorized, pendingSess.CSRFToken, "Invalid or already used verification code.")
				return
			}
		} else if _, isRecoveryFormat := auth.NormalizeRecoveryCode(submitted); isRecoveryFormat {
			// 2. Try one-time recovery code (pre-check, consume pending-2FA token, then consume code atomically on disk).
			if idx := authDoc.FindUser(pendingSess.Username); idx >= 0 {
				if entries, listErr := authDoc.Users[idx].ListRecoveryCodes(); listErr == nil && len(entries) > 0 {
					hashes := make([]string, len(entries))
					for i, e := range entries {
						hashes[i] = e.Hash
					}
					if auth.MatchRecoveryCodeIndex(submitted, hashes) >= 0 {
						// Consume the pending-2FA token first so concurrent requests cannot burn two recovery codes.
						if _, consumed := s.sessions.ConsumePending2FA(c.Value); !consumed {
							s.clearPending2FACookie(w, isSecure)
							s.renderErrorPage(w, r, http.StatusUnauthorized, "Verification Expired", "Your two-factor verification session has expired or was already used. Please sign in again.", nil)
							return
						}
						var matched bool
						var remaining int
						_, externalReload, updErr := s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
							var cerr error
							matched, remaining, cerr = doc.ConsumeRecoveryCode(pendingSess.Username, submitted)
							return cerr
						})
						if updErr != nil {
							s.clearPending2FACookie(w, isSecure)
							s.logger.Error("failed to consume recovery code",
								slog.String("username", pendingSess.Username),
								slog.String("error", updErr.Error()),
							)
							http.Error(w, "authentication error", http.StatusInternalServerError)
							return
						}
						if externalReload {
							s.sessions.Clear()
							s.clearPending2FACookie(w, isSecure)
							s.renderErrorPage(w, r, http.StatusUnauthorized, "Verification Expired", "Authentication credentials changed. Please sign in again.", nil)
							return
						}
						if matched {
							authMethod = "password+recovery"
							s.logger.Info("recovery code consumed during login",
								slog.String("action", "recovery-code-login"),
								slog.String("username", pendingSess.Username),
								slog.Int("remaining_codes", remaining),
								slog.String("client_net", clientNet),
							)
							s.auditEvent(audit.Event{
								Event:     audit.EventRecoveryCodeUsed,
								Outcome:   "success",
								Username:  pendingSess.Username,
								ClientNet: clientNet,
								Details:   map[string]any{"remaining_codes": remaining, "context": "login"},
							})
						} else {
							s.clearPending2FACookie(w, isSecure)
							s.renderErrorPage(w, r, http.StatusUnauthorized, "Verification Failed", "Recovery code was already used. Please sign in again.", nil)
							return
						}
					}
				}
			}
		}

		if authMethod == "" {
			s.loginProtector.RecordFailure(pendingSess.Username, s.clientIP(r))
			s.logger.Warn("failed 2FA verification attempt",
				slog.String("action", "totp-failed"),
				slog.String("username", pendingSess.Username),
				slog.String("client_net", clientNet),
			)
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  pendingSess.Username,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "totp"},
			})
			s.renderLogin2FAPage(w, r, http.StatusUnauthorized, pendingSess.CSRFToken, "Invalid or already used verification code.")
			return
		}

		if authMethod == "password+totp" {
			// Atomically consume pending-2FA token so it is strictly single-use.
			if _, consumed := s.sessions.ConsumePending2FA(c.Value); !consumed {
				s.clearPending2FACookie(w, isSecure)
				s.renderErrorPage(w, r, http.StatusUnauthorized, "Verification Expired", "Your two-factor verification session has expired or was already used. Please sign in again.", nil)
				return
			}
		}

		s.loginProtector.RecordSuccess(pendingSess.Username)

		nextState := auth.SessionStateAuthenticated
		if authDoc.MustChangePassword(pendingSess.Username) {
			nextState = auth.SessionStatePasswordChangeRequired
		}
		token, sess, err := s.sessions.CreateForUser(pendingSess.Username, nextState, authMethod)
		if err != nil {
			s.logger.Error("failed to create authenticated session after 2FA", slog.String("error", err.Error()))
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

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
		s.clearPending2FACookie(w, isSecure)

		s.auditEvent(audit.Event{
			Event:     audit.EventLoginSuccess,
			Outcome:   "success",
			Username:  pendingSess.Username,
			ClientNet: clientNet,
			Details: map[string]any{
				"method":               authMethod,
				"must_change_password": sess.IsPasswordChangeRequired(),
			},
		})

		if sess.IsPasswordChangeRequired() {
			http.Redirect(w, r, "/change-password", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)

	default:
		allowMethods(w, r, http.MethodGet, http.MethodHead, http.MethodPost)
	}
}

func (s *Server) handleLogin2FACancel(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	isSecure := s.isSecureRequest(r)
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin request rejected.", nil)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid request.", nil)
		return
	}

	if c, err := r.Cookie(pending2FACookieName); err == nil && c.Value != "" {
		if pendingSess, ok := s.sessions.Get(c.Value); ok && pendingSess.IsPending2FA() {
			if !auth.ConstantTimeEqual(pendingSess.CSRFToken, r.PostForm.Get("csrf_token")) {
				s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", nil)
				return
			}
			s.sessions.Delete(c.Value)
		}
	}
	s.clearPending2FACookie(w, isSecure)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleTOTPQRCode(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	sess, ok := s.requireAuth(w, r, true)
	if !ok {
		return
	}
	if s.totpEnrollments == nil || !s.canEnableTOTP() {
		http.NotFound(w, r)
		return
	}
	pending, exists := s.totpEnrollments.Get(sess.ID, sess.Username)
	if !exists {
		http.NotFound(w, r)
		return
	}

	svg, err := auth.RenderQRSVG(pending.URI.Value())
	if err != nil {
		s.logger.Error("failed to generate TOTP QR SVG", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(svg)
	}
}

func (s *Server) handleTOTPEnrollStart(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin 2FA enrollment request rejected.", sess)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid form submission.", sess)
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", sess)
		return
	}

	if !s.canEnableTOTP() {
		authDoc, _ := s.syncCredentials()
		s.renderAccountPage(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "Configure both auth.store_file and a 0600 32-byte auth.store_key_file (outside the auth store) before enabling two-factor authentication.")
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before TOTP enrollment", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if authDoc.HasTOTPEnabled(sess.Username) {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}

	if _, err := s.totpEnrollments.Start(sess.ID, sess.Username); err != nil {
		s.logger.Error("failed to start TOTP enrollment", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) handleTOTPEnrollCancel(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin request rejected.", sess)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid form submission.", sess)
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", sess)
		return
	}

	s.totpEnrollments.Delete(sess.ID)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) handleTOTPEnrollConfirm(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin 2FA confirmation request rejected.", sess)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid form submission.", sess)
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", sess)
		return
	}

	if !s.canEnableTOTP() {
		authDoc, _ := s.syncCredentials()
		s.renderAccountPage(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "Configure both auth.store_file and a 0600 32-byte auth.store_key_file (outside the auth store) before enabling two-factor authentication.")
		return
	}

	clientNet := s.clientNet(r)
	proceed, tooMany, retrySecs := s.waitLoginDelay(r, sess.Username)
	if tooMany {
		w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		authDoc, _ := s.syncCredentials()
		s.renderAccountPage(w, r, http.StatusTooManyRequests, sess, authDoc, "", nil, fmt.Sprintf("Too many concurrent authentication requests. Try again in %d seconds.", retrySecs))
		return
	}
	if !proceed {
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before TOTP confirmation", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	pending, exists := s.totpEnrollments.Get(sess.ID, sess.Username)
	if !exists {
		s.renderAccountPage(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "Two-factor setup session expired. Start setup again.")
		return
	}

	code := strings.TrimSpace(r.PostForm.Get("code"))
	matchedStep, valid := auth.VerifyTOTPCode(pending.Secret.Value(), code, s.now())
	if !valid {
		s.loginProtector.RecordFailure(sess.Username, s.clientIP(r))
		s.renderAccountPage(w, r, http.StatusUnauthorized, sess, authDoc, "", nil, "Invalid 6-digit authentication code. Check your authenticator app clock and try again.")
		return
	}

	plainCodes, hashedCodes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		s.logger.Error("failed to generate recovery codes", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	_, _, err = s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		if err := doc.EnableTOTP(sess.Username, pending.Secret.Value(), s.storeKey, hashedCodes, s.now()); err != nil {
			return err
		}
		// The enrollment code is now consumed: persist its step so it cannot
		// be replayed at login even across restarts.
		return doc.MarkTOTPStepUsed(sess.Username, matchedStep)
	})
	if err != nil {
		s.logger.Error("failed to persist TOTP enrollment", slog.String("error", err.Error()))
		http.Error(w, "failed to save two-factor settings", http.StatusInternalServerError)
		return
	}

	s.totpEnrollments.Delete(sess.ID)
	s.totpReplay.ResetUser(sess.Username)
	s.totpReplay.MarkStepUsed(sess.Username, matchedStep)
	s.loginProtector.RecordSuccess(sess.Username)

	s.logger.Info("two-factor authentication enabled",
		slog.String("action", "totp-enable"),
		slog.String("username", sess.Username),
		slog.Bool("encrypted", true),
	)
	s.auditEvent(audit.Event{
		Event:     audit.EventTOTPEnabled,
		Outcome:   "success",
		Username:  sess.Username,
		ClientNet: clientNet,
		Details:   map[string]any{"encrypted": true, "recovery_codes_generated": len(plainCodes)},
	})

	updatedDoc, _ := s.syncCredentials()
	// Show plaintext recovery codes ONCE in this no-store response; never persisted or re-displayed.
	s.renderAccountPage(w, r, http.StatusOK, sess, updatedDoc, "Two-factor authentication is now enabled. Save your one-time recovery codes now — they will not be shown again.", plainCodes, "")
}

func (s *Server) handleTOTPRecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin request rejected.", sess)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid form submission.", sess)
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", sess)
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before recovery code regeneration", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !authDoc.HasTOTPEnabled(sess.Username) {
		s.renderAccountPage(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "Two-factor authentication is not enabled.")
		return
	}

	// Regenerating recovery codes ALWAYS requires re-authentication.
	password := r.PostForm.Get("password")
	if password == "" {
		password = r.PostForm.Get("current_password")
	}
	totpCode := r.PostForm.Get("code")
	if totpCode == "" {
		totpCode = r.PostForm.Get("totp_code")
	}
	if reauthOK, status, retrySecs, msg := s.verifyStepUpReauth(r, sess, authDoc, password, totpCode); !reauthOK {
		if retrySecs > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		}
		s.renderAccountPage(w, r, status, sess, authDoc, "", nil, msg)
		return
	}

	plainCodes, hashedCodes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		s.logger.Error("failed to generate recovery codes", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	_, _, err = s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		if !doc.HasTOTPEnabled(sess.Username) {
			return authstore.ErrTOTPNotEnabled
		}
		return doc.SetRecoveryCodeHashes(sess.Username, hashedCodes, s.now())
	})
	if err != nil {
		s.logger.Error("failed to update recovery codes", slog.String("error", err.Error()))
		http.Error(w, "failed to regenerate recovery codes", http.StatusInternalServerError)
		return
	}

	s.logger.Info("recovery codes regenerated",
		slog.String("action", "totp-regenerate-recovery"),
		slog.String("username", sess.Username),
	)
	s.auditEvent(audit.Event{
		Event:     audit.EventRecoveryCodesRegenerated,
		Outcome:   "success",
		Username:  sess.Username,
		ClientNet: s.clientNet(r),
		Details:   map[string]any{"count": len(plainCodes)},
	})

	updatedDoc, _ := s.syncCredentials()
	// Show newly generated recovery codes ONCE; all previous recovery codes are now invalid.
	s.renderAccountPage(w, r, http.StatusOK, sess, updatedDoc, "New recovery codes generated. Previous recovery codes are no longer valid. Save these codes now — they will not be shown again.", plainCodes, "")
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}
	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	if !auth.CheckSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin 2FA disable request rejected.", sess)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid form submission.", sess)
		return
	}
	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token.", sess)
		return
	}

	authDoc, err := s.syncCredentials()
	if err != nil {
		s.logger.Error("failed to reload credentials before disabling 2FA", slog.String("error", err.Error()))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !authDoc.HasTOTPEnabled(sess.Username) {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}

	// Disabling 2FA REQUIRES BOTH the current password AND a current TOTP code
	// or one-time recovery code (both, never either alone).
	password := r.PostForm.Get("password")
	code := strings.TrimSpace(r.PostForm.Get("code"))
	if password == "" || code == "" {
		s.renderAccountPage(w, r, http.StatusBadRequest, sess, authDoc, "", nil, "Enter both your current password and a current 6-digit authenticator code or recovery code to disable two-factor authentication.")
		return
	}

	clientNet := s.clientNet(r)
	proceed, tooMany, retrySecs := s.waitLoginDelay(r, sess.Username)
	if tooMany {
		w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
		s.renderAccountPage(w, r, http.StatusTooManyRequests, sess, authDoc, "", nil, fmt.Sprintf("Too many concurrent authentication requests. Try again in %d seconds.", retrySecs))
		return
	}
	if !proceed {
		return
	}

	// 1. Verify password via Argon2id.
	if !s.acquireVerifySem(r) {
		w.Header().Set("Retry-After", "2")
		s.renderAccountPage(w, r, http.StatusServiceUnavailable, sess, authDoc, "", nil, "Authentication service busy. Please try again shortly.")
		return
	}
	pwOK, pwErr := authDoc.VerifyCredentials(sess.Username, password)
	<-s.verifySem
	if pwErr != nil {
		s.logger.Error("password verification error during 2FA disable")
		http.Error(w, "authentication error", http.StatusInternalServerError)
		return
	}
	if !pwOK {
		s.loginProtector.RecordFailure(sess.Username, s.clientIP(r))
		s.logger.Warn("failed 2FA disable verification (password)",
			slog.String("action", "totp-disable-failed"),
			slog.String("username", sess.Username),
			slog.String("client_net", clientNet),
		)
		s.auditEvent(audit.Event{
			Event:     audit.EventReauthFailure,
			Outcome:   "failure",
			Username:  sess.Username,
			ClientNet: clientNet,
			Details:   map[string]any{"action": "totp_disable", "reason": "invalid_password"},
		})
		s.renderAccountPage(w, r, http.StatusUnauthorized, sess, authDoc, "", nil, "Invalid password or verification code.")
		return
	}

	// 2. Verify a current TOTP code OR a valid recovery code (only after password passed,
	// so wrong password never consumes a TOTP step).
	secondFactorMethod := ""
	if _, isTOTPFormat := auth.NormalizeTOTPCode(code); isTOTPFormat {
		totpSecret, secErr := authDoc.ResolveTOTPSecret(sess.Username, s.storeKey)
		if secErr == nil {
			matchedStep, okCode, _ := s.totpReplay.VerifyAndConsume(sess.Username, totpSecret, code, s.now())
			if okCode {
				if err := s.persistTOTPStepUsed(sess.Username, matchedStep); err != nil {
					if errors.Is(err, errAuthStoreChanged) {
						s.renderAccountPage(w, r, http.StatusUnauthorized, sess, authDoc, "", nil, "Authentication credentials changed. Please sign in again.")
						return
					}
					s.logger.Error("failed to persist TOTP replay state",
						slog.String("username", sess.Username),
						slog.String("error", err.Error()),
					)
					http.Error(w, "authentication error", http.StatusInternalServerError)
					return
				}
				secondFactorMethod = "totp"
			}
		}
	} else if _, isRecoveryFormat := auth.NormalizeRecoveryCode(code); isRecoveryFormat {
		if idx := authDoc.FindUser(sess.Username); idx >= 0 {
			if entries, listErr := authDoc.Users[idx].ListRecoveryCodes(); listErr == nil && len(entries) > 0 {
				hashes := make([]string, len(entries))
				for i, e := range entries {
					hashes[i] = e.Hash
				}
				if auth.MatchRecoveryCodeIndex(code, hashes) >= 0 {
					secondFactorMethod = "recovery"
				}
			}
		}
	}

	if secondFactorMethod == "" {
		s.loginProtector.RecordFailure(sess.Username, s.clientIP(r))
		s.logger.Warn("failed 2FA disable verification (second factor)",
			slog.String("action", "totp-disable-failed"),
			slog.String("username", sess.Username),
			slog.String("client_net", clientNet),
		)
		s.auditEvent(audit.Event{
			Event:     audit.EventReauthFailure,
			Outcome:   "failure",
			Username:  sess.Username,
			ClientNet: clientNet,
			Details:   map[string]any{"action": "totp_disable", "reason": "invalid_second_factor"},
		})
		s.renderAccountPage(w, r, http.StatusUnauthorized, sess, authDoc, "", nil, "Invalid password or verification code.")
		return
	}

	_, _, err = s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		_, _, derr := doc.DisableTOTP(sess.Username)
		return derr
	})
	if err != nil {
		s.logger.Error("failed to disable TOTP in auth store", slog.String("error", err.Error()))
		http.Error(w, "failed to disable two-factor authentication", http.StatusInternalServerError)
		return
	}

	s.totpReplay.ResetUser(sess.Username)
	s.totpEnrollments.ClearUser(sess.Username)
	s.loginProtector.RecordSuccess(sess.Username)

	s.logger.Info("two-factor authentication disabled",
		slog.String("action", "totp-disable"),
		slog.String("username", sess.Username),
	)
	if secondFactorMethod == "recovery" {
		s.auditEvent(audit.Event{
			Event:     audit.EventRecoveryCodeUsed,
			Outcome:   "success",
			Username:  sess.Username,
			ClientNet: clientNet,
			Details:   map[string]any{"context": "totp_disable"},
		})
	}
	s.auditEvent(audit.Event{
		Event:     audit.EventTOTPDisabled,
		Outcome:   "success",
		Username:  sess.Username,
		ClientNet: clientNet,
		Details:   map[string]any{"second_factor": secondFactorMethod},
	})

	http.Redirect(w, r, "/account?notice=totp_disabled", http.StatusSeeOther)
}
