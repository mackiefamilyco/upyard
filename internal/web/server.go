// Package web serves Upyard's read-only HTML dashboard, JSON status endpoint,
// embedded static assets, and authentication flows.
package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/alerts"
	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/tz"
	"github.com/mackiefamilyco/upyard/internal/version"
	webassets "github.com/mackiefamilyco/upyard/web"
)

const (
	// ContentSecurityPolicy is enforced on every HTTP response.
	ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

	sessionCookieName   = "upyard_session"
	loginCSRFCookieName = "upyard_csrf"

	maxFormBodyBytes    = 8 << 10  // 8 KiB
	maxHeaderBytes      = 16 << 10 // 16 KiB
	readHeaderTimeout   = 5 * time.Second
	readTimeout         = 10 * time.Second
	writeTimeout        = 45 * time.Second // accommodates 30s progressive login delay + response
	idleTimeout         = 60 * time.Second
	maxConcurrentArgon2 = 3
	verifyWaitTimeout   = 5 * time.Second
)

// globalArgon2Sem bounds concurrent Argon2id password verifications across the
// process so parallel login floods cannot exhaust memory or CPU.
var globalArgon2Sem = make(chan struct{}, maxConcurrentArgon2)

// errAuthStoreChanged is returned by auth-store writes that observed an
// external reload mid-update; sessions have been cleared and the request must
// be retried after re-authenticating.
var errAuthStoreChanged = errors.New("auth store changed during update")

// Options configures the Upyard web Server.
type Options struct {
	ListenAddr     string
	Auth           config.AuthConfig
	Timezone       *time.Location
	CertExpiryDays int
	PollInterval   time.Duration
	TLSEnabled     bool
	Store          *state.Store
	MCPHandler     http.Handler
	Logger         *slog.Logger
	Audit          *audit.Logger
	Now            func() time.Time
	LoginSleep     func(ctx context.Context, d time.Duration) error
	HashPassword   func(password string) (string, error)
	// AlertStatus, if set, reports secret-free alert delivery status per
	// destination label. Nil when alerts are disabled.
	AlertStatus func() []alerts.DestStatus
}

// Server serves the Upyard dashboard, API, health endpoints, and auth flows.
type Server struct {
	updates        releaseCache
	listenAddr     string
	authCfg        config.AuthConfig
	timezone       *time.Location
	tlsEnabled     bool
	certExpiryDays int
	refreshSeconds int
	store          *state.Store
	mcpHandler     http.Handler
	logger         *slog.Logger
	auditLog       *audit.Logger
	now            func() time.Time
	hashPassword   func(password string) (string, error)
	alertStatus    func() []alerts.DestStatus

	sessions        *auth.SessionStore
	loginProtector  *auth.LoginProtector
	totpReplay      *auth.TOTPReplayGuard
	totpEnrollments *auth.TOTPEnrollmentStore
	storeKey        []byte
	trustedProxy    *auth.TrustedProxyChecker
	clientProxy     *auth.TrustedProxyChecker
	authReloader    *authstore.Reloader
	authStoreUpdate func(now time.Time, fn func(doc *authstore.Document) error) (string, bool, error)
	passkeys        *auth.PasskeyManager
	verifySem       chan struct{}
	tzLimiter       userRateLimiter

	dashboardTmpl      *template.Template
	aboutTmpl          *template.Template
	accountTmpl        *template.Template
	loginTmpl          *template.Template
	login2FATmpl       *template.Template
	changePasswordTmpl *template.Template
	errorTmpl          *template.Template
	staticHandler      http.Handler
	handler            http.Handler
}

// New validates startup security invariants (failing closed if non-loopback
// without authentication, or if TOTP exists without auth.store_key_file),
// parses embedded templates, and returns a Server.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("state store is required")
	}

	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = config.DefaultListenAddr
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	hashPwFn := opts.HashPassword
	if hashPwFn == nil {
		hashPwFn = auth.HashPassword
	}

	authCfg := opts.Auth
	if authCfg.Mode == "" {
		authCfg.Mode = config.AuthModeNone
	}

	var authReloader *authstore.Reloader
	var passkeyMgr *auth.PasskeyManager
	var storeKey []byte
	switch authCfg.Mode {
	case config.AuthModeNone:
		if !config.IsLoopbackListenAddr(listenAddr) {
			return nil, fmt.Errorf(
				"refusing to start on non-loopback listen_addr %q without authentication configured",
				listenAddr,
			)
		}
		logger.Warn("authentication is disabled on loopback interface; configure auth before exposing Upyard beyond localhost",
			slog.String("listen_addr", listenAddr),
		)
	case config.AuthModePassword:
		if authCfg.Username == "" {
			authCfg.Username = config.DefaultAuthUsername
		}
		var err error
		authReloader, err = authstore.NewReloader(authCfg.StoreFile, authCfg.PasswordHashFile, authCfg.Username, authCfg.PasswordHash)
		if err != nil {
			return nil, fmt.Errorf("invalid password auth configuration: %w", err)
		}
		if !authCfg.StoreKey.IsZero() {
			storeKey, err = auth.DecodeStoreKey(authCfg.StoreKey.Value())
			if err != nil {
				return nil, fmt.Errorf("invalid auth.store_key_file: %w", err)
			}
			authReloader.SetStoreKey(storeKey)
		}
		doc, _, err := authReloader.Current()
		if err != nil {
			return nil, fmt.Errorf("failed to load initial auth store: %w", err)
		}
		if err := doc.ValidateTOTPAtStartup(storeKey); err != nil {
			return nil, fmt.Errorf("refusing to start with invalid TOTP store configuration: %w", err)
		}
		if authCfg.Passkeys.Enabled {
			if strings.TrimSpace(authCfg.StoreFile) == "" {
				return nil, errors.New("passkeys require auth.store_file to be configured")
			}
			passkeyMgr, err = auth.NewPasskeyManager(auth.PasskeyConfig{
				RPID:          authCfg.Passkeys.RPID,
				RPOrigins:     authCfg.Passkeys.RPOrigins,
				RPDisplayName: authCfg.Passkeys.RPDisplayName,
				LocalhostOnly: authCfg.Passkeys.LocalhostOnly,
			}, nowFn)
			if err != nil {
				return nil, fmt.Errorf("invalid passkey configuration: %w", err)
			}
		}
	case config.AuthModeTrustedProxy:
		if len(authCfg.TrustedProxies) == 0 {
			return nil, errors.New("trusted_proxy auth requires at least one configured trusted proxy CIDR")
		}
		for _, p := range authCfg.TrustedProxies {
			if p.Bits() == 0 {
				return nil, fmt.Errorf("trusted_proxy auth rejects wildcard CIDR %q (prefix length 0)", p.String())
			}
		}
	default:
		return nil, fmt.Errorf("unsupported auth mode %q", authCfg.Mode)
	}

	refreshSec := int(opts.PollInterval.Seconds())
	if refreshSec < 15 {
		refreshSec = 60
	}

	dashboardTmpl, err := parsePageTemplate("templates/layout.html", "templates/dashboard.html")
	if err != nil {
		return nil, err
	}
	aboutTmpl, err := parsePageTemplate("templates/layout.html", "templates/about.html")
	if err != nil {
		return nil, err
	}
	accountTmpl, err := parsePageTemplate("templates/layout.html", "templates/account.html")
	if err != nil {
		return nil, err
	}
	loginTmpl, err := parsePageTemplate("templates/layout.html", "templates/login.html")
	if err != nil {
		return nil, err
	}
	login2FATmpl, err := parsePageTemplate("templates/layout.html", "templates/login_2fa.html")
	if err != nil {
		return nil, err
	}
	changePasswordTmpl, err := parsePageTemplate("templates/layout.html", "templates/change_password.html")
	if err != nil {
		return nil, err
	}
	errorTmpl, err := parsePageTemplate("templates/layout.html", "templates/error.html")
	if err != nil {
		return nil, err
	}

	staticSub, err := fs.Sub(webassets.Assets, "static")
	if err != nil {
		return nil, fmt.Errorf("load embedded static assets: %w", err)
	}

	tzLoc := opts.Timezone
	if tzLoc == nil {
		tzLoc = time.UTC
	}

	s := &Server{
		listenAddr:         listenAddr,
		authCfg:            authCfg,
		timezone:           tzLoc,
		tlsEnabled:         opts.TLSEnabled,
		certExpiryDays:     opts.CertExpiryDays,
		refreshSeconds:     refreshSec,
		store:              opts.Store,
		mcpHandler:         opts.MCPHandler,
		logger:             logger,
		auditLog:           opts.Audit,
		now:                nowFn,
		alertStatus:        opts.AlertStatus,
		hashPassword:       hashPwFn,
		dashboardTmpl:      dashboardTmpl,
		aboutTmpl:          aboutTmpl,
		accountTmpl:        accountTmpl,
		loginTmpl:          loginTmpl,
		login2FATmpl:       login2FATmpl,
		changePasswordTmpl: changePasswordTmpl,
		errorTmpl:          errorTmpl,
		staticHandler:      http.FileServer(http.FS(staticSub)),
		verifySem:          globalArgon2Sem,
	}

	if authCfg.Mode == config.AuthModePassword {
		s.sessions = auth.NewSessionStore(authCfg.SessionTTL, auth.DefaultMaxSessions, nowFn)
		s.loginProtector = auth.NewLoginProtector(nowFn, opts.LoginSleep)
		// Only known accounts track their own progressive-delay bucket;
		// submitted names that do not exist fold into one shared bucket so
		// junk usernames cannot evict real users' failure history.
		s.loginProtector.SetAccountKnownFunc(func(username string) bool {
			doc, _, err := authReloader.Current()
			return err == nil && doc != nil && doc.FindUser(username) >= 0
		})
		s.totpReplay = auth.NewTOTPReplayGuard()
		s.totpEnrollments = auth.NewTOTPEnrollmentStore(auth.TOTPEnrollmentTTL, nowFn)
		s.storeKey = storeKey
		s.authReloader = authReloader
		s.passkeys = passkeyMgr
		// Seed replay protection from the persisted per-user last accepted
		// steps so it holds across restarts from the very first request.
		if doc, _, err := authReloader.Current(); err == nil {
			s.hydrateTOTPReplay(doc)
		} else {
			logger.Warn("failed to hydrate TOTP replay protection from auth store", slog.String("error", err.Error()))
		}
		if len(authCfg.TrustedProxies) > 0 {
			// Trusted proxies never authenticate anyone in password mode; they
			// only allow X-Forwarded-For from those direct peers to supply the
			// client IP used by rate limiting and audit logging.
			s.clientProxy = auth.NewTrustedProxyChecker(authCfg.TrustedProxies, "")
		}
	}
	if authCfg.Mode == config.AuthModeTrustedProxy {
		s.trustedProxy = auth.NewTrustedProxyChecker(authCfg.TrustedProxies, authCfg.RequiredHeader)
	}

	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the root http.Handler with security headers and routing.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// HTTPServer constructs a hardened *http.Server with bounded headers and timeouts.
func (s *Server) HTTPServer() *http.Server {
	return NewHTTPServer(s.listenAddr, s.handler)
}

// NewHTTPServer wraps a handler in the same hardened *http.Server settings
// (bounded headers, timeouts) the dashboard uses.
func NewHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/readyz", s.handleHealth)
	mux.HandleFunc("/favicon.ico", s.handleRootIcon("favicon.ico"))
	mux.HandleFunc("/favicon.svg", s.handleRootIcon("favicon.svg"))
	mux.HandleFunc("/apple-touch-icon.png", s.handleRootIcon("apple-touch-icon.png"))
	mux.HandleFunc("/apple-touch-icon-dark.png", s.handleRootIcon("apple-touch-icon-dark.png"))
	mux.HandleFunc("/static/", s.handleStatic)
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/login/2fa", s.handleLogin2FA)
	mux.HandleFunc("/login/2fa/cancel", s.handleLogin2FACancel)
	mux.HandleFunc("/login/passkey/begin", s.handlePasskeyLoginBegin)
	mux.HandleFunc("/login/passkey/finish", s.handlePasskeyLoginFinish)
	mux.HandleFunc("/change-password", s.handleChangePassword)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/account", s.handleAccount)
	mux.HandleFunc("/account/timezone", s.handleAccountTimezone)
	mux.HandleFunc("/account/reauth/passkey/begin", s.handlePasskeyReauthBegin)
	mux.HandleFunc("/account/reauth/passkey/finish", s.handlePasskeyReauthFinish)
	mux.HandleFunc("/account/passkeys/register/begin", s.handlePasskeyRegisterBegin)
	mux.HandleFunc("/account/passkeys/register/finish", s.handlePasskeyRegisterFinish)
	mux.HandleFunc("/account/passkeys/remove", s.handlePasskeyRemove)
	mux.HandleFunc("/account/2fa/qr.svg", s.handleTOTPQRCode)
	mux.HandleFunc("/account/2fa/enroll", s.handleTOTPEnrollStart)
	mux.HandleFunc("/account/2fa/cancel", s.handleTOTPEnrollCancel)
	mux.HandleFunc("/account/2fa/confirm", s.handleTOTPEnrollConfirm)
	mux.HandleFunc("/account/2fa/recovery/regenerate", s.handleTOTPRecoveryRegenerate)
	mux.HandleFunc("/account/2fa/disable", s.handleTOTPDisable)
	mux.HandleFunc("/about", s.handleAbout)
	mux.HandleFunc("/whats-new/dismiss", s.handleWhatsNewDismiss)
	mux.HandleFunc("/api/status", s.handleAPIStatus)
	if s.mcpHandler != nil {
		mux.Handle("/mcp", s.mcpHandler)
	}
	mux.HandleFunc("/", s.handleDashboard)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		mux.ServeHTTP(w, r)
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-DNS-Prefetch-Control", "off")
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	// same-origin, not no-referrer: browsers send Origin: null on form POSTs
	// from a document served with Referrer-Policy: no-referrer, and the
	// same-origin check rejects that opaque origin. same-origin still omits
	// the Referer on cross-origin requests, while same-origin form posts keep
	// their real Origin so login and the other browser forms succeed.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
}

func (s *Server) isSecureRequest(r *http.Request) bool {
	return s.tlsEnabled || s.authCfg.CookieSecure || r.TLS != nil
}

func (s *Server) auditEvent(ev audit.Event) {
	if s.auditLog == nil {
		return
	}
	if err := s.auditLog.Log(ev); err != nil {
		s.logger.Error("failed to write audit event", slog.String("event", ev.Event), slog.String("error", err.Error()))
	}
}

func (s *Server) waitLoginDelay(r *http.Request, account string) (proceed bool, tooMany bool, retrySecs int) {
	if s.loginProtector == nil {
		return true, false, 0
	}
	delay, err := s.loginProtector.WaitBeforeVerify(r.Context(), account, s.clientIP(r))
	if err != nil {
		if errors.Is(err, auth.ErrTooManyDelayedRequests) {
			secs := int(math.Ceil(delay.Seconds()))
			if secs < 1 {
				secs = 1
			}
			return false, true, secs
		}
		return false, false, 0
	}
	return true, false, 0
}

// clientIP returns the client IP used for login rate limiting and audit
// logging. The direct TCP peer is used unless the peer is in a configured
// auth.trusted_proxies CIDR (password mode) AND the request carries a valid
// X-Forwarded-For entry, in which case the rightmost entry that is not itself
// a trusted proxy is used. Each trusted proxy appends the peer address it
// observed (e.g. nginx $proxy_add_x_forwarded_for), so proxy-appended entries
// are trustworthy while leftmost entries can be client-spoofed. If every
// entry is itself a trusted proxy, or X-Forwarded-For comes from any other
// (untrusted) peer, the direct peer is used, so clients cannot spoof the IP
// that rate limiting and audit records see. Multiple X-Forwarded-For header
// lines are combined with commas before parsing.
func (s *Server) clientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if s.clientProxy == nil || !s.clientProxy.IsTrustedPeer(peer) {
		return peer
	}
	if xff := strings.Join(r.Header.Values("X-Forwarded-For"), ","); xff != "" {
		if ip := forwardedClientIP(xff, s.clientProxy.IsTrustedPeer); ip != "" {
			return ip
		}
	}
	return peer
}

// forwardedClientIP resolves the original client IP from an X-Forwarded-For
// value known to come from a trusted proxy. Entries are scanned right to
// left because each trusted proxy appends the peer it observed, making the
// rightmost entry the most recently observed address; the first entry that
// is not itself a trusted proxy is the client. Entries that are themselves
// trusted proxies (a chained proxy) and unparseable entries are skipped. It
// returns "" when no entry qualifies (e.g. every entry is a trusted proxy),
// in which case the caller falls back to the direct peer.
func forwardedClientIP(xff string, isTrusted func(string) bool) string {
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, err := auth.PeerIP(parts[i])
		if err != nil || isTrusted(addr.String()) {
			continue
		}
		return addr.String()
	}
	return ""
}

// clientNet returns the truncated client network (for audit events) derived
// from clientIP.
func (s *Server) clientNet(r *http.Request) string {
	return audit.TruncateIP(s.clientIP(r))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte("ok\n"))
	}
}

func (s *Server) handleRootIcon(filename string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
			return
		}
		if _, err := fs.Stat(webassets.Assets, "static/"+filename); err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + filename
		s.staticHandler.ServeHTTP(w, r2)
	}
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/static/")
	cleaned := path.Clean("/" + rel)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || cleaned == "." || strings.Contains(cleaned, "/") {
		http.NotFound(w, r)
		return
	}
	if _, err := fs.Stat(webassets.Assets, "static/"+cleaned); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	r2 := r.Clone(r.Context())
	r2.URL.Path = "/" + cleaned
	s.staticHandler.ServeHTTP(w, r2)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
			return
		}
		s.renderErrorPage(w, r, http.StatusNotFound, "Page Not Found", "The requested page does not exist.", nil)
		return
	}
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}

	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}

	wall := r.URL.Query().Get("view") == "wall"
	filter := strings.TrimSpace(r.URL.Query().Get("instance"))
	snap := s.store.Snapshot(s.now())
	loc := s.effectiveTimezone(sess, nil)
	payload, valid := BuildStatusPayloadInLocation(snap, filter, loc)
	payload.selectCertificates(s.certExpiryDays)
	payload.collectAllTags()
	if r.URL.Query().Get("status") == "down" {
		payload.filterDown()
	}
	// Wall mode has no filter bar and its refresh requests omit q/tag, so it
	// ignores them entirely to stay consistent after the first refresh.
	if !wall {
		query := metrics.SanitizeText(r.URL.Query().Get("q"), maxMonitorSearchRunes)
		tag := metrics.SanitizeText(r.URL.Query().Get("tag"), maxMonitorTagRunes)
		payload.filterMonitors(query, tag)
	}
	if !valid {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Invalid Instance Filter", "The requested instance filter does not match any configured Uptime Kuma instance.", sess)
		return
	}

	data := struct {
		basePageData
		StatusPayload
	}{
		basePageData:  s.newBasePageData("Dashboard", "dashboard", s.refreshSeconds, false, sess),
		StatusPayload: payload,
	}

	data.Wall = wall
	s.applyAlertStatus(&data.basePageData, loc)
	if !data.Wall && data.ShowAccount {
		s.applyNotices(&data.basePageData, sess.Username)
	}
	s.renderHTML(w, r, http.StatusOK, s.dashboardTmpl, data)
}

func (s *Server) handleAbout(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}

	sess, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}

	data := s.newBasePageData("About", "about", 0, false, sess)
	data.Notes = releaseNotes()
	data.NotesVersion = runningTag()
	s.applyAlertStatus(&data, s.effectiveTimezone(sess, nil))
	s.renderHTML(w, r, http.StatusOK, s.aboutTmpl, data)
}

// Older exports omit monitor_id. Use an opaque stable identifier for those
// and for unexpected labels so notifications never display arbitrary URLs.
func signalID(m metrics.Monitor) string {
	if len(m.ID) > 0 && len(m.ID) <= 64 && strings.Trim(m.ID, "0123456789") == "" {
		return m.ID
	}
	key := m.ID
	if key == "" {
		key = strings.Join([]string{m.Name, m.Type, m.URL, m.Hostname, m.Port}, "\x00")
	}
	sum := sha256.Sum256([]byte(key))
	return fmt.Sprintf("ref-%x", sum[:8])
}

func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}

	sess, ok := s.requireAuth(w, r, true)
	if !ok {
		return
	}

	filter := strings.TrimSpace(r.URL.Query().Get("instance"))
	snap := s.store.Snapshot(s.now())
	loc := s.effectiveTimezone(sess, nil)
	payload, valid := BuildStatusPayloadInLocation(snap, filter, loc)
	payload.selectCertificates(s.certExpiryDays)
	payload.collectAllTags()
	if r.URL.Query().Get("status") == "down" {
		payload.filterDown()
	}
	if !valid {
		writeJSONError(w, r, http.StatusBadRequest, "invalid instance filter")
		return
	}

	if r.URL.Query().Get("signals") == "all" {
		for _, inst := range snap.Instances {
			if inst.Status != state.InstanceStatusHealthy || inst.Stale {
				continue
			}
			for _, m := range inst.Monitors {
				if m.Status == "up" || m.Status == "down" {
					payload.Signals = append(payload.Signals, Signal{Name: metrics.SanitizeDisplayText(m.Name), Instance: inst.Name, ID: signalID(m.Monitor), Status: string(m.Status)})
				}
			}
		}
	}
	writeJSON(w, r, http.StatusOK, payload)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if _, sess, ok := s.currentSessionRaw(r); ok {
			if sess.IsPasswordChangeRequired() {
				http.Redirect(w, r, "/change-password", http.StatusSeeOther)
				return
			}
			if sess.IsAuthenticated() {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
		csrfTok, err := s.issueLoginCSRFCookie(w, r)
		if err != nil {
			s.logger.Error("failed to generate login CSRF token", slog.String("error", err.Error()))
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		var noticeMsg string
		if r.URL.Query().Get("notice") == "2fa_expired" {
			noticeMsg = "Two-factor verification expired. Please sign in again."
		}
		s.renderLoginPage(w, r, http.StatusOK, csrfTok, noticeMsg)

	case http.MethodPost:
		isSecure := s.isSecureRequest(r)
		if !s.checkSameOrigin(r) {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin login request rejected.", nil)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
		if err := r.ParseForm(); err != nil {
			s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid login form submission.", nil)
			return
		}

		csrfCookie, err := r.Cookie(cookieName(loginCSRFCookieName, s.isSecureRequest(r)))
		formCSRF := r.PostForm.Get("csrf_token")
		if err != nil || !auth.ConstantTimeEqual(csrfCookie.Value, formCSRF) {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token. Reload the login page and try again.", nil)
			return
		}

		username := r.PostForm.Get("username")
		password := r.PostForm.Get("password")
		clientNet := s.clientNet(r)

		// Apply progressive delay BEFORE Argon2id verification.
		// Never a hard lockout; 429 is returned only when 32 delayed requests
		// are concurrently waiting.
		proceed, tooMany, retrySecs := s.waitLoginDelay(r, username)
		if tooMany {
			w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
			csrfTok, _ := s.issueLoginCSRFCookie(w, r)
			s.renderLoginPage(w, r, http.StatusTooManyRequests, csrfTok, fmt.Sprintf("Too many concurrent login requests. Try again in %d seconds.", retrySecs))
			return
		}
		if !proceed {
			return
		}

		// Bound concurrent Argon2id verifications globally to prevent memory/CPU exhaustion.
		if !s.acquireVerifySem(r) {
			w.Header().Set("Retry-After", "2")
			csrfTok, _ := s.issueLoginCSRFCookie(w, r)
			s.renderLoginPage(w, r, http.StatusServiceUnavailable, csrfTok, "Authentication service busy. Please try again shortly.")
			return
		}

		authDoc, err := s.syncCredentials()
		if err != nil {
			<-s.verifySem
			s.logger.Error("failed to reload credentials", slog.String("error", err.Error()))
			http.Error(w, "authentication error", http.StatusInternalServerError)
			return
		}

		ok, err := authDoc.VerifyCredentials(username, password)
		<-s.verifySem
		if err != nil {
			s.logger.Error("password verification error")
			http.Error(w, "authentication error", http.StatusInternalServerError)
			return
		}
		if !ok {
			s.loginProtector.RecordFailure(username, s.clientIP(r))
			s.logger.Warn("failed login attempt", slog.String("client_net", clientNet))
			// Only persist the username when it matches a known account. The
			// raw submitted string may actually be the user's password typed
			// into the wrong field, and the audit log is retained >= 90 days.
			auditUser := strings.TrimSpace(username)
			if authDoc.FindUser(auditUser) < 0 {
				auditUser = "unknown"
			}
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginFailure,
				Outcome:   "failure",
				Username:  auditUser,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "password"},
			})
			csrfTok, _ := s.issueLoginCSRFCookie(w, r)
			s.renderLoginPage(w, r, http.StatusUnauthorized, csrfTok, "Invalid username or password.")
			return
		}

		s.loginProtector.RecordSuccess(username)
		token, sess, err := s.createLoginSession(authDoc, username, "password")
		if err != nil {
			s.logger.Error("failed to create session", slog.String("error", err.Error()))
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		// Clear the temporary login CSRF cookie.
		http.SetCookie(w, &http.Cookie{
			Name:     cookieName(loginCSRFCookieName, isSecure),
			Value:    "",
			Path:     loginCSRFPath(isSecure),
			HttpOnly: true,
			Secure:   isSecure,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})

		if sess.IsPending2FA() {
			// Do NOT issue a full session cookie; issue only the short-lived pending-2FA cookie.
			clearLegacyCookies(w, isSecure)
			s.clearSessionCookie(w, isSecure)
			s.setPending2FACookie(w, r, token)
			s.auditEvent(audit.Event{
				Event:     audit.EventLoginPending2FA,
				Outcome:   "pending",
				Username:  username,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "password"},
			})
			http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
			return
		}

		s.clearPending2FACookie(w, isSecure)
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

		s.auditEvent(audit.Event{
			Event:     audit.EventLoginSuccess,
			Outcome:   "success",
			Username:  username,
			ClientNet: clientNet,
			Details: map[string]any{
				"method":               "password",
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

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}

	cookieVal, sess, ok := s.currentSessionRaw(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if sess.IsAuthenticated() {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !sess.IsPasswordChangeRequired() {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		s.renderChangePasswordPage(w, r, http.StatusOK, sess.CSRFToken, "")

	case http.MethodPost:
		isSecure := s.isSecureRequest(r)
		if !s.checkSameOrigin(r) {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin password change request rejected.", nil)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
		if err := r.ParseForm(); err != nil {
			s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid password change submission.", nil)
			return
		}

		if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Missing or invalid CSRF token. Reload the page and try again.", nil)
			return
		}

		newPW := r.PostForm.Get("new_password")
		confirmPW := r.PostForm.Get("confirm_password")
		if newPW == "" {
			s.renderChangePasswordPage(w, r, http.StatusBadRequest, sess.CSRFToken, "New password must not be empty.")
			return
		}
		if len(newPW) > auth.MaxPasswordBytes {
			s.renderChangePasswordPage(w, r, http.StatusBadRequest, sess.CSRFToken, fmt.Sprintf("Password exceeds maximum length of %d bytes.", auth.MaxPasswordBytes))
			return
		}
		if newPW != confirmPW {
			s.renderChangePasswordPage(w, r, http.StatusBadRequest, sess.CSRFToken, "New password and confirmation do not match.")
			return
		}

		if !s.acquireVerifySem(r) {
			w.Header().Set("Retry-After", "2")
			s.renderChangePasswordPage(w, r, http.StatusServiceUnavailable, sess.CSRFToken, "Authentication service busy. Please try again shortly.")
			return
		}
		authDoc, err := s.syncCredentials()
		if err != nil {
			<-s.verifySem
			s.logger.Error("failed to reload credentials for password change", slog.String("error", err.Error()))
			http.Error(w, "authentication error", http.StatusInternalServerError)
			return
		}
		sameAsReset, verifyErr := authDoc.VerifyCredentials(sess.Username, newPW)
		<-s.verifySem
		if verifyErr != nil {
			s.logger.Error("failed to check password reuse during forced password change")
			http.Error(w, "authentication error", http.StatusInternalServerError)
			return
		}
		if sameAsReset {
			s.renderChangePasswordPage(w, r, http.StatusBadRequest, sess.CSRFToken, "Choose a new password that is different from your temporary reset password.")
			return
		}

		newHash, err := s.hashPassword(newPW)
		if err != nil {
			s.logger.Error("failed to hash new password", slog.String("error", err.Error()))
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		_, _, err = s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
			if err := doc.SetPasswordHash(sess.Username, secretNew(newHash)); err != nil {
				return err
			}
			return doc.SetMustChangePassword(sess.Username, false)
		})
		if err != nil {
			s.logger.Error("failed to persist new password", slog.String("error", err.Error()))
			http.Error(w, "failed to update password", http.StatusInternalServerError)
			return
		}

		// Revoke all active sessions (including the forced-change session) and issue a fresh authenticated session.
		_ = cookieVal
		s.sessions.Clear()
		clientNet := s.clientNet(r)
		s.auditEvent(audit.Event{
			Event:     audit.EventPasswordChanged,
			Outcome:   "success",
			Username:  sess.Username,
			ClientNet: clientNet,
			Details:   map[string]any{"forced_after_cli_reset": true},
		})
		s.auditEvent(audit.Event{
			Event:     audit.EventSessionRevoked,
			Outcome:   "info",
			Username:  sess.Username,
			ClientNet: clientNet,
			Details:   map[string]any{"reason": "password_changed"},
		})

		freshTok, _, err := s.sessions.CreateForUser(sess.Username, auth.SessionStateAuthenticated, sess.AuthMethod)
		if err != nil {
			s.logger.Error("failed to create session after password change", slog.String("error", err.Error()))
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		clearLegacyCookies(w, isSecure)
		http.SetCookie(w, &http.Cookie{
			Name:     cookieName(sessionCookieName, isSecure),
			Value:    freshTok,
			Path:     "/",
			HttpOnly: true,
			Secure:   isSecure,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(s.sessions.TTL().Seconds()),
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)

	default:
		allowMethods(w, r, http.MethodGet, http.MethodHead, http.MethodPost)
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.authCfg.Mode != config.AuthModePassword {
		http.NotFound(w, r)
		return
	}
	if !allowMethods(w, r, http.MethodPost) {
		return
	}

	isSecure := s.isSecureRequest(r)
	if !s.checkSameOrigin(r) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Cross-origin logout request rejected.", nil)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.renderErrorPage(w, r, http.StatusBadRequest, "Bad Request", "Invalid logout request.", nil)
		return
	}

	clearLegacyCookies(w, isSecure)
	cookie, err := r.Cookie(cookieName(sessionCookieName, s.isSecureRequest(r)))
	if err != nil || cookie.Value == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	sess, ok := s.sessions.Get(cookie.Value)
	if !ok {
		s.clearSessionCookie(w, isSecure)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	if !auth.ConstantTimeEqual(sess.CSRFToken, r.PostForm.Get("csrf_token")) {
		s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Invalid logout CSRF token.", &sess)
		return
	}

	if s.totpEnrollments != nil {
		s.totpEnrollments.Delete(sess.ID)
	}
	s.sessions.Delete(cookie.Value)
	s.clearSessionCookie(w, isSecure)
	s.clearPending2FACookie(w, isSecure)
	s.auditEvent(audit.Event{
		Event:     audit.EventSessionRevoked,
		Outcome:   "info",
		Username:  sess.Username,
		ClientNet: s.clientNet(r),
		Details:   map[string]any{"reason": "logout"},
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func cookieName(name string, secure bool) string {
	if secure {
		return "__Host-" + name
	}
	return name
}

// Keep the narrower legacy CSRF scope on plain HTTP. Host-prefixed cookies require the root path.
func loginCSRFPath(secure bool) string {
	if secure {
		return "/"
	}
	return "/login"
}

func clearLegacyCookies(w http.ResponseWriter, secure bool) {
	if !secure {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCSRFCookieName, Secure: true, Path: "/login", HttpOnly: true, MaxAge: -1, SameSite: http.SameSiteStrictMode})
	for _, name := range []string{sessionCookieName, loginCSRFCookieName} {
		http.SetCookie(w, &http.Cookie{Name: name, Secure: true, Path: "/", HttpOnly: true, MaxAge: -1, SameSite: http.SameSiteStrictMode})
	}
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(sessionCookieName, secure),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (s *Server) issueLoginCSRFCookie(w http.ResponseWriter, r *http.Request) (string, error) {
	tok, err := auth.GenerateRandomToken()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(loginCSRFCookieName, s.isSecureRequest(r)),
		Value:    tok,
		Path:     loginCSRFPath(s.isSecureRequest(r)),
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   3600,
	})
	return tok, nil
}

func (s *Server) syncCredentials() (*authstore.Document, error) {
	doc, reloaded, err := s.authReloader.Current()
	if err != nil {
		return nil, err
	}
	if reloaded {
		s.sessions.Clear()
		if s.passkeys != nil {
			s.passkeys.ClearChallenges()
		}
		if s.totpEnrollments != nil {
			s.totpEnrollments.Clear()
		}
		// Re-seed replay protection from the freshly loaded store instead of
		// dropping it: the persisted per-user last accepted steps are the
		// authoritative replay state across reloads.
		s.hydrateTOTPReplay(doc)
		s.logger.Info("reloaded credentials after auth file change; cleared active sessions")
		s.auditEvent(audit.Event{
			Event:   audit.EventSessionRevoked,
			Outcome: "info",
			Details: map[string]any{"reason": "auth_store_reloaded"},
		})
	}
	return doc, nil
}

// hydrateTOTPReplay seeds the in-memory TOTP replay guard from the persisted
// per-user last accepted time steps in doc so replay protection survives
// auth-store reloads and process restarts.
func (s *Server) hydrateTOTPReplay(doc *authstore.Document) {
	if s.totpReplay == nil || doc == nil {
		return
	}
	steps := make(map[string]int64, len(doc.Users))
	for i := range doc.Users {
		if step, ok := doc.Users[i].TOTPLastUsedStep(); ok {
			steps[doc.Users[i].Username] = step
		}
	}
	s.totpReplay.LoadLastSteps(steps)
}

// persistTOTPStepUsed records step as the user's last accepted TOTP time step
// in the versioned auth store (0600 backup before rewrite) so code-replay
// protection survives auth-store reloads and restarts. On an external store
// change detected during the write it clears sessions and returns
// errAuthStoreChanged.
func (s *Server) persistTOTPStepUsed(username string, step int64) error {
	_, externalReload, err := s.authReloader.Update(s.now(), func(doc *authstore.Document) error {
		return doc.MarkTOTPStepUsed(username, step)
	})
	if err != nil {
		return err
	}
	if externalReload {
		s.sessions.Clear()
		return errAuthStoreChanged
	}
	return nil
}

func (s *Server) acquireVerifySem(r *http.Request) bool {
	waitTimer := time.NewTimer(verifyWaitTimeout)
	select {
	case s.verifySem <- struct{}{}:
		waitTimer.Stop()
		return true
	case <-waitTimer.C:
		return false
	case <-r.Context().Done():
		waitTimer.Stop()
		return false
	}
}

// userRequiresSecondFactor reports whether completing login requires a TOTP or
// recovery code. Passkey logins enforce WebAuthn User Verification (something
// you have + biometrics/PIN), so they already satisfy multi-factor
// authentication and complete login directly without prompting for TOTP.
func (s *Server) userRequiresSecondFactor(doc *authstore.Document, username, authMethod string) bool {
	if authMethod != "password" || doc == nil {
		return false
	}
	return doc.HasTOTPEnabled(username)
}

func (s *Server) createLoginSession(doc *authstore.Document, username, authMethod string) (string, auth.Session, error) {
	sessionState := auth.SessionStateAuthenticated
	if s.userRequiresSecondFactor(doc, username, authMethod) {
		sessionState = auth.SessionStatePending2FA
	} else if doc != nil && doc.MustChangePassword(username) {
		sessionState = auth.SessionStatePasswordChangeRequired
	}
	return s.sessions.CreateForUser(username, sessionState, authMethod)
}

func (s *Server) currentSessionRaw(r *http.Request) (string, *auth.Session, bool) {
	if s.sessions == nil {
		return "", nil, false
	}
	if s.authReloader != nil {
		if _, err := s.syncCredentials(); err != nil {
			s.logger.Error("failed to check credential reload", slog.String("error", err.Error()))
			return "", nil, false
		}
	}
	c, err := r.Cookie(cookieName(sessionCookieName, s.isSecureRequest(r)))
	if err != nil || c.Value == "" {
		return "", nil, false
	}
	sess, ok := s.sessions.Get(c.Value)
	if !ok {
		return "", nil, false
	}
	return c.Value, &sess, true
}

func (s *Server) currentSession(r *http.Request) (*auth.Session, bool) {
	_, sess, ok := s.currentSessionRaw(r)
	if !ok || !sess.IsAuthenticated() {
		return nil, false
	}
	return sess, true
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request, isAPI bool) (*auth.Session, bool) {
	switch s.authCfg.Mode {
	case config.AuthModeNone:
		return nil, true

	case config.AuthModePassword:
		_, sess, ok := s.currentSessionRaw(r)
		if ok && sess.IsAuthenticated() {
			return sess, true
		}
		if ok && sess.IsPasswordChangeRequired() {
			if isAPI {
				writeJSONError(w, r, http.StatusForbidden, "password change required")
				return nil, false
			}
			http.Redirect(w, r, "/change-password", http.StatusSeeOther)
			return nil, false
		}
		if isAPI {
			writeJSONError(w, r, http.StatusUnauthorized, "authentication required")
			return nil, false
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return nil, false

	case config.AuthModeTrustedProxy:
		trusted, hasHeader := s.trustedProxy.CheckRequest(r)
		if !trusted {
			if isAPI {
				writeJSONError(w, r, http.StatusForbidden, "request not from a trusted proxy")
			} else {
				s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Direct access is not permitted; requests must arrive via a configured trusted proxy.", nil)
			}
			return nil, false
		}
		if !hasHeader {
			if isAPI {
				writeJSONError(w, r, http.StatusUnauthorized, "missing required proxy authentication header")
			} else {
				s.renderErrorPage(w, r, http.StatusUnauthorized, "Unauthorized", "Missing required authentication header from trusted proxy.", nil)
			}
			return nil, false
		}
		return nil, true

	default:
		if isAPI {
			writeJSONError(w, r, http.StatusForbidden, "forbidden")
		} else {
			s.renderErrorPage(w, r, http.StatusForbidden, "Forbidden", "Access denied.", nil)
		}
		return nil, false
	}
}

// verifyStepUpReauth verifies fresh re-authentication for sensitive account
// actions (adding/removing passkeys, regenerating recovery codes) via an active
// fresh re-auth grant on the session (e.g. from passkey re-auth), current
// password, or current non-replayed TOTP code.
func (s *Server) verifyStepUpReauth(r *http.Request, sess *auth.Session, authDoc *authstore.Document, password, totpCode string) (ok bool, status int, retryAfter int, msg string) {
	if sess == nil {
		return false, http.StatusUnauthorized, 0, "Authentication required."
	}
	if sess.HasFreshReauth(s.now()) {
		return true, 0, 0, ""
	}

	password = strings.TrimSpace(password)
	totpCode = strings.TrimSpace(totpCode)
	if password == "" && totpCode == "" {
		return false, http.StatusUnauthorized, 0, "Re-authentication is required. Enter your current password, a current 6-digit authenticator code, or verify with an existing passkey."
	}

	cookieVal := ""
	if c, err := r.Cookie(cookieName(sessionCookieName, s.isSecureRequest(r))); err == nil {
		cookieVal = c.Value
	}
	clientNet := s.clientNet(r)

	proceed, tooMany, secs := s.waitLoginDelay(r, sess.Username)
	if tooMany {
		return false, http.StatusTooManyRequests, secs, fmt.Sprintf("Too many concurrent authentication requests. Try again in %d seconds.", secs)
	}
	if !proceed {
		return false, http.StatusRequestTimeout, 0, "Request cancelled."
	}

	if totpCode != "" {
		totpSecret, secErr := authDoc.ResolveTOTPSecret(sess.Username, s.storeKey)
		if secErr == nil {
			matchedStep, valid, _ := s.totpReplay.VerifyAndConsume(sess.Username, totpSecret, totpCode, s.now())
			if valid {
				if err := s.persistTOTPStepUsed(sess.Username, matchedStep); err != nil {
					if errors.Is(err, errAuthStoreChanged) {
						return false, http.StatusUnauthorized, 0, "Authentication credentials changed. Please sign in again."
					}
					s.logger.Error("failed to persist TOTP replay state",
						slog.String("username", sess.Username),
						slog.String("error", err.Error()),
					)
					return false, http.StatusInternalServerError, 0, "Authentication error."
				}
				s.loginProtector.RecordSuccess(sess.Username)
				if cookieVal != "" {
					s.sessions.MarkReauthenticated(cookieVal)
				}
				s.auditEvent(audit.Event{
					Event:     audit.EventReauthSuccess,
					Outcome:   "success",
					Username:  sess.Username,
					ClientNet: clientNet,
					Details:   map[string]any{"method": "totp"},
				})
				return true, 0, 0, ""
			}
		}
		if password == "" {
			s.loginProtector.RecordFailure(sess.Username, s.clientIP(r))
			s.auditEvent(audit.Event{
				Event:     audit.EventReauthFailure,
				Outcome:   "failure",
				Username:  sess.Username,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "totp"},
			})
			return false, http.StatusUnauthorized, 0, "Re-authentication failed: invalid or already used authenticator code."
		}
	}

	if password != "" {
		if !s.acquireVerifySem(r) {
			return false, http.StatusServiceUnavailable, 2, "Authentication service busy. Please try again shortly."
		}
		pwOK, pwErr := authDoc.VerifyCredentials(sess.Username, password)
		<-s.verifySem
		if pwErr != nil {
			return false, http.StatusInternalServerError, 0, "Authentication error."
		}
		if pwOK {
			s.loginProtector.RecordSuccess(sess.Username)
			if cookieVal != "" {
				s.sessions.MarkReauthenticated(cookieVal)
			}
			s.auditEvent(audit.Event{
				Event:     audit.EventReauthSuccess,
				Outcome:   "success",
				Username:  sess.Username,
				ClientNet: clientNet,
				Details:   map[string]any{"method": "password"},
			})
			return true, 0, 0, ""
		}
	}

	s.loginProtector.RecordFailure(sess.Username, s.clientIP(r))
	s.auditEvent(audit.Event{
		Event:     audit.EventReauthFailure,
		Outcome:   "failure",
		Username:  sess.Username,
		ClientNet: clientNet,
		Details:   map[string]any{"method": "password"},
	})
	return false, http.StatusUnauthorized, 0, "Re-authentication failed: invalid password or authenticator code."
}

type basePageData struct {
	Wall           bool
	PageTitle      string
	ActiveNav      string
	RefreshSeconds int
	HideNavLinks   bool
	ShowAccount    bool
	ShowLogout     bool
	CSRFToken      string
	LoadPasskeysJS bool
	UpdateTag      string
	Notes          string
	NotesVersion   string
	AlertIssues    []alertIssue
}

// alertIssue is one destination with a delivery problem. It carries the
// label only, never the destination's address, topic or token.
type alertIssue struct {
	Label   string
	Failing bool
	Since   template.HTML // <time> element, escaped
	Dropped uint64
	Stopped bool
}

// applyAlertStatus fills the alert problem banner for whoever passed
// requireAuth. With auth.mode none every visitor counts as the operator, so
// every visitor sees it; it carries labels only.
func (s *Server) applyAlertStatus(d *basePageData, loc *time.Location) {
	// Only called after requireAuth succeeded (always, in auth mode none).
	if s.alertStatus == nil {
		return
	}
	for _, st := range s.alertStatus() {
		if !st.Issue() {
			continue
		}
		is := alertIssue{Label: st.Label, Dropped: st.Dropped, Stopped: st.Stopped, Failing: !st.FailingSince.IsZero()}
		if is.Failing {
			disp, iso := formatDisplayTime(st.FailingSince, loc, displayTimeMinuteLayout)
			is.Since = renderTimeTag("", iso, disp)
		}
		d.AlertIssues = append(d.AlertIssues, is)
	}
}

func (s *Server) newBasePageData(title, activeNav string, refreshSeconds int, hideNav bool, sess *auth.Session) basePageData {
	d := basePageData{
		PageTitle:      title,
		ActiveNav:      activeNav,
		RefreshSeconds: refreshSeconds,
		HideNavLinks:   hideNav,
	}
	if s.authCfg.Mode == config.AuthModePassword && sess != nil && sess.IsAuthenticated() {
		d.ShowAccount = true
		d.ShowLogout = true
		d.CSRFToken = sess.CSRFToken
	}
	return d
}

func (s *Server) renderLoginPage(w http.ResponseWriter, r *http.Request, status int, csrfToken, errMsg string) {
	base := s.newBasePageData("Sign in", "", 0, true, nil)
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
		CSRFToken       string
		ErrorMessage    string
		PasskeysEnabled bool
		PasskeyWarning  string
		ReverseProxyURL string
	}{
		basePageData:    base,
		CSRFToken:       csrfToken,
		ErrorMessage:    errMsg,
		PasskeysEnabled: passkeysEnabled,
		PasskeyWarning:  passkeyWarning,
		ReverseProxyURL: reverseProxyDocsURL,
	}
	s.renderHTML(w, r, status, s.loginTmpl, data)
}

func (s *Server) renderChangePasswordPage(w http.ResponseWriter, r *http.Request, status int, csrfToken, errMsg string) {
	data := struct {
		basePageData
		CSRFToken    string
		ErrorMessage string
	}{
		basePageData: s.newBasePageData("Set New Password", "", 0, true, nil),
		CSRFToken:    csrfToken,
		ErrorMessage: errMsg,
	}
	s.renderHTML(w, r, status, s.changePasswordTmpl, data)
}

func (s *Server) renderErrorPage(w http.ResponseWriter, r *http.Request, status int, title, msg string, sess *auth.Session) {
	data := struct {
		basePageData
		ErrorTitle   string
		ErrorMessage string
	}{
		basePageData: s.newBasePageData(title, "", 0, sess == nil && s.authCfg.Mode == config.AuthModePassword, sess),
		ErrorTitle:   title,
		ErrorMessage: msg,
	}
	s.renderHTML(w, r, status, s.errorTmpl, data)
}

func (s *Server) renderHTML(w http.ResponseWriter, r *http.Request, status int, tmpl *template.Template, data any) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.logger.Error("template render failed", slog.String("error", err.Error()))
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(payload); err != nil {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"error":"encoding error"}` + "\n"))
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func writeJSONError(w http.ResponseWriter, r *http.Request, status int, message string) {
	writeJSON(w, r, status, map[string]string{"error": message})
}

func allowMethods(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for _, m := range allowed {
		if r.Method == m {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	return false
}

// effectiveTimezone resolves the display time zone for a single request
// without mutating any shared server state:
//   - Signed-in users use their per-user authstore override when set, falling
//     back to the instance default when unset, unknown, or unreadable.
//   - Anonymous and trusted-proxy requests (no per-user auth store) always use
//     the instance default (cfg.TimezoneLocation, defaulting to UTC).
func (s *Server) effectiveTimezone(sess *auth.Session, authDoc *authstore.Document) *time.Location {
	instLoc := s.timezone
	if instLoc == nil {
		instLoc = time.UTC
	}
	if sess == nil || strings.TrimSpace(sess.Username) == "" {
		return instLoc
	}
	doc := authDoc
	if doc == nil {
		if s.authReloader == nil {
			return instLoc
		}
		var err error
		doc, err = s.syncCredentials()
		if err != nil {
			s.logger.Warn("failed to load auth store for display timezone; falling back to instance zone",
				slog.String("error", err.Error()),
			)
			return instLoc
		}
	}
	if doc == nil {
		return instLoc
	}
	zoneName, err := doc.UserTimezone(sess.Username)
	if err != nil || zoneName == "" {
		return instLoc
	}
	loc, err := tz.Load(zoneName)
	if err != nil {
		s.logger.Warn("invalid per-user display timezone; falling back to instance zone",
			slog.String("username", sess.Username),
			slog.String("error", err.Error()),
		)
		return instLoc
	}
	return loc
}

func parsePageTemplate(files ...string) (*template.Template, error) {
	tmpl, err := template.New("layout").Funcs(template.FuncMap{
		"buildVersion": func() string { return "v" + strings.TrimPrefix(strings.TrimSpace(version.Version), "v") },
		"timeTag":      renderTimeTag,
	}).ParseFS(webassets.Assets, files...)
	if err != nil {
		return nil, fmt.Errorf("parse templates %v: %w", files, err)
	}
	return tmpl, nil
}

// expectedExternalScheme returns the scheme the browser used to reach this
// request ("http" or "https"), or "" when it cannot be determined from
// trusted information. Order: configured public_url; native TLS; an exact
// "http"/"https" X-Forwarded-Proto from a direct peer that is a configured
// trusted proxy (matched on RemoteAddr only). Forwarded headers from any
// other peer are ignored.
func (s *Server) expectedExternalScheme(r *http.Request) string {
	if pu := s.authCfg.PublicURL; pu != "" {
		if u, err := url.Parse(pu); err == nil {
			if sc := strings.ToLower(u.Scheme); sc == "http" || sc == "https" {
				return sc
			}
		}
	}
	if s.tlsEnabled || r.TLS != nil {
		return "https"
	}
	for _, c := range []*auth.TrustedProxyChecker{s.clientProxy, s.trustedProxy} {
		if c != nil && c.IsTrustedPeer(r.RemoteAddr) {
			switch r.Header.Get("X-Forwarded-Proto") {
			case "http", "https":
				return r.Header.Get("X-Forwarded-Proto")
			}
			break
		}
	}
	return ""
}

// checkSameOrigin applies auth.CheckSameOriginScheme with the request's
// trusted expected scheme.
func (s *Server) checkSameOrigin(r *http.Request) bool {
	return auth.CheckSameOriginScheme(r, s.expectedExternalScheme(r))
}
