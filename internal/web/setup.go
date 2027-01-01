package web

import (
	"bytes"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	firstrun "github.com/mackiefamilyco/upyard/internal/setup"
	webassets "github.com/mackiefamilyco/upyard/web"
)

const (
	setupSessionCookie = "upyard_setup"
	setupCSRFCookie    = "upyard_setup_csrf"
	maxSetupFormBytes  = 64 << 10
	// SetupInstanceSlots is how many Uptime Kuma instances the form offers.
	// The first is required; the others are skipped when left empty.
	SetupInstanceSlots = 3
)

// SetupInstance is one Uptime Kuma instance as typed into the setup form.
type SetupInstance struct {
	Name, URL, APIKey, LinkURL string
	AllowHTTP                  bool
	CAFile, Fingerprint        string
	SkipVerify                 bool
}

// SetupSubmission is everything the setup form collects.
type SetupSubmission struct {
	Username, Password string
	Instances          []SetupInstance
}

// SetupOptions configures the setup-mode handler.
type SetupOptions struct {
	// Gate holds the one-time code and session state.
	Gate *firstrun.Gate
	// FixedUsername, when set, is the account an existing config already
	// names; the form then shows it read-only and asks for no instances.
	FixedUsername string
	// CookieSecure marks cookies Secure (the existing cookie_secure setting).
	CookieSecure bool
	// Install creates the installation. It is called at most once
	// successfully, under the gate's lock.
	Install func(SetupSubmission) error
	// OnDone is called once after a successful install, after the success
	// response has been prepared.
	OnDone func()
	Logger *slog.Logger
}

type setupHandler struct {
	opts SetupOptions
	tmpl *template.Template
	mux  *http.ServeMux
	log  *slog.Logger
}

// setupStatic lists the only static files setup mode serves.
var setupStatic = map[string]bool{
	"style.css": true, "theme-init.js": true, "app.js": true,
	"mark.svg": true, "mark-dark.svg": true,
	"favicon.ico": true, "favicon.svg": true, "favicon-light.ico": true, "favicon-dark.ico": true,
	"apple-touch-icon.png": true, "apple-touch-icon-dark.png": true,
	"mark-32.png": true, "mark-dark-32.png": true, "mark-180.png": true, "mark-dark-180.png": true,
	"mark-192.png": true, "mark-512.png": true,
}

// NewSetupHandler returns the only handler served in first-run setup mode:
// the setup page, its static assets and a status-only health endpoint.
// Everything else is redirected to /setup or refused.
func NewSetupHandler(opts SetupOptions) (http.Handler, error) {
	if opts.Gate == nil || opts.Install == nil {
		return nil, errors.New("setup handler needs a gate and an install function")
	}
	tmpl, err := parsePageTemplate("templates/layout.html", "templates/setup.html")
	if err != nil {
		return nil, err
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	h := &setupHandler{opts: opts, tmpl: tmpl, log: log}
	static := newStaticHandler()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", h.health)
	mux.HandleFunc("/readyz", h.health)
	mux.HandleFunc("/setup", h.page)
	mux.HandleFunc("/setup/code", h.code)
	mux.HandleFunc("/setup/finish", h.finish)
	serveAsset := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=3600")
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/" + name
			static.ServeHTTP(w, r2)
		}
	}
	for name := range setupStatic {
		mux.HandleFunc("/static/"+name, serveAsset(name))
		if strings.HasPrefix(name, "favicon") || strings.HasPrefix(name, "apple-touch") {
			mux.HandleFunc("/"+name, serveAsset(name))
		}
	}
	mux.HandleFunc("/", h.fallback)
	h.mux = mux
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}), nil
}

func (h *setupHandler) health(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte("ok\n"))
	}
}

// fallback refuses everything that is not the setup page. Navigation goes to
// /setup; API, MCP and any other method are refused outright.
func (h *setupHandler) fallback(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		!strings.HasPrefix(p, "/api/") && p != "/mcp" && !strings.HasPrefix(p, "/mcp/") {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("Upyard first-run setup is in progress.\n"))
}

func (h *setupHandler) secure(r *http.Request) bool { return h.opts.CookieSecure || r.TLS != nil }

func (h *setupHandler) sameOrigin(r *http.Request) bool {
	scheme := ""
	if r.TLS != nil {
		scheme = "https"
	}
	return auth.CheckSameOriginScheme(r, scheme)
}

// csrf issues (or reuses) the double-submit CSRF cookie for this browser.
func (h *setupHandler) csrf(w http.ResponseWriter, r *http.Request) string {
	sec := h.secure(r)
	if c, err := r.Cookie(cookieName(setupCSRFCookie, sec)); err == nil && len(c.Value) >= 20 {
		return c.Value
	}
	tok, err := auth.GenerateRandomToken()
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(setupCSRFCookie, sec), Value: tok, Path: "/",
		HttpOnly: true, Secure: sec, SameSite: http.SameSiteStrictMode, MaxAge: 3600,
	})
	return tok
}

func (h *setupHandler) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(cookieName(setupCSRFCookie, h.secure(r)))
	return err == nil && auth.ConstantTimeEqual(c.Value, r.PostForm.Get("csrf_token"))
}

func (h *setupHandler) token(r *http.Request) string {
	if c, err := r.Cookie(cookieName(setupSessionCookie, h.secure(r))); err == nil {
		return c.Value
	}
	return ""
}

type setupView struct {
	basePageData
	Step          string // "code", "form", "done", "closed"
	CSRFToken     string
	ErrorMessage  string
	FixedUsername string
	Username      string
	Instances     []setupInstanceView
	ExpiresAt     string
}

type setupInstanceView struct {
	N                                  int
	Required                           bool
	Name, URL, LinkURL, CAFile, Finger string
	AllowHTTP, SkipVerify              bool
}

func (h *setupHandler) render(w http.ResponseWriter, r *http.Request, status int, v setupView) {
	v.basePageData = basePageData{PageTitle: "First-run setup", HideNavLinks: true}
	if v.Step == "form" && len(v.Instances) == 0 && h.opts.FixedUsername == "" {
		for i := 1; i <= SetupInstanceSlots; i++ {
			v.Instances = append(v.Instances, setupInstanceView{N: i, Required: i == 1})
		}
	}
	v.FixedUsername = h.opts.FixedUsername
	v.ExpiresAt = h.opts.Gate.Expires().UTC().Format("15:04 UTC")
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, "layout", v); err != nil {
		h.log.Error("setup template render failed", slog.String("error", err.Error()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func (h *setupHandler) page(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	csrf := h.csrf(w, r)
	g := h.opts.Gate
	if g.Done() {
		h.render(w, r, http.StatusOK, setupView{Step: "done"})
		return
	}
	switch err := g.CheckToken(h.token(r)); {
	case err == nil:
		h.render(w, r, http.StatusOK, setupView{Step: "form", CSRFToken: csrf})
	case errors.Is(err, firstrun.ErrExpired):
		h.render(w, r, http.StatusGone, setupView{Step: "closed", ErrorMessage: err.Error()})
	default:
		h.render(w, r, http.StatusOK, setupView{Step: "code", CSRFToken: csrf})
	}
}

// post runs the checks every setup POST shares: method, Origin, body size,
// form parse and the CSRF token.
func (h *setupHandler) post(w http.ResponseWriter, r *http.Request) bool {
	if !allowMethods(w, r, http.MethodPost) {
		return false
	}
	if !h.sameOrigin(r) {
		h.render(w, r, http.StatusForbidden, setupView{Step: "closed", ErrorMessage: "Cross-origin request refused."})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSetupFormBytes)
	if err := r.ParseForm(); err != nil {
		h.render(w, r, http.StatusBadRequest, setupView{Step: "closed", ErrorMessage: "The form could not be read."})
		return false
	}
	if !h.csrfOK(r) {
		h.render(w, r, http.StatusForbidden, setupView{Step: "closed", ErrorMessage: "Missing or invalid CSRF token. Reload the setup page and try again."})
		return false
	}
	return true
}

func (h *setupHandler) code(w http.ResponseWriter, r *http.Request) {
	if !h.post(w, r) {
		return
	}
	csrf := h.csrf(w, r)
	tok, err := h.opts.Gate.Unlock(r.PostForm.Get("code"))
	if err != nil {
		status := http.StatusUnauthorized
		switch {
		case errors.Is(err, firstrun.ErrLocked):
			status = http.StatusTooManyRequests
		case errors.Is(err, firstrun.ErrExpired):
			status = http.StatusGone
		case errors.Is(err, firstrun.ErrUsed):
			status = http.StatusGone
		case errors.Is(err, firstrun.ErrClaimed):
			status = http.StatusConflict
		}
		h.render(w, r, status, setupView{Step: "code", CSRFToken: csrf, ErrorMessage: err.Error()})
		return
	}
	sec := h.secure(r)
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(setupSessionCookie, sec), Value: tok, Path: "/",
		HttpOnly: true, Secure: sec, SameSite: http.SameSiteStrictMode,
		MaxAge: int(firstrun.UnlockTTL / time.Second),
	})
	http.Redirect(w, r, "/setup", http.StatusSeeOther)
}

func (h *setupHandler) finish(w http.ResponseWriter, r *http.Request) {
	if !h.post(w, r) {
		return
	}
	csrf := h.csrf(w, r)
	tok := h.token(r)
	if err := h.opts.Gate.CheckToken(tok); err != nil {
		if errors.Is(err, firstrun.ErrUsed) {
			h.render(w, r, http.StatusGone, setupView{Step: "done"})
			return
		}
		h.render(w, r, http.StatusUnauthorized, setupView{Step: "code", CSRFToken: csrf, ErrorMessage: err.Error()})
		return
	}
	f := r.PostForm
	sub := SetupSubmission{Username: strings.TrimSpace(f.Get("username")), Password: f.Get("password")}
	if h.opts.FixedUsername != "" {
		sub.Username = h.opts.FixedUsername
	}
	var views []setupInstanceView
	if h.opts.FixedUsername == "" {
		for i := 1; i <= SetupInstanceSlots; i++ {
			pre := "i" + strconv.Itoa(i) + "_"
			k := func(n string) string { return strings.TrimSpace(f.Get(pre + n)) }
			in := SetupInstance{
				Name: k("name"), URL: k("url"), APIKey: k("key"),
				LinkURL: k("link"), CAFile: k("ca"), Fingerprint: k("fp"),
				AllowHTTP: f.Get(pre+"http") != "", SkipVerify: f.Get(pre+"skip") != "",
			}
			views = append(views, setupInstanceView{N: i, Required: i == 1, Name: in.Name, URL: in.URL, LinkURL: in.LinkURL,
				CAFile: in.CAFile, Finger: in.Fingerprint, AllowHTTP: in.AllowHTTP, SkipVerify: in.SkipVerify})
			if i > 1 && in.Name == "" && in.URL == "" && in.APIKey == "" {
				continue
			}
			sub.Instances = append(sub.Instances, in)
		}
	}
	retry := func(status int, msg string) {
		h.render(w, r, status, setupView{Step: "form", CSRFToken: csrf, ErrorMessage: msg, Username: sub.Username, Instances: views})
	}
	if sub.Password != f.Get("confirm_password") {
		retry(http.StatusBadRequest, "The passwords do not match.")
		return
	}
	err := h.opts.Gate.Finish(tok, func() error { return h.opts.Install(sub) })
	switch {
	case err == nil:
		http.SetCookie(w, &http.Cookie{Name: cookieName(setupSessionCookie, h.secure(r)), Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: h.secure(r), SameSite: http.SameSiteStrictMode})
		h.render(w, r, http.StatusOK, setupView{Step: "done"})
		if h.opts.OnDone != nil {
			h.opts.OnDone()
		}
	case errors.Is(err, firstrun.ErrUsed):
		h.render(w, r, http.StatusGone, setupView{Step: "done"})
	case errors.Is(err, firstrun.ErrToken), errors.Is(err, firstrun.ErrExpired):
		h.render(w, r, http.StatusUnauthorized, setupView{Step: "code", CSRFToken: csrf, ErrorMessage: err.Error()})
	default:
		h.log.Warn("first-run setup was not completed", slog.String("error", err.Error()))
		retry(http.StatusBadRequest, "Setup was not completed and nothing was kept: "+err.Error()+". Passwords and API keys are never shown again, so enter them again.")
	}
}

// newStaticHandler is the embedded static file server shared with the normal
// server (same assets, same embedded filesystem).
func newStaticHandler() http.Handler {
	sub, err := fs.Sub(webassets.Assets, "static")
	if err != nil {
		return http.NotFoundHandler()
	}
	return http.FileServer(http.FS(sub))
}
