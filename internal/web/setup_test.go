package web

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	firstrun "github.com/mackiefamilyco/upyard/internal/setup"
)

type setupFixture struct {
	h       http.Handler
	gate    *firstrun.Gate
	code    string
	got     *SetupSubmission
	calls   atomic.Int32
	done    atomic.Int32
	failErr error
	clock   *time.Time
}

func newSetupFixture(t *testing.T, cookieSecure bool, fixed string) *setupFixture {
	t.Helper()
	f := &setupFixture{}
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	f.clock = &now
	g, code, err := firstrun.NewGate(func() time.Time { return *f.clock })
	if err != nil {
		t.Fatal(err)
	}
	f.gate, f.code = g, code
	h, err := NewSetupHandler(SetupOptions{
		Gate: g, FixedUsername: fixed, CookieSecure: cookieSecure,
		Install: func(s SetupSubmission) error {
			f.calls.Add(1)
			if f.failErr != nil {
				return f.failErr
			}
			c := s
			f.got = &c
			return nil
		},
		OnDone: func() { f.done.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	return f
}

func (f *setupFixture) do(method, path string, form url.Values, cookies []*http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "http://upyard.lan"+path, body)
	r.Host = "upyard.lan"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func cookiesOf(w *httptest.ResponseRecorder, into map[string]*http.Cookie) {
	for _, c := range w.Result().Cookies() {
		into[c.Name] = c
	}
}

func list(m map[string]*http.Cookie) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range m {
		if c.MaxAge >= 0 {
			out = append(out, c)
		}
	}
	return out
}

// start loads /setup and returns the CSRF token plus the cookie jar.
func (f *setupFixture) start(t *testing.T) (string, map[string]*http.Cookie) {
	t.Helper()
	jar := map[string]*http.Cookie{}
	w := f.do("GET", "/setup", nil, nil, nil)
	cookiesOf(w, jar)
	b := w.Body.String()
	i := strings.Index(b, `name="csrf_token" value="`)
	if i < 0 {
		t.Fatalf("no csrf field: %s", b)
	}
	b = b[i+len(`name="csrf_token" value="`):]
	return b[:strings.Index(b, `"`)], jar
}

func (f *setupFixture) unlock(t *testing.T) (string, map[string]*http.Cookie) {
	t.Helper()
	tok, jar := f.start(t)
	w := f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, list(jar), nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("unlock status %d: %s", w.Code, w.Body.String())
	}
	cookiesOf(w, jar)
	return tok, jar
}

func goodForm(tok string) url.Values {
	return url.Values{
		"csrf_token": {tok}, "username": {"admin"}, "password": {"demo-password-1"}, "confirm_password": {"demo-password-1"},
		"i1_name": {"Demo"}, "i1_url": {"https://kuma.example.com"}, "i1_key": {"demo-api-key-xyz"},
	}
}

func TestSetupRestrictsEverythingButSetupPage(t *testing.T) {
	f := newSetupFixture(t, false, "")
	for _, p := range []string{"/", "/login", "/dashboard", "/about", "/metrics", "/whatever"} {
		w := f.do("GET", p, nil, nil, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/setup" {
			t.Errorf("GET %s: %d %q", p, w.Code, w.Header().Get("Location"))
		}
	}
	for _, p := range []string{"/api/status", "/api/anything", "/mcp", "/mcp/x"} {
		if w := f.do("GET", p, nil, nil, nil); w.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/login", "/api/status", "/mcp", "/"} {
		if w := f.do("POST", p, url.Values{"a": {"b"}}, nil, nil); w.Code != http.StatusServiceUnavailable {
			t.Errorf("POST %s: %d", p, w.Code)
		}
	}
	if w := f.do("GET", "/static/style.css", nil, nil, nil); w.Code != 200 {
		t.Errorf("style.css %d", w.Code)
	}
	if w := f.do("GET", "/static/../../etc/passwd", nil, nil, nil); w.Code == 200 {
		t.Error("traversal served")
	}
	if w := f.do("GET", "/healthz", nil, nil, nil); w.Code != 200 {
		t.Errorf("healthz %d", w.Code)
	}
}

func TestSetupHeadersAndNoExternalAssets(t *testing.T) {
	f := newSetupFixture(t, false, "")
	w := f.do("GET", "/setup", nil, nil, nil)
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy"} {
		if w.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("page cacheable")
	}
	b := w.Body.String()
	for _, bad := range []string{"http://", "https://cdn", "//fonts."} {
		if strings.Contains(b, bad) {
			t.Errorf("external reference %q", bad)
		}
	}
	if strings.Contains(b, f.code) {
		t.Fatal("code in HTML")
	}
}

func TestSetupCodeGatesForm(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.start(t)
	// form not offered before code
	w := f.do("GET", "/setup", nil, list(jar), nil)
	if strings.Contains(w.Body.String(), "i1_url") || strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatal("form revealed before code")
	}
	// finish without unlock is refused and installs nothing
	w = f.do("POST", "/setup/finish", goodForm(tok), list(jar), nil)
	if w.Code == 200 || f.calls.Load() != 0 {
		t.Fatalf("finish without code: %d calls=%d", w.Code, f.calls.Load())
	}
	// wrong code
	w = f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {"AAAA-BBBB"}}, list(jar), nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code %d", w.Code)
	}
	// right code reveals form
	_, jar = f.unlock(t)
	w = f.do("GET", "/setup", nil, list(jar), nil)
	if !strings.Contains(w.Body.String(), "i1_url") {
		t.Fatal("form not shown after code")
	}
}

func TestSetupCSRFAndOrigin(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.start(t)
	// missing token
	if w := f.do("POST", "/setup/code", url.Values{"code": {f.code}}, list(jar), nil); w.Code != http.StatusForbidden {
		t.Errorf("no csrf: %d", w.Code)
	}
	// wrong token
	if w := f.do("POST", "/setup/code", url.Values{"csrf_token": {"x" + tok}, "code": {f.code}}, list(jar), nil); w.Code != http.StatusForbidden {
		t.Errorf("bad csrf: %d", w.Code)
	}
	// no cookie
	if w := f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("no cookie: %d", w.Code)
	}
	// cross-origin
	for _, hdr := range []map[string]string{
		{"Origin": "http://evil.example"},
		{"Sec-Fetch-Site": "cross-site"},
		{"Origin": "null"},
	} {
		if w := f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, list(jar), hdr); w.Code != http.StatusForbidden {
			t.Errorf("origin %v: %d", hdr, w.Code)
		}
	}
	// same-origin works
	if w := f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, list(jar), map[string]string{"Origin": "http://upyard.lan"}); w.Code != http.StatusSeeOther {
		t.Errorf("same origin: %d", w.Code)
	}
	// the finish form is protected too
	_, jar2 := f.start(t)
	_ = jar2
	if w := f.do("POST", "/setup/finish", goodForm("bad"), list(jar), nil); w.Code != http.StatusForbidden || f.calls.Load() != 0 {
		t.Errorf("finish csrf: %d", w.Code)
	}
}

func TestSetupLockout(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.start(t)
	bad := url.Values{"csrf_token": {tok}, "code": {"WRONG-CODE"}}
	for i := 0; i < firstrun.MaxFailures-1; i++ {
		if w := f.do("POST", "/setup/code", bad, list(jar), nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	if w := f.do("POST", "/setup/code", bad, list(jar), nil); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), firstrun.ErrLocked.Error()) {
		t.Fatalf("lockout response on triggering attempt: %d", w.Code)
	}
	// even the right code is refused during lockout
	w := f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, list(jar), nil)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("lockout: %d", w.Code)
	}
	*f.clock = f.clock.Add(firstrun.Lockout + time.Second)
	w = f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, list(jar), nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("after lockout: %d", w.Code)
	}
}

func TestSetupExpiry(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.start(t)
	*f.clock = f.clock.Add(firstrun.CodeTTL + time.Second)
	w := f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, list(jar), nil)
	if w.Code != http.StatusGone {
		t.Fatalf("expired code: %d", w.Code)
	}
	if w := f.do("GET", "/setup", nil, list(jar), nil); w.Code != http.StatusOK && w.Code != http.StatusGone {
		t.Fatalf("page %d", w.Code)
	} else if strings.Contains(w.Body.String(), "i1_url") {
		t.Fatal("form shown after expiry")
	}
}

func TestSetupExpiryAfterUnlockBlocksFinish(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.unlock(t)
	*f.clock = f.clock.Add(firstrun.CodeTTL + time.Second)
	w := f.do("POST", "/setup/finish", goodForm(tok), list(jar), nil)
	if w.Code == 200 || f.calls.Load() != 0 {
		t.Fatalf("finish after expiry: %d", w.Code)
	}
}

func TestSetupSuccessSingleUseAndClosed(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.unlock(t)
	w := f.do("POST", "/setup/finish", goodForm(tok), list(jar), nil)
	if w.Code != 200 || f.calls.Load() != 1 || f.done.Load() != 1 {
		t.Fatalf("finish: %d calls=%d done=%d body=%s", w.Code, f.calls.Load(), f.done.Load(), w.Body.String())
	}
	if f.got.Username != "admin" || len(f.got.Instances) != 1 || f.got.Instances[0].APIKey != "demo-api-key-xyz" {
		t.Fatalf("submission %+v", f.got)
	}
	for _, secret := range []string{"demo-password-1", "demo-api-key-xyz"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("secret echoed: %s", secret)
		}
	}
	// second submission and code reuse are refused
	cj := list(jar)
	if w := f.do("POST", "/setup/finish", goodForm(tok), cj, nil); w.Code != http.StatusGone || f.calls.Load() != 1 {
		t.Errorf("second finish: %d", w.Code)
	}
	if w := f.do("POST", "/setup/code", url.Values{"csrf_token": {tok}, "code": {f.code}}, cj, nil); w.Code != http.StatusGone {
		t.Errorf("code reuse: %d", w.Code)
	}
	if w := f.do("GET", "/setup", nil, cj, nil); strings.Contains(w.Body.String(), "i1_url") {
		t.Error("form reopened")
	}
}

func TestSetupConcurrentSubmissionsInstallOnce(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.unlock(t)
	cj := list(jar)
	res := make(chan int, 8)
	for i := 0; i < 8; i++ {
		go func() { res <- f.do("POST", "/setup/finish", goodForm(tok), cj, nil).Code }()
	}
	ok := 0
	for i := 0; i < 8; i++ {
		if <-res == 200 {
			ok++
		}
	}
	if ok != 1 || f.calls.Load() != 1 {
		t.Fatalf("ok=%d calls=%d", ok, f.calls.Load())
	}
}

func TestSetupFailedInstallKeepsGateOpenAndNeverEchoesSecrets(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.unlock(t)
	f.failErr = errors.New("disk full")
	w := f.do("POST", "/setup/finish", goodForm(tok), list(jar), nil)
	if w.Code != http.StatusBadRequest || f.done.Load() != 0 {
		t.Fatalf("status %d done=%d", w.Code, f.done.Load())
	}
	b := w.Body.String()
	for _, s := range []string{"demo-password-1", "demo-api-key-xyz"} {
		if strings.Contains(b, s) {
			t.Fatalf("echoed %s", s)
		}
	}
	if !strings.Contains(b, "https://kuma.example.com") {
		t.Error("non-secret fields should be kept for retry")
	}
	f.failErr = nil
	if w := f.do("POST", "/setup/finish", goodForm(tok), list(jar), nil); w.Code != 200 {
		t.Fatalf("retry: %d", w.Code)
	}
}

func TestSetupPasswordMismatch(t *testing.T) {
	f := newSetupFixture(t, false, "")
	tok, jar := f.unlock(t)
	form := goodForm(tok)
	form.Set("confirm_password", "different")
	if w := f.do("POST", "/setup/finish", form, list(jar), nil); w.Code != http.StatusBadRequest || f.calls.Load() != 0 {
		t.Fatalf("%d", w.Code)
	}
}

func TestSetupCookieSecureFollowsSetting(t *testing.T) {
	plain := newSetupFixture(t, false, "")
	w := plain.do("GET", "/setup", nil, nil, nil)
	for _, c := range w.Result().Cookies() {
		if c.Secure || strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly {
			t.Errorf("plain http cookie %+v", c)
		}
	}
	sec := newSetupFixture(t, true, "")
	w = sec.do("GET", "/setup", nil, nil, nil)
	cs := w.Result().Cookies()
	if len(cs) == 0 {
		t.Fatal("no cookie")
	}
	for _, c := range cs {
		if !c.Secure || !strings.HasPrefix(c.Name, "__Host-") {
			t.Errorf("secure cookie %+v", c)
		}
	}
}

func TestSetupFixedUsernameIgnoresSubmittedNameAndInstances(t *testing.T) {
	f := newSetupFixture(t, false, "owner")
	tok, jar := f.unlock(t)
	w := f.do("GET", "/setup", nil, list(jar), nil)
	if strings.Contains(w.Body.String(), "i1_url") {
		t.Error("instances offered for an existing config")
	}
	form := goodForm(tok)
	form.Set("username", "attacker")
	if w := f.do("POST", "/setup/finish", form, list(jar), nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if f.got.Username != "owner" || len(f.got.Instances) != 0 {
		t.Fatalf("%+v", f.got)
	}
}
