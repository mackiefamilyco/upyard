package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

const (
	secTopic = "FAKEtopicUNIQUE0002"
	secToken = "tk_FAKEtokenUNIQUE0003"
)

// loopbackAsPrivate lets tests reach httptest servers while keeping every
// other address on the real policy.
func loopbackAsPrivate(a netip.Addr) AddrClass {
	if a == netip.MustParseAddr("127.0.0.1") {
		return ClassPrivate
	}
	return Classify(a)
}

func fixedLookup(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func hostPort(t *testing.T, s *httptest.Server) (string, string) {
	t.Helper()
	u, _ := url.Parse(s.URL)
	return u.Hostname(), u.Port()
}

func ntfyDest(t *testing.T, server string, mod func(*Spec)) Destination {
	t.Helper()
	s := Spec{Label: "t", Type: TypeNtfy, Server: server, Topic: secret.New(secTopic), Token: secret.New(secToken), AllowPrivateNetwork: true}
	if mod != nil {
		mod(&s)
	}
	d, err := NewDestination(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func writeCA(t *testing.T, s *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPostPlainHTTPNtfy(t *testing.T) {
	var got struct {
		method, path, auth, ctype string
		body                      []byte
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.path, got.auth, got.ctype = r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		got.body = make([]byte, 4096)
		n, _ := r.Body.Read(got.body)
		got.body = got.body[:n]
		for k, v := range r.Header {
			if strings.Contains(strings.Join(v, ""), "Monitor-Name") {
				t.Errorf("name leaked into header %s", k)
			}
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, err := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := NtfyPayload(d, "Upyard", "Monitor-Name is down")
	res, err := c.Post(context.Background(), body)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("%v %+v", err, res)
	}
	if got.method != "POST" || got.path != "/" || got.auth != "Bearer "+secToken || got.ctype != "application/json" {
		t.Fatalf("%+v", got)
	}
	var m map[string]any
	if err := json.Unmarshal(got.body, &m); err != nil || m["topic"] != secTopic || m["message"] != "Monitor-Name is down" {
		t.Fatalf("%v %s", err, got.body)
	}
	for _, k := range []string{"click", "actions", "attach", "icon", "email", "markdown", "filename", "call"} {
		if _, ok := m[k]; ok {
			t.Errorf("field %s present", k)
		}
	}
}

func TestPlainHTTPRefusedForPublicAddress(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	// The name resolves to something the policy calls public: http must not dial.
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: func(netip.Addr) AddrClass { return ClassPublic }})
	_, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassBlockedAddr)
	if hits.Load() != 0 {
		t.Fatal("request reached server")
	}
}

func assertClass(t *testing.T, err error, want string) {
	t.Helper()
	var se *SendError
	if !errors.As(err, &se) || se.Class != want {
		t.Fatalf("err=%v want class %s", err, want)
	}
	assertSafe(t, err)
}

func assertSafe(t *testing.T, err error) {
	t.Helper()
	var ue *url.Error
	if errors.As(err, &ue) {
		t.Fatalf("url.Error leaked: %v", err)
	}
	for _, s := range []string{secTopic, secToken, "ntfy.test", "example.com", "127.0.0.1", "http://", "https://"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error contains %q: %v", s, err)
		}
	}
}

func TestDefaultPolicyRefusesLoopbackServer(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "https://ntfy.test:"+port, nil)
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1")}) // real policy
	_, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassBlockedAddr)
	if hits.Load() != 0 {
		t.Fatal("reached loopback")
	}
}

func TestPrivateNeedsOptIn(t *testing.T) {
	d := ntfyDest(t, "https://ntfy.test:9", func(s *Spec) { s.AllowPrivateNetwork = false })
	for _, a := range []string{"10.0.0.1", "172.20.0.1", "192.168.1.1", "100.64.1.1", "fd12::1", "127.0.0.1", "169.254.169.254", "::ffff:10.0.0.1", "64:ff9b::a00:1"} {
		c, _ := NewClient(d, ClientOptions{lookup: fixedLookup(a)})
		_, err := c.Post(context.Background(), []byte(`{}`))
		assertClass(t, err, ClassBlockedAddr)
	}
}

func TestDNSChangesFromPublicToBlocked(t *testing.T) {
	var calls atomic.Int32
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil // allowed by test classifier
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil // rebinds to metadata
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, _ := NewClient(d, ClientOptions{lookup: lookup, classify: loopbackAsPrivate})
	if _, err := c.Post(context.Background(), []byte(`{}`)); err != nil {
		t.Fatalf("first: %v", err)
	}
	_, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassBlockedAddr)
	if hits.Load() != 1 {
		t.Fatalf("hits=%d", hits.Load())
	}
}

func TestEachResolvedAddressChecked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	// First address is blocked metadata, second is the allowed server: the
	// blocked one is skipped, never dialed, and the good one succeeds.
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("169.254.169.254", "127.0.0.1"), classify: loopbackAsPrivate})
	if _, err := c.Post(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
}

func TestRedirectsRefused(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits.Add(1) }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	_, port := hostPort(t, redir)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate})
	_, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassRedirect)
	if targetHits.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

func TestProxyEnvIgnored(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { proxyHits.Add(1); w.WriteHeader(200) }))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	var direct atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { direct.Add(1) }))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate})
	if _, err := c.Post(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if proxyHits.Load() != 0 || direct.Load() != 1 {
		t.Fatalf("proxy=%d direct=%d", proxyHits.Load(), direct.Load())
	}
	tr := c.http.Transport.(postOnlyTransport).next.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("Proxy must be nil")
	}
}

func TestTLSVerification(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer srv.Close()
	_, port := hostPort(t, srv)
	opts := ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate}

	// Untrusted certificate refused.
	d := ntfyDest(t, "https://example.com:"+port, nil)
	c, _ := NewClient(d, opts)
	_, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassTLS)
	if hits.Load() != 0 {
		t.Fatal("request sent over unverified TLS")
	}
	// Trusted via ca_file but wrong name refused.
	ca := writeCA(t, srv)
	d = ntfyDest(t, "https://wrong.example.net:"+port, func(s *Spec) { s.CAFile = ca })
	c, _ = NewClient(d, opts)
	_, err = c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassTLS)
	// Custom CA accepted.
	d = ntfyDest(t, "https://example.com:"+port, func(s *Spec) { s.CAFile = ca })
	c, _ = NewClient(d, opts)
	if _, err = c.Post(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits=%d", hits.Load())
	}
	tr := c.http.Transport.(postOnlyTransport).next.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify set")
	}
}

func TestDiscordClientAlwaysPublicOnly(t *testing.T) {
	d, err := NewDestination(Spec{Label: "d", Type: TypeDiscord, AllowPrivateNetwork: true,
		URL: secret.New("https://discord.com/api/webhooks/" + fakeID + "/" + fakeTok)})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"10.0.0.1", "192.168.0.1", "127.0.0.1", "fd12::1"} {
		c, _ := NewClient(d, ClientOptions{lookup: fixedLookup(a)})
		_, err := c.Post(context.Background(), []byte(`{"content":"x"}`))
		assertClass(t, err, ClassBlockedAddr)
		if strings.Contains(err.Error(), fakeTok) {
			t.Fatal("token leaked")
		}
	}
}

func TestSlowAndOversizedResponses(t *testing.T) {
	slowHdr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slowHdr.Close()
	slowBody := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slowBody.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write(bytes.Repeat([]byte("A"), 1<<20))
	}))
	defer big.Close()
	opts := func(max int64) ClientOptions {
		return ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate, Timeout: 300 * time.Millisecond, MaxResponseBytes: max}
	}
	for name, srv := range map[string]*httptest.Server{"header": slowHdr, "body": slowBody} {
		_, port := hostPort(t, srv)
		d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
		c, _ := NewClient(d, opts(0))
		start := time.Now()
		_, err := c.Post(context.Background(), []byte(`{}`))
		assertClass(t, err, ClassTimeout)
		if time.Since(start) > 2*time.Second {
			t.Fatalf("%s not cut off", name)
		}
	}
	_, port := hostPort(t, big)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, _ := NewClient(d, opts(1024))
	_, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassTooLarge)
}

func TestStatusAndRetryAfter(t *testing.T) {
	var mu sync.Mutex
	code, ra := 429, "99999999"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Retry-After", ra)
		w.WriteHeader(code)
		_, _ = fmt.Fprint(w, "body secret "+secToken)
	}))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate})
	res, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassHTTPStatus)
	if res.StatusCode != 429 || res.RetryAfter != 24*time.Hour || ErrorClass(err) != "http_error_429" {
		t.Fatalf("%+v %v", res, ErrorClass(err))
	}
	if strings.Contains(err.Error(), "body") {
		t.Fatal("response body in error")
	}
}

func TestPostOnlyGuardAndShape(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate})
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		r, _ := http.NewRequest(m, c.endpoint, nil)
		if resp, err := c.http.Transport.RoundTrip(r); err == nil {
			_ = resp.Body.Close()
			t.Fatalf("%s allowed", m)
		}
	}
	r, _ := http.NewRequest("POST", "http://ntfy.test:"+port+"/other", nil)
	if _, err := c.http.Transport.RoundTrip(r); err == nil {
		t.Fatal("other path allowed")
	}
	if _, err := c.Post(context.Background(), nil); err == nil {
		t.Fatal("empty body allowed")
	}
	if _, err := c.Post(context.Background(), make([]byte, MaxRequestBytes+1)); err == nil {
		t.Fatal("huge body allowed")
	}
	if hits.Load() != 0 {
		t.Fatal("guard let a request through")
	}
}

func TestContextCancelClassified(t *testing.T) {
	d := ntfyDest(t, "https://ntfy.test:9", nil)
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Post(ctx, []byte(`{}`))
	assertClass(t, err, ClassCanceled)
}

func TestDestinationFormattingHidesSecrets(t *testing.T) {
	d := ntfyDest(t, "https://ntfy.example.org", nil)
	disc, _ := NewDestination(Spec{Label: "d", Type: TypeDiscord, URL: secret.New("https://discord.com/api/webhooks/" + fakeID + "/" + fakeTok)})
	cfgLike := struct{ Dests []Destination }{[]Destination{d, disc}}
	var sb strings.Builder
	for _, v := range []any{d, &d, disc, cfgLike, &cfgLike} {
		fmt.Fprintf(&sb, "%v|%+v|%#v|%s|%q\n", v, v, v, v, v)
	}
	j, _ := json.Marshal(cfgLike)
	sb.Write(j)
	for _, s := range []string{secTopic, secToken, fakeTok, fakeID} {
		if strings.Contains(sb.String(), s) {
			t.Fatalf("formatting leaks %q:\n%s", s, sb.String())
		}
	}
	_ = net.IPv4zero
}

func TestPayloads(t *testing.T) {
	b, _ := DiscordPayload("hello @everyone")
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	am, _ := m["allowed_mentions"].(map[string]any)
	p, ok := am["parse"].([]any)
	if !ok || len(p) != 0 {
		t.Fatalf("allowed_mentions: %s", b)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).UTC().Format(http.TimeFormat) }
	cases := []struct {
		name, in string
		want     time.Duration
	}{
		{"empty", "", 0},
		{"seconds", "120", 120 * time.Second},
		{"zero seconds", "0", 0},
		{"padded seconds", " 7 ", 7 * time.Second},
		{"huge seconds capped", "99999999", maxRetryAfter},
		{"overflowing seconds capped", "99999999999999999999999999", maxRetryAfter},
		{"future http date", at(90 * time.Second), 90 * time.Second},
		{"far future date capped", "Fri, 31 Dec 9999 23:59:59 GMT", maxRetryAfter},
		{"past date", at(-time.Minute), 0},
		{"current time", at(0), 0},
		{"rfc850 date", now.Add(30 * time.Second).Format("Monday, 02-Jan-06 15:04:05 GMT"), 30 * time.Second},
		{"asctime date", now.Add(45 * time.Second).Format("Mon Jan _2 15:04:05 2006"), 45 * time.Second},
		{"negative", "-5", 0},
		{"plus sign", "+5", 0},
		{"fraction", "1.5", 0},
		{"digits and text", "12abc", 0},
		{"garbage", "soon", 0},
		{"bad date", "Fri, 99 Foo 2026 25:61:61 GMT", 0},
	}
	for _, tc := range cases {
		if got := parseRetryAfter(tc.in, now); got != tc.want {
			t.Errorf("%s: parseRetryAfter(%q) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestClientRetryAfterHTTPDateUsesInjectedClock(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", now.Add(75*time.Second).Format(http.TimeFormat))
		w.WriteHeader(503)
	}))
	defer srv.Close()
	_, port := hostPort(t, srv)
	d := ntfyDest(t, "http://ntfy.test:"+port, func(s *Spec) { s.AllowHTTP = true })
	c, _ := NewClient(d, ClientOptions{lookup: fixedLookup("127.0.0.1"), classify: loopbackAsPrivate, now: func() time.Time { return now }})
	res, err := c.Post(context.Background(), []byte(`{}`))
	assertClass(t, err, ClassHTTPStatus)
	if res.RetryAfter != 75*time.Second {
		t.Fatalf("RetryAfter = %v", res.RetryAfter)
	}
}
