package alerts

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/version"
)

const (
	// DefaultTimeout is the overall per-request deadline.
	DefaultTimeout = 10 * time.Second
	// MaxTimeout caps ClientOptions.Timeout.
	MaxTimeout = 30 * time.Second
	// MaxResponseBytes caps how much of a response body is read (and discarded).
	MaxResponseBytes int64 = 64 * 1024
	// MaxRequestBytes caps a request body.
	MaxRequestBytes = 64 * 1024
	// maxRetryAfter bounds the parsed Retry-After value.
	maxRetryAfter = 24 * time.Hour
	maxDialAddrs  = 8
)

// Safe error classes. Errors from this package carry only a class and a
// status code, never a URL, address or response body.
const (
	ClassTLS          = "tls_error"
	ClassTimeout      = "timeout"
	ClassNetwork      = "network_error"
	ClassBlockedAddr  = "address_blocked"
	ClassRedirect     = "redirect_refused"
	ClassHTTPStatus   = "http_error"
	ClassTooLarge     = "response_too_large"
	ClassCanceled     = "canceled"
	ClassRequestShape = "invalid_request"
)

// SendError is a secret-free delivery failure.
type SendError struct {
	Class      string
	StatusCode int
}

func (e *SendError) Error() string {
	if e.StatusCode > 0 {
		return e.Class + " (status " + strconv.Itoa(e.StatusCode) + ")"
	}
	return e.Class
}

// ErrorClass returns the safe class string for err ("" for nil).
func ErrorClass(err error) string {
	var se *SendError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &se):
		if se.StatusCode > 0 {
			return se.Class + "_" + strconv.Itoa(se.StatusCode)
		}
		return se.Class
	}
	return ClassNetwork
}

// Result describes a completed exchange.
type Result struct {
	StatusCode int
	RetryAfter time.Duration // parsed Retry-After seconds, bounded; 0 if absent
}

// ClientOptions tunes a Client. The zero value is production-safe.
type ClientOptions struct {
	Timeout          time.Duration // default DefaultTimeout, capped at MaxTimeout
	MaxResponseBytes int64         // default MaxResponseBytes

	// Unexported hooks exist only so this package's tests can use local
	// httptest servers and a fake resolver; no other package can set them.
	lookup   func(ctx context.Context, host string) ([]netip.Addr, error)
	classify func(netip.Addr) AddrClass
	now      func() time.Time // clock for Retry-After dates; default time.Now
}

// Client delivers POST requests to exactly one destination.
type Client struct {
	dest     Destination
	http     *http.Client
	maxBody  int64
	endpoint string
	now      func() time.Time
}

var errRedirectRefused = errors.New("redirect refused")

// postOnlyTransport is a structural guard: only POST to the configured
// endpoint ever reaches the network, whatever calls the client.
type postOnlyTransport struct {
	endpoint string
	next     http.RoundTripper
}

func (t postOnlyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || r.URL.String() != t.endpoint {
		return nil, &SendError{Class: ClassRequestShape}
	}
	return t.next.RoundTrip(r)
}

// NewClient builds the locked-down client for d: POST only to d, no
// redirects, environment proxies ignored, TLS verification on, short
// timeouts, dial-time address policy on every connection attempt.
func NewClient(d Destination, opts ClientOptions) (*Client, error) {
	if d.endpoint.IsZero() {
		return nil, errors.New("alerts: zero destination")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		timeout = MaxTimeout
	}
	maxBody := opts.MaxResponseBytes
	if maxBody <= 0 {
		maxBody = MaxResponseBytes
	}
	dialTimeout := 5 * time.Second
	if timeout < dialTimeout {
		dialTimeout = timeout
	}
	policy := dialPolicy{
		allowPrivate: d.private,
		publicOnly:   d.typ == TypeDiscord,
		httpOnly:     d.PlainHTTP(),
		classify:     opts.classify,
	}
	lookup := opts.lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: -1, Control: policy.control}

	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrAddressBlocked
		}
		var addrs []netip.Addr
		if ip, perr := netip.ParseAddr(host); perr == nil {
			addrs = []netip.Addr{ip}
		} else if addrs, err = lookup(ctx, host); err != nil {
			return nil, err
		}
		if len(addrs) > maxDialAddrs {
			addrs = addrs[:maxDialAddrs]
		}
		var last error = ErrAddressBlocked
		for _, a := range addrs {
			// Control re-checks the address the kernel is really asked to connect to.
			conn, derr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(a.WithZone("").String(), port))
			if derr == nil {
				return conn, nil
			}
			last = derr
			if ctx.Err() != nil {
				break
			}
		}
		return nil, last
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if d.ca != nil {
		tlsCfg.RootCAs = d.ca
	}
	transport := &http.Transport{
		Proxy:                  nil, // never honour HTTP_PROXY and friends
		DialContext:            dial,
		TLSClientConfig:        tlsCfg,
		TLSHandshakeTimeout:    dialTimeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 16 * 1024,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		ForceAttemptHTTP2:      false,
	}
	endpoint := d.endpoint.Value()
	if d.typ == TypeNtfy {
		endpoint += "/"
	}
	now := opts.now
	if now == nil {
		now = time.Now
	}
	return &Client{
		now:      now,
		dest:     d,
		maxBody:  maxBody,
		endpoint: endpoint,
		http: &http.Client{
			Timeout:   timeout,
			Transport: postOnlyTransport{endpoint: endpoint, next: transport},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errRedirectRefused
			},
		},
	}, nil
}

// Post sends body (JSON) to the destination. A 2xx response returns a nil
// error. Any failure is a *SendError carrying only a safe class and status.
func (c *Client) Post(ctx context.Context, body []byte) (Result, error) {
	if len(body) == 0 || len(body) > MaxRequestBytes {
		return Result{}, &SendError{Class: ClassRequestShape}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return Result{}, &SendError{Class: ClassRequestShape}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "upyard/"+version.Version)
	if c.dest.typ == TypeNtfy && c.dest.HasToken() {
		req.Header.Set("Authorization", "Bearer "+c.dest.token.Value())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return Result{}, classifyErr(err) // url.Error (and its URL) is dropped here
	}
	defer func() { _ = resp.Body.Close() }()
	res := Result{StatusCode: resp.StatusCode, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), c.now())}
	n, cerr := io.Copy(io.Discard, io.LimitReader(resp.Body, c.maxBody+1))
	if cerr != nil {
		return res, classifyErr(cerr)
	}
	if n > c.maxBody {
		return res, &SendError{Class: ClassTooLarge, StatusCode: resp.StatusCode}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return res, &SendError{Class: ClassHTTPStatus, StatusCode: resp.StatusCode}
	}
	return res, nil
}

// parseRetryAfter reads a Retry-After header: either delta-seconds or an
// HTTP-date (all three formats http.ParseTime accepts). The result is never
// negative and never above maxRetryAfter. Absent, invalid, negative, past
// and exactly-now values give 0, so the caller uses its own backoff.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if v[0] >= '0' && v[0] <= '9' {
		secs, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			var ne *strconv.NumError
			if errors.As(err, &ne) && errors.Is(ne.Err, strconv.ErrRange) {
				return maxRetryAfter // all digits but too large: cap, don't reject
			}
			return 0 // digits mixed with other text: invalid (dates start with a weekday)
		}
		if secs >= uint64(maxRetryAfter/time.Second) {
			return maxRetryAfter
		}
		return time.Duration(secs) * time.Second
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	d := t.Sub(now) // saturates instead of overflowing
	if d <= 0 {
		return 0
	}
	if d > maxRetryAfter {
		return maxRetryAfter
	}
	return d
}

func classifyErr(err error) error {
	var tlsVerify *tls.CertificateVerificationError
	var recHdr tls.RecordHeaderError
	var ne net.Error
	switch {
	case errors.Is(err, errRedirectRefused):
		return &SendError{Class: ClassRedirect}
	case errors.Is(err, ErrAddressBlocked):
		return &SendError{Class: ClassBlockedAddr}
	case errors.Is(err, context.Canceled):
		return &SendError{Class: ClassCanceled}
	case errors.Is(err, context.DeadlineExceeded):
		return &SendError{Class: ClassTimeout}
	case errors.As(err, &tlsVerify), errors.As(err, &recHdr):
		return &SendError{Class: ClassTLS}
	case errors.As(err, &ne) && ne.Timeout():
		return &SendError{Class: ClassTimeout}
	}
	var se *SendError
	if errors.As(err, &se) {
		return se
	}
	// Other handshake failures surface as plain errors; keep them generic.
	return &SendError{Class: ClassNetwork}
}
