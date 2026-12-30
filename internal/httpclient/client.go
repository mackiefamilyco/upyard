// Package httpclient provides a hardened, GET-only HTTP client for fetching
// Uptime Kuma Prometheus /metrics endpoints.
package httpclient

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/version"
)

const (
	// MetricsPath is the fixed endpoint path requested on every instance.
	MetricsPath = "/metrics"

	// MaxResponseBytes is the default maximum /metrics response body size (5 MiB).
	MaxResponseBytes int64 = 5 * 1024 * 1024

	// DefaultTimeout is used when Options.Timeout is zero.
	DefaultTimeout = 10 * time.Second

	// MaxTimeout caps request timeouts.
	MaxTimeout = 30 * time.Second
)

// ErrorClass identifies a safe, secret-free failure category for reporting.
type ErrorClass string

const (
	ErrClassTLS              ErrorClass = "tls_error"
	ErrClassTimeout          ErrorClass = "timeout"
	ErrClassNetwork          ErrorClass = "network_error"
	ErrClassRedirect         ErrorClass = "redirect_rejected"
	ErrClassAuth             ErrorClass = "auth_error"
	ErrClassHTTPStatus       ErrorClass = "http_error"
	ErrClassResponseTooLarge ErrorClass = "response_too_large"
	ErrClassRead             ErrorClass = "read_error"
	ErrClassCanceled         ErrorClass = "canceled"
	ErrClassUnknown          ErrorClass = "unknown_error"
)

// FetchError describes a failed /metrics fetch without leaking secrets or
// URLs containing credentials.
type FetchError struct {
	Class      ErrorClass
	StatusCode int
	Message    string
}

func (e *FetchError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Class, e.Message)
	}
	return string(e.Class)
}

// ErrorClassOf extracts a safe, secret-free error class string from err.
func ErrorClassOf(err error) string {
	if err == nil {
		return ""
	}
	var fe *FetchError
	if errors.As(err, &fe) {
		if fe.Class == ErrClassHTTPStatus && fe.StatusCode > 0 {
			return fmt.Sprintf("http_%d", fe.StatusCode)
		}
		if fe.Class == ErrClassAuth && fe.StatusCode > 0 {
			return fmt.Sprintf("auth_http_%d", fe.StatusCode)
		}
		return string(fe.Class)
	}
	if errors.Is(err, context.Canceled) {
		return string(ErrClassCanceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return string(ErrClassTimeout)
	}
	return string(ErrClassUnknown)
}

// Options configures a Client for a single Uptime Kuma instance.
type Options struct {
	BaseURL              string        // origin only: scheme://host[:port]
	APIKey               secret.Secret // sent via HTTP Basic auth ("", key)
	TLSSkipVerify        bool
	TLSFingerprintSHA256 string
	PinnedExpiry         func(time.Time)
	AllowHTTP            bool          // required to allow plain http://
	CAFile               string        // optional PEM CA bundle path
	Timeout              time.Duration // defaults to DefaultTimeout; capped at MaxTimeout
	MaxBytes             int64         // defaults to MaxResponseBytes (5 MiB)
}

// Client fetches /metrics from a single Uptime Kuma instance using HTTP GET.
type Client struct {
	metricsURL string
	apiKey     secret.Secret
	httpClient *http.Client
	transport  *http.Transport
	maxBytes   int64
}

// readOnlyMetricsTransport is a structural RoundTripper guard ensuring that
// outbound requests can never use any HTTP method other than GET or any URL
// path other than /metrics (with no query parameters or fragments).
type readOnlyMetricsTransport struct {
	base http.RoundTripper
}

func (t *readOnlyMetricsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("outbound request is nil")
	}
	if req.Method != http.MethodGet {
		return nil, fmt.Errorf("outbound request method %q is forbidden (only GET is permitted)", req.Method)
	}
	if req.URL.Path != MetricsPath || (req.URL.RawPath != "" && req.URL.RawPath != MetricsPath) {
		return nil, fmt.Errorf("outbound request path %q is forbidden (only %s is permitted)", req.URL.Path, MetricsPath)
	}
	if req.URL.RawQuery != "" || req.URL.ForceQuery || req.URL.Fragment != "" {
		return nil, errors.New("outbound request must not include query parameters or fragments")
	}
	return t.base.RoundTrip(req)
}

// New constructs a validated, GET-only Client for an Uptime Kuma instance.
func New(opts Options) (*Client, error) {
	origin, err := validateOrigin(opts.BaseURL, opts.AllowHTTP)
	if err != nil {
		return nil, err
	}
	if opts.APIKey.IsZero() {
		return nil, errors.New("api key is required")
	}

	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 || timeout > MaxTimeout {
		return nil, fmt.Errorf("timeout %s must be > 0 and <= %s", timeout, MaxTimeout)
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxResponseBytes
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.TLSSkipVerify,
	}
	if opts.TLSFingerprintSHA256 != "" {
		pin, err := ParseFingerprint(opts.TLSFingerprintSHA256)
		if err != nil {
			return nil, err
		}
		// The leaf pin replaces PKI verification. VerifyConnection also runs on resumed sessions.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errPin
			}
			leaf := cs.PeerCertificates[0]
			digest := sha256.Sum256(leaf.Raw)
			if subtle.ConstantTimeCompare(pin, digest[:]) != 1 {
				return errPin
			}
			if opts.PinnedExpiry != nil {
				opts.PinnedExpiry(leaf.NotAfter)
			}
			return nil
		}
	}
	if caFile := strings.TrimSpace(opts.CAFile); caFile != "" {
		pemBytes, err := secret.ReadPublicFile(caFile, secret.MaxPublicFileBytes)
		if err != nil {
			return nil, fmt.Errorf("read ca_file %q: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("ca_file %q contains no valid PEM certificates", caFile)
		}
		tlsCfg.RootCAs = pool
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		DialContext:            dialer.DialContext,
		TLSClientConfig:        tlsCfg,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		ExpectContinueTimeout:  1 * time.Second,
		MaxIdleConns:           2,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 64 * 1024,
		ForceAttemptHTTP2:      true,
	}

	httpClient := &http.Client{
		Transport: &readOnlyMetricsTransport{base: transport},
		Timeout:   timeout,
		// Never follow redirects; return the 3xx response so FetchMetrics
		// rejects it without contacting the redirect target.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{
		metricsURL: origin + MetricsPath,
		apiKey:     opts.APIKey,
		httpClient: httpClient,
		transport:  transport,
		maxBytes:   maxBytes,
	}, nil
}

// FetchMetrics performs an HTTP GET to the fixed /metrics endpoint using HTTP
// Basic authentication with an empty username and the instance API key as the
// password. Any non-200 status (including 3xx redirects) or response larger
// than maxBytes returns a *FetchError.
func (c *Client) FetchMetrics(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metricsURL, nil)
	if err != nil {
		return nil, &FetchError{
			Class:   ErrClassUnknown,
			Message: "failed to construct request",
		}
	}

	req.SetBasicAuth("", c.apiKey.Value())
	req.Header.Set("Accept", "text/plain; version=0.0.4; charset=utf-8, text/plain; q=0.5")
	req.Header.Set("User-Agent", version.UserAgent())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, classifyTransportError(ctx, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return nil, &FetchError{
			Class:      ErrClassRedirect,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("redirects are not allowed (HTTP %d)", resp.StatusCode),
		}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, &FetchError{
			Class:      ErrClassAuth,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("authentication failed (HTTP %d)", resp.StatusCode),
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &FetchError{
			Class:      ErrClassHTTPStatus,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("unexpected status HTTP %d", resp.StatusCode),
		}
	}

	if resp.ContentLength > c.maxBytes {
		return nil, &FetchError{
			Class:   ErrClassResponseTooLarge,
			Message: fmt.Sprintf("response exceeds %d byte limit", c.maxBytes),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, &FetchError{Class: ErrClassCanceled, Message: "request canceled"}
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeoutErr(err) {
			return nil, &FetchError{Class: ErrClassTimeout, Message: "timed out reading response body"}
		}
		return nil, &FetchError{
			Class:   ErrClassRead,
			Message: "failed to read response body",
		}
	}
	if int64(len(body)) > c.maxBytes {
		return nil, &FetchError{
			Class:   ErrClassResponseTooLarge,
			Message: fmt.Sprintf("response exceeds %d byte limit", c.maxBytes),
		}
	}

	return body, nil
}

// CloseIdleConnections closes any idle connections held by the underlying transport.
func (c *Client) CloseIdleConnections() {
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func classifyTransportError(ctx context.Context, err error) *FetchError {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return &FetchError{Class: ErrClassCanceled, Message: "request canceled"}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
		return &FetchError{Class: ErrClassTimeout, Message: "request timed out"}
	}
	if isTLSError(err) {
		return &FetchError{Class: ErrClassTLS, Message: "TLS verification or handshake failed"}
	}
	return &FetchError{Class: ErrClassNetwork, Message: "network request failed"}
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return os.IsTimeout(err)
}

var errPin = errors.New("TLS leaf fingerprint mismatch")
var pinFormat = regexp.MustCompile(`(?i)^([a-f0-9]{64}|([a-f0-9]{2}:){31}[a-f0-9]{2})$`)

func ParseFingerprint(value string) ([]byte, error) {
	if !pinFormat.MatchString(value) {
		return nil, errors.New("tls_fingerprint_sha256 must contain 32 hex bytes with optional colon separators")
	}
	return hex.DecodeString(strings.ReplaceAll(value, ":", ""))
}

func isTLSError(err error) bool {
	var (
		unknownAuth x509.UnknownAuthorityError
		hostErr     x509.HostnameError
		certInvErr  x509.CertificateInvalidError
		sysRootsErr x509.SystemRootsError
		recHdrErr   tls.RecordHeaderError
		alertErr    tls.AlertError
		certVerErr  *tls.CertificateVerificationError
	)
	return errors.Is(err, errPin) || errors.As(err, &unknownAuth) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &certInvErr) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &recHdrErr) ||
		errors.As(err, &alertErr) ||
		errors.As(err, &certVerErr)
}

func validateOrigin(raw string, allowHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("base url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("invalid base url")
	}
	if u.User != nil {
		return "", errors.New("base url must not contain userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return "", errors.New("plain http:// url is rejected unless allow_http is true")
		}
	default:
		return "", fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("base url must be an origin (scheme://host[:port])")
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("base url has invalid port %q", portStr)
		}
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("base url must be an origin only without path, query, or fragment")
	}
	return scheme + "://" + u.Host, nil
}
