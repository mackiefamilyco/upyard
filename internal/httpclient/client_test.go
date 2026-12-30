package httpclient

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/version"
)

func TestGETOnlyFixedPathAndBasicAuth(t *testing.T) {
	const apiKey = "uk2_test_api_key_only_for_basic_auth"

	var (
		mu      sync.Mutex
		methods []string
		paths   []string
	)
	var authUser, authPass, gotUserAgent string
	var authOK bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.RequestURI())
		authUser, authPass, authOK = r.BasicAuth()
		gotUserAgent = r.Header.Get("User-Agent")
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("monitor_status{monitor_id=\"1\"} 1\n"))
	}))
	defer srv.Close()

	client, err := New(Options{
		BaseURL:   srv.URL,
		APIKey:    secret.New(apiKey),
		AllowHTTP: true,
		Timeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer client.CloseIdleConnections()

	for i := 0; i < 3; i++ {
		body, err := client.FetchMetrics(context.Background())
		if err != nil {
			t.Fatalf("FetchMetrics call %d failed: %v", i, err)
		}
		if !strings.Contains(string(body), "monitor_status") {
			t.Fatalf("unexpected body: %q", body)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(methods) != 3 {
		t.Fatalf("recorded %d requests, want 3", len(methods))
	}
	for i, m := range methods {
		if m != http.MethodGet {
			t.Errorf("request %d method = %q, want GET", i, m)
		}
		if paths[i] != MetricsPath {
			t.Errorf("request %d path = %q, want %q", i, paths[i], MetricsPath)
		}
	}
	if !authOK {
		t.Fatal("BasicAuth header missing")
	}
	if authUser != "" {
		t.Errorf("BasicAuth username = %q, want empty string", authUser)
	}
	if authPass != apiKey {
		t.Errorf("BasicAuth password mismatch")
	}
	if gotUserAgent != version.UserAgent() {
		t.Errorf("User-Agent = %q, want %q", gotUserAgent, version.UserAgent())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestReadOnlyMetricsTransportGuard(t *testing.T) {
	var baseCalls atomic.Int32
	guard := &readOnlyMetricsTransport{
		base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			baseCalls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}),
	}

	// Non-GET methods must be rejected without reaching the base transport.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
		req := httptest.NewRequest(method, "https://kuma.example.com/metrics", nil)
		if _, err := guard.RoundTrip(req); err == nil {
			t.Errorf("expected method %q to be rejected", method)
		}
	}

	// Non-/metrics paths, queries, fragments, and encoded paths must be rejected.
	for _, rawURL := range []string{
		"https://kuma.example.com/",
		"https://kuma.example.com/api/push/abc",
		"https://kuma.example.com/metrics/extra",
		"https://kuma.example.com/metrics?foo=bar",
		"https://kuma.example.com/metrics#frag",
		"https://kuma.example.com/%6detrics",
	} {
		req := httptest.NewRequest(http.MethodGet, rawURL, nil)
		if _, err := guard.RoundTrip(req); err == nil {
			t.Errorf("expected URL %q to be rejected", rawURL)
		}
	}

	if baseCalls.Load() != 0 {
		t.Fatalf("base transport was invoked %d times for forbidden requests, want 0", baseCalls.Load())
	}

	// Exact GET /metrics is permitted.
	req := httptest.NewRequest(http.MethodGet, "https://kuma.example.com/metrics", nil)
	resp, err := guard.RoundTrip(req)
	if err != nil {
		t.Fatalf("expected GET /metrics to pass guard, got %v", err)
	}
	_ = resp.Body.Close()
	if baseCalls.Load() != 1 {
		t.Fatalf("base transport called %d times, want 1", baseCalls.Load())
	}
}

func TestRedirectsNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("should never be reached"))
	}))
	defer redirectTarget.Close()

	codes := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	}

	for _, code := range codes {
		t.Run(http.StatusText(code), func(t *testing.T) {
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected method %q", r.Method)
				}
				http.Redirect(w, r, redirectTarget.URL+"/metrics", code)
			}))
			defer source.Close()

			client, err := New(Options{
				BaseURL:   source.URL,
				APIKey:    secret.New("uk2_secret_not_sent_to_redirect_target"),
				AllowHTTP: true,
				Timeout:   5 * time.Second,
			})
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			defer client.CloseIdleConnections()

			_, err = client.FetchMetrics(context.Background())
			if err == nil {
				t.Fatalf("expected redirect failure for HTTP %d, got nil", code)
			}
			var fe *FetchError
			if !errors.As(err, &fe) || fe.Class != ErrClassRedirect {
				t.Fatalf("error = %v, want FetchError with class %q", err, ErrClassRedirect)
			}
			if ErrorClassOf(err) != string(ErrClassRedirect) {
				t.Errorf("ErrorClassOf = %q, want %q", ErrorClassOf(err), ErrClassRedirect)
			}
		})
	}

	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d requests, want 0", hits)
	}
}

func TestPlainHTTPRejectedUnlessAllowed(t *testing.T) {
	_, err := New(Options{
		BaseURL:   "http://127.0.0.1:3001",
		APIKey:    secret.New("uk2_key"),
		AllowHTTP: false,
	})
	if err == nil {
		t.Fatal("expected plain http:// without AllowHTTP to be rejected")
	}
}

func TestTLSVerificationAndCustomCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("monitor_status{monitor_id=\"1\"} 1\n"))
	}))
	defer srv.Close()

	// Without custom CA, self-signed test cert must fail TLS verification.
	untrustedClient, err := New(Options{
		BaseURL: srv.URL,
		APIKey:  secret.New("uk2_secret_tls"),
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New(untrusted) failed: %v", err)
	}
	defer untrustedClient.CloseIdleConnections()

	_, err = untrustedClient.FetchMetrics(context.Background())
	if err == nil {
		t.Fatal("expected TLS verification failure for untrusted self-signed cert")
	}
	if ErrorClassOf(err) != string(ErrClassTLS) {
		t.Errorf("ErrorClassOf = %q, want %q (err=%v)", ErrorClassOf(err), ErrClassTLS, err)
	}
	if strings.Contains(err.Error(), "uk2_secret_tls") {
		t.Errorf("error leaked secret: %q", err.Error())
	}

	// Write the test server's certificate to a temp PEM file and trust it via CAFile.
	caPath := filepath.Join(t.TempDir(), "server-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	if err := os.WriteFile(caPath, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	trustedClient, err := New(Options{
		BaseURL: srv.URL,
		APIKey:  secret.New("uk2_secret_tls"),
		CAFile:  caPath,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New(trusted) failed: %v", err)
	}
	defer trustedClient.CloseIdleConnections()

	body, err := trustedClient.FetchMetrics(context.Background())
	if err != nil {
		t.Fatalf("FetchMetrics with custom CA failed: %v", err)
	}
	if !strings.Contains(string(body), "monitor_status") {
		t.Fatalf("unexpected body: %q", body)
	}
}

func TestResponseSizeBoundAndNon200AndTimeout(t *testing.T) {
	t.Run("oversized response rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("a", 2048)))
		}))
		defer srv.Close()

		c, err := New(Options{
			BaseURL:   srv.URL,
			APIKey:    secret.New("uk2_key"),
			AllowHTTP: true,
			MaxBytes:  1024,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseIdleConnections()

		_, err = c.FetchMetrics(context.Background())
		if ErrorClassOf(err) != string(ErrClassResponseTooLarge) {
			t.Fatalf("ErrorClassOf = %q, want %q (err=%v)", ErrorClassOf(err), ErrClassResponseTooLarge, err)
		}
	})

	t.Run("auth and server errors classified cleanly", func(t *testing.T) {
		for _, tc := range []struct {
			code      int
			wantClass string
		}{
			{http.StatusUnauthorized, "auth_http_401"},
			{http.StatusForbidden, "auth_http_403"},
			{http.StatusNotFound, "http_404"},
			{http.StatusInternalServerError, "http_500"},
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
			}))
			c, err := New(Options{
				BaseURL:   srv.URL,
				APIKey:    secret.New("uk2_secret_never_logged"),
				AllowHTTP: true,
			})
			if err != nil {
				srv.Close()
				t.Fatal(err)
			}
			_, err = c.FetchMetrics(context.Background())
			c.CloseIdleConnections()
			srv.Close()

			if ErrorClassOf(err) != tc.wantClass {
				t.Errorf("HTTP %d: ErrorClassOf = %q, want %q", tc.code, ErrorClassOf(err), tc.wantClass)
			}
			if strings.Contains(err.Error(), "uk2_secret_never_logged") {
				t.Errorf("error leaked secret: %q", err.Error())
			}
		}
	})

	t.Run("timeout classified cleanly", func(t *testing.T) {
		unblock := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-unblock:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(unblock)
			srv.Close()
		}()

		c, err := New(Options{
			BaseURL:   srv.URL,
			APIKey:    secret.New("uk2_key"),
			AllowHTTP: true,
			Timeout:   80 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseIdleConnections()

		_, err = c.FetchMetrics(context.Background())
		if ErrorClassOf(err) != string(ErrClassTimeout) {
			t.Fatalf("ErrorClassOf = %q, want %q (err=%v)", ErrorClassOf(err), ErrClassTimeout, err)
		}
	})
}

func TestDefaultResponseLimit(t *testing.T) {
	c, err := New(Options{BaseURL: "https://example.org", APIKey: secret.New("fixture")})
	if err != nil {
		t.Fatal(err)
	}
	const limit = 5 << 20
	for _, size := range []int{limit, limit + 1} {
		c.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", size)))}, nil
		})
		_, err := c.FetchMetrics(context.Background())
		if (err == nil) != (size == limit) {
			t.Errorf("unexpected result at %d: %v", size, err)
		}
	}
}

func TestNewCAFileSafety(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	caPath := filepath.Join(dir, "server-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	base := Options{BaseURL: srv.URL, APIKey: secret.New("uk2_secret_ca"), Timeout: 5 * time.Second}

	// A regular readable CA file keeps working through the hardened read path.
	c, err := New(Options{BaseURL: base.BaseURL, APIKey: base.APIKey, Timeout: base.Timeout, CAFile: caPath})
	if err != nil {
		t.Fatalf("New with valid regular ca_file: %v", err)
	}
	c.CloseIdleConnections()

	// The TLS option priority is unchanged: ca_file still populates RootCAs.
	if c.transport.TLSClientConfig.RootCAs == nil {
		t.Error("ca_file did not populate RootCAs")
	}

	cases := []struct {
		name    string
		prepare func(t *testing.T) string
		wantErr string
	}{
		{
			name: "oversized file",
			prepare: func(t *testing.T) string {
				p := filepath.Join(dir, "oversized.pem")
				if err := os.WriteFile(p, make([]byte, secret.MaxPublicFileBytes+1), 0o644); err != nil {
					t.Fatal(err)
				}
				return p
			},
			wantErr: "limit",
		},
		{
			name: "symlink",
			prepare: func(t *testing.T) string {
				p := filepath.Join(dir, "ca-link.pem")
				if err := os.Symlink(caPath, p); err != nil {
					t.Fatal(err)
				}
				return p
			},
			wantErr: "symlink",
		},
		{
			name: "directory",
			prepare: func(t *testing.T) string {
				return dir
			},
			wantErr: "regular file",
		},
		{
			name: "fifo does not block",
			prepare: func(t *testing.T) string {
				p := filepath.Join(dir, "ca.fifo")
				if err := syscall.Mkfifo(p, 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			},
			wantErr: "regular file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.prepare(t)
			_, err := New(Options{BaseURL: base.BaseURL, APIKey: base.APIKey, Timeout: base.Timeout, CAFile: path})
			if err == nil {
				t.Fatalf("New with %s ca_file succeeded, want refusal", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("New error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}
