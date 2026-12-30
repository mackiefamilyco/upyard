package web

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/config"
)

func TestCSRFOriginSchemePolicy(t *testing.T) {
	proxyNet := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	const trustedPeer, otherPeer = "192.0.2.10:4000", "198.51.100.9:4000"
	cases := []struct {
		name       string
		publicURL  string
		tlsNative  bool
		proxies    []netip.Prefix
		peer       string
		xfp        string
		origin     string
		fetchSite  string
		wantAccept bool
	}{
		{name: "missing origin with valid token accepted", origin: "", wantAccept: true},
		{name: "missing origin with same-origin fetch site accepted", origin: "", fetchSite: "same-origin", wantAccept: true},
		{name: "missing origin with cross-site fetch site rejected", origin: "", fetchSite: "cross-site", wantAccept: false},
		{name: "null origin rejected", origin: "null", wantAccept: false},
		{name: "unknown scheme accepts http", origin: "http://upyard.example.com", wantAccept: true},
		{name: "unknown scheme accepts https", origin: "https://upyard.example.com", wantAccept: true},
		{name: "public_url https rejects http origin", publicURL: "https://upyard.example.com", origin: "http://upyard.example.com", wantAccept: false},
		{name: "public_url https accepts https origin", publicURL: "https://upyard.example.com", origin: "https://upyard.example.com", wantAccept: true},
		{name: "public_url http rejects https origin", publicURL: "http://upyard.example.com", origin: "https://upyard.example.com", wantAccept: false},
		{name: "native tls rejects http origin", tlsNative: true, origin: "http://upyard.example.com", wantAccept: false},
		{name: "native tls accepts https origin", tlsNative: true, origin: "https://upyard.example.com", wantAccept: true},
		{name: "trusted proxy https header accepts https origin", proxies: proxyNet, peer: trustedPeer, xfp: "https", origin: "https://upyard.example.com", wantAccept: true},
		{name: "trusted proxy https header rejects http origin", proxies: proxyNet, peer: trustedPeer, xfp: "https", origin: "http://upyard.example.com", wantAccept: false},
		{name: "trusted proxy http header rejects https origin", proxies: proxyNet, peer: trustedPeer, xfp: "http", origin: "https://upyard.example.com", wantAccept: false},
		{name: "trusted proxy garbage header means unknown", proxies: proxyNet, peer: trustedPeer, xfp: "HTTPS, http", origin: "http://upyard.example.com", wantAccept: true},
		{name: "untrusted peer header ignored (would reject)", proxies: proxyNet, peer: otherPeer, xfp: "https", origin: "http://upyard.example.com", wantAccept: true},
		{name: "untrusted peer header ignored (would accept)", proxies: proxyNet, peer: otherPeer, xfp: "http", origin: "https://upyard.example.com", wantAccept: true},
		{name: "no proxies configured header ignored", peer: trustedPeer, xfp: "https", origin: "http://upyard.example.com", wantAccept: true},
		{name: "host mismatch still rejected", publicURL: "https://upyard.example.com", origin: "https://evil.example.com", wantAccept: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
			srv, err := New(Options{
				ListenAddr: "0.0.0.0:8080",
				Auth: config.AuthConfig{
					Mode:           config.AuthModePassword,
					PasswordHash:   fastPasswordHash(t, "correct-horse-battery"),
					SessionTTL:     time.Hour,
					CookieSecure:   true,
					PublicURL:      tc.publicURL,
					TrustedProxies: tc.proxies,
				},
				TLSEnabled:   tc.tlsNative,
				PollInterval: time.Minute,
				Store:        makeTestStore(t, now),
				Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
				Now:          func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			h := srv.Handler()
			peer := tc.peer
			if peer == "" {
				peer = "203.0.113.5:4000"
			}
			decorate := func(r *http.Request) {
				r.RemoteAddr = peer
				r.Host = "upyard.example.com"
				if tc.tlsNative {
					r.TLS = &tls.ConnectionState{}
				}
				if tc.xfp != "" {
					r.Header.Set("X-Forwarded-Proto", tc.xfp)
				}
				if tc.origin != "" {
					r.Header.Set("Origin", tc.origin)
				}
				if tc.fetchSite != "" {
					r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
				}
			}

			// Login POST with a valid CSRF token.
			get := httptest.NewRequest(http.MethodGet, "/login", nil)
			get.Host = "upyard.example.com"
			get.RemoteAddr = peer
			gw := httptest.NewRecorder()
			h.ServeHTTP(gw, get)
			var csrfCookie *http.Cookie
			for _, c := range gw.Result().Cookies() {
				if strings.Contains(c.Name, "csrf") {
					csrfCookie = c
				}
			}
			if csrfCookie == nil {
				t.Fatalf("no csrf cookie, status %d", gw.Code)
			}
			form := url.Values{"username": {"admin"}, "password": {"correct-horse-battery"}, "csrf_token": {extractHiddenInput(t, gw.Body.String(), "csrf_token")}}
			req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(csrfCookie)
			decorate(req)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if got := w.Code != http.StatusForbidden; got != tc.wantAccept {
				t.Fatalf("login accepted=%v (status %d), want %v", got, w.Code, tc.wantAccept)
			}

			// Authenticated POST (logout) with a valid session CSRF token.
			tok, sess, err := srv.sessions.CreateForUser("admin", auth.SessionStateAuthenticated, "password")
			if err != nil {
				t.Fatal(err)
			}
			lf := url.Values{"csrf_token": {sess.CSRFToken}}
			lr := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(lf.Encode()))
			lr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			lr.AddCookie(&http.Cookie{Name: cookieName(sessionCookieName, true), Value: tok})
			decorate(lr)
			lw := httptest.NewRecorder()
			h.ServeHTTP(lw, lr)
			if got := lw.Code != http.StatusForbidden; got != tc.wantAccept {
				t.Fatalf("logout accepted=%v (status %d), want %v", got, lw.Code, tc.wantAccept)
			}
			_, alive := srv.sessions.Get(tok)
			if alive == tc.wantAccept {
				t.Fatalf("session alive=%v after logout, accepted=%v", alive, tc.wantAccept)
			}
		})
	}
}
