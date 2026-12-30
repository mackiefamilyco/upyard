package auth

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
)

// CheckSameOrigin validates browser Fetch Metadata (Sec-Fetch-Site) and Origin
// headers on state-changing POST requests (login/logout).
//
// When Origin is present, it must be an http:// or https:// origin whose host
// matches r.Host. Accepting either scheme for the exact same host keeps plain
// HTTP loopback deployments working when cookie_secure is true (e.g. Docker
// Compose on 127.0.0.1:8080 or behind a TLS-terminating reverse proxy), while
// still rejecting cross-site and cross-port origins alongside SameSite=Strict
// cookies and CSRF tokens.
func CheckSameOrigin(r *http.Request) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		lower := strings.ToLower(sfs)
		if lower != "same-origin" && lower != "none" {
			return false
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if strings.TrimSpace(r.Host) == "" {
			return false
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		if u.User != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
			return false
		}
		if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
			return false
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return false
		}
		if !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}

	return true
}

// ConstantTimeEqual compares two non-empty tokens in constant time.
func ConstantTimeEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
