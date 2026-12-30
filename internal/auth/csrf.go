package auth

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
)

// CheckSameOrigin is CheckSameOriginScheme with an unknown external scheme:
// an Origin of either http or https is accepted when its host matches r.Host.
func CheckSameOrigin(r *http.Request) bool {
	return CheckSameOriginScheme(r, "")
}

// CheckSameOriginScheme validates browser Fetch Metadata (Sec-Fetch-Site) and
// Origin headers on state-changing POST requests.
//
// expectedScheme is the scheme the browser used to reach Upyard ("http" or
// "https"), as decided by the caller from trusted information only (public_url,
// native TLS, or X-Forwarded-Proto from a trusted proxy). When it is empty the
// scheme is unknown, for example behind a TLS-terminating proxy without
// public_url, and either scheme is accepted for the same host.
//
// When Origin is present it must be an http(s) origin whose host matches
// r.Host and, when expectedScheme is known, whose scheme equals it. A missing
// Origin is accepted (non-browser clients and some browser requests omit it)
// provided Sec-Fetch-Site, if sent, is same-origin or none; callers still
// require the synchronizer token and SameSite=Strict cookies. "null" and
// malformed origins are rejected.
func CheckSameOriginScheme(r *http.Request, expectedScheme string) bool {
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
		if expectedScheme != "" && scheme != expectedScheme {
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
