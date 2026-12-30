package auth

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// TrustedProxyChecker enforces that requests originate directly from a
// configured trusted proxy CIDR and optionally carry a non-empty auth header.
type TrustedProxyChecker struct {
	prefixes       []netip.Prefix
	requiredHeader string
}

// NewTrustedProxyChecker creates a checker for the given trusted CIDRs and
// optional required header name.
func NewTrustedProxyChecker(prefixes []netip.Prefix, requiredHeader string) *TrustedProxyChecker {
	cp := make([]netip.Prefix, len(prefixes))
	copy(cp, prefixes)
	return &TrustedProxyChecker{
		prefixes:       cp,
		requiredHeader: strings.TrimSpace(requiredHeader),
	}
}

// PeerIP parses the direct peer IP address from an http.Request RemoteAddr.
// IPv4-mapped IPv6 addresses are unmapped to IPv4 for consistent CIDR matching.
func PeerIP(remoteAddr string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}, errors.New("empty remote address")
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// IsTrustedPeer reports whether remoteAddr belongs to a configured CIDR.
func (c *TrustedProxyChecker) IsTrustedPeer(remoteAddr string) bool {
	addr, err := PeerIP(remoteAddr)
	if err != nil {
		return false
	}
	for _, p := range c.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// CheckRequest verifies both the direct peer IP and the optional required header.
// It never inspects X-Forwarded-For to determine proxy trust.
func (c *TrustedProxyChecker) CheckRequest(r *http.Request) (trustedPeer bool, hasRequiredHeader bool) {
	if !c.IsTrustedPeer(r.RemoteAddr) {
		return false, false
	}
	if c.requiredHeader == "" {
		return true, true
	}
	return true, strings.TrimSpace(r.Header.Get(c.requiredHeader)) != ""
}
