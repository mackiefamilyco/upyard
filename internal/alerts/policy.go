// Package alerts holds the building blocks for outbound webhook alerts:
// destination validation, the dial-time network policy and a locked-down,
// POST-only HTTP client. It never sends anything on its own; nothing in this
// package is wired into polling.
package alerts

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// AddrClass is the policy classification of one IP address.
type AddrClass int

const (
	// ClassPublic is a globally routable address.
	ClassPublic AddrClass = iota
	// ClassPrivate is RFC 1918, fc00::/7 or 100.64.0.0/10 space.
	ClassPrivate
	// ClassBlocked is never dialed, whatever the configuration says.
	ClassBlocked
)

// ErrAddressBlocked is returned (without any address or URL) when the dial
// policy refuses the address about to be connected to.
var ErrAddressBlocked = errors.New("destination address not permitted by network policy")

var (
	metadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("168.63.129.16"),
	}
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}
	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
		netip.MustParsePrefix("240.0.0.0/4"),    // reserved, includes broadcast
		netip.MustParsePrefix("::/96"),          // IPv4-compatible and unspecified/loopback
		netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64 (RFC 8215)
		netip.MustParsePrefix("100::/64"),       // discard-only
		netip.MustParsePrefix("169.254.0.0/16"), // link-local v4
		netip.MustParsePrefix("127.0.0.0/8"),    // loopback v4
		netip.MustParsePrefix("224.0.0.0/4"),    // multicast v4
	}
	nat64Prefix  = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour    = netip.MustParsePrefix("2002::/16")
	teredoPrefix = netip.MustParsePrefix("2001::/32")
)

// embeddedV4 returns the IPv4 addresses an IPv6 address wraps (IPv4-mapped,
// NAT64, 6to4, Teredo server and client), or nil.
func embeddedV4(a netip.Addr) []netip.Addr {
	b := a.As16()
	switch {
	case a.Is4In6():
		return []netip.Addr{a.Unmap()}
	case nat64Prefix.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})}
	case sixToFour.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})}
	case teredoPrefix.Contains(a):
		return []netip.Addr{
			netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]}),
			netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}),
		}
	}
	return nil
}

// Classify returns the policy class of addr. Wrapped IPv4 forms (IPv4-mapped,
// NAT64 64:ff9b::/96, 6to4, Teredo) are unwrapped first and the most
// restrictive class of the address and everything it wraps wins.
func Classify(addr netip.Addr) AddrClass {
	if !addr.IsValid() {
		return ClassBlocked
	}
	addr = addr.WithZone("")
	class := classifyPlain(addr)
	for _, inner := range embeddedV4(addr) {
		if c := classifyPlain(inner); c > class {
			class = c
		}
	}
	return class
}

func classifyPlain(a netip.Addr) AddrClass {
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return ClassBlocked
	}
	for _, m := range metadataAddrs {
		if a == m {
			return ClassBlocked
		}
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return ClassBlocked
		}
	}
	for _, p := range privatePrefixes {
		if p.Contains(a) {
			return ClassPrivate
		}
	}
	return ClassPublic
}

// dialPolicy decides whether one concrete address may be connected to.
type dialPolicy struct {
	allowPrivate bool // ignored when publicOnly
	publicOnly   bool // Discord
	httpOnly     bool // the destination uses plain http: only private addresses
	classify     func(netip.Addr) AddrClass
}

func (p dialPolicy) check(a netip.Addr) error {
	classify := p.classify
	if classify == nil {
		classify = Classify
	}
	switch classify(a) {
	case ClassPublic:
		if p.httpOnly {
			return ErrAddressBlocked // plain http never leaves private space
		}
		return nil
	case ClassPrivate:
		if p.publicOnly || !p.allowPrivate {
			return ErrAddressBlocked
		}
		return nil
	default:
		return ErrAddressBlocked
	}
}

// control is a net.Dialer.Control hook. It receives the address actually
// about to be connected to, so it covers every resolution, retry and every
// address tried.
func (p dialPolicy) control(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp4", "tcp6":
	default:
		return ErrAddressBlocked
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		host, _, serr := net.SplitHostPort(address)
		if serr != nil {
			return ErrAddressBlocked
		}
		a, perr := netip.ParseAddr(host)
		if perr != nil {
			return ErrAddressBlocked
		}
		return p.check(a)
	}
	return p.check(ap.Addr())
}
