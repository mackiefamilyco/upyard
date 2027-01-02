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
	// ClassPrivate is RFC 1918, fc00::/7, 100.64.0.0/10 or 198.18.0.0/15
	// space: reachable only with the per-destination private opt-in.
	ClassPrivate
	// ClassBlocked is never dialed, whatever the configuration says:
	// loopback, link-local, unspecified, multicast, metadata, and the
	// documentation and reserved ranges of the IANA special-purpose
	// registries that are not globally reachable.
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
		netip.MustParsePrefix("198.18.0.0/15"), // benchmarking (RFC 2544)
		netip.MustParsePrefix("fc00::/7"),
	}
	// blockedPrefixes lists the IANA special-purpose registry entries that
	// are not globally reachable and are not private/shared space, so they
	// can never be an alert destination. Entries whose global reachability
	// is "N/A" because it depends on an embedded address (IPv4-mapped,
	// NAT64 64:ff9b::/96, 6to4, Teredo) are handled by unwrapping instead;
	// 2001::/23 is not listed wholesale because globally reachable services
	// (AMT, AS112) and Teredo live inside it. Deprecated ORCHID (2001:10::/28)
	// and ORCHIDv2 (2001:20::/28) are listed explicitly: IANA lists ORCHIDv2
	// as globally reachable, but it carries endpoint identifiers (hashes)
	// and is not meant to be routed as a normal destination, so Upyard
	// blocks it anyway.
	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
		netip.MustParsePrefix("240.0.0.0/4"),    // reserved, includes broadcast
		netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),   // TEST-NET-1 documentation
		netip.MustParsePrefix("192.88.99.0/24"), // deprecated 6to4 relay anycast
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), // TEST-NET-2/3 documentation
		netip.MustParsePrefix("::/96"),          // IPv4-compatible and unspecified/loopback
		netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64 (RFC 8215)
		netip.MustParsePrefix("100::/64"),       // discard-only
		netip.MustParsePrefix("100:0:0:1::/64"), // dummy prefix (RFC 9780)
		netip.MustParsePrefix("2001:2::/48"),    // benchmarking (RFC 5180)
		netip.MustParsePrefix("2001:10::/28"),   // deprecated ORCHID (RFC 4843)
		netip.MustParsePrefix("2001:20::/28"),   // ORCHIDv2 (RFC 7343)
		netip.MustParsePrefix("2001:db8::/32"),  // documentation
		netip.MustParsePrefix("3fff::/20"),      // documentation (RFC 9637)
		netip.MustParsePrefix("5f00::/16"),      // SRv6 SIDs (RFC 9602)
		netip.MustParsePrefix("fec0::/10"),      // deprecated site-local
		netip.MustParsePrefix("169.254.0.0/16"), // link-local v4
		netip.MustParsePrefix("127.0.0.0/8"),    // loopback v4
		netip.MustParsePrefix("224.0.0.0/4"),    // multicast v4
	}
	nat64Prefix  = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour    = netip.MustParsePrefix("2002::/16")
	teredoPrefix = netip.MustParsePrefix("2001::/32")
	// ipv4Translated is the IPv4-translated range ::ffff:0:0:0/96 (RFC 2765,
	// RFC 6052 style); the IPv4 address is in the last 32 bits.
	ipv4Translated = netip.MustParsePrefix("::ffff:0:0:0/96")
)

// embeddedV4 returns the IPv4 addresses an IPv6 address wraps (IPv4-mapped,
// NAT64, IPv4-translated, 6to4, Teredo server and client), or nil.
func embeddedV4(a netip.Addr) []netip.Addr {
	b := a.As16()
	switch {
	case a.Is4In6():
		return []netip.Addr{a.Unmap()}
	case nat64Prefix.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})}
	case ipv4Translated.Contains(a):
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
// NAT64 64:ff9b::/96, IPv4-translated ::ffff:0:0:0/96, 6to4, Teredo) are unwrapped first and the most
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
