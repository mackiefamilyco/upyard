package alerts

import (
	"net/netip"
	"testing"
)

func TestClassifyTable(t *testing.T) {
	cases := []struct {
		addr string
		want AddrClass
	}{
		{"8.8.8.8", ClassPublic},
		{"2606:4700:4700::1111", ClassPublic},
		{"10.1.2.3", ClassPrivate},
		{"172.16.0.1", ClassPrivate},
		{"172.31.255.255", ClassPrivate},
		{"172.32.0.1", ClassPublic},
		{"192.168.1.1", ClassPrivate},
		{"100.64.0.1", ClassPrivate},
		{"100.127.255.255", ClassPrivate},
		{"100.128.0.1", ClassPublic},
		{"fc00::1", ClassPrivate},
		{"fdab::1", ClassPrivate},
		{"198.18.0.1", ClassPrivate},                              // benchmarking, first address
		{"198.19.255.255", ClassPrivate},                          // benchmarking, last address
		{"198.17.255.255", ClassPublic},                           // just below benchmarking
		{"198.20.0.1", ClassPublic},                               // just above benchmarking
		{"192.0.0.1", ClassBlocked},                               // IETF protocol assignments
		{"192.0.0.255", ClassBlocked},                             // last of the /24
		{"192.0.1.1", ClassPublic},                                // just above it
		{"192.0.2.0", ClassBlocked},                               // TEST-NET-1, first address
		{"192.0.2.255", ClassBlocked},                             // TEST-NET-1, last address
		{"192.0.1.255", ClassPublic},                              // just below TEST-NET-1
		{"192.0.3.0", ClassPublic},                                // just above TEST-NET-1
		{"198.51.100.1", ClassBlocked},                            // TEST-NET-2
		{"198.51.99.255", ClassPublic},                            // just below TEST-NET-2
		{"198.51.101.1", ClassPublic},                             // just above TEST-NET-2
		{"203.0.113.1", ClassBlocked},                             // TEST-NET-3
		{"203.0.112.255", ClassPublic},                            // just below TEST-NET-3
		{"203.0.114.1", ClassPublic},                              // just above TEST-NET-3
		{"192.88.99.1", ClassBlocked},                             // deprecated 6to4 relay anycast
		{"192.88.98.255", ClassPublic},                            // just below it
		{"192.89.0.1", ClassPublic},                               // just above it
		{"2001:db8::1", ClassBlocked},                             // IPv6 documentation
		{"2001:db8:ffff::1", ClassBlocked},                        // last subnet of it
		{"2001:db7::1", ClassPublic},                              // just below
		{"2001:db9::1", ClassPublic},                              // just above
		{"3fff::1", ClassBlocked},                                 // IPv6 documentation (RFC 9637)
		{"3fff:fff::1", ClassBlocked},                             // last subnet of the /20
		{"3ffe::1", ClassPublic},                                  // just below
		{"3fff:1000::1", ClassPublic},                             // just above
		{"100:0:0:1::1", ClassBlocked},                            // dummy prefix (RFC 9780)
		{"100:0:0:2::1", ClassPublic},                             // just above it
		{"2001:2::1", ClassBlocked},                               // IPv6 benchmarking
		{"2001:2:0:1::1", ClassBlocked},                           // inside the /48
		{"2001:3::1", ClassPublic},                                // just above (AMT anycast space)
		{"2001:4:112::1", ClassPublic},                            // AS112-v6, globally reachable
		{"2001:20::1", ClassBlocked},                              // ORCHIDv2 (RFC 7343), first address
		{"2001:2f:ffff:ffff:ffff:ffff:ffff:ffff", ClassBlocked},   // last address of the /28
		{"2001:f:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic},     // just below deprecated ORCHID
		{"2001:10::", ClassBlocked},                               // deprecated ORCHID (RFC 4843), first address
		{"2001:1f:ffff:ffff:ffff:ffff:ffff:ffff", ClassBlocked},   // last address of 2001:10::/28
		{"2001:30::1", ClassPublic},                               // just above it
		{"5f00::1", ClassBlocked},                                 // SRv6 SIDs
		{"5f01::1", ClassPublic},                                  // just above
		{"fec0::1", ClassBlocked},                                 // deprecated site-local, first address
		{"feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassBlocked}, // last address of the /10
		{"fed0::1", ClassBlocked},                                 // inside the /10
		{"febf::1", ClassBlocked},                                 // link-local fe80::/10 just below it
		{"fe7f::1", ClassPublic},                                  // just below link-local
		{"127.0.0.1", ClassBlocked},
		{"127.255.255.254", ClassBlocked},
		{"::1", ClassBlocked},
		{"0.0.0.0", ClassBlocked},
		{"0.1.2.3", ClassBlocked},
		{"::", ClassBlocked},
		{"169.254.1.1", ClassBlocked},
		{"fe80::1", ClassBlocked},
		{"224.0.0.1", ClassBlocked},
		{"239.255.255.250", ClassBlocked},
		{"ff02::1", ClassBlocked},
		{"ff05::2", ClassBlocked},
		{"255.255.255.255", ClassBlocked},
		{"240.0.0.1", ClassBlocked},
		{"169.254.169.254", ClassBlocked},
		{"fd00:ec2::254", ClassBlocked},
		{"100.100.100.200", ClassBlocked},
		{"168.63.129.16", ClassBlocked},
		{"::10.0.0.1", ClassBlocked},
		// IPv4-mapped
		{"::ffff:127.0.0.1", ClassBlocked},
		{"::ffff:7f00:1", ClassBlocked},
		{"::ffff:169.254.169.254", ClassBlocked},
		{"::ffff:a9fe:a9fe", ClassBlocked},
		{"::ffff:100.100.100.200", ClassBlocked},
		{"::ffff:10.0.0.1", ClassPrivate},
		{"::ffff:192.168.0.1", ClassPrivate},
		{"::ffff:8.8.8.8", ClassPublic},
		{"::ffff:0.0.0.0", ClassBlocked},
		{"::ffff:255.255.255.255", ClassBlocked},
		// IPv4-translated ::ffff:0:0:0/96
		{"::ffff:0:7f00:1", ClassBlocked},
		{"::ffff:0:127.0.0.1", ClassBlocked},
		{"::ffff:0:a00:1", ClassPrivate},
		{"::ffff:0:c0a8:1", ClassPrivate},
		{"::ffff:0:a9fe:a9fe", ClassBlocked}, // metadata
		{"::ffff:0:a9fe:1", ClassBlocked},    // link-local
		{"::ffff:0:808:808", ClassPublic},
		{"::ffff:0:c000:201", ClassBlocked}, // documentation
		{"::ffff:1:808:808", ClassPublic},   // adjacent: group 6 nonzero
		{"0:0:0:1:ffff:0:808:808", ClassPublic},
		{"::fffe:0:808:808", ClassPublic},
		{"::ffff:0:0:0", ClassBlocked}, // embeds 0.0.0.0
		// NAT64
		{"64:ff9b::7f00:1", ClassBlocked},
		{"64:ff9b::a9fe:a9fe", ClassBlocked},
		{"64:ff9b::a00:1", ClassPrivate},
		{"64:ff9b::808:808", ClassPublic},
		{"64:ff9b:1::1", ClassBlocked},
		// 6to4 2002:AABB:CCDD:: embeds a.b.c.d
		{"2002:7f00:1::1", ClassBlocked},
		{"2002:a00:1::1", ClassPrivate},
		{"2002:808:808::1", ClassPublic},
		// Teredo: server 8.8.8.8, client obfuscated 127.0.0.1 -> 80ff:fffe
		{"2001:0:808:808::80ff:fffe", ClassBlocked},
		{"2001:0:808:808::f7f5:fff6", ClassPublic}, // client 8.10.0.9
		// Special-purpose ranges apply to embedded IPv4 too.
		{"::ffff:192.0.2.1", ClassBlocked},   // mapped documentation
		{"::ffff:198.18.0.1", ClassPrivate},  // mapped benchmarking
		{"64:ff9b::c000:201", ClassBlocked},  // NAT64-wrapped TEST-NET-1
		{"64:ff9b::c612:1", ClassPrivate},    // NAT64-wrapped benchmarking
		{"2002:c000:201::1", ClassBlocked},   // 6to4-wrapped TEST-NET-1
		{"2002:c612:1::1", ClassPrivate},     // 6to4-wrapped benchmarking
		{"2002:c058:6301::1", ClassBlocked},  // 6to4-wrapped deprecated relay anycast
		{"2001:0:c000:201::1", ClassBlocked}, // Teredo server TEST-NET-1 (flags 0, port 0)
	}
	for _, c := range cases {
		got := Classify(netip.MustParseAddr(c.addr))
		if got != c.want {
			t.Errorf("Classify(%s)=%d want %d", c.addr, got, c.want)
		}
	}
	if Classify(netip.Addr{}) != ClassBlocked {
		t.Error("invalid addr must be blocked")
	}
	if Classify(netip.MustParseAddr("fe80::1%eth0")) != ClassBlocked {
		t.Error("zoned link-local must be blocked")
	}
}

func TestDialPolicy(t *testing.T) {
	type tc struct {
		name string
		p    dialPolicy
		addr string
		ok   bool
	}
	cases := []tc{
		{"public default", dialPolicy{}, "8.8.8.8:443", true},
		{"private default off", dialPolicy{}, "10.0.0.1:443", false},
		{"private allowed", dialPolicy{allowPrivate: true}, "10.0.0.1:443", true},
		{"cgnat allowed", dialPolicy{allowPrivate: true}, "100.64.0.9:443", true},
		{"ula allowed", dialPolicy{allowPrivate: true}, "[fd12::1]:443", true},
		{"benchmarking needs opt-in", dialPolicy{}, "198.18.0.1:443", false},
		{"benchmarking last address needs opt-in", dialPolicy{}, "198.19.255.255:443", false},
		{"benchmarking allowed", dialPolicy{allowPrivate: true}, "198.18.0.1:443", true},
		{"benchmarking allowed", dialPolicy{allowPrivate: true}, "198.19.255.255:443", true},
		{"documentation never", dialPolicy{allowPrivate: true}, "192.0.2.1:443", false},
		{"documentation never", dialPolicy{allowPrivate: true}, "192.0.2.255:443", false},
		{"protocol assignments never", dialPolicy{allowPrivate: true}, "192.0.0.9:443", false},
		{"test-net-2 never", dialPolicy{allowPrivate: true}, "198.51.100.1:443", false},
		{"test-net-3 never", dialPolicy{allowPrivate: true}, "203.0.113.1:443", false},
		{"6to4 relay anycast never", dialPolicy{allowPrivate: true}, "192.88.99.1:443", false},
		{"v6 documentation never", dialPolicy{allowPrivate: true}, "[2001:db8::1]:443", false},
		{"v6 documentation never", dialPolicy{allowPrivate: true}, "[2001:db8:ffff::1]:443", false},
		{"v6 documentation 3fff never", dialPolicy{allowPrivate: true}, "[3fff::1]:443", false},
		{"v6 dummy prefix never", dialPolicy{allowPrivate: true}, "[100:0:0:1::1]:443", false},
		{"v6 benchmarking never", dialPolicy{allowPrivate: true}, "[2001:2::1]:443", false},
		{"orchidv2 never", dialPolicy{allowPrivate: true}, "[2001:20::1]:443", false},
		{"srv6 sid never", dialPolicy{allowPrivate: true}, "[5f00::1]:443", false},
		{"site-local never", dialPolicy{allowPrivate: true}, "[fec0::1]:443", false},
		{"mapped documentation never", dialPolicy{allowPrivate: true}, "[::ffff:192.0.2.1]:443", false},
		{"loopback never", dialPolicy{allowPrivate: true}, "127.0.0.1:443", false},
		{"metadata never", dialPolicy{allowPrivate: true}, "169.254.169.254:80", false},
		{"alibaba never", dialPolicy{allowPrivate: true}, "100.100.100.200:80", false},
		{"azure never", dialPolicy{allowPrivate: true}, "168.63.129.16:80", false},
		{"aws v6 never", dialPolicy{allowPrivate: true}, "[fd00:ec2::254]:80", false},
		{"mapped loopback never", dialPolicy{allowPrivate: true}, "[::ffff:127.0.0.1]:80", false},
		{"discord ignores private opt-in", dialPolicy{allowPrivate: true, publicOnly: true}, "10.0.0.1:443", false},
		{"discord public", dialPolicy{publicOnly: true}, "8.8.8.8:443", true},
		{"http to public refused", dialPolicy{httpOnly: true, allowPrivate: true}, "8.8.8.8:80", false},
		{"http to private ok", dialPolicy{httpOnly: true, allowPrivate: true}, "192.168.1.5:80", true},
		{"http to private needs opt-in", dialPolicy{httpOnly: true}, "192.168.1.5:80", false},
	}
	for _, c := range cases {
		err := c.p.control("tcp", "x", nil)
		if err == nil {
			t.Errorf("%s: non-tcp4/6 network must be refused", c.name)
		}
		net := "tcp4"
		if c.addr[0] == '[' {
			net = "tcp6"
		}
		err = c.p.control(net, c.addr, nil)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
	if (dialPolicy{}).control("tcp4", "not-an-addr", nil) == nil {
		t.Error("garbage address must be refused")
	}
}
