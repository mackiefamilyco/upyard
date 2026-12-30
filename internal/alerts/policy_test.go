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
