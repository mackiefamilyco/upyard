package alerts

import (
	"strings"
	"testing"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

const fakeID = "123456789012345678"
const fakeTok = "FAKE-tok_en-UNIQUE-0001"

func TestValidateDiscordURL(t *testing.T) {
	good := map[string]string{
		"https://discord.com/api/webhooks/" + fakeID + "/" + fakeTok:     "https://discord.com/api/webhooks/" + fakeID + "/" + fakeTok,
		"HTTPS://Discord.COM/api/webhooks/" + fakeID + "/" + fakeTok:     "https://discord.com/api/webhooks/" + fakeID + "/" + fakeTok,
		"https://discord.com:443/api/webhooks/" + fakeID + "/" + fakeTok: "https://discord.com/api/webhooks/" + fakeID + "/" + fakeTok,
	}
	for in, want := range good {
		got, err := ValidateDiscordURL(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q err %v", in, got, err)
		}
	}
	p := "/api/webhooks/" + fakeID + "/" + fakeTok
	bad := []string{
		"", "http://discord.com" + p,
		"https://discord.com.example.com" + p,
		"https://example.com" + p,
		"https://discordapp.com" + p,
		"https://xn--discord.com" + p,
		"https://xn--dscord-9xa.com" + p,
		"https://discord.com." + p,
		"https://discord.com.:443" + p,
		"https://sub.discord.com" + p,
		"https://user@discord.com" + p,
		"https://user:pw@discord.com" + p,
		"https://discord.com@evil.example" + p,
		"https://discord.com:8443" + p,
		"https://discord.com:80" + p,
		"https://discord.com" + p + "?wait=true",
		"https://discord.com" + p + "?",
		"https://discord.com" + p + "#frag",
		"https://discord.com" + p + "/",
		"https://discord.com" + p + "/extra",
		"https://discord.com/api/webhooks/abc/" + fakeTok,
		"https://discord.com/api/webhooks/" + fakeID,
		"https://discord.com/api/webhooks/" + fakeID + "/",
		"https://discord.com/api/webhooks/" + fakeID + "/tok%2fen",
		"https://discord.com/api/v10/webhooks/" + fakeID + "/" + fakeTok,
		"https://discord.com//api/webhooks/" + fakeID + "/" + fakeTok,
		"https://discord.com/API/webhooks/" + fakeID + "/" + fakeTok,
		"https://discord.com" + p + "\n",
		" https://discord.com" + p,
		"https://discord.com\\@evil.example" + p,
		"//discord.com" + p,
		"https:discord.com" + p,
	}
	for _, in := range bad {
		if got, err := ValidateDiscordURL(in); err == nil {
			t.Errorf("accepted %q -> %q", in, got)
		} else if strings.Contains(err.Error(), fakeTok) || strings.Contains(err.Error(), fakeID) {
			t.Errorf("error leaks URL: %v", err)
		}
	}
}

func TestValidateNtfyServer(t *testing.T) {
	good := map[string]string{
		"https://ntfy.example.org":      "https://ntfy.example.org",
		"https://NTFY.example.org/":     "https://ntfy.example.org",
		"https://ntfy.example.org:8443": "https://ntfy.example.org:8443",
		"https://192.0.2.10":            "https://192.0.2.10",
		"https://[2001:db8::1]:444":     "https://[2001:db8::1]:444",
	}
	for in, want := range good {
		if got, err := ValidateNtfyServer(in, false); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if got, err := ValidateNtfyServer("http://ntfy.lan:80", true); err != nil || got != "http://ntfy.lan:80" {
		t.Errorf("http allowed: %q %v", got, err)
	}
	if _, err := ValidateNtfyServer("http://ntfy.lan", false); err == nil {
		t.Error("http accepted without allow_http")
	}
	bad := []string{
		"", "ftp://ntfy.example.org", "ntfy.example.org", "https://", "https://:443",
		"https://u@ntfy.example.org", "https://u:p@ntfy.example.org",
		"https://ntfy.example.org/path", "https://ntfy.example.org/a/",
		"https://ntfy.example.org?x=1", "https://ntfy.example.org/?", "https://ntfy.example.org#f",
		"https://ntfy.example.org:0", "https://ntfy.example.org:99999", "https://ntfy.example.org:abc",
		"https://bad_host.example.org", "https://-bad.example.org", "https://a..b",
		"https://[fe80::1%25eth0]", "https://ntfy.example.org\\@evil", "https://ntfy example.org",
	}
	for _, in := range bad {
		if got, err := ValidateNtfyServer(in, true); err == nil {
			t.Errorf("accepted %q -> %q", in, got)
		}
	}
}

func TestValidateTopicTokenLabel(t *testing.T) {
	for _, ok := range []string{"a", "Topic_1-x", strings.Repeat("a", 64)} {
		if ValidateTopic(ok) != nil {
			t.Errorf("topic %q rejected", ok)
		}
	}
	for _, bad := range []string{"", strings.Repeat("a", 65), "a/b", "a b", "a.b", "ä", "a\n", "a?b", "../x"} {
		if ValidateTopic(bad) == nil {
			t.Errorf("topic %q accepted", bad)
		}
	}
	if ValidateToken("tk_abc123") != nil || ValidateToken("") == nil || ValidateToken("a b") == nil ||
		ValidateToken("a\r\nX: y") == nil || ValidateToken(strings.Repeat("a", 257)) == nil {
		t.Error("token validation wrong")
	}
	if ValidateLabel("ops-1") != nil || ValidateLabel("") == nil || ValidateLabel("a b") == nil || ValidateLabel("a\nb") == nil {
		t.Error("label validation wrong")
	}
}

func TestNewDestination(t *testing.T) {
	disc := secret.New("https://discord.com/api/webhooks/" + fakeID + "/" + fakeTok)
	d, err := NewDestination(Spec{Label: "chat", Type: TypeDiscord, URL: disc, AllowPrivateNetwork: true, IncludeMonitorNames: true})
	if err != nil || d.AllowPrivateNetwork() {
		t.Fatalf("discord: %v private=%v", err, d.AllowPrivateNetwork())
	}
	topic := secret.New("FAKE-topic-UNIQUE-0002")
	n, err := NewDestination(Spec{Label: "phone", Type: TypeNtfy, Server: "https://ntfy.example.org", Topic: topic, Token: secret.New("tk_FAKEtoken0003")})
	if err != nil || !n.HasToken() || n.PlainHTTP() || n.StartupWarning() != "" {
		t.Fatalf("ntfy: %+v %v", n, err)
	}
	bad := []Spec{
		{Label: "x", Type: "slack"},
		{Label: "bad label", Type: TypeDiscord, URL: disc},
		{Label: "x", Type: TypeDiscord, URL: disc, AllowHTTP: true},
		{Label: "x", Type: TypeDiscord, URL: disc, Topic: topic},
		{Label: "x", Type: TypeNtfy, Server: "https://ntfy.example.org", URL: disc, Topic: topic},
		{Label: "x", Type: TypeNtfy, Server: "https://ntfy.example.org", Topic: secret.New("bad topic")},
		{Label: "x", Type: TypeNtfy, Server: "https://ntfy.example.org", Topic: topic, Token: secret.New("a b")},
		{Label: "x", Type: TypeNtfy, Server: "http://ntfy.example.org", Topic: topic, AllowHTTP: true}, // needs allow_private
		{Label: "x", Type: TypeNtfy, Server: "http://8.8.8.8", Topic: topic, AllowHTTP: true, AllowPrivateNetwork: true},
		{Label: "x", Type: TypeNtfy, Server: "https://127.0.0.1", Topic: topic, AllowPrivateNetwork: true},
		{Label: "x", Type: TypeNtfy, Server: "https://169.254.169.254", Topic: topic, AllowPrivateNetwork: true},
		{Label: "x", Type: TypeNtfy, Server: "https://10.0.0.5", Topic: topic},
		{Label: "x", Type: TypeNtfy, Server: "https://198.18.0.1", Topic: topic},                               // benchmarking needs the opt-in too
		{Label: "x", Type: TypeNtfy, Server: "https://192.0.2.1", Topic: topic, AllowPrivateNetwork: true},     // documentation never
		{Label: "x", Type: TypeNtfy, Server: "https://198.51.100.1", Topic: topic, AllowPrivateNetwork: true},  // TEST-NET-2 never
		{Label: "x", Type: TypeNtfy, Server: "https://203.0.113.1", Topic: topic, AllowPrivateNetwork: true},   // TEST-NET-3 never
		{Label: "x", Type: TypeNtfy, Server: "https://192.0.0.9", Topic: topic, AllowPrivateNetwork: true},     // protocol assignments never
		{Label: "x", Type: TypeNtfy, Server: "https://192.88.99.1", Topic: topic, AllowPrivateNetwork: true},   // deprecated relay anycast never
		{Label: "x", Type: TypeNtfy, Server: "https://[2001:db8::1]", Topic: topic, AllowPrivateNetwork: true}, // v6 documentation never
		{Label: "x", Type: TypeNtfy, Server: "https://[3fff::1]", Topic: topic, AllowPrivateNetwork: true},     // v6 documentation never
		{Label: "x", Type: TypeNtfy, Server: "https://[fec0::1]", Topic: topic, AllowPrivateNetwork: true},     // site-local never
		{Label: "x", Type: TypeNtfy, Server: "https://[5f00::1]", Topic: topic, AllowPrivateNetwork: true},     // SRv6 SIDs never
		{Label: "x", Type: TypeNtfy, Server: "https://ntfy.example.org", Topic: topic, CAFile: "/nonexistent/ca.pem"},
	}
	for i, s := range bad {
		if _, err := NewDestination(s); err == nil {
			t.Errorf("case %d accepted", i)
		} else if strings.Contains(err.Error(), fakeTok) || strings.Contains(err.Error(), "FAKE-topic") {
			t.Errorf("case %d leaks: %v", i, err)
		}
	}
	h, err := NewDestination(Spec{Label: "lan", Type: TypeNtfy, Server: "http://10.0.0.5", Topic: topic, Token: secret.New("tk_x"), AllowHTTP: true, AllowPrivateNetwork: true})
	if err != nil || !h.PlainHTTP() || !strings.Contains(h.StartupWarning(), "unencrypted") || !strings.Contains(h.StartupWarning(), "token") {
		t.Fatalf("http ntfy: %v %q", err, h.StartupWarning())
	}
	bench, err := NewDestination(Spec{Label: "bench", Type: TypeNtfy, Server: "https://198.18.0.1", Topic: topic, AllowPrivateNetwork: true})
	if err != nil || !bench.AllowPrivateNetwork() {
		t.Fatalf("benchmarking range with opt-in: %v", err)
	}
}
