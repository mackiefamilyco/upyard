package metrics

import (
	"strings"
	"testing"
)

func TestSanitizeTextStripsControlFormatAndCapsLength(t *testing.T) {
	in := "hello\x00\x07\x1b[31m\nworld\u202e\u200b\ufeff!"
	got := SanitizeText(in, MaxLabelRunes)
	if strings.ContainsAny(got, "\x00\x07\x1b\n\u202e\u200b\ufeff") {
		t.Fatalf("SanitizeText left control/format chars: %q", got)
	}
	if got != "hello[31mworld!" {
		t.Fatalf("SanitizeText = %q, want %q", got, "hello[31mworld!")
	}

	// Length cap counts runes cleanly without splitting multibyte UTF-8.
	longUTF8 := strings.Repeat("é", 250)
	capped := SanitizeText(longUTF8, MaxLabelRunes)
	if len([]rune(capped)) != MaxLabelRunes {
		t.Fatalf("capped rune count = %d, want %d", len([]rune(capped)), MaxLabelRunes)
	}
}

func TestSanitizeURL(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		mtype string
		want  string
	}{
		{
			name:  "strips userinfo query and fragment",
			raw:   "https://user:pass@example.com:8443/api/health?token=secret#section",
			mtype: "http",
			want:  "https://example.com:8443/api/health",
		},
		{
			name:  "push monitor replaces token path with literal /[redacted]",
			raw:   "https://kuma.example.com/api/push/AbCdEf123456?status=up&msg=OK",
			mtype: "push",
			want:  "https://kuma.example.com/[redacted]",
		},
		{
			name:  "http monitor hitting /api/push also redacted",
			raw:   "https://kuma.example.com/api/push/SecretToken999",
			mtype: "http",
			want:  "https://kuma.example.com/[redacted]",
		},
		{
			name:  "rejects javascript scheme",
			raw:   "javascript:alert(1)",
			mtype: "http",
			want:  "",
		},
		{
			name:  "rejects file scheme",
			raw:   "file:///etc/passwd",
			mtype: "http",
			want:  "",
		},
		{
			name:  "rejects ftp scheme",
			raw:   "ftp://files.example.com/pub",
			mtype: "http",
			want:  "",
		},
		{
			name:  "rejects kuma empty https placeholder",
			raw:   "https://",
			mtype: "port",
			want:  "",
		},
		{
			name:  "rejects literal null",
			raw:   "null",
			mtype: "dns",
			want:  "",
		},
		{
			name:  "redacts token segment inside normal path",
			raw:   "https://hooks.example.com/v1/ghp_1234567890abcdefghij1234567890/notify",
			mtype: "http",
			want:  "https://hooks.example.com/v1/[redacted]/notify",
		},
		{
			name:  "percent-encoded newline does not decode to literal LF",
			raw:   "https://example.com/status%0Ainjected",
			mtype: "http",
			want:  "https://example.com/status%0Ainjected",
		},
		{
			name:  "percent-encoded NUL does not decode to literal NUL",
			raw:   "https://example.com/status%00null",
			mtype: "http",
			want:  "https://example.com/status%00null",
		},
		{
			name:  "percent-encoded bidi override does not decode to literal RLO",
			raw:   "https://example.com/path%E2%80%AEspoof",
			mtype: "http",
			want:  "https://example.com/path%E2%80%AEspoof",
		},
		{
			name:  "percent-encoded question mark and hash do not decode to literal delimiters",
			raw:   "https://example.com/item%3Fname%23frag?realquery=secret#realfrag",
			mtype: "http",
			want:  "https://example.com/item%3Fname%23frag",
		},
		{
			name:  "percent-encoded credential segment still redacted",
			raw:   "https://example.com/v1/token%3Dsupersecretvalue/check",
			mtype: "http",
			want:  "https://example.com/v1/[redacted]/check",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeURL(tc.raw, tc.mtype)
			if got != tc.want {
				t.Errorf("SanitizeURL(%q, %q) = %q, want %q", tc.raw, tc.mtype, got, tc.want)
			}
			if strings.Contains(got, "%5Bredacted%5D") {
				t.Errorf("URL percent-encoded [redacted]: %q", got)
			}
			if strings.ContainsAny(got, "\n\r\x00\u202e?#") {
				t.Errorf("SanitizeURL reintroduced control/bidi/delimiter characters: %q", got)
			}
		})
	}
}

func TestSanitizeTagValueAndCredentialRedaction(t *testing.T) {
	cases := []struct {
		name   string
		tagKey string
		rawVal string
		want   string
	}{
		{"normal env tag", "env", "production", "production"},
		{"normal slug tag", "service", "web-frontend-cluster-01", "web-frontend-cluster-01"},
		{"empty tag preserved", "public", "", ""},
		{"sensitive key name redacts value", "api_key", "anything-here", Redacted},
		{"secret key name redacts value", "webhook_secret", "myval", Redacted},
		{"kuma api key value redacted", "notes", "uk2_abcdefghijklmnopqrstuvwxyz1234", Redacted},
		{"jwt value redacted", "notes", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", Redacted},
		{"bearer token inline redacted", "notes", "header Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", "header [redacted]"},
		{"aws key redacted", "notes", "AKIAIOSFODNN7EXAMPLE", Redacted},
		{"hex 32+ token redacted", "notes", "deadbeef0123456789abcdef01234567", Redacted},
		{"high entropy mixed token redacted", "notes", "aB9xK2mP7qR4vW8zC3nF6jL1hT5yD0sE9uA2", Redacted},
		{"connection string redacted", "notes", "postgres://admin:secret@db.internal:5432/app", Redacted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeTagValue(tc.tagKey, tc.rawVal)
			if got != tc.want {
				t.Errorf("SanitizeTagValue(%q, %q) = %q, want %q", tc.tagKey, tc.rawVal, got, tc.want)
			}
		})
	}
}
