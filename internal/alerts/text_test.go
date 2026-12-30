package alerts

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanTextStripsHiddenAndControl(t *testing.T) {
	in := "a\u202eb\u200bc\u2066d\ufeffe\x00f\x1b[31mg\nh\r\ti\u2028j\u00a0k\U000e0041"
	got := cleanText(in, 200)
	if got != "abcdef[31mg h i j k" {
		t.Fatalf("%q", got)
	}
	if cleanText("  \n\t ", 10) != "" {
		t.Fatal("whitespace only")
	}
	if got := cleanText("bad\xff\xfebytes", 20); got != "badbytes" {
		t.Fatalf("%q", got)
	}
}

func TestCleanTextLimitsByRunes(t *testing.T) {
	in := strings.Repeat("日本語🙂", 100)
	got := cleanText(in, 10)
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != 11 || !strings.HasSuffix(got, ellipsis) {
		t.Fatalf("%q %d", got, utf8.RuneCountInString(got))
	}
}

func TestNeutralizeDiscord(t *testing.T) {
	for _, in := range []string{"@everyone", "@here", "<@123456>", "<@&99>", "<#42>", "<t:1700000000:R>", "<:smile:1>", "</cmd:1>",
		"[click](https://evil.example/x)", "**bold** _it_ ~~s~~ `c` ||spoiler|| > quote # h", "https://evil.example/x", "www.evil.example", "evil.example", "name@\u200bhost"} {
		out := neutralize(cleanText(in, 100), TypeDiscord)
		for _, bad := range []string{"@everyone", "@here", "<@", "<#", "<t:", "<:", "</", "](", "://", ".example", "www.e"} {
			if strings.Contains(out, bad) && !strings.Contains(strings.ReplaceAll(out, zeroWidthSpace, ""), "\\"+bad) {
				t.Errorf("%q -> %q still contains %q", in, out, bad)
			}
		}
		if strings.Contains(out, "**") {
			t.Errorf("%q: unescaped bold in %q", in, out)
		}
	}
}

func TestNeutralizeNtfyKeepsMarkdownCharsButBreaksLinks(t *testing.T) {
	out := neutralize("my_mon*1 https://x.example", TypeNtfy)
	if !strings.Contains(out, "my_mon*1") || strings.Contains(out, "https://") || strings.Contains(out, "x.example") {
		t.Fatalf("%q", out)
	}
}

func TestHostileNamesRendered(t *testing.T) {
	long := strings.Repeat("😀é日", 4000)
	hostile := []string{"@everyone", "<@123456789>", "[a](http://evil.example)", "line1\nline2\r\n@here", "\u202eevil", long}
	for _, dest := range []Destination{discordDest(t, "main", true), ntfyDest(t, "http://ntfy.test:80", func(s *Spec) { s.AllowHTTP = true; s.IncludeMonitorNames = true })} {
		for _, h := range hostile {
			var evs []Event
			for i := 0; i < 5; i++ {
				evs = append(evs, down(h, h))
			}
			title, text := renderText(dest, newMessage(evs, t0), 7, 20)
			_ = title
			if utf8.RuneCountInString(text) > maxRunesFor(dest.typ) || !utf8.ValidString(text) {
				t.Errorf("%s: length %d valid=%v", dest.typ, utf8.RuneCountInString(text), utf8.ValidString(text))
			}
			if dest.typ == TypeDiscord && (strings.Contains(text, "@everyone") || strings.Contains(text, "@here") || strings.Contains(text, "<@")) ||
				strings.Contains(text, "http://") || strings.Contains(text, "evil.example") || strings.Contains(text, "\u202e") || strings.Contains(text, "\r") {
				t.Errorf("%s %q: unsafe %q", dest.typ, h[:min(len(h), 20)], text)
			}
			if !strings.Contains(text, "and 7 more alerts were not sent") {
				t.Errorf("summary missing: %q", text)
			}
			// Only the structural newlines remain, one per line.
			if strings.Contains(text, "line2\n") && strings.Contains(h, "line1") {
				t.Errorf("newline from name survived")
			}
		}
	}
}

func TestMessageTextCarriesNoURLOrHostOrError(t *testing.T) {
	_, text := renderText(discordDest(t, "main", true), newMessage([]Event{down("Demo", "Web")}, t0), 0, 20)
	for _, bad := range []string{"http", "discord", dTok, "error"} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(bad)) {
			t.Fatalf("%q in %q", bad, text)
		}
	}
	if !strings.Contains(text, "2027-01-01 12:00 UTC") {
		t.Fatalf("time missing: %q", text)
	}
}
