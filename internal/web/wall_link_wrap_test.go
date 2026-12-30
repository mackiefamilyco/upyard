package web

import (
	"strings"
	"testing"

	webassets "github.com/mackiefamilyco/upyard/web"
)

func TestKumaLinksKeepWordsAndArrowsTogether(t *testing.T) {
	css, err := webassets.Assets.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut("\n"+string(css), "\n.kuma-link {")
	if !ok {
		t.Fatal("missing .kuma-link rule")
	}
	body, _, ok := strings.Cut(rest, "}")
	if !ok {
		t.Fatal("unterminated .kuma-link rule")
	}
	if !strings.Contains(body, "overflow-wrap: break-word;") {
		t.Errorf(".kuma-link should wrap only when a word does not fit, got %q", body)
	}
	if strings.Contains(body, "overflow-wrap: anywhere;") {
		t.Error(".kuma-link still breaks words that fit")
	}
	if !strings.Contains(body, "max-width: 100%;") {
		t.Error(".kuma-link lost max-width: 100%")
	}
	if !strings.Contains(string(css), ".wall .monitor-card-head { align-items: stretch; }") {
		t.Error("wall card heads must stretch names so long links wrap inside the card")
	}

	html, err := webassets.Assets.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(html), " <span aria-hidden=\"true\">↗</span>") {
		t.Error("dashboard still separates the external-link arrow with a breaking space")
	}
	if got := strings.Count(string(html), "&nbsp;<span aria-hidden=\"true\">↗</span>"); got != 3 {
		t.Errorf("non-breaking arrow count = %d, want 3", got)
	}

	js, err := webassets.Assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), "name + \" ↗\"") {
		t.Error("client-rendered Kuma links do not keep the arrow with the last word")
	}
}
