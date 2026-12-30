package web

import (
	"strings"
	"testing"

	webassets "github.com/mackiefamilyco/upyard/web"
)

func TestDashboardSpacingAndAccessibleGroupButtons(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := webassets.Assets.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	css := read("static/style.css")
	check := func(selector string, wants ...string) {
		t.Helper()
		_, rest, ok := strings.Cut("\n"+css, "\n"+selector)
		if !ok {
			t.Fatalf("missing CSS rule %s", selector)
		}
		body, _, ok := strings.Cut(rest, "}")
		if !ok {
			t.Fatalf("unterminated CSS rule %s", selector)
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s: want %q in %q", selector, want, body)
			}
		}
	}

	// .header-inner is on the same element as .container and must preserve its
	// horizontal padding at every viewport width.
	check(".container {", "padding: 0 1rem;")
	check(".header-inner {", "padding: 0.75rem 1rem;")
	check("#display-options [data-group] {", "gap: 0.4rem;")
	check("#display-options [aria-expanded=\"true\"]::before {", "− ")
	check("#display-options [aria-expanded=\"false\"]::before {", "+ ")
	check(".nav-link,\n.btn {", "display: inline-flex;", "min-height: 44px;", "min-width: 44px;")
	check(":focus-visible {", "outline:")

	want := "<button aria-label=\"Toggle {{.Name}} monitors\" class=\"btn\" type=\"button\" data-group=\"{{.Name}}\" aria-expanded=\"true\" aria-controls=\"monitor-cards monitor-table-body\">Monitors</button>"
	if !strings.Contains(read("templates/dashboard.html"), want) {
		t.Error("group toggle lost its accessible markup")
	}
}
