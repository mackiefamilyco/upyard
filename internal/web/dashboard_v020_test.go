package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/state"
)

func TestFormatUptimePercent(t *testing.T) {
	cases := []struct {
		ratio float64
		want  string
	}{
		{1, "100%"},              // exact only
		{0.9995, "99.95%"},       // never rounds up to 100
		{0.99999, "99.99%"},      // truncates, never 100%
		{0.9999999999, "99.99%"}, // far below 1 still never 100%
		{0.998, "99.8%"},
		{0.99, "99%"},
		{0.85, "85%"},
		{0.5, "50%"},
		{0.001, "0.1%"},
		{0.0001, "0.01%"},
		{0.00001, "<0.01%"}, // tiny nonzero must not read as 0%
		{0, "0%"},
	}
	for _, tc := range cases {
		if got := formatUptimePercent(tc.ratio); got != tc.want {
			t.Errorf("formatUptimePercent(%v) = %q, want %q", tc.ratio, got, tc.want)
		}
	}
}

func TestFormatUptimeWindowsAvailability(t *testing.T) {
	h24, d30, d365, has := formatUptimeWindows(map[string]float64{"1d": 0.9995, "30d": 0.998, "365d": 1})
	if h24 != "99.95%" || d30 != "99.8%" || d365 != "100%" || !has {
		t.Errorf("full ratios = %q %q %q has=%v", h24, d30, d365, has)
	}

	// The "24h" window label (used by older exports) is accepted for 24h.
	h24, _, _, has = formatUptimeWindows(map[string]float64{"24h": 0.5})
	if h24 != "50%" || !has {
		t.Errorf(`"24h" window = %q has=%v`, h24, has)
	}

	// Missing, out-of-range or non-finite windows report unavailable.
	for name, ratios := range map[string]map[string]float64{
		"nil":          nil,
		"empty":        {},
		"aboveOne":     {"1d": 1.5},
		"negative":     {"1d": -0.1},
		"nan":          {"1d": math.NaN()},
		"wrongWindows": {"7d": 0.5, "hour": 0.5},
	} {
		h24, d30, d365, has = formatUptimeWindows(ratios)
		if has || h24 != "unavailable" || d30 != "unavailable" || d365 != "unavailable" {
			t.Errorf("%s: got %q %q %q has=%v, want all unavailable", name, h24, d30, d365, has)
		}
	}
}

// uptimeTestStore builds an instance with a healthy monitor carrying uptime
// ratios and tags plus a stale instance whose monitor also had ratios.
func uptimeTestStore(t *testing.T, now time.Time) *state.Store {
	t.Helper()
	store := state.NewStore([]state.InstanceMeta{
		{Name: "prod-kuma", URL: "https://prod.example.com"},
		{Name: "stale-kuma", URL: "https://stale.example.com"},
	}, 60*time.Second, 10)

	store.RecordSuccess("prod-kuma", now.Add(-15*time.Second), []metrics.Monitor{
		{
			ID:           "1",
			Name:         "Alpha Up",
			Type:         "http",
			Status:       metrics.StatusUp,
			URL:          "https://alpha.example.com/health",
			UptimeRatios: map[string]float64{"1d": 0.9995, "30d": 0.998, "365d": 1},
			Tags:         []metrics.Tag{{Name: "env", Value: "prod"}, {Name: "team"}},
		},
		{
			ID:     "2",
			Name:   "Bravo Plain",
			Type:   "http",
			Status: metrics.StatusUp,
		},
	})

	store.RecordSuccess("stale-kuma", now.Add(-5*time.Minute), []metrics.Monitor{
		{
			ID:           "9",
			Name:         "Stale Worker",
			Type:         "http",
			Status:       metrics.StatusUp,
			URL:          "https://stale-worker.example.com",
			UptimeRatios: map[string]float64{"1d": 0.85},
		},
	})
	return store
}

func newUptimeTestServer(t *testing.T, now time.Time) http.Handler {
	t.Helper()
	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		PollInterval: 60 * time.Second,
		Store:        uptimeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	return srv.Handler()
}

func TestDashboardUptimeHTMLAndJSON(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	h := newUptimeTestServer(t, now)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"<dt>24h uptime</dt>",
		"<dt>30d uptime</dt>",
		"<dt>365d uptime</dt>",
		"99.95%", // 0.9995 must not round up
		`title="Uptime over the last 24 hours"`,
		`<th scope="col" title="Uptime over the last 24 hours">24h Uptime</th>`,
		"unavailable",  // monitor without ratios
		"uptime-stale", // stale instance data marked
		"(last known)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard HTML missing %q", want)
		}
	}

	// JSON carries the same display fields for JS refreshes.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d, want 200", rec.Code)
	}
	var payload StatusPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	for _, m := range payload.Monitors {
		switch m.Name {
		case "Alpha Up":
			if m.Uptime24hDisplay != "99.95%" || m.Uptime30dDisplay != "99.8%" || m.Uptime365dDisplay != "100%" {
				t.Errorf("Alpha uptime displays = %q %q %q", m.Uptime24hDisplay, m.Uptime30dDisplay, m.Uptime365dDisplay)
			}
			if m.UptimeStale {
				t.Error("healthy monitor marked uptime stale")
			}
		case "Bravo Plain":
			if m.Uptime24hDisplay != "unavailable" || m.Uptime30dDisplay != "unavailable" || m.Uptime365dDisplay != "unavailable" {
				t.Errorf("Bravo uptime displays = %q %q %q, want unavailable", m.Uptime24hDisplay, m.Uptime30dDisplay, m.Uptime365dDisplay)
			}
			if m.UptimeStale {
				t.Error("monitor without ratios marked uptime stale")
			}
		case "Stale Worker":
			if m.Uptime24hDisplay != "85%" {
				t.Errorf("Stale Worker uptime = %q, want last known 85%%", m.Uptime24hDisplay)
			}
			if !m.UptimeStale {
				t.Error("stale instance uptime not marked stale")
			}
		}
	}
}

func TestDashboardMonitorSearchAndTagFilter(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	h := newUptimeTestServer(t, now)

	get := func(target string) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+target, nil))
		return rec.Code, rec.Body.String()
	}

	// Case-insensitive substring search on the monitor name.
	code, body := get("/?q=alpha")
	if code != http.StatusOK || !strings.Contains(body, "Alpha Up") || strings.Contains(body, "Bravo Plain") {
		t.Errorf("q=alpha: code=%d, search filter broken", code)
	}

	// Tag filter matches the displayed tag string ("env=prod", and bare
	// "team" for a value-less tag).
	code, body = get("/?tag=env%3Dprod")
	if code != http.StatusOK || !strings.Contains(body, "Alpha Up") || strings.Contains(body, "Bravo Plain") {
		t.Errorf("tag=env=prod: code=%d, tag filter broken", code)
	}
	_, body = get("/?tag=team")
	if !strings.Contains(body, "Alpha Up") {
		t.Error("tag=team (bare name) did not match")
	}

	// An unknown tag stays selected (listed as an option) and matches
	// nothing, so the user can see why the list is empty; it is escaped.
	_, body = get("/?tag=nosuchtag")
	if strings.Contains(body, "Alpha Up") || strings.Contains(body, "Bravo Plain") ||
		!strings.Contains(body, `<option value="nosuchtag" selected>nosuchtag</option>`) ||
		!strings.Contains(body, "No monitors match the current filters") {
		t.Error("unknown tag must stay selected with no matches")
	}
	_, body = get("/?tag=%3Cb%3Ex%3C%2Fb%3E")
	if strings.Contains(body, "<b>x</b>") || !strings.Contains(body, `<option value="&lt;b&gt;x&lt;/b&gt;" selected>`) {
		t.Error("unknown tag must be escaped")
	}

	// Search + tag + down-only combine with AND (nothing is down -> no match).
	_, body = get("/?q=alpha&tag=env%3Dprod&status=down")
	if !strings.Contains(body, "No monitors match the current filters") ||
		!strings.Contains(body, "Clear search and tag filters") ||
		strings.Contains(body, "Alpha Up") {
		t.Error("combined filters must show the clearable empty state")
	}
	// After clearing, the down-only empty state applies again.
	if !strings.Contains(body, `href="/?status=down"`) {
		t.Error("empty-state clear link must preserve status=down")
	}

	// Pills keep the search/tag filters in their hrefs.
	_, body = get("/?q=alpha&tag=env%3Dprod")
	if !strings.Contains(body, `href="/?q=alpha&amp;status=down&amp;tag=env%3Dprod"`) {
		t.Error("Down only pill must preserve q and tag")
	}
	if !strings.Contains(body, `href="/?instance=prod-kuma&amp;q=alpha&amp;tag=env%3Dprod"`) {
		t.Error("instance pill must preserve q and tag")
	}
	if !strings.Contains(body, `href="/?q=alpha&amp;tag=env%3Dprod"`) {
		t.Error("All monitors pill must preserve q and tag")
	}
	if !strings.Contains(body, `<option value="env=prod" selected>env=prod</option>`) {
		t.Error("tag select must reflect the active tag")
	}
	if !strings.Contains(body, `value="alpha"`) {
		t.Error("search input must reflect the query")
	}

	// Hostile query text is escaped in the input value and matches nothing raw.
	_, body = get("/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("hostile search echoed unescaped")
	}

	// Wall mode keeps the filter controls hidden and ignores q/tag, matching
	// its refresh requests (which omit them).
	_, body = get("/?view=wall")
	if strings.Contains(body, "monitor-filter-bar") {
		t.Error("wall mode must not render the search/tag filter bar")
	}
	_, body = get("/?view=wall&q=alpha&tag=nosuchtag")
	if !strings.Contains(body, "Alpha Up") || !strings.Contains(body, "Bravo Plain") ||
		strings.Contains(body, "No monitors match") {
		t.Error("wall mode must ignore q and tag")
	}
}

func TestAPIStatusIncludesAllTags(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	h := newUptimeTestServer(t, now)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status?status=down", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d", rec.Code)
	}
	var got struct {
		AllTags []string `json:"all_tags"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.AllTags) != 2 || got.AllTags[0] != "env=prod" || got.AllTags[1] != "team" {
		t.Errorf("all_tags = %v, want [env=prod team] regardless of status filter", got.AllTags)
	}
}

func TestUnavailableWindowNeverLastKnown(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	h := newUptimeTestServer(t, now)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil))
	body := rec.Body.String()
	// Stale Worker has only a 24h value: card + table row mark it, the
	// unavailable 30d/365d windows on the card do not.
	if n := strings.Count(body, "(last known)"); n != 2 {
		t.Errorf("(last known) count = %d, want 2 (24h card + table only)", n)
	}
	if !strings.Contains(body, `title="Uptime over the last 30 days"><span`) && !strings.Contains(body, `title="Uptime over the last 30 days">unavailable</dd>`) {
		t.Error("unavailable 30d window must have the plain title and no stale marking")
	}
	m := MonitorView{UptimeStale: true, Uptime24hDisplay: "85%", Uptime30dDisplay: "unavailable", Uptime365dDisplay: ""}
	if !m.Uptime24hLastKnown() || m.Uptime30dLastKnown() || m.Uptime365dLastKnown() {
		t.Error("lastKnown must apply only to windows with a value")
	}
	if (MonitorView{Uptime24hDisplay: "85%"}).Uptime24hLastKnown() {
		t.Error("non-stale monitor must not be last known")
	}
}

func TestStatusPayloadHref(t *testing.T) {
	p := StatusPayload{SearchQuery: "a b", SearchTag: "env=prod"}
	cases := []struct {
		instance string
		down     bool
		want     string
	}{
		{"", false, "/?q=a+b&tag=env%3Dprod"},
		{"prod", true, "/?instance=prod&q=a+b&status=down&tag=env%3Dprod"},
		{"prod", false, "/?instance=prod&q=a+b&tag=env%3Dprod"},
	}
	for _, tc := range cases {
		if got := p.Href(tc.instance, tc.down); got != tc.want {
			t.Errorf("Href(%q, %v) = %q, want %q", tc.instance, tc.down, got, tc.want)
		}
	}
	if got := (StatusPayload{}).Href("", false); got != "/" {
		t.Errorf("empty Href = %q, want /", got)
	}
}
