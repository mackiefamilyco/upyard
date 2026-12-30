package web

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/tz"
)

func mustLoadTZ(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := tz.Load(name)
	if err != nil {
		t.Fatalf("tz.Load(%q): %v", name, err)
	}
	return loc
}

func TestFormatDisplayTimeAndZoneLabels(t *testing.T) {
	winter := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	summer := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)

	if disp, utc := formatDisplayTime(time.Time{}, time.UTC, displayTimeWithSecondsLayout); disp != "" || utc != "" {
		t.Fatalf("zero time = (%q, %q), want empty", disp, utc)
	}
	if disp, utc := formatDisplayTime(winter, nil, displayTimeWithSecondsLayout); disp != "2026-01-15 12:00:00 UTC" || utc != "2026-01-15T12:00:00Z" {
		t.Fatalf("nil loc = (%q, %q), want UTC", disp, utc)
	}

	cases := []struct {
		name        string
		instant     time.Time
		loc         *time.Location
		layout      string
		wantDisplay string
		wantUTC     string
		wantLabel   string
	}{
		{
			name:        "UTC seconds",
			instant:     winter,
			loc:         time.UTC,
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-01-15 12:00:00 UTC",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "UTC",
		},
		{
			name:        "UTC minutes",
			instant:     winter,
			loc:         time.UTC,
			layout:      displayTimeMinuteLayout,
			wantDisplay: "2026-01-15 12:00 UTC",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "UTC",
		},
		{
			name:        "Berlin winter CET",
			instant:     winter,
			loc:         mustLoadTZ(t, "Europe/Berlin"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-01-15 13:00:00 CET",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "CET",
		},
		{
			name:        "Berlin summer CEST",
			instant:     summer,
			loc:         mustLoadTZ(t, "Europe/Berlin"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-07-15 14:00:00 CEST",
			wantUTC:     "2026-07-15T12:00:00Z",
			wantLabel:   "CEST",
		},
		{
			name:        "New York winter EST",
			instant:     winter,
			loc:         mustLoadTZ(t, "America/New_York"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-01-15 07:00:00 EST",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "EST",
		},
		{
			name:        "New York summer EDT",
			instant:     summer,
			loc:         mustLoadTZ(t, "America/New_York"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-07-15 08:00:00 EDT",
			wantUTC:     "2026-07-15T12:00:00Z",
			wantLabel:   "EDT",
		},
		{
			name:        "Phoenix summer MST (no DST)",
			instant:     summer,
			loc:         mustLoadTZ(t, "America/Phoenix"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-07-15 05:00:00 MST",
			wantUTC:     "2026-07-15T12:00:00Z",
			wantLabel:   "MST",
		},
		{
			name:        "Tokyo JST",
			instant:     winter,
			loc:         mustLoadTZ(t, "Asia/Tokyo"),
			layout:      displayTimeMinuteLayout,
			wantDisplay: "2026-01-15 21:00 JST",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "JST",
		},
		{
			name:        "Singapore numeric offset +08:00",
			instant:     winter,
			loc:         mustLoadTZ(t, "Asia/Singapore"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-01-15 20:00:00 +08:00",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "+08:00",
		},
		{
			name:        "Sao Paulo numeric offset -03:00",
			instant:     winter,
			loc:         mustLoadTZ(t, "America/Sao_Paulo"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-01-15 09:00:00 -03:00",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "-03:00",
		},
		{
			name:        "Kathmandu non-hour numeric offset +05:45",
			instant:     winter,
			loc:         mustLoadTZ(t, "Asia/Kathmandu"),
			layout:      displayTimeWithSecondsLayout,
			wantDisplay: "2026-01-15 17:45:00 +05:45",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "+05:45",
		},
		{
			name:        "FixedZone empty name zero offset",
			instant:     winter,
			loc:         time.FixedZone("", 0),
			layout:      displayTimeMinuteLayout,
			wantDisplay: "2026-01-15 12:00 UTC",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "UTC",
		},
		{
			name:        "FixedZone empty name negative offset",
			instant:     winter,
			loc:         time.FixedZone("", -5*3600),
			layout:      displayTimeMinuteLayout,
			wantDisplay: "2026-01-15 07:00 -05:00",
			wantUTC:     "2026-01-15T12:00:00Z",
			wantLabel:   "-05:00",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotDisplay, gotUTC := formatDisplayTime(tc.instant, tc.loc, tc.layout)
			if gotDisplay != tc.wantDisplay {
				t.Errorf("display = %q, want %q", gotDisplay, tc.wantDisplay)
			}
			if gotUTC != tc.wantUTC {
				t.Errorf("utc = %q, want %q", gotUTC, tc.wantUTC)
			}
			if n := strings.Count(gotDisplay, tc.wantLabel); n != 1 {
				t.Errorf("zone label %q appeared %d times in %q, want exactly 1", tc.wantLabel, n, gotDisplay)
			}
		})
	}
}

func TestRenderTimeTagEscapingAndFormat(t *testing.T) {
	got := string(renderTimeTag("last-updated", "2026-01-15T12:00:00Z", "2026-01-15 13:00:00 CET"))
	want := `<time id="last-updated" datetime="2026-01-15T12:00:00Z" title="2026-01-15T12:00:00Z">2026-01-15 13:00:00 CET</time>`
	if got != want {
		t.Errorf("renderTimeTag with id = %q, want %q", got, want)
	}

	gotNoID := string(renderTimeTag("", "2026-01-15T12:00:00Z", "2026-01-15 13:00 CET"))
	wantNoID := `<time datetime="2026-01-15T12:00:00Z" title="2026-01-15T12:00:00Z">2026-01-15 13:00 CET</time>`
	if gotNoID != wantNoID {
		t.Errorf("renderTimeTag without id = %q, want %q", gotNoID, wantNoID)
	}

	gotPlain := string(renderTimeTag("", "", "Never checked"))
	if gotPlain != "Never checked" {
		t.Errorf("renderTimeTag empty utc = %q, want %q", gotPlain, "Never checked")
	}

	// Hostile characters in id, utc, and display must be HTML-escaped.
	escaped := string(renderTimeTag(`x" onclick="alert(1)`, `" onmouseover="x`, `<script>alert(1)</script>`))
	if strings.Contains(escaped, "<script>") || strings.Contains(escaped, `" onclick="`) || strings.Contains(escaped, `" onmouseover="`) {
		t.Fatalf("renderTimeTag failed to escape hostile input: %q", escaped)
	}
	if !strings.Contains(escaped, `&lt;script&gt;alert(1)&lt;/script&gt;`) {
		t.Errorf("expected escaped script text in %q", escaped)
	}
}

func TestDSTBoundaryTransitions(t *testing.T) {
	berlin := mustLoadTZ(t, "Europe/Berlin")
	newYork := mustLoadTZ(t, "America/New_York")

	cases := []struct {
		name        string
		loc         *time.Location
		instant     time.Time
		wantDisplay string
		wantUTC     string
	}{
		{
			name:        "Berlin 1s before spring-forward",
			loc:         berlin,
			instant:     time.Date(2026, 3, 29, 0, 59, 59, 0, time.UTC),
			wantDisplay: "2026-03-29 01:59:59 CET",
			wantUTC:     "2026-03-29T00:59:59Z",
		},
		{
			name:        "Berlin at spring-forward",
			loc:         berlin,
			instant:     time.Date(2026, 3, 29, 1, 0, 0, 0, time.UTC),
			wantDisplay: "2026-03-29 03:00:00 CEST",
			wantUTC:     "2026-03-29T01:00:00Z",
		},
		{
			name:        "Berlin 1s before fall-back",
			loc:         berlin,
			instant:     time.Date(2026, 10, 25, 0, 59, 59, 0, time.UTC),
			wantDisplay: "2026-10-25 02:59:59 CEST",
			wantUTC:     "2026-10-25T00:59:59Z",
		},
		{
			name:        "Berlin at fall-back (repeated wall hour disambiguated by label)",
			loc:         berlin,
			instant:     time.Date(2026, 10, 25, 1, 0, 0, 0, time.UTC),
			wantDisplay: "2026-10-25 02:00:00 CET",
			wantUTC:     "2026-10-25T01:00:00Z",
		},
		{
			name:        "New York 1s before spring-forward",
			loc:         newYork,
			instant:     time.Date(2026, 3, 8, 6, 59, 59, 0, time.UTC),
			wantDisplay: "2026-03-08 01:59:59 EST",
			wantUTC:     "2026-03-08T06:59:59Z",
		},
		{
			name:        "New York at spring-forward",
			loc:         newYork,
			instant:     time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC),
			wantDisplay: "2026-03-08 03:00:00 EDT",
			wantUTC:     "2026-03-08T07:00:00Z",
		},
		{
			name:        "New York 1s before fall-back",
			loc:         newYork,
			instant:     time.Date(2026, 11, 1, 5, 59, 59, 0, time.UTC),
			wantDisplay: "2026-11-01 01:59:59 EDT",
			wantUTC:     "2026-11-01T05:59:59Z",
		},
		{
			name:        "New York at fall-back",
			loc:         newYork,
			instant:     time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC),
			wantDisplay: "2026-11-01 01:00:00 EST",
			wantUTC:     "2026-11-01T06:00:00Z",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			disp, utc := formatDisplayTime(tc.instant, tc.loc, displayTimeWithSecondsLayout)
			if disp != tc.wantDisplay || utc != tc.wantUTC {
				t.Errorf("formatDisplayTime(%v) = (%q, %q), want (%q, %q)", tc.instant, disp, utc, tc.wantDisplay, tc.wantUTC)
			}
		})
	}

	// On a single dashboard response, instants on opposite sides of a DST
	// transition must each use the zone offset active at that instant: here
	// "Updated" and "Last checked" are in winter (CET, +01:00) while the pinned
	// certificate expires in summer (CEST, +02:00).
	winterNow := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	summerExpiry := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	store := state.NewStore([]state.InstanceMeta{
		{Name: "prod-kuma", URL: "https://prod.example.com", PinnedExpiry: func() *time.Time { return &summerExpiry }},
	}, 60*time.Second, 10)
	store.RecordSuccess("prod-kuma", winterNow.Add(-15*time.Second), []metrics.Monitor{
		{ID: "1", Name: "Web", Type: "http", Status: metrics.StatusUp},
	})

	srv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		Timezone:     berlin,
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return winterNow },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<time id="last-updated" datetime="2026-01-15T12:00:00Z" title="2026-01-15T12:00:00Z">2026-01-15 13:00:00 CET</time>`,
		`<time datetime="2026-01-15T11:59:45Z" title="2026-01-15T11:59:45Z">Last checked 15s ago (2026-01-15 12:59:45 CET)</time>`,
		`Pinned certificate expiry: <time datetime="2026-07-15T12:00:00Z" title="2026-07-15T12:00:00Z">2026-07-15 14:00 CEST</time>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard HTML missing DST-aware timestamp %q", want)
		}
	}

	// JSON API keeps machine fields in UTC while supplying display fields in Berlin.
	apiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(apiRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status", nil))
	if apiRec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d, want 200", apiRec.Code)
	}
	var payload StatusPayload
	if err := json.Unmarshal(apiRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal /api/status: %v", err)
	}
	if payload.GeneratedAt != "2026-01-15T12:00:00Z" || payload.GeneratedAtDisplay != "2026-01-15 13:00:00 CET" {
		t.Errorf("generated_at = (%q, %q)", payload.GeneratedAt, payload.GeneratedAtDisplay)
	}
	if len(payload.Instances) != 1 {
		t.Fatalf("instances = %d, want 1", len(payload.Instances))
	}
	inst := payload.Instances[0]
	if inst.LastPoll != "2026-01-15T11:59:45Z" || inst.LastSuccess != "2026-01-15T11:59:45Z" {
		t.Errorf("API poll/success must stay UTC: last_poll=%q last_success=%q", inst.LastPoll, inst.LastSuccess)
	}
	if inst.LastPollDisplay != "2026-01-15 12:59:45 CET" {
		t.Errorf("last_poll_display = %q, want %q", inst.LastPollDisplay, "2026-01-15 12:59:45 CET")
	}
	if inst.PinnedExpiry != "2026-07-15T12:00:00Z" || inst.PinnedExpiryDisplay != "2026-07-15 14:00 CEST" {
		t.Errorf("pinned_expiry = (%q, %q)", inst.PinnedExpiry, inst.PinnedExpiryDisplay)
	}
}

func TestInstanceDefaultAnonymousAndTrustedProxyTimezone(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := makeTestStore(t, now)

	// 1. Anonymous (auth.mode: "none") uses instance timezone on both / and /?view=wall.
	berlin := mustLoadTZ(t, "Europe/Berlin")
	anonSrv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		Timezone:     berlin,
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New anonymous: %v", err)
	}
	for _, route := range []string{"http://127.0.0.1:8080/", "http://127.0.0.1:8080/?view=wall"} {
		rec := httptest.NewRecorder()
		anonSrv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", route, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`<time id="last-updated" datetime="2026-12-28T12:00:00Z" title="2026-12-28T12:00:00Z">2026-12-28 13:00:00 CET</time>`,
			`<time datetime="2026-12-28T11:59:45Z" title="2026-12-28T11:59:45Z">Last checked 15s ago (2026-12-28 12:59:45 CET)</time>`,
			`Pinned certificate expiry: <time datetime="2026-12-28T12:00:00Z" title="2026-12-28T12:00:00Z">2026-12-28 13:00 CET</time>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s missing %q", route, want)
			}
		}
	}

	// 2. Trusted-proxy mode uses instance timezone.
	newYork := mustLoadTZ(t, "America/New_York")
	proxySrv, err := New(Options{
		ListenAddr: "0.0.0.0:8080",
		Auth: config.AuthConfig{
			Mode:           config.AuthModeTrustedProxy,
			TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")},
			RequiredHeader: "Remote-User",
		},
		Timezone:     newYork,
		PollInterval: 60 * time.Second,
		Store:        store,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New trusted_proxy: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://upyard.local/", nil)
	req.RemoteAddr = "10.10.1.2:44321"
	req.Header.Set("Remote-User", "alice")
	rec := httptest.NewRecorder()
	proxySrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted_proxy GET / = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<time id="last-updated" datetime="2026-12-28T12:00:00Z" title="2026-12-28T12:00:00Z">2026-12-28 07:00:00 EST</time>`) {
		t.Errorf("trusted_proxy GET / did not render instance timezone EST")
	}
}

func TestPerUserTimezoneOverrideWallModeAndIsolation(t *testing.T) {
	winterNow := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	summerExpiry := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	totpEnabledAt := time.Date(2026, 1, 15, 18, 0, 10, 0, time.UTC)
	pkCreatedAt := time.Date(2026, 1, 15, 18, 0, 0, 0, time.UTC)
	pkLastUsedAt := time.Date(2026, 7, 15, 18, 30, 0, 0, time.UTC)

	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	rawKey := bytes.Repeat([]byte{0x42}, 32)
	hexKey := hex.EncodeToString(rawKey)

	pwHash := fastPasswordHash(t, "test-pass")
	doc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	for _, extraUser := range []string{"alice", "bob", "carol"} {
		doc.Users = append(doc.Users, authstore.User{
			Username: extraUser,
			Password: &authstore.PasswordCredential{Algo: authstore.PasswordAlgoArgon2id, Hash: pwHash},
		})
	}
	// admin inherits instance default (Europe/Berlin).
	// alice overrides to America/New_York; bob overrides explicitly to UTC;
	// carol overrides to Asia/Singapore (+08:00 numeric offset).
	if err := doc.SetUserTimezone("alice", "America/New_York"); err != nil {
		t.Fatal(err)
	}
	if err := doc.SetUserTimezone("bob", "UTC"); err != nil {
		t.Fatal(err)
	}
	if err := doc.SetUserTimezone("carol", "Asia/Singapore"); err != nil {
		t.Fatal(err)
	}

	// Add TOTP and passkey timestamps spanning winter and summer to admin and alice.
	_, recoveryHashes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"admin", "alice"} {
		sec, err := auth.GenerateTOTPSecret()
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.EnableTOTP(u, sec, rawKey, recoveryHashes, totpEnabledAt); err != nil {
			t.Fatalf("EnableTOTP(%s): %v", u, err)
		}
		used := pkLastUsedAt
		if err := doc.AddPasskey(u, authstore.PasskeyCredential{
			ID:         "cred-" + u,
			Name:       "Key " + u,
			PublicKey:  "cHVibGljLWtleQ",
			CreatedAt:  pkCreatedAt,
			LastUsedAt: &used,
		}); err != nil {
			t.Fatalf("AddPasskey(%s): %v", u, err)
		}
	}

	if _, err := authstore.SaveFile(storePath, doc, winterNow); err != nil {
		t.Fatal(err)
	}

	st := state.NewStore([]state.InstanceMeta{
		{Name: "prod-kuma", URL: "https://prod.example.com", PinnedExpiry: func() *time.Time { return &summerExpiry }},
	}, 60*time.Second, 10)
	st.RecordSuccess("prod-kuma", winterNow.Add(-15*time.Second), []metrics.Monitor{
		{ID: "1", Name: "Web", Type: "http", Status: metrics.StatusUp},
	})

	berlin := mustLoadTZ(t, "Europe/Berlin")
	srv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  storePath,
			StoreKey:   secret.New(hexKey),
			SessionTTL: time.Hour,
			Passkeys: config.PasskeysConfig{
				Enabled:       true,
				RPID:          "localhost",
				RPOrigins:     []string{"http://localhost:8080"},
				RPDisplayName: "Upyard",
			},
		},
		Timezone:     berlin,
		PollInterval: 60 * time.Second,
		Store:        st,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return winterNow },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	sessionFor := func(username string) *http.Cookie {
		tok, _, err := srv.sessions.CreateForUser(username, auth.SessionStateAuthenticated, "password")
		if err != nil {
			t.Fatalf("CreateForUser(%s): %v", username, err)
		}
		return &http.Cookie{Name: sessionCookieName, Value: tok}
	}

	cookies := map[string]*http.Cookie{
		"admin": sessionFor("admin"),
		"alice": sessionFor("alice"),
		"bob":   sessionFor("bob"),
		"carol": sessionFor("carol"),
	}

	type expectation struct {
		updatedDisplay string
		checkedDisplay string
		pinnedDisplay  string
		apiPollDisplay string
	}
	wantByUser := map[string]expectation{
		"admin": {
			updatedDisplay: "2026-01-15 13:00:00 CET",
			checkedDisplay: "Last checked 15s ago (2026-01-15 12:59:45 CET)",
			pinnedDisplay:  "2026-07-15 14:00 CEST",
			apiPollDisplay: "2026-01-15 12:59:45 CET",
		},
		"alice": {
			updatedDisplay: "2026-01-15 07:00:00 EST",
			checkedDisplay: "Last checked 15s ago (2026-01-15 06:59:45 EST)",
			pinnedDisplay:  "2026-07-15 08:00 EDT",
			apiPollDisplay: "2026-01-15 06:59:45 EST",
		},
		"bob": {
			updatedDisplay: "2026-01-15 12:00:00 UTC",
			checkedDisplay: "Last checked 15s ago (2026-01-15 11:59:45 UTC)",
			pinnedDisplay:  "2026-07-15 12:00 UTC",
			apiPollDisplay: "2026-01-15 11:59:45 UTC",
		},
		"carol": {
			updatedDisplay: "2026-01-15 20:00:00 +08:00",
			checkedDisplay: "Last checked 15s ago (2026-01-15 19:59:45 +08:00)",
			pinnedDisplay:  "2026-07-15 20:00 +08:00",
			apiPollDisplay: "2026-01-15 19:59:45 +08:00",
		},
	}

	checkDashboardAndAPI := func(t *testing.T, username string, wall bool) {
		t.Helper()
		// Every UI view — including wall mode — uses the signed-in user's
		// personal override when set, otherwise the instance zone.
		exp := wantByUser[username]
		htmlPath := "http://localhost:8080/"
		apiPath := "http://localhost:8080/api/status"
		if wall {
			htmlPath = "http://localhost:8080/?view=wall"
			apiPath = "http://localhost:8080/api/status?view=wall&signals=all"
		}

		req := httptest.NewRequest(http.MethodGet, htmlPath, nil)
		req.AddCookie(cookies[username])
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s GET %s = %d, want 200", username, htmlPath, rec.Code)
			return
		}
		body := rec.Body.String()
		for _, want := range []string{
			`<time id="last-updated" datetime="2026-01-15T12:00:00Z" title="2026-01-15T12:00:00Z">` + exp.updatedDisplay + `</time>`,
			`<time datetime="2026-01-15T11:59:45Z" title="2026-01-15T11:59:45Z">` + exp.checkedDisplay + `</time>`,
			`Pinned certificate expiry: <time datetime="2026-07-15T12:00:00Z" title="2026-07-15T12:00:00Z">` + exp.pinnedDisplay + `</time>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s GET %s missing %q", username, htmlPath, want)
			}
		}

		apiReq := httptest.NewRequest(http.MethodGet, apiPath, nil)
		apiReq.AddCookie(cookies[username])
		apiRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(apiRec, apiReq)
		if apiRec.Code != http.StatusOK {
			t.Errorf("%s GET %s = %d, want 200", username, apiPath, apiRec.Code)
			return
		}
		var payload StatusPayload
		if err := json.Unmarshal(apiRec.Body.Bytes(), &payload); err != nil {
			t.Errorf("%s unmarshal %s: %v", username, apiPath, err)
			return
		}
		if payload.GeneratedAt != "2026-01-15T12:00:00Z" {
			t.Errorf("%s API generated_at = %q, want UTC RFC 3339", username, payload.GeneratedAt)
		}
		if payload.GeneratedAtDisplay != exp.updatedDisplay {
			t.Errorf("%s API generated_at_display = %q, want %q", username, payload.GeneratedAtDisplay, exp.updatedDisplay)
		}
		if len(payload.Instances) != 1 {
			t.Errorf("%s API instances = %d, want 1", username, len(payload.Instances))
			return
		}
		inst := payload.Instances[0]
		if inst.LastPoll != "2026-01-15T11:59:45Z" || inst.LastSuccess != "2026-01-15T11:59:45Z" || inst.PinnedExpiry != "2026-07-15T12:00:00Z" {
			t.Errorf("%s API machine timestamps must stay UTC: last_poll=%q last_success=%q pinned_expiry=%q", username, inst.LastPoll, inst.LastSuccess, inst.PinnedExpiry)
		}
		if inst.LastPollDisplay != exp.apiPollDisplay || inst.Checked != exp.checkedDisplay || inst.PinnedExpiryDisplay != exp.pinnedDisplay {
			t.Errorf("%s API display mismatch: poll=%q checked=%q pinned=%q", username, inst.LastPollDisplay, inst.Checked, inst.PinnedExpiryDisplay)
		}
	}

	// Sequential checks across all users (normal + wall mode).
	for _, u := range []string{"admin", "alice", "bob", "carol"} {
		checkDashboardAndAPI(t, u, false)
		checkDashboardAndAPI(t, u, true)
	}

	// Account page timestamps (TOTP enabled + passkey added in winter + passkey last used in summer).
	accountChecks := map[string][]string{
		"admin": {
			`Enabled: <time datetime="2026-01-15T18:00:10Z" title="2026-01-15T18:00:10Z">2026-01-15 19:00 CET</time>`,
			`Added: <time datetime="2026-01-15T18:00:00Z" title="2026-01-15T18:00:00Z">2026-01-15 19:00 CET</time>`,
			`Last used: <time datetime="2026-07-15T18:30:00Z" title="2026-07-15T18:30:00Z">2026-07-15 20:30 CEST</time>`,
		},
		"alice": {
			`Enabled: <time datetime="2026-01-15T18:00:10Z" title="2026-01-15T18:00:10Z">2026-01-15 13:00 EST</time>`,
			`Added: <time datetime="2026-01-15T18:00:00Z" title="2026-01-15T18:00:00Z">2026-01-15 13:00 EST</time>`,
			`Last used: <time datetime="2026-07-15T18:30:00Z" title="2026-07-15T18:30:00Z">2026-07-15 14:30 EDT</time>`,
		},
	}
	for u, wants := range accountChecks {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account", nil)
		req.AddCookie(cookies[u])
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GET /account = %d, want 200", u, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s GET /account missing %q", u, want)
			}
		}
	}

	// Concurrent multi-user requests must never leak one user's zone to another.
	var wg sync.WaitGroup
	for _, u := range []string{"admin", "alice", "bob", "carol"} {
		user := u
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				checkDashboardAndAPI(t, user, false)
				checkDashboardAndAPI(t, user, true)
			}
		}()
	}
	wg.Wait()
}

func TestEffectiveTimezoneFallbacks(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	berlin := mustLoadTZ(t, "Europe/Berlin")

	// 1. Nil Options.Timezone defaults to UTC.
	defaultSrv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		PollInterval: 60 * time.Second,
		Store:        makeTestStore(t, now),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New default: %v", err)
	}
	if got := defaultSrv.effectiveTimezone(nil, nil); got != time.UTC {
		t.Errorf("default timezone = %v, want UTC", got)
	}

	// 2. Anonymous, empty-username, unknown-user, and invalid in-memory timezone
	//    requests all fall back cleanly to the instance zone.
	doc, err := authstore.NewSeedDocument("admin", fastPasswordHash(t, "pw"))
	if err != nil {
		t.Fatal(err)
	}
	doc.Users = append(doc.Users,
		authstore.User{
			Username: "broken",
			Password: &authstore.PasswordCredential{Algo: authstore.PasswordAlgoArgon2id, Hash: fastPasswordHash(t, "pw")},
			Timezone: "Not/A_Real_Zone",
		},
		authstore.User{
			Username: "alice",
			Password: &authstore.PasswordCredential{Algo: authstore.PasswordAlgoArgon2id, Hash: fastPasswordHash(t, "pw")},
			Timezone: "America/New_York",
		},
	)

	srv := &Server{
		timezone: berlin,
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	if got := srv.effectiveTimezone(nil, doc); got != berlin {
		t.Errorf("anonymous fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: ""}, doc); got != berlin {
		t.Errorf("empty username fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: "ghost"}, doc); got != berlin {
		t.Errorf("unknown user fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: "broken"}, doc); got != berlin {
		t.Errorf("invalid timezone fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: "alice"}, doc); got.String() != "America/New_York" {
		t.Errorf("valid user override = %v, want America/New_York", got)
	}
}

func newAccountTimezoneTestServer(t *testing.T, now time.Time, instanceTZ string, extraUsers ...string) (*Server, string, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	pwHash := fastPasswordHash(t, "test-pass")
	doc, err := authstore.NewSeedDocument("admin", pwHash)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range extraUsers {
		doc.Users = append(doc.Users, authstore.User{
			Username: u,
			Password: &authstore.PasswordCredential{Algo: authstore.PasswordAlgoArgon2id, Hash: pwHash},
		})
	}
	if _, err := authstore.SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	var auditBuf bytes.Buffer
	auditLogger, err := audit.New(audit.Options{
		Stderr: &auditBuf,
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}

	st := state.NewStore([]state.InstanceMeta{
		{Name: "prod-kuma", URL: "https://prod.example.com"},
	}, 60*time.Second, 10)
	st.RecordSuccess("prod-kuma", now.Add(-15*time.Second), []metrics.Monitor{
		{ID: "1", Name: "Web", Type: "http", Status: metrics.StatusUp},
	})

	srv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:       config.AuthModePassword,
			Username:   "admin",
			StoreFile:  storePath,
			SessionTTL: time.Hour,
		},
		Timezone:     mustLoadTZ(t, instanceTZ),
		PollInterval: 60 * time.Second,
		Store:        st,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:        auditLogger,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv, storePath, &auditBuf
}

func parseAuditEvents(t *testing.T, buf *bytes.Buffer) []audit.Event {
	t.Helper()
	var events []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func postAccountTimezone(srv *Server, rawURL string, cookie *http.Cookie, form url.Values, origin, secFetchSite string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	req.RemoteAddr = "203.0.113.42:51234"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if secFetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", secFetchSite)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestAccountTimezoneSetClearAuditAndUI(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	srv, storePath, auditBuf := newAccountTimezoneTestServer(t, now, "Europe/Berlin")

	tok, sess, err := srv.sessions.CreateForUser("admin", auth.SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: tok}

	// 1. Initial GET /account shows inherited instance default (Europe/Berlin),
	//    a selector including UTC and IANA zones, an action to use the instance
	//    default, and strictly no inline scripts or inline styles (CSP).
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account", nil)
	getReq.AddCookie(cookie)
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /account = %d, want 200", getRec.Code)
	}
	assertSecurityHeaders(t, getRec.Result(), true)
	body := getRec.Body.String()
	for _, want := range []string{
		`Display Time Zone`,
		`Instance default`,
		`Effective time zone: <strong>Europe/Berlin</strong> (inherited from instance default)`,
		`action="/account/timezone"`,
		`<select class="form-input" id="account-timezone" name="timezone">`,
		`<option value="UTC">UTC</option>`,
		`<option value="Europe/Berlin" selected>Europe/Berlin</option>`,
		`<option value="America/New_York">America/New_York</option>`,
		`name="action" value="set"`,
		`name="action" value="clear"`,
		`Use instance default (Europe/Berlin)`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /account missing %q", want)
		}
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, " style=") {
		t.Errorf("GET /account must not contain inline scripts or inline styles")
	}

	// 2. Set personal time zone to America/New_York.
	setRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if setRec.Code != http.StatusSeeOther || setRec.Header().Get("Location") != "/account?notice=timezone_updated" {
		t.Fatalf("POST set timezone = %d loc=%q, want 303 /account?notice=timezone_updated", setRec.Code, setRec.Header().Get("Location"))
	}

	// Persisted on disk.
	diskDoc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile after set: %v", err)
	}
	if got, err := diskDoc.UserTimezone("admin"); err != nil || got != "America/New_York" {
		t.Fatalf("disk UserTimezone(admin) = (%q, %v), want America/New_York", got, err)
	}

	// Session remains active; /account, /, and /?view=wall all reflect America/New_York.
	afterSetRec := httptest.NewRecorder()
	afterSetReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account?notice=timezone_updated", nil)
	afterSetReq.AddCookie(cookie)
	srv.Handler().ServeHTTP(afterSetRec, afterSetReq)
	if afterSetRec.Code != http.StatusOK {
		t.Fatalf("GET /account after set = %d, want 200", afterSetRec.Code)
	}
	afterSetBody := afterSetRec.Body.String()
	for _, want := range []string{
		`Display time zone updated.`,
		`Personal override`,
		`Effective time zone: <strong>America/New_York</strong> (personal override; instance default is <strong>Europe/Berlin</strong>)`,
		`<option value="America/New_York" selected>America/New_York</option>`,
	} {
		if !strings.Contains(afterSetBody, want) {
			t.Errorf("GET /account after set missing %q", want)
		}
	}

	for _, route := range []string{"http://localhost:8080/", "http://localhost:8080/?view=wall"} {
		dashRec := httptest.NewRecorder()
		dashReq := httptest.NewRequest(http.MethodGet, route, nil)
		dashReq.AddCookie(cookie)
		srv.Handler().ServeHTTP(dashRec, dashReq)
		if dashRec.Code != http.StatusOK {
			t.Fatalf("GET %s after set = %d, want 200", route, dashRec.Code)
		}
		if !strings.Contains(dashRec.Body.String(), `<time id="last-updated" datetime="2026-01-15T12:00:00Z" title="2026-01-15T12:00:00Z">2026-01-15 07:00:00 EST</time>`) {
			t.Errorf("GET %s did not render updated personal override EST", route)
		}
	}

	// 3. Explicit UTC override over non-UTC instance default works too.
	utcRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"UTC"},
	}, "http://localhost:8080", "same-origin")
	if utcRec.Code != http.StatusSeeOther || utcRec.Header().Get("Location") != "/account?notice=timezone_updated" {
		t.Fatalf("POST set UTC = %d loc=%q, want 303", utcRec.Code, utcRec.Header().Get("Location"))
	}
	diskDoc, err = authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := diskDoc.UserTimezone("admin"); err != nil || got != "UTC" {
		t.Fatalf("disk UserTimezone(admin) after UTC set = (%q, %v), want UTC", got, err)
	}

	// 4. Clear personal time zone (use instance default).
	clearRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"clear"},
	}, "http://localhost:8080", "same-origin")
	if clearRec.Code != http.StatusSeeOther || clearRec.Header().Get("Location") != "/account?notice=timezone_cleared" {
		t.Fatalf("POST clear timezone = %d loc=%q, want 303 /account?notice=timezone_cleared", clearRec.Code, clearRec.Header().Get("Location"))
	}
	diskDoc, err = authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := diskDoc.UserTimezone("admin"); err != nil || got != "" {
		t.Fatalf("disk UserTimezone(admin) after clear = (%q, %v), want empty", got, err)
	}

	// /account and dashboard revert to instance default Europe/Berlin.
	afterClearRec := httptest.NewRecorder()
	afterClearReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account?notice=timezone_cleared", nil)
	afterClearReq.AddCookie(cookie)
	srv.Handler().ServeHTTP(afterClearRec, afterClearReq)
	if !strings.Contains(afterClearRec.Body.String(), `Display time zone reset to the instance default.`) ||
		!strings.Contains(afterClearRec.Body.String(), `Effective time zone: <strong>Europe/Berlin</strong> (inherited from instance default)`) {
		t.Errorf("GET /account after clear did not show inherited Europe/Berlin state")
	}

	dashRec := httptest.NewRecorder()
	dashReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
	dashReq.AddCookie(cookie)
	srv.Handler().ServeHTTP(dashRec, dashReq)
	if !strings.Contains(dashRec.Body.String(), `<time id="last-updated" datetime="2026-01-15T12:00:00Z" title="2026-01-15T12:00:00Z">2026-01-15 13:00:00 CET</time>`) {
		t.Errorf("GET / after clear did not revert to instance default CET")
	}

	// 5. Verify audit log recorded all three changes with truncated client_net and actions.
	events := parseAuditEvents(t, auditBuf)
	if len(events) != 3 {
		t.Fatalf("audit events = %d, want 3: %+v", len(events), events)
	}
	for i, want := range []struct {
		action string
		tz     string
	}{
		{"set", "America/New_York"},
		{"set", "UTC"},
		{"clear", ""},
	} {
		ev := events[i]
		if ev.Event != audit.EventUserTimezoneChanged || ev.Outcome != "success" || ev.Username != "admin" {
			t.Errorf("audit[%d] = %+v, want event=%s outcome=success username=admin", i, ev, audit.EventUserTimezoneChanged)
		}
		if ev.ClientNet != "203.0.113.0/24" {
			t.Errorf("audit[%d] client_net = %q, want 203.0.113.0/24", i, ev.ClientNet)
		}
		if ev.Details["action"] != want.action {
			t.Errorf("audit[%d] details.action = %v, want %q", i, ev.Details["action"], want.action)
		}
		if want.tz != "" && ev.Details["timezone"] != want.tz {
			t.Errorf("audit[%d] details.timezone = %v, want %q", i, ev.Details["timezone"], want.tz)
		}
	}
}

func TestAccountTimezoneRejectsInvalidZonesAndActions(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	srv, storePath, auditBuf := newAccountTimezoneTestServer(t, now, "Europe/Berlin")

	tok, sess, err := srv.sessions.CreateForUser("admin", auth.SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: tok}

	beforeBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}

	for _, badZone := range []string{
		"",
		"Local",
		"local",
		"CET",
		"EST",
		"+02:00",
		"Mars/Olympus",
		"Europe/../etc",
		"<script>alert(1)</script>",
	} {
		rec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
			"csrf_token": {sess.CSRFToken},
			"action":     {"set"},
			"timezone":   {badZone},
		}, "http://localhost:8080", "same-origin")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST invalid zone %q = %d, want 400", badZone, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "<script>alert(1)</script>") {
			t.Errorf("invalid zone response leaked unescaped script tag")
		}
	}

	badActRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"delete"},
		"timezone":   {"UTC"},
	}, "http://localhost:8080", "same-origin")
	if badActRec.Code != http.StatusBadRequest {
		t.Errorf("POST invalid action = %d, want 400", badActRec.Code)
	}

	// GET is not allowed on /account/timezone.
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account/timezone", nil)
	getReq.AddCookie(cookie)
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /account/timezone = %d, want 405", getRec.Code)
	}

	afterBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Errorf("auth store was modified after rejected invalid-zone requests")
	}
	if auditBuf.Len() != 0 {
		t.Errorf("unexpected audit events after rejected requests: %s", auditBuf.String())
	}
}

func TestAccountTimezoneAuthCSRFAndCrossOriginProtection(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	srv, storePath, auditBuf := newAccountTimezoneTestServer(t, now, "Europe/Berlin")

	tok, sess, err := srv.sessions.CreateForUser("admin", auth.SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: tok}

	pwChangeTok, pwChangeSess, err := srv.sessions.CreateForUser("admin", auth.SessionStatePasswordChangeRequired, "password")
	if err != nil {
		t.Fatal(err)
	}
	pwChangeCookie := &http.Cookie{Name: sessionCookieName, Value: pwChangeTok}

	beforeBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Missing auth cookie redirects to /login.
	noAuthRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", nil, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if noAuthRec.Code != http.StatusSeeOther || noAuthRec.Header().Get("Location") != "/login" {
		t.Errorf("unauthenticated POST = %d loc=%q, want 303 /login", noAuthRec.Code, noAuthRec.Header().Get("Location"))
	}

	// 2. Bogus session cookie redirects to /login.
	badCookieRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", &http.Cookie{Name: sessionCookieName, Value: "not-a-valid-session"}, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if badCookieRec.Code != http.StatusSeeOther || badCookieRec.Header().Get("Location") != "/login" {
		t.Errorf("bogus session POST = %d loc=%q, want 303 /login", badCookieRec.Code, badCookieRec.Header().Get("Location"))
	}

	// 3. Forced-password-change session redirects to /change-password.
	pwChangeRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", pwChangeCookie, url.Values{
		"csrf_token": {pwChangeSess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if pwChangeRec.Code != http.StatusSeeOther || pwChangeRec.Header().Get("Location") != "/change-password" {
		t.Errorf("password-change-required POST = %d loc=%q, want 303 /change-password", pwChangeRec.Code, pwChangeRec.Header().Get("Location"))
	}

	// 4. Missing CSRF token -> 403.
	noCSRFRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"action":   {"set"},
		"timezone": {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if noCSRFRec.Code != http.StatusForbidden {
		t.Errorf("missing CSRF POST = %d, want 403", noCSRFRec.Code)
	}

	// 5. Wrong CSRF token -> 403.
	badCSRFRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {"wrong-token"},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if badCSRFRec.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF POST = %d, want 403", badCSRFRec.Code)
	}

	// 6. Cross-origin Origin header -> 403.
	crossOriginRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "https://evil.example.com", "same-origin")
	if crossOriginRec.Code != http.StatusForbidden {
		t.Errorf("cross-origin Origin POST = %d, want 403", crossOriginRec.Code)
	}

	// 7. Cross-site Sec-Fetch-Site header -> 403.
	crossSiteRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "cross-site")
	if crossSiteRec.Code != http.StatusForbidden {
		t.Errorf("cross-site Sec-Fetch-Site POST = %d, want 403", crossSiteRec.Code)
	}

	afterBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Errorf("auth store was modified after rejected auth/CSRF/cross-origin requests")
	}
	if auditBuf.Len() != 0 {
		t.Errorf("unexpected audit events after rejected requests: %s", auditBuf.String())
	}
}

func TestAccountTimezoneCannotModifyAnotherUser(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	srv, storePath, auditBuf := newAccountTimezoneTestServer(t, now, "Europe/Berlin", "alice", "bob")

	// Give bob an existing override so we can prove alice cannot overwrite or clear it.
	if _, _, err := srv.authReloader.Update(now, func(doc *authstore.Document) error {
		return doc.SetUserTimezone("bob", "America/New_York")
	}); err != nil {
		t.Fatalf("seed bob timezone: %v", err)
	}

	aliceTok, aliceSess, err := srv.sessions.CreateForUser("alice", auth.SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	aliceCookie := &http.Cookie{Name: sessionCookieName, Value: aliceTok}

	// Alice submits form + query parameters naming bob and admin; only alice changes.
	setRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone?username=bob&user=admin", aliceCookie, url.Values{
		"csrf_token": {aliceSess.CSRFToken},
		"username":   {"bob"},
		"user":       {"admin"},
		"target":     {"bob"},
		"action":     {"set"},
		"timezone":   {"Asia/Tokyo"},
	}, "http://localhost:8080", "same-origin")
	if setRec.Code != http.StatusSeeOther {
		t.Fatalf("alice set POST = %d, want 303", setRec.Code)
	}

	doc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := doc.UserTimezone("alice"); got != "Asia/Tokyo" {
		t.Errorf("alice timezone = %q, want Asia/Tokyo", got)
	}
	if got, _ := doc.UserTimezone("bob"); got != "America/New_York" {
		t.Errorf("bob timezone was altered to %q, want America/New_York", got)
	}
	if got, _ := doc.UserTimezone("admin"); got != "" {
		t.Errorf("admin timezone was altered to %q, want empty", got)
	}

	// Alice submits clear with bob's username; only alice is cleared.
	clearRec := postAccountTimezone(srv, "http://localhost:8080/account/timezone?username=bob", aliceCookie, url.Values{
		"csrf_token": {aliceSess.CSRFToken},
		"username":   {"bob"},
		"user":       {"bob"},
		"action":     {"clear"},
	}, "http://localhost:8080", "same-origin")
	if clearRec.Code != http.StatusSeeOther {
		t.Fatalf("alice clear POST = %d, want 303", clearRec.Code)
	}

	doc, err = authstore.LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := doc.UserTimezone("alice"); got != "" {
		t.Errorf("alice timezone after clear = %q, want empty", got)
	}
	if got, _ := doc.UserTimezone("bob"); got != "America/New_York" {
		t.Errorf("bob timezone after alice clear = %q, want America/New_York", got)
	}

	events := parseAuditEvents(t, auditBuf)
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2", len(events))
	}
	for i, ev := range events {
		if ev.Username != "alice" {
			t.Errorf("audit[%d].Username = %q, want alice", i, ev.Username)
		}
	}
}

func TestAccountTimezoneStoreChangedReturnsRetryableConflict(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	srv, storePath, auditBuf := newAccountTimezoneTestServer(t, now, "Europe/Berlin", "alice", "bob")

	aliceTok, aliceSess, err := srv.sessions.CreateForUser("alice", auth.SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	aliceCookie := &http.Cookie{Name: sessionCookieName, Value: aliceTok}

	// Simulate an external writer replacing storePath on disk mid-update so
	// Reloader.Update's unchanged-since-read check fails with authstore.ErrStoreChanged.
	srv.authStoreUpdate = func(ts time.Time, fn func(doc *authstore.Document) error) (string, bool, error) {
		return srv.authReloader.Update(ts, func(doc *authstore.Document) error {
			if err := fn(doc); err != nil {
				return err
			}
			otherDoc, err := authstore.LoadFile(storePath)
			if err != nil {
				return err
			}
			if err := otherDoc.SetUserTimezone("bob", "Asia/Tokyo"); err != nil {
				return err
			}
			otherBytes, err := authstore.Encode(otherDoc)
			if err != nil {
				return err
			}
			tmp := storePath + ".external"
			if err := os.WriteFile(tmp, otherBytes, 0o600); err != nil {
				return err
			}
			return os.Rename(tmp, storePath)
		})
	}

	rec := postAccountTimezone(srv, "http://localhost:8080/account/timezone", aliceCookie, url.Values{
		"csrf_token": {aliceSess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST on ErrStoreChanged = %d, want 409", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "changed while saving your time zone") || !strings.Contains(body, "try again") {
		t.Errorf("409 response missing clear retryable message: %q", body)
	}

	// The concurrent writer's store must remain intact and un-overwritten.
	diskDoc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile after conflict: %v", err)
	}
	if got, _ := diskDoc.UserTimezone("bob"); got != "Asia/Tokyo" {
		t.Errorf("concurrent writer change to bob lost: got %q, want Asia/Tokyo", got)
	}
	if got, _ := diskDoc.UserTimezone("alice"); got != "" {
		t.Errorf("aborted write for alice should not have landed: got %q", got)
	}
	if auditBuf.Len() != 0 {
		t.Errorf("unexpected audit event on failed write: %s", auditBuf.String())
	}
}

func TestAccountTimezoneWithoutPerUserAuthStoreHandledGracefully(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	st := makeTestStore(t, now)
	berlin := mustLoadTZ(t, "Europe/Berlin")

	// 1. trusted_proxy mode (no per-user auth store): /account and /account/timezone return 404.
	proxySrv, err := New(Options{
		ListenAddr: "0.0.0.0:8080",
		Auth: config.AuthConfig{
			Mode:           config.AuthModeTrustedProxy,
			TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")},
			RequiredHeader: "Remote-User",
		},
		Timezone:     berlin,
		PollInterval: 60 * time.Second,
		Store:        st,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New trusted_proxy: %v", err)
	}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/account"},
		{http.MethodPost, "/account/timezone"},
	} {
		req := httptest.NewRequest(tc.method, "http://upyard.local"+tc.path, nil)
		req.RemoteAddr = "10.10.1.2:44321"
		req.Header.Set("Remote-User", "alice")
		rec := httptest.NewRecorder()
		proxySrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("trusted_proxy %s %s = %d, want 404", tc.method, tc.path, rec.Code)
		}
	}

	// 2. auth.mode "none": /account and /account/timezone return 404.
	noneSrv, err := New(Options{
		ListenAddr:   "127.0.0.1:8080",
		Auth:         config.AuthConfig{Mode: config.AuthModeNone},
		Timezone:     berlin,
		PollInterval: 60 * time.Second,
		Store:        st,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New none: %v", err)
	}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/account"},
		{http.MethodPost, "/account/timezone"},
	} {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:8080"+tc.path, nil)
		rec := httptest.NewRecorder()
		noneSrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("none mode %s %s = %d, want 404", tc.method, tc.path, rec.Code)
		}
	}

	// 3. password mode without auth.store_file: /account shows effective inherited
	//    zone and explains store_file requirement; POST /account/timezone returns 400.
	pwNoStoreSrv, err := New(Options{
		ListenAddr: "127.0.0.1:8080",
		Auth: config.AuthConfig{
			Mode:         config.AuthModePassword,
			Username:     "admin",
			PasswordHash: fastPasswordHash(t, "test-pass"),
			SessionTTL:   time.Hour,
		},
		Timezone:     berlin,
		PollInterval: 60 * time.Second,
		Store:        st,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New password without store_file: %v", err)
	}
	tok, sess, err := pwNoStoreSrv.sessions.CreateForUser("admin", auth.SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: tok}

	acctRec := httptest.NewRecorder()
	acctReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/account", nil)
	acctReq.AddCookie(cookie)
	pwNoStoreSrv.Handler().ServeHTTP(acctRec, acctReq)
	if acctRec.Code != http.StatusOK {
		t.Fatalf("GET /account without store_file = %d, want 200", acctRec.Code)
	}
	acctBody := acctRec.Body.String()
	if !strings.Contains(acctBody, `Effective time zone: <strong>Europe/Berlin</strong> (inherited from instance default)`) {
		t.Errorf("GET /account without store_file missing effective inherited zone")
	}
	if !strings.Contains(acctBody, `auth.store_file`) {
		t.Errorf("GET /account without store_file missing store_file explanation")
	}
	if strings.Contains(acctBody, `action="/account/timezone"`) {
		t.Errorf("GET /account without store_file should not render writable timezone form")
	}

	postRec := postAccountTimezone(pwNoStoreSrv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {sess.CSRFToken},
		"action":     {"set"},
		"timezone":   {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if postRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /account/timezone without store_file = %d, want 400", postRec.Code)
	}
	if !strings.Contains(postRec.Body.String(), "auth.store_file") {
		t.Errorf("POST /account/timezone without store_file missing clear error message")
	}
}

func TestAccountTimezoneUnchangedRequestsSkipWriteBackupAndAudit(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	srv, storePath, auditBuf := newAccountTimezoneTestServer(t, now, "Europe/Berlin")
	tok, sess, err := srv.sessions.CreateForUser("admin", auth.SessionStateAuthenticated, "password")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: tok}
	post := func(action, zone string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {sess.CSRFToken}, "action": {action}}
		if zone != "" {
			form.Set("timezone", zone)
		}
		return postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, form, "http://localhost:8080", "same-origin")
	}
	backups := func() int {
		m, _ := filepath.Glob(storePath + ".bak-*")
		return len(m)
	}

	before, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	// Clearing an already inherited zone is a no-op.
	if rec := post("clear", ""); rec.Code != http.StatusSeeOther {
		t.Fatalf("clear of inherited zone = %d, want 303", rec.Code)
	}
	after, _ := os.ReadFile(storePath)
	if !bytes.Equal(before, after) || backups() != 0 || len(parseAuditEvents(t, auditBuf)) != 0 {
		t.Fatalf("clearing an inherited zone must not rewrite, back up or audit (backups=%d)", backups())
	}

	// A real change writes once, backs up once and audits once.
	if rec := post("set", "America/New_York"); rec.Code != http.StatusSeeOther {
		t.Fatalf("set = %d, want 303", rec.Code)
	}
	if backups() != 1 || len(parseAuditEvents(t, auditBuf)) != 1 {
		t.Fatalf("real change: backups=%d events=%d, want 1/1", backups(), len(parseAuditEvents(t, auditBuf)))
	}
	before, _ = os.ReadFile(storePath)

	// Setting the same zone again is a no-op.
	rec := post("set", "America/New_York")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account?notice=timezone_updated" {
		t.Fatalf("repeat set = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	after, _ = os.ReadFile(storePath)
	if !bytes.Equal(before, after) || backups() != 1 || len(parseAuditEvents(t, auditBuf)) != 1 {
		t.Fatalf("repeat set must not rewrite, back up or audit (backups=%d)", backups())
	}

	// Validation and CSRF are still enforced for unchanged requests.
	if rec := post("set", "Mars/Olympus"); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid zone = %d, want 400", rec.Code)
	}
	bad := postAccountTimezone(srv, "http://localhost:8080/account/timezone", cookie, url.Values{
		"csrf_token": {"wrong"}, "action": {"set"}, "timezone": {"America/New_York"},
	}, "http://localhost:8080", "same-origin")
	if bad.Code != http.StatusForbidden {
		t.Errorf("bad CSRF on unchanged request = %d, want 403", bad.Code)
	}
}

func TestAccountTimezoneRateLimitPerUserAndRetentionBound(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	srv, storePath, _ := newAccountTimezoneTestServer(t, now, "Europe/Berlin", "alice")
	mk := func(user string) (*http.Cookie, string) {
		tok, sess, err := srv.sessions.CreateForUser(user, auth.SessionStateAuthenticated, "password")
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: sessionCookieName, Value: tok}, sess.CSRFToken
	}
	adminCookie, adminCSRF := mk("admin")
	aliceCookie, aliceCSRF := mk("alice")
	post := func(c *http.Cookie, csrf, zone string) *httptest.ResponseRecorder {
		return postAccountTimezone(srv, "http://localhost:8080/account/timezone", c, url.Values{
			"csrf_token": {csrf}, "action": {"set"}, "timezone": {zone},
		}, "http://localhost:8080", "same-origin")
	}
	zones := []string{"America/New_York", "Asia/Tokyo"}
	for i := 0; i < accountTimezoneRateLimit; i++ {
		if rec := post(adminCookie, adminCSRF, zones[i%2]); rec.Code != http.StatusSeeOther {
			t.Fatalf("request %d = %d, want 303", i+1, rec.Code)
		}
	}
	rec := post(adminCookie, adminCSRF, zones[0])
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit request = %d, want 429", rec.Code)
	}
	if ra, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || ra < 1 {
		t.Errorf("Retry-After = %q, want positive seconds", rec.Header().Get("Retry-After"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("429 must not be cacheable, Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	// Another user's limit is independent.
	if rec := post(aliceCookie, aliceCSRF, "Asia/Tokyo"); rec.Code != http.StatusSeeOther {
		t.Errorf("alice request while admin limited = %d, want 303", rec.Code)
	}
	// Retention: 11 real writes never leave more than 3 recent backups.
	backups, _ := filepath.Glob(storePath + ".bak-*")
	if len(backups) != 3 {
		t.Errorf("backups after many writes = %d, want 3: %v", len(backups), backups)
	}
}

func TestUserRateLimiterBoundedAndWindowed(t *testing.T) {
	var l userRateLimiter
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if ok, _ := l.allow("a", now, 2, time.Minute); !ok {
			t.Fatalf("request %d denied", i)
		}
	}
	if ok, wait := l.allow("a", now.Add(10*time.Second), 2, time.Minute); ok || wait != 50*time.Second {
		t.Fatalf("third request ok=%v wait=%v, want denied/50s", ok, wait)
	}
	if ok, _ := l.allow("a", now.Add(time.Minute), 2, time.Minute); !ok {
		t.Fatal("window did not reset")
	}
	for i := 0; i < userRateMaxTracked*3; i++ {
		l.allow(fmt.Sprintf("user-%d", i), now, 1, time.Minute)
	}
	if len(l.buckets) > userRateMaxTracked {
		t.Fatalf("tracked %d users, want <= %d", len(l.buckets), userRateMaxTracked)
	}
}
