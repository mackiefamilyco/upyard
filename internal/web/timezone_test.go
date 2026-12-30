package web

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
		exp := wantByUser[username]
		if wall {
			// Wall mode always uses the instance zone (admin's inherited Europe/Berlin).
			exp = wantByUser["admin"]
		}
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
	if got := defaultSrv.effectiveTimezone(nil, nil, false); got != time.UTC {
		t.Errorf("default timezone = %v, want UTC", got)
	}

	// 2. Anonymous, empty-username, unknown-user, invalid in-memory timezone,
	//    and wall-mode requests all fall back cleanly to the instance zone.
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

	if got := srv.effectiveTimezone(nil, doc, false); got != berlin {
		t.Errorf("anonymous fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: ""}, doc, false); got != berlin {
		t.Errorf("empty username fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: "ghost"}, doc, false); got != berlin {
		t.Errorf("unknown user fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: "broken"}, doc, false); got != berlin {
		t.Errorf("invalid timezone fallback = %v, want Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: "alice"}, doc, true); got != berlin {
		t.Errorf("wall mode = %v, want instance zone Europe/Berlin", got)
	}
	if got := srv.effectiveTimezone(&auth.Session{Username: "alice"}, doc, false); got.String() != "America/New_York" {
		t.Errorf("valid user override = %v, want America/New_York", got)
	}
}
