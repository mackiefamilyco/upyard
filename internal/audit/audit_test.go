package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTruncateIP(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"203.0.113.42:54321", "203.0.113.0/24"},
		{"192.0.2.1", "192.0.2.0/24"},
		{"[::ffff:198.51.100.77]:443", "198.51.100.0/24"},
		{"[2001:db8:1234:5678::1]:8080", "2001:db8:1234::/48"},
		{"2001:db8:abcd:ef01:2345:6789:abcd:ef01", "2001:db8:abcd::/48"},
		{"[::1]:1234", "::/48"},
		{"127.0.0.1:8080", "127.0.0.0/24"},
		{"", "unknown"},
		{"not-an-ip", "unknown"},
	}
	for _, tc := range cases {
		if got := TruncateIP(tc.in); got != tc.want {
			t.Errorf("TruncateIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAuditLoggerAppendOnlyPermissionsRetentionAndRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// Reject retention below 90-day floor.
	if _, err := New(Options{FilePath: logPath, RetentionDays: 30}); err == nil {
		t.Fatal("expected error when RetentionDays < 90")
	}

	var stderrBuf bytes.Buffer
	l, err := New(Options{
		FilePath:      logPath,
		Stderr:        &stderrBuf,
		RetentionDays: 90,
		MaxFileBytes:  4096,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	defer func() { _ = l.Close() }()

	// Verify 0600 permissions.
	info, err := os.Stat(logPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// Emit an event and verify both file and stderr receive it without full IP.
	if err := l.Log(Event{
		Event:     EventLoginSuccess,
		Outcome:   "success",
		Username:  "admin",
		ClientNet: TruncateIP("203.0.113.42:5555"),
		Details:   map[string]any{"method": "password"},
	}); err != nil {
		t.Fatalf("Log: %v", err)
	}
	if strings.Contains(stderrBuf.String(), "203.0.113.42") {
		t.Fatal("stderr leaked full IP address")
	}
	if !strings.Contains(stderrBuf.String(), "203.0.113.0/24") {
		t.Fatalf("stderr missing truncated IP /24: %s", stderrBuf.String())
	}

	// Rotate creates archive; entries younger than 90 days must NOT be deleted.
	archive1, err := l.Rotate()
	if err != nil || archive1 == "" {
		t.Fatalf("Rotate 1: archive=%q err=%v", archive1, err)
	}
	if info, err := os.Stat(archive1); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive1 mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// Advance 89 days -> archive1 must STILL be retained (younger than 90-day floor).
	now = now.Add(89 * 24 * time.Hour)
	if err := l.Log(Event{Event: EventSessionRevoked, Outcome: "info", Username: "admin"}); err != nil {
		t.Fatal(err)
	}
	deleted, err := l.PruneExpired()
	if err != nil || deleted != 0 {
		t.Fatalf("PruneExpired at 89 days: deleted=%d err=%v, want 0", deleted, err)
	}
	if _, err := os.Stat(archive1); err != nil {
		t.Fatalf("archive1 was prematurely deleted at 89 days: %v", err)
	}

	// Advance 2 more days (total 91 days since archive1) -> archive1 may now be pruned.
	now = now.Add(2 * 24 * time.Hour)
	deleted, err = l.PruneExpired()
	if err != nil || deleted != 1 {
		t.Fatalf("PruneExpired at 91 days: deleted=%d err=%v, want 1", deleted, err)
	}
	if _, err := os.Stat(archive1); !os.IsNotExist(err) {
		t.Fatalf("archive1 should have been pruned after 91 days: err=%v", err)
	}

	// Active log file still has its entry (appended cleanly).
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), EventSessionRevoked) {
		t.Errorf("active audit log missing appended event: %s", string(data))
	}
}

func TestAuditLoggerRejectsInsecurePermissions(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit-bad.log")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{FilePath: logPath}); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("expected insecure permissions error, got %v", err)
	}
}

func TestAuditConfigLoadAndDiffNoSecrets(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	var stderrBuf bytes.Buffer
	l, err := New(Options{
		FilePath:      logPath,
		Stderr:        &stderrBuf,
		RetentionDays: 90,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	snap1 := ConfigSnapshot{
		ListenAddr:         "127.0.0.1:8080",
		AuthMode:           "password",
		AuthUsername:       "admin",
		AuthStoreKeyFile:   "/etc/upyard/store.key",
		AuthStoreKeyDigest: DigestSecret("store_key", "super-secret-store-key-1"),
		AuditRetentionDays: 90,
		Instances: []InstanceSnapshot{
			{
				Name:         "k1",
				URL:          "https://k1.example.com",
				APIKeySource: "file:/etc/upyard/k1.key",
				APIKeyDigest: DigestSecret("instance:k1", "uk2_super_secret_api_key_1"),
			},
		},
	}
	if err := l.RecordConfigLoad(snap1); err != nil {
		t.Fatal(err)
	}

	// Modify key, add instance k2, remove nothing.
	now = now.Add(time.Minute)
	snap2 := snap1
	snap2.AuthStoreKeyDigest = DigestSecret("store_key", "super-secret-store-key-2")
	snap2.Instances = []InstanceSnapshot{
		{
			Name:         "k1",
			URL:          "https://k1.example.com",
			APIKeySource: "file:/etc/upyard/k1.key",
			APIKeyDigest: DigestSecret("instance:k1", "uk2_super_secret_api_key_ROTATED"),
		},
		{
			Name:         "k2",
			URL:          "https://k2.example.com",
			APIKeySource: "file:/etc/upyard/k2.key",
			APIKeyDigest: DigestSecret("instance:k2", "uk2_super_secret_api_key_2"),
		},
	}
	if err := l.RecordConfigLoad(snap2); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, secretVal := range []string{
		"super-secret-store-key-1",
		"super-secret-store-key-2",
		"uk2_super_secret_api_key_1",
		"uk2_super_secret_api_key_ROTATED",
		"uk2_super_secret_api_key_2",
	} {
		if strings.Contains(text, secretVal) {
			t.Fatalf("audit log leaked secret value %q", secretVal)
		}
	}

	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit lines (load1, changed, load2), got %d:\n%s", len(lines), text)
	}
	var changedEv Event
	if err := json.Unmarshal([]byte(lines[1]), &changedEv); err != nil {
		t.Fatalf("unmarshal changed event: %v", err)
	}
	if changedEv.Event != EventConfigChanged {
		t.Fatalf("line 2 event = %q, want %q", changedEv.Event, EventConfigChanged)
	}
	if changedEv.Details["auth_store_key_rotated"] != true {
		t.Errorf("expected auth_store_key_rotated=true, got %+v", changedEv.Details)
	}
	if !strings.Contains(lines[1], `"instances_added":["k2"]`) {
		t.Errorf("expected instances_added=[k2], got %s", lines[1])
	}
	if !strings.Contains(lines[1], `"instance_keys_changed":["k1"]`) {
		t.Errorf("expected instance_keys_changed=[k1], got %s", lines[1])
	}
}

func TestDiffConfigTreatsEmptyTimezonesAsUTC(t *testing.T) {
	base := ConfigSnapshot{
		ListenAddr:         "127.0.0.1:8080",
		AuthMode:           "password",
		AuthUsername:       "admin",
		AuditRetentionDays: 90,
		Instances: []InstanceSnapshot{
			{
				Name:         "k1",
				URL:          "https://k1.example.com",
				APIKeySource: "file:/etc/upyard/k1.key",
				APIKeyDigest: DigestSecret("instance:k1", "test-key"),
			},
		},
	}

	// Legacy snapshot (empty timezone/log_timezone) vs upgraded default ("UTC")
	// must not produce a spurious config_changed diff in either direction.
	withUTC := base
	withUTC.Timezone = "UTC"
	withUTC.LogTimezone = "UTC"

	if diff := DiffConfig(base, withUTC); len(diff) != 0 {
		t.Fatalf("DiffConfig(legacy empty, UTC) = %v, want empty", diff)
	}
	if diff := DiffConfig(withUTC, base); len(diff) != 0 {
		t.Fatalf("DiffConfig(UTC, legacy empty) = %v, want empty", diff)
	}

	// Changing from a legacy empty snapshot to a non-UTC zone records "UTC" as
	// the prior effective value and leaves an unchanged UTC field out of diff.
	withBerlin := base
	withBerlin.Timezone = "Europe/Berlin"
	withBerlin.LogTimezone = "UTC"

	diff := DiffConfig(base, withBerlin)
	if len(diff) != 1 {
		t.Fatalf("DiffConfig(legacy empty, Europe/Berlin+UTC) = %v, want only timezone diff", diff)
	}
	tzDiff, ok := diff["timezone"].(map[string]string)
	if !ok || tzDiff["from"] != "UTC" || tzDiff["to"] != "Europe/Berlin" {
		t.Fatalf("timezone diff = %v, want from=UTC to=Europe/Berlin", diff["timezone"])
	}

	// Changing both fields from a legacy empty snapshot to non-UTC zones.
	withBoth := base
	withBoth.Timezone = "Europe/Berlin"
	withBoth.LogTimezone = "America/New_York"

	diff = DiffConfig(base, withBoth)
	if len(diff) != 2 {
		t.Fatalf("DiffConfig(legacy empty, non-UTC both) = %v, want 2 entries", diff)
	}
	if got, ok := diff["timezone"].(map[string]string); !ok || got["from"] != "UTC" || got["to"] != "Europe/Berlin" {
		t.Fatalf("timezone diff = %v, want from=UTC to=Europe/Berlin", diff["timezone"])
	}
	if got, ok := diff["log_timezone"].(map[string]string); !ok || got["from"] != "UTC" || got["to"] != "America/New_York" {
		t.Fatalf("log_timezone diff = %v, want from=UTC to=America/New_York", diff["log_timezone"])
	}

	// Reversing from non-UTC back to an empty snapshot treats empty as "UTC".
	diff = DiffConfig(withBoth, base)
	if len(diff) != 2 {
		t.Fatalf("DiffConfig(non-UTC both, legacy empty) = %v, want 2 entries", diff)
	}
	if got, ok := diff["timezone"].(map[string]string); !ok || got["from"] != "Europe/Berlin" || got["to"] != "UTC" {
		t.Fatalf("timezone diff = %v, want from=Europe/Berlin to=UTC", diff["timezone"])
	}
	if got, ok := diff["log_timezone"].(map[string]string); !ok || got["from"] != "America/New_York" || got["to"] != "UTC" {
		t.Fatalf("log_timezone diff = %v, want from=America/New_York to=UTC", diff["log_timezone"])
	}
}

func TestRecordConfigLoadUpgradeFromLegacyAuditLogNoSpuriousDiff(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")

	// Seed an existing 0600 audit log with a pre-upgrade config_loaded event
	// that predates the timezone and log_timezone snapshot fields.
	digest := DigestSecret("instance:k1", "test-key")
	legacyLine := `{"timestamp":"2026-12-28T12:00:00Z","event":"config_loaded","outcome":"success","details":{"snapshot":{"listen_addr":"127.0.0.1:8080","auth_mode":"password","auth_username":"admin","passkeys_enabled":false,"audit_retention_days":90,"update_check":false,"instances":[{"name":"k1","url":"https://k1.example.com","allow_http":false,"api_key_source":"file:/etc/upyard/k1.key","api_key_digest":"` + digest + `"}]}}}`
	if err := os.WriteFile(logPath, []byte(legacyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	var stderrBuf bytes.Buffer
	l, err := New(Options{
		FilePath:      logPath,
		Stderr:        &stderrBuf,
		RetentionDays: 90,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	defer func() { _ = l.Close() }()

	upgradedSnap := ConfigSnapshot{
		ListenAddr:         "127.0.0.1:8080",
		AuthMode:           "password",
		AuthUsername:       "admin",
		AuditRetentionDays: 90,
		Timezone:           "UTC",
		LogTimezone:        "UTC",
		Instances: []InstanceSnapshot{
			{
				Name:         "k1",
				URL:          "https://k1.example.com",
				APIKeySource: "file:/etc/upyard/k1.key",
				APIKeyDigest: digest,
			},
		},
	}
	if err := l.RecordConfigLoad(upgradedSnap); err != nil {
		t.Fatalf("RecordConfigLoad (default UTC): %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 audit lines (legacy load + upgraded load, no config_changed), got %d:\n%s", len(lines), string(raw))
	}
	if lines[0] != legacyLine {
		t.Fatalf("existing audit entry was modified:\ngot:  %s\nwant: %s", lines[0], legacyLine)
	}
	var secondEv Event
	if err := json.Unmarshal([]byte(lines[1]), &secondEv); err != nil {
		t.Fatalf("unmarshal second line: %v", err)
	}
	if secondEv.Event != EventConfigLoaded {
		t.Fatalf("line 2 event = %q, want %q", secondEv.Event, EventConfigLoaded)
	}

	// A genuine subsequent timezone change still logs config_changed.
	now = now.Add(time.Minute)
	changedSnap := upgradedSnap
	changedSnap.Timezone = "Europe/Berlin"
	if err := l.RecordConfigLoad(changedSnap); err != nil {
		t.Fatalf("RecordConfigLoad (Europe/Berlin): %v", err)
	}

	raw, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 audit lines after timezone change, got %d:\n%s", len(lines), string(raw))
	}
	var changedEv Event
	if err := json.Unmarshal([]byte(lines[2]), &changedEv); err != nil {
		t.Fatalf("unmarshal changed event: %v", err)
	}
	if changedEv.Event != EventConfigChanged {
		t.Fatalf("line 3 event = %q, want %q", changedEv.Event, EventConfigChanged)
	}
	if _, hasLogTZ := changedEv.Details["log_timezone"]; hasLogTZ {
		t.Errorf("unexpected log_timezone diff in %+v", changedEv.Details)
	}
	tzRaw, ok := changedEv.Details["timezone"].(map[string]any)
	if !ok || tzRaw["from"] != "UTC" || tzRaw["to"] != "Europe/Berlin" {
		t.Errorf("timezone diff = %+v, want from=UTC to=Europe/Berlin", changedEv.Details["timezone"])
	}
}

func TestCurrentActor(t *testing.T) {
	a := CurrentActor()
	if a.OSUser == "" {
		t.Error("expected non-empty OSUser")
	}
	if a.OSUID != os.Getuid() {
		t.Errorf("OSUID = %d, want %d", a.OSUID, os.Getuid())
	}
}

func TestDiffConfigAlerts(t *testing.T) {
	dest := AlertDestinationSnapshot{Label: "chat", Type: "discord", IncludeMonitorNames: true, URLFile: "/run/secrets/hook"}
	on := func(d ...AlertDestinationSnapshot) ConfigSnapshot {
		return ConfigSnapshot{Alerts: &AlertsSnapshot{Enabled: true, QueueSize: 100, MaxPerPeriod: 20, Period: "1h0m0s", Destinations: d}}
	}
	off := ConfigSnapshot{}

	if d := DiffConfig(off, ConfigSnapshot{Alerts: &AlertsSnapshot{}}); len(d) != 0 {
		t.Fatalf("absent vs disabled = %v, want empty", d)
	}
	if d := DiffConfig(off, off); len(d) != 0 {
		t.Fatalf("off vs off = %v", d)
	}
	d := DiffConfig(off, on(dest))
	if got, ok := d["alerts_enabled"].(map[string]bool); !ok || got["from"] || !got["to"] {
		t.Fatalf("enable diff = %v", d)
	}
	if d := DiffConfig(on(dest), off); d["alerts_enabled"] == nil {
		t.Fatalf("disable diff = %v", d)
	}
	changed := dest
	changed.Label = "chat2"
	d = DiffConfig(on(dest), on(changed))
	if d["alert_destinations_added"] == nil || d["alert_destinations_removed"] == nil {
		t.Fatalf("label change diff = %v", d)
	}
	changed = dest
	changed.IncludeMonitorNames = false
	if d = DiffConfig(on(dest), on(changed)); d["alert_destinations_changed"] == nil {
		t.Fatalf("option diff = %v", d)
	}
	lim := on(dest)
	lim.Alerts.MaxPerPeriod = 5
	if d = DiffConfig(on(dest), lim); d["alerts_limits_changed"] != true {
		t.Fatalf("limits diff = %v", d)
	}
	if d = DiffConfig(on(dest), on(dest)); len(d) != 0 {
		t.Fatalf("same = %v", d)
	}
}

func TestRecordConfigLoadLegacyLogWithAlertsDisabledNoSpuriousDiff(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	legacy := `{"timestamp":"2026-12-28T12:00:00Z","event":"config_loaded","outcome":"success","details":{"snapshot":{"listen_addr":"127.0.0.1:8080","auth_mode":"password","passkeys_enabled":false,"audit_retention_days":90,"update_check":false,"timezone":"UTC","log_timezone":"UTC","instances":[]}}}`
	if err := os.WriteFile(logPath, []byte(legacy+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	l, err := New(Options{FilePath: logPath, Stderr: &buf, RetentionDays: 90, Now: func() time.Time { return time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	snap := ConfigSnapshot{ListenAddr: "127.0.0.1:8080", AuthMode: "password", AuditRetentionDays: 90, Timezone: "UTC", LogTimezone: "UTC", Instances: []InstanceSnapshot{}, Alerts: &AlertsSnapshot{}}
	if err := l.RecordConfigLoad(snap); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(logPath)
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 2 || strings.Contains(string(raw), "config_changed") {
		t.Fatalf("spurious change:\n%s", raw)
	}
}
