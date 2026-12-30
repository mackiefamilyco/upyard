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

func TestCurrentActor(t *testing.T) {
	a := CurrentActor()
	if a.OSUser == "" {
		t.Error("expected non-empty OSUser")
	}
	if a.OSUID != os.Getuid() {
		t.Errorf("OSUID = %d, want %d", a.OSUID, os.Getuid())
	}
}
