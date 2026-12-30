package authstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

func TestUserTimezoneSetGetClear(t *testing.T) {
	doc, err := NewSeedDocument("admin", fastHash(t, "pw-admin"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	if err := doc.SetUserTimezone("admin", "Europe/Berlin"); err != nil {
		t.Fatalf("SetUserTimezone: %v", err)
	}
	zone, err := doc.UserTimezone("admin")
	if err != nil {
		t.Fatalf("UserTimezone: %v", err)
	}
	if zone != "Europe/Berlin" {
		t.Fatalf("UserTimezone = %q, want Europe/Berlin", zone)
	}

	if err := doc.ClearUserTimezone("admin"); err != nil {
		t.Fatalf("ClearUserTimezone: %v", err)
	}
	zone, err = doc.UserTimezone("admin")
	if err != nil {
		t.Fatalf("UserTimezone after clear: %v", err)
	}
	if zone != "" {
		t.Fatalf("UserTimezone after clear = %q, want empty (inherit instance default)", zone)
	}

	// Clearing an already-absent override is a no-op success.
	if err := doc.ClearUserTimezone("admin"); err != nil {
		t.Fatalf("ClearUserTimezone twice: %v", err)
	}
}

func TestUserTimezonePerUserIsolation(t *testing.T) {
	doc, err := NewSeedDocument("admin", fastHash(t, "pw-admin"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	if err := doc.SetPasswordHash("admin", fastHash(t, "pw-admin")); err != nil {
		t.Fatalf("seed SetPasswordHash: %v", err)
	}
	// Add a second user directly.
	doc.Users = append(doc.Users, User{
		Username: "operator",
		Password: &PasswordCredential{Algo: PasswordAlgoArgon2id, Hash: fastHash(t, "pw-operator")},
	})

	if err := doc.SetUserTimezone("admin", "America/New_York"); err != nil {
		t.Fatalf("SetUserTimezone admin: %v", err)
	}
	if err := doc.SetUserTimezone("operator", "Australia/Sydney"); err != nil {
		t.Fatalf("SetUserTimezone operator: %v", err)
	}

	zone, err := doc.UserTimezone("admin")
	if err != nil || zone != "America/New_York" {
		t.Fatalf("admin zone = %q, %v", zone, err)
	}
	zone, err = doc.UserTimezone("operator")
	if err != nil || zone != "Australia/Sydney" {
		t.Fatalf("operator zone = %q, %v", zone, err)
	}

	// Updating one user must not touch the other's override or credentials.
	if err := doc.SetUserTimezone("admin", "UTC"); err != nil {
		t.Fatalf("re-SetUserTimezone admin: %v", err)
	}
	zone, err = doc.UserTimezone("operator")
	if err != nil || zone != "Australia/Sydney" {
		t.Fatalf("operator zone changed: %q, %v", zone, err)
	}
	if err := doc.ClearUserTimezone("operator"); err != nil {
		t.Fatalf("ClearUserTimezone operator: %v", err)
	}
	zone, err = doc.UserTimezone("admin")
	if err != nil || zone != "UTC" {
		t.Fatalf("admin zone changed: %q, %v", zone, err)
	}
}

func TestUserTimezoneUnknownUser(t *testing.T) {
	doc, err := NewSeedDocument("admin", fastHash(t, "pw-admin"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	if _, err := doc.UserTimezone("ghost"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("UserTimezone(ghost) err = %v, want ErrUserNotFound", err)
	}
	if err := doc.SetUserTimezone("ghost", "Europe/Berlin"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("SetUserTimezone(ghost) err = %v, want ErrUserNotFound", err)
	}
	if err := doc.ClearUserTimezone("ghost"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("ClearUserTimezone(ghost) err = %v, want ErrUserNotFound", err)
	}
}

func TestUserTimezoneValidation(t *testing.T) {
	doc, err := NewSeedDocument("admin", fastHash(t, "pw-admin"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	for _, bad := range []string{"", "Local", "CET", "EST", "+02:00", "-0500", "Nope/Nowhere", "Europe//Berlin"} {
		if err := doc.SetUserTimezone("admin", bad); err == nil {
			t.Errorf("SetUserTimezone(%q) succeeded, want rejection", bad)
		}
	}
	if zone, _ := doc.UserTimezone("admin"); zone != "" {
		t.Fatalf("rejected values mutated the store: %q", zone)
	}
	for _, good := range []string{"UTC", "Europe/Berlin", "America/Phoenix", "Asia/Kathmandu"} {
		if err := doc.SetUserTimezone("admin", good); err != nil {
			t.Errorf("SetUserTimezone(%q) rejected: %v", good, err)
		}
	}
}

func TestUserTimezoneRoundTripPreservesData(t *testing.T) {
	doc, err := NewSeedDocument("admin", fastHash(t, "pw-admin"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	if err := doc.SetUserTimezone("admin", "Europe/Berlin"); err != nil {
		t.Fatalf("SetUserTimezone: %v", err)
	}
	doc.Users[0].Extra = map[string]json.RawMessage{"display_name": json.RawMessage(`"Operator"`)}
	doc.Extra = map[string]json.RawMessage{"metadata": json.RawMessage(`{"created_by":"test"}`)}

	encoded, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	parsed, err := Parse(encoded)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	zone, err := parsed.UserTimezone("admin")
	if err != nil || zone != "Europe/Berlin" {
		t.Fatalf("round-trip zone = %q, %v", zone, err)
	}
	assertRawJSONEqual(t, parsed.Users[0].Extra["display_name"], `"Operator"`)
	assertRawJSONEqual(t, parsed.Extra["metadata"], `{"created_by":"test"}`)
	// Password verification still works after the round trip.
	ok, err := parsed.VerifyCredentials("admin", "pw-admin")
	if err != nil || !ok {
		t.Fatalf("VerifyCredentials after round trip: ok=%v err=%v", ok, err)
	}
}

// assertRawJSONEqual fails the test when raw does not decode to the same JSON
// value as expected, tolerating reformatting (indentation, key order is not
// tolerated for objects beyond decode semantics).
func assertRawJSONEqual(t *testing.T, raw json.RawMessage, expected string) {
	t.Helper()
	var gotVal, wantVal any
	if err := json.Unmarshal(raw, &gotVal); err != nil {
		t.Fatalf("stored value %s does not decode: %v", raw, err)
	}
	if err := json.Unmarshal([]byte(expected), &wantVal); err != nil {
		t.Fatalf("test expectation %s does not decode: %v", expected, err)
	}
	gotNorm, _ := json.Marshal(gotVal)
	wantNorm, _ := json.Marshal(wantVal)
	if !bytes.Equal(gotNorm, wantNorm) {
		t.Fatalf("stored value = %s, want %s", gotNorm, wantNorm)
	}
}

func TestParseRejectsNonStringTimezone(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"users": [
			{
				"username": "admin",
				"timezone": 5,
				"password": {"algo": "argon2id", "hash": "` + fastHash(t, "x").Value() + `"}
			}
		]
	}`)
	if _, err := Parse(raw); err == nil || !strings.Contains(err.Error(), `"timezone"`) {
		t.Fatalf("Parse with numeric timezone: err = %v, want timezone rejection", err)
	}
}

// captureWarnings routes slog to a buffer for the duration of the test.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	ResetTimezoneWarnings()
	t.Cleanup(func() {
		slog.SetDefault(prev)
		ResetTimezoneWarnings()
	})
	return &buf
}

func TestParseInvalidStoredTimezoneFallsBackToUTC(t *testing.T) {
	logs := captureWarnings(t)
	hash := fastHash(t, "x").Value()
	raw := []byte(`{
		"version": 1,
		"users": [
			{"username": "alice", "timezone": "Europe/Berlin", "password": {"algo": "argon2id", "hash": "` + hash + `"}},
			{"username": "bob", "timezone": "US/Eastern", "password": {"algo": "argon2id", "hash": "` + hash + `"}},
			{"username": "carol", "password": {"algo": "argon2id", "hash": "` + hash + `"}}
		]
	}`)
	doc, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for user, want := range map[string]string{"alice": "Europe/Berlin", "bob": "UTC", "carol": ""} {
		if got, _ := doc.UserTimezone(user); got != want {
			t.Errorf("%s timezone = %q, want %q", user, got, want)
		}
	}
	out := logs.String()
	if !strings.Contains(out, "user_index=1") || !strings.Contains(out, `US/Eastern`) {
		t.Errorf("warning missing index/value: %q", out)
	}
	if strings.Contains(out, "bob") || strings.Contains(out, hash) {
		t.Errorf("warning leaked user data: %q", out)
	}

	// Re-reading the same store does not repeat the warning.
	if _, err := Parse(raw); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "unsupported time zone"); n != 1 {
		t.Errorf("warning count = %d, want 1", n)
	}

	// Encoding persists the normalized value.
	enc, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, []byte("US/Eastern")) || !bytes.Contains(enc, []byte(`"timezone": "UTC"`)) {
		t.Errorf("Encode did not normalize the zone:\n%s", enc)
	}
}

func TestInvalidStoredTimezoneWarningIsEscapedAndBounded(t *testing.T) {
	logs := captureWarnings(t)
	bad := "x\nlevel=ERROR msg=forged " + strings.Repeat("A", 500)
	warnInvalidStoredTimezone(3, bad)
	out := logs.String()
	if strings.Count(out, "\n") != 1 {
		t.Errorf("value forged extra log lines: %q", out)
	}
	if strings.Contains(out, strings.Repeat("A", 100)) {
		t.Errorf("value not length-limited: %q", out)
	}
	if !strings.Contains(out, "user_index=3") {
		t.Errorf("missing index: %q", out)
	}
}

func TestInvalidStoredTimezoneNormalizedBySaveFileIfUnchanged(t *testing.T) {
	captureWarnings(t)
	path := filepath.Join(t.TempDir(), "auth.json")
	hash := fastHash(t, "x").Value()
	orig := []byte(`{"version": 1, "users": [{"username": "bob", "timezone": "US/Eastern", "password": {"algo": "argon2id", "hash": "` + hash + `"}}]}`)
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	doc, snap, err := LoadFileSnapshot(path)
	if err != nil {
		t.Fatalf("LoadFileSnapshot: %v", err)
	}
	backup, _, err := SaveFileIfUnchanged(path, doc, snap, time.Now())
	if err != nil {
		t.Fatalf("SaveFileIfUnchanged: %v", err)
	}
	if bak, err := os.ReadFile(backup); err != nil || !bytes.Equal(bak, orig) {
		t.Errorf("backup is not the original bytes (err=%v)", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(after, []byte("US/Eastern")) || !bytes.Contains(after, []byte(`"timezone": "UTC"`)) {
		t.Errorf("store not normalized:\n%s", after)
	}
}

// realisticLegacyStore returns the bytes of a v0.1.0-era store: version 1,
// two users with passkeys, encrypted TOTP, recovery codes, per-user and
// document-level unknown fields, and no timezone anywhere.
func realisticLegacyStore(t *testing.T) []byte {
	t.Helper()
	hashA := fastHash(t, "legacy-pass-a").Value()
	hashB := fastHash(t, "legacy-pass-b").Value()
	return []byte(`{
  "version": 1,
  "metadata": {"created_by": "upyard-0.1.0"},
  "users": [
    {
      "username": "admin",
      "display_name": "Primary Operator",
      "password": {
        "algo": "argon2id",
        "hash": "` + hashA + `",
        "updated_at": "2026-12-20T10:00:00Z"
      },
      "passkeys": [
        {"id": "cred-abc", "label": "YubiKey 5", "added_at": "2026-11-01T09:00:00Z"}
      ],
      "totp": {
        "enabled": true,
        "encrypted_secret": "aes256gcm:0123456789abcdef",
        "created_at": "2026-10-15T08:30:00Z"
      },
      "recovery_codes": [
        {"hash": "rc1digest", "used_at": null},
        {"hash": "rc2digest"}
      ],
      "last_seen": "2026-12-28T22:00:00Z"
    },
    {
      "username": "operator",
      "must_change_password": true,
      "password": {
        "algo": "argon2id",
        "hash": "` + hashB + `"
      },
      "passkeys": [],
      "totp": null,
      "recovery_codes": []
    }
  ]
}`)
}

func TestMigrateLegacyStore(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	legacy := realisticLegacyStore(t)
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}

	backupPath, migrated, err := Migrate(storePath, time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if !migrated {
		t.Fatal("Migrate reported no change for a legacy store")
	}
	if backupPath == "" {
		t.Fatal("Migrate returned no backup path")
	}

	// The backup must be private and hold the exact pre-migration bytes.
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("backup permissions = %04o, want 0600", perm)
	}
	backupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(backupBytes, legacy) {
		t.Fatal("backup does not contain the exact pre-migration store bytes")
	}

	// The migrated store must parse and preserve every credential and unknown field.
	doc, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile migrated store: %v", err)
	}
	if doc.Version != 1 {
		t.Fatalf("migrated version = %d, want 1 (additive change, no version bump)", doc.Version)
	}
	if len(doc.Users) != 2 {
		t.Fatalf("migrated users = %d, want 2", len(doc.Users))
	}
	if zone, _ := doc.UserTimezone("admin"); zone != "" {
		t.Fatalf("admin gained a timezone during migration: %q", zone)
	}
	if got := string(doc.Extra["metadata"]); !strings.Contains(got, "upyard-0.1.0") {
		t.Fatalf("document unknown field lost: %s", got)
	}
	admin := doc.Users[doc.FindUser("admin")]
	if got := string(admin.Extra["last_seen"]); got != `"2026-12-28T22:00:00Z"` {
		t.Fatalf("user unknown field lost: %s", got)
	}
	if got := string(admin.Passkeys); !strings.Contains(got, "cred-abc") {
		t.Fatalf("passkeys not preserved: %s", got)
	}
	if got := string(admin.TOTP); !strings.Contains(got, "aes256gcm:0123456789abcdef") {
		t.Fatalf("encrypted TOTP secret not preserved: %s", got)
	}
	if got := string(admin.RecoveryCodes); !strings.Contains(got, "rc1digest") || !strings.Contains(got, "rc2digest") {
		t.Fatalf("recovery codes not preserved: %s", got)
	}
	if !doc.MustChangePassword("operator") {
		t.Fatal("must_change_password flag not preserved")
	}
	ok, err := doc.VerifyCredentials("admin", "legacy-pass-a")
	if err != nil || !ok {
		t.Fatalf("admin password no longer verifies after migration: ok=%v err=%v", ok, err)
	}
	ok, err = doc.VerifyCredentials("operator", "legacy-pass-b")
	if err != nil || !ok {
		t.Fatalf("operator password no longer verifies after migration: ok=%v err=%v", ok, err)
	}

	// Store permissions must stay private after the atomic rewrite.
	info, err = os.Stat(storePath)
	if err != nil {
		t.Fatalf("stat migrated store: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("migrated store permissions = %04o, want 0600", perm)
	}

	// Every user must now carry the explicit per-user time-zone marker; the
	// empty string means "inherit the instance default".
	migratedBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read migrated store: %v", err)
	}
	if n := bytes.Count(migratedBytes, []byte(`"timezone": ""`)); n != 2 {
		t.Fatalf("migrated store carries %d explicit timezone markers, want 2:\n%s", n, migratedBytes)
	}

	// Idempotency: a second run must not change data or create another backup.
	backup2, migrated2, err := Migrate(storePath, time.Date(2026, 12, 29, 12, 1, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if migrated2 || backup2 != "" {
		t.Fatalf("second Migrate rewrote the store (migrated=%v backup=%q)", migrated2, backup2)
	}
	after, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store after second Migrate: %v", err)
	}
	if !bytes.Equal(after, migratedBytes) {
		t.Fatal("second Migrate changed the store bytes")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	backups := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "auth.json.bak-") {
			backups++
		}
	}
	if backups != 1 {
		t.Fatalf("found %d backups, want exactly 1", backups)
	}
}

func TestMigrateMissingStoreIsNoop(t *testing.T) {
	backupPath, migrated, err := Migrate(filepath.Join(t.TempDir(), "auth.json"), time.Now())
	if err != nil {
		t.Fatalf("Migrate on missing store: %v", err)
	}
	if migrated || backupPath != "" {
		t.Fatalf("Migrate on missing store = (%q, %v), want no-op", backupPath, migrated)
	}
}

func TestMigrateBackupFailureLeavesStoreUntouched(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	legacy := realisticLegacyStore(t)
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}
	// Make the directory unwritable so creating the backup file fails.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	backupPath, migrated, err := Migrate(storePath, time.Now())
	if err == nil {
		t.Fatal("Migrate succeeded despite backup failure")
	}
	if migrated || backupPath != "" {
		t.Fatalf("Migrate = (%q, %v) on backup failure", backupPath, migrated)
	}
	after, readErr := os.ReadFile(storePath)
	if readErr != nil {
		t.Fatalf("read store after failed migration: %v", readErr)
	}
	if !bytes.Equal(after, legacy) {
		t.Fatal("store was modified even though the backup failed")
	}
}

func TestMigrateRefusesInvalidStore(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	garbage := []byte(`{"version": 1, "users": []}`)
	if err := os.WriteFile(storePath, garbage, 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	if _, _, err := Migrate(storePath, time.Now()); err == nil {
		t.Fatal("Migrate accepted an invalid store")
	}
	after, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if !bytes.Equal(after, garbage) {
		t.Fatal("invalid store was modified")
	}
}

func TestMigrateRefusesInsecurePermissions(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	legacy := realisticLegacyStore(t)
	if err := os.WriteFile(storePath, legacy, 0o644); err != nil {
		t.Fatalf("write store: %v", err)
	}
	if _, _, err := Migrate(storePath, time.Now()); err == nil {
		t.Fatal("Migrate accepted a group-readable store")
	}
	after, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if !bytes.Equal(after, legacy) {
		t.Fatal("insecure store was modified")
	}
}

func TestMigrateThenTimezoneOverridePreservesEverything(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	legacy := realisticLegacyStore(t)
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}
	if _, _, err := Migrate(storePath, time.Now()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	doc, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if err := doc.SetUserTimezone("operator", "America/Phoenix"); err != nil {
		t.Fatalf("SetUserTimezone: %v", err)
	}
	if _, err := SaveFile(storePath, doc, time.Now()); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}

	reloaded, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile after write: %v", err)
	}
	zone, err := reloaded.UserTimezone("operator")
	if err != nil || zone != "America/Phoenix" {
		t.Fatalf("operator zone = %q, %v", zone, err)
	}
	if zone, _ := reloaded.UserTimezone("admin"); zone != "" {
		t.Fatalf("admin zone = %q, want empty", zone)
	}
	admin := reloaded.Users[reloaded.FindUser("admin")]
	if got := string(admin.Extra["last_seen"]); got != `"2026-12-28T22:00:00Z"` {
		t.Fatalf("user unknown field lost after write: %s", got)
	}
	if got := string(admin.TOTP); !strings.Contains(got, "aes256gcm:0123456789abcdef") {
		t.Fatalf("encrypted TOTP secret lost after write: %s", got)
	}
	if got := string(reloaded.Extra["metadata"]); !strings.Contains(got, "upyard-0.1.0") {
		t.Fatalf("document unknown field lost after write: %s", got)
	}
	ok, err := reloaded.VerifyCredentials("operator", "legacy-pass-b")
	if err != nil || !ok {
		t.Fatalf("operator password broken after write: ok=%v err=%v", ok, err)
	}
}

func TestMigrateCanonicalStoreFromCurrentReleaseIsNoop(t *testing.T) {
	// A store written by Encode (current release, no timezone overrides) is
	// already canonical: migration must not rewrite or back it up.
	doc, err := NewSeedDocument("admin", fastHash(t, "pw"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	encoded, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	storePath := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(storePath, encoded, 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	backupPath, migrated, err := Migrate(storePath, time.Now())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if migrated || backupPath != "" {
		t.Fatalf("Migrate on canonical store = (%q, %v), want no-op", backupPath, migrated)
	}
}

// preReleaseBytes renders doc exactly as a pre-release build wrote it: the
// canonical encoding minus the explicit per-user "timezone" marker (which
// those builds did not know). Removing the marker can leave a dangling comma
// where it used to be the last user field; the pre-release encoder never
// wrote one there.
func preReleaseBytes(t *testing.T, doc *Document) []byte {
	t.Helper()
	encoded, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	lines := bytes.Split(encoded, []byte("\n"))
	kept := make([][]byte, 0, len(lines))
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if bytes.Equal(trimmed, []byte(`"timezone": "",`)) || bytes.Equal(trimmed, []byte(`"timezone": ""`)) {
			continue
		}
		kept = append(kept, line)
	}
	// The canonical encoder never emits a comma directly before a closing
	// brace, so any such dangling comma is an artifact of the marker removal.
	for i := 0; i+1 < len(kept); i++ {
		if bytes.HasSuffix(kept[i], []byte(",")) {
			next := bytes.TrimSpace(kept[i+1])
			if bytes.Equal(next, []byte("}")) || bytes.Equal(next, []byte("},")) {
				kept[i] = bytes.TrimSuffix(kept[i], []byte(","))
			}
		}
	}
	return bytes.Join(kept, []byte("\n"))
}

func TestMigrateStoreWrittenExactlyAsPreReleaseBuild(t *testing.T) {
	// A store whose bytes are exactly what a pre-release build wrote — the
	// canonical encoding of its time — previously skipped migration entirely
	// because only byte differences triggered it. It must now be migrated so
	// every user gains the explicit per-user time-zone marker.
	doc, err := NewSeedDocument("admin", fastHash(t, "v010-admin-pass"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	doc.Users = append(doc.Users, User{
		Username:           "operator",
		Password:           &PasswordCredential{Algo: PasswordAlgoArgon2id, Hash: fastHash(t, "v010-operator-pass")},
		MustChangePassword: true,
	})
	doc.Extra = map[string]json.RawMessage{"metadata": json.RawMessage(`{"created_by":"upyard-0.1.0"}`)}

	legacy := preReleaseBytes(t, doc)
	if bytes.Contains(legacy, []byte("timezone")) {
		t.Fatalf("fixture unexpectedly contains a timezone marker:\n%s", legacy)
	}
	if _, err := Parse(legacy); err != nil {
		t.Fatalf("legacy fixture does not parse: %v\n%s", err, legacy)
	}

	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}

	backupPath, migrated, err := Migrate(storePath, time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if !migrated {
		t.Fatal("Migrate reported no change for an exact pre-release store")
	}
	backupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(backupBytes, legacy) {
		t.Fatal("backup does not contain the exact pre-migration store bytes")
	}

	migratedBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read migrated store: %v", err)
	}
	if n := bytes.Count(migratedBytes, []byte(`"timezone": ""`)); n != 2 {
		t.Fatalf("migrated store carries %d explicit timezone markers, want 2:\n%s", n, migratedBytes)
	}

	reloaded, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile migrated store: %v", err)
	}
	if !reloaded.MustChangePassword("operator") {
		t.Fatal("must_change_password flag not preserved")
	}
	if got := string(reloaded.Extra["metadata"]); !strings.Contains(got, "upyard-0.1.0") {
		t.Fatalf("document unknown field lost: %s", got)
	}
	for user, pw := range map[string]string{"admin": "v010-admin-pass", "operator": "v010-operator-pass"} {
		if zone, _ := reloaded.UserTimezone(user); zone != "" {
			t.Fatalf("%s gained a timezone override during migration: %q", user, zone)
		}
		if ok, err := reloaded.VerifyCredentials(user, pw); err != nil || !ok {
			t.Fatalf("%s password no longer verifies after migration: ok=%v err=%v", user, ok, err)
		}
	}

	// Idempotent: the second run changes nothing and adds no backup.
	if _, migrated2, err := Migrate(storePath, time.Date(2026, 12, 29, 12, 1, 0, 0, time.UTC)); err != nil || migrated2 {
		t.Fatalf("second Migrate = (%v), want no-op", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	backups := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "auth.json.bak-") {
			backups++
		}
	}
	if backups != 1 {
		t.Fatalf("found %d backups, want exactly 1", backups)
	}
}

func TestMigrateOlderStoreMissingOptionalFields(t *testing.T) {
	// An older store may lack the optional sections entirely and even carry a
	// null timezone left by hand-editing; migration must still produce the
	// explicit per-user format while preserving credentials.
	legacy := []byte(`{
	"version": 1,
	"users": [
		{"username": "admin", "password": {"algo": "argon2id", "hash": "` + fastHash(t, "old-admin-pass").Value() + `"}},
		{"username": "operator", "timezone": null, "password": {"algo": "argon2id", "hash": "` + fastHash(t, "old-operator-pass").Value() + `"}}
	]
}`)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}

	backupPath, migrated, err := Migrate(storePath, time.Now())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if !migrated {
		t.Fatal("Migrate reported no change for a store missing optional fields")
	}
	backupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(backupBytes, legacy) {
		t.Fatal("backup does not contain the exact pre-migration store bytes")
	}

	migratedBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read migrated store: %v", err)
	}
	if n := bytes.Count(migratedBytes, []byte(`"timezone": ""`)); n != 2 {
		t.Fatalf("migrated store carries %d explicit timezone markers, want 2 (null normalized):\n%s", n, migratedBytes)
	}

	reloaded, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile migrated store: %v", err)
	}
	// Optional sections the old store omitted are filled by the canonical layout.
	admin := reloaded.Users[reloaded.FindUser("admin")]
	if len(bytes.TrimSpace(admin.Passkeys)) == 0 || len(bytes.TrimSpace(admin.TOTP)) == 0 || len(bytes.TrimSpace(admin.RecoveryCodes)) == 0 {
		t.Fatalf("optional sections not filled by canonical layout: passkeys=%s totp=%s recovery=%s", admin.Passkeys, admin.TOTP, admin.RecoveryCodes)
	}
	for user, pw := range map[string]string{"admin": "old-admin-pass", "operator": "old-operator-pass"} {
		if ok, err := reloaded.VerifyCredentials(user, pw); err != nil || !ok {
			t.Fatalf("%s password no longer verifies after migration: ok=%v err=%v", user, ok, err)
		}
	}
}

func TestMigrateCurrentSchemaStoreWithDifferentWhitespaceIsNoop(t *testing.T) {
	// Migration is schema driven, not byte driven: a store already in the
	// per-user time-zone format is left untouched even when its bytes are not
	// the canonical encoding (here: compacted whitespace).
	doc, err := NewSeedDocument("admin", fastHash(t, "ws-pass"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	if err := doc.SetUserTimezone("admin", "Europe/Berlin"); err != nil {
		t.Fatalf("SetUserTimezone: %v", err)
	}
	encoded, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, encoded); err != nil {
		t.Fatalf("Compact: %v", err)
	}

	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(storePath, compacted.Bytes(), 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}

	backupPath, migrated, err := Migrate(storePath, time.Now())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if migrated || backupPath != "" {
		t.Fatalf("Migrate on schema-current store = (%q, %v), want no-op", backupPath, migrated)
	}
	after, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if !bytes.Equal(after, compacted.Bytes()) {
		t.Fatal("Migrate rewrote a schema-current store that only differed in whitespace")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "auth.json.bak-") {
			t.Fatalf("unexpected backup %q for schema-current store", e.Name())
		}
	}
}

func TestUpdateMigratesUnmigratedStoreWithSingleBackup(t *testing.T) {
	// A write through Reloader.Update must migrate an unmigrated store first
	// (preserving the exact pre-migration bytes in one 0600 backup) and must
	// not pile up a second backup for the same operation.
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	doc, err := NewSeedDocument("admin", fastHash(t, "pre-update-pass"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	legacy := preReleaseBytes(t, doc)
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}

	rel, err := NewReloader(storePath, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	bak, _, err := rel.Update(now, func(d *Document) error {
		return d.SetUserTimezone("admin", "Europe/Berlin")
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if bak == "" {
		t.Fatal("Update returned no backup path for an unmigrated store")
	}

	// Exactly one backup, holding the exact pre-operation (pre-migration) bytes.
	backups, err := filepath.Glob(storePath + ".bak-*")
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected 1 backup, got %v (err=%v)", backups, err)
	}
	if backups[0] != bak {
		t.Fatalf("Update backup path = %q, file on disk = %q", bak, backups[0])
	}
	backupBytes, err := os.ReadFile(backups[0])
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(backupBytes, legacy) {
		t.Fatal("backup does not contain the exact pre-migration store bytes")
	}

	// The store carries both the mutation and the explicit marker format.
	raw, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"timezone": "Europe/Berlin"`)) {
		t.Fatalf("timezone override missing from store after Update:\n%s", raw)
	}
	reloaded, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if ok, err := reloaded.VerifyCredentials("admin", "pre-update-pass"); err != nil || !ok {
		t.Fatalf("password broken by Update: ok=%v err=%v", ok, err)
	}

	// A later write on the now-migrated store takes the normal single backup.
	bak2, _, err := rel.Update(now.Add(time.Minute), func(d *Document) error {
		return d.ClearUserTimezone("admin")
	})
	if err != nil || bak2 == "" {
		t.Fatalf("second Update: bak=%q err=%v", bak2, err)
	}
	if bak2 == bak {
		t.Fatal("second Update reused the migration backup path")
	}
	backups, err = filepath.Glob(storePath + ".bak-*")
	if err != nil || len(backups) != 2 {
		t.Fatalf("expected 2 backups total, got %v (err=%v)", backups, err)
	}
	final, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile final: %v", err)
	}
	if zone, _ := final.UserTimezone("admin"); zone != "" {
		t.Fatalf("timezone override not cleared: %q", zone)
	}
	if ok, err := final.VerifyCredentials("admin", "pre-update-pass"); err != nil || !ok {
		t.Fatalf("password broken after second Update: ok=%v err=%v", ok, err)
	}
}
