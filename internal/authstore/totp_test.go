package authstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

func TestTOTPStorageCompatibilityEncryptionRecoveryAndDisable(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	now := time.Date(2026, 12, 28, 21, 0, 0, 0, time.UTC)
	h1 := fastHash(t, "compat-pass-1")

	// 1. Older store omitting "totp" and "recovery_codes" loads cleanly.
	oldStore := []byte(`{
		"version": 1,
		"future_meta": "keep-me",
		"users": [
			{
				"username": "admin",
				"password": {
					"algo": "argon2id",
					"hash": "` + h1.Value() + `"
				}
			}
		]
	}`)
	if err := os.WriteFile(storePath, oldStore, 0o600); err != nil {
		t.Fatal(err)
	}

	rel, err := NewReloader(storePath, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	doc, _, err := rel.Current()
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if doc.HasTOTPEnabled("admin") {
		t.Fatal("older store should have TOTP disabled")
	}
	if cnt, err := doc.RecoveryCodeCount("admin"); err != nil || cnt != 0 {
		t.Fatalf("older store recovery code count = (%d, %v), want (0, nil)", cnt, err)
	}

	// 2. Enable TOTP with AES-256-GCM store key encryption + hashed recovery codes.
	storeKey := bytes.Repeat([]byte{0x7A}, 32)
	totpSec, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	plains, hashes, err := auth.GenerateRecoveryCodes(10)
	if err != nil {
		t.Fatal(err)
	}

	bak, extReload, err := rel.Update(now, func(d *Document) error {
		return d.EnableTOTP("admin", totpSec, storeKey, hashes, now)
	})
	if err != nil || extReload || bak == "" {
		t.Fatalf("Update(EnableTOTP): bak=%q extReload=%v err=%v", bak, extReload, err)
	}

	// Verify file permissions are 0600, backup exists with 0600, plaintext secret & recovery codes NOT on disk.
	info, err := os.Stat(storePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}
	bakInfo, err := os.Stat(bak)
	if err != nil || bakInfo.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v (err=%v), want 0600", bakInfo.Mode().Perm(), err)
	}
	onDiskBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	onDisk := string(onDiskBytes)
	if strings.Contains(onDisk, totpSec) {
		t.Fatal("plaintext TOTP secret must not appear in auth store when store_key is configured")
	}
	if !strings.Contains(onDisk, `"secret_enc": "aes256gcm$v1$`) {
		t.Errorf("expected encrypted secret_enc in auth store: %s", onDisk)
	}
	for _, p := range plains {
		if strings.Contains(onDisk, p) {
			t.Fatalf("plaintext recovery code %q leaked into auth store", p)
		}
	}

	// 3. Reload from disk: fails closed without storeKey, decrypts with storeKey, redacts in formatting.
	reloadedDoc, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if !reloadedDoc.HasTOTPEnabled("admin") {
		t.Fatal("expected TOTP enabled after reload")
	}
	if _, err := reloadedDoc.ResolveTOTPSecret("admin", nil); err == nil {
		t.Fatal("ResolveTOTPSecret without storeKey must fail closed for encrypted secret")
	}
	resolved, err := reloadedDoc.ResolveTOTPSecret("admin", storeKey)
	if err != nil || resolved != totpSec {
		t.Fatalf("ResolveTOTPSecret with storeKey failed: err=%v match=%v", err, resolved == totpSec)
	}
	cred, _ := reloadedDoc.GetTOTP("admin")
	formatted := fmt.Sprintf("%+v", cred)
	if strings.Contains(formatted, totpSec) || strings.Contains(formatted, "aes256gcm$v1$") {
		t.Fatalf("TOTPCredential formatting leaked secret: %q", formatted)
	}

	// 4. Consume a recovery code atomically -> count drops 10 -> 9, second use rejected.
	matched, remaining, err := reloadedDoc.ConsumeRecoveryCode("admin", plains[0])
	if err != nil || !matched || remaining != 9 {
		t.Fatalf("ConsumeRecoveryCode(first): matched=%v remaining=%d err=%v", matched, remaining, err)
	}
	matched2, remaining2, err := reloadedDoc.ConsumeRecoveryCode("admin", plains[0])
	if err != nil || matched2 || remaining2 != 9 {
		t.Fatalf("ConsumeRecoveryCode(replay): matched=%v remaining=%d err=%v", matched2, remaining2, err)
	}

	// 5. DisableTOTP clears TOTP and recovery codes while preserving password & future fields.
	changed, cleared, err := reloadedDoc.DisableTOTP("admin")
	if err != nil || !changed || cleared != 9 {
		t.Fatalf("DisableTOTP: changed=%v cleared=%d err=%v", changed, cleared, err)
	}
	if reloadedDoc.HasTOTPEnabled("admin") {
		t.Fatal("TOTP should be disabled after DisableTOTP")
	}
	if cnt, _ := reloadedDoc.RecoveryCodeCount("admin"); cnt != 0 {
		t.Fatalf("expected 0 recovery codes after DisableTOTP, got %d", cnt)
	}
	if _, ok := reloadedDoc.Extra["future_meta"]; !ok {
		t.Error("future_meta was not preserved")
	}
	if ok, _ := reloadedDoc.VerifyCredentials("admin", "compat-pass-1"); !ok {
		t.Error("password credential was not preserved")
	}
}

func TestTOTPNoPlaintextFallbackAndPlaintextMigrationWithBackup(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	now := time.Date(2026, 12, 28, 22, 0, 0, 0, time.UTC)
	h1 := fastHash(t, "migrate-pass-1")
	totpSec, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	storeKey := bytes.Repeat([]byte{0x4D}, 32)

	// 1. EnableTOTP refuses without a 32-byte store key (plaintext fallback removed).
	seedDoc, err := NewSeedDocument("admin", h1)
	if err != nil {
		t.Fatal(err)
	}
	_, hashes, err := auth.GenerateRecoveryCodes(10)
	if err != nil {
		t.Fatal(err)
	}
	if err := seedDoc.EnableTOTP("admin", totpSec, nil, hashes, now); err == nil {
		t.Fatal("EnableTOTP without storeKey must fail")
	}

	// 2. Existing legacy store containing a plaintext TOTP secret.
	legacyPlaintext := []byte(`{
		"version": 1,
		"users": [
			{
				"username": "admin",
				"password": {"algo": "argon2id", "hash": "` + h1.Value() + `"},
				"totp": {
					"enabled": true,
					"algo": "SHA1",
					"digits": 6,
					"period": 30,
					"issuer": "Upyard",
					"secret": "` + totpSec + `"
				},
				"recovery_codes": []
			}
		]
	}`)
	if err := os.WriteFile(storePath, legacyPlaintext, 0o600); err != nil {
		t.Fatal(err)
	}

	doc, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile legacy plaintext store: %v", err)
	}
	// Startup check refuses without storeKey.
	if err := doc.ValidateTOTPAtStartup(nil); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("ValidateTOTPAtStartup(nil): got %v, want plaintext refusal", err)
	}
	// ResolveTOTPSecret refuses without storeKey.
	if _, err := doc.ResolveTOTPSecret("admin", nil); err == nil {
		t.Fatal("ResolveTOTPSecret(nil) must fail even on legacy plaintext store")
	}
	// Startup check and ResolveTOTPSecret succeed when storeKey IS configured.
	if err := doc.ValidateTOTPAtStartup(storeKey); err != nil {
		t.Fatalf("ValidateTOTPAtStartup(storeKey): %v", err)
	}
	resolved, err := doc.ResolveTOTPSecret("admin", storeKey)
	if err != nil || resolved != totpSec {
		t.Fatalf("ResolveTOTPSecret(storeKey): resolved=%q err=%v", resolved, err)
	}

	// 3. Reloader.Update with storeKey migrates plaintext secret to encrypted on next write with a 0600 backup first.
	rel, err := NewReloader(storePath, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatal(err)
	}
	rel.SetStoreKey(storeKey)
	bak, _, err := rel.Update(now, func(d *Document) error {
		return d.SetMustChangePassword("admin", true)
	})
	if err != nil {
		t.Fatalf("Reloader.Update migration: %v", err)
	}
	if bak == "" {
		t.Fatal("expected backup file before migrating plaintext TOTP secret")
	}
	if info, err := os.Stat(bak); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// Verify backup preserves original file and new store has encrypted secret (no plaintext) + must_change_password.
	newBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	newText := string(newBytes)
	if strings.Contains(newText, totpSec) {
		t.Fatal("plaintext TOTP secret still present after migration write")
	}
	if !strings.Contains(newText, `"secret_enc": "aes256gcm$v1$`) {
		t.Errorf("expected encrypted secret_enc after migration: %s", newText)
	}
	if !strings.Contains(newText, `"must_change_password": true`) {
		t.Errorf("expected must_change_password: true in store: %s", newText)
	}

	migratedDoc, err := LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if !migratedDoc.MustChangePassword("admin") {
		t.Error("expected MustChangePassword(admin) == true")
	}
	gotSec, err := migratedDoc.ResolveTOTPSecret("admin", storeKey)
	if err != nil || gotSec != totpSec {
		t.Fatalf("decrypted migrated secret mismatch: err=%v match=%v", err, gotSec == totpSec)
	}
}

// TestTOTPReplayStepPersistence verifies the persisted per-user last accepted
// TOTP time step: monotonic/idempotent marking, survival across
// encode/parse (store reloads), preservation of unknown fields, safe handling
// of legacy stores without the field, clearing on disable, and the 0600
// backup created before rewriting an existing store file.
func TestTOTPReplayStepPersistence(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	storeKey := bytes.Repeat([]byte{0x7A}, 32)

	doc, err := NewSeedDocument("admin", fastHash(t, "replay-pass"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveFile(storePath, doc, now); err != nil {
		t.Fatal(err)
	}

	// Unknown users and negative steps are rejected.
	if err := doc.MarkTOTPStepUsed("ghost", 10); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("MarkTOTPStepUsed(ghost) = %v, want ErrUserNotFound", err)
	}
	if err := doc.MarkTOTPStepUsed("admin", -1); err == nil {
		t.Fatal("MarkTOTPStepUsed with negative step must fail")
	}

	// No step recorded yet.
	if _, ok := doc.Users[0].TOTPLastUsedStep(); ok {
		t.Fatal("fresh user must not report a persisted TOTP step")
	}

	totpSec, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.EnableTOTP("admin", totpSec, storeKey, []string{"aaaa-bbbb-cccc-dddd"}, now); err != nil {
		t.Fatal(err)
	}

	// Mark and reload: the step survives the store round trip.
	if err := doc.MarkTOTPStepUsed("admin", 1000); err != nil {
		t.Fatal(err)
	}
	encoded, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := Parse(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if step, ok := reloaded.Users[0].TOTPLastUsedStep(); !ok || step != 1000 {
		t.Fatalf("reloaded last_used_step = (%d, %v), want (1000, true)", step, ok)
	}
	cred, err := reloaded.GetTOTP("admin")
	if err != nil || cred == nil || !cred.Enabled {
		t.Fatalf("TOTP cred lost across round trip: err=%v cred=%v", err, cred)
	}

	// Monotonic/idempotent: lower or equal steps never move the marker back.
	if err := reloaded.MarkTOTPStepUsed("admin", 900); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.MarkTOTPStepUsed("admin", 1000); err != nil {
		t.Fatal(err)
	}
	if step, _ := reloaded.Users[0].TOTPLastUsedStep(); step != 1000 {
		t.Fatalf("monotonicity violated: step moved back to %d", step)
	}
	if err := reloaded.MarkTOTPStepUsed("admin", 1001); err != nil {
		t.Fatal(err)
	}
	if step, _ := reloaded.Users[0].TOTPLastUsedStep(); step != 1001 {
		t.Fatalf("step did not advance: got %d, want 1001", step)
	}

	// Unknown fields alongside the new known field survive encode/parse.
	extraDoc, err := Parse([]byte(`{
		"version": 1,
		"future_meta": {"x": 1},
		"users": [{
			"username": "admin",
			"password": {"algo": "argon2id", "hash": "` + fastHash(t, "h").Value() + `"},
			"totp": {"enabled": true, "secret_enc": "aes256gcm$v1$AAAA", "last_used_step": 42, "totp_future": [1, 2]}
		}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if step, ok := extraDoc.Users[0].TOTPLastUsedStep(); !ok || step != 42 {
		t.Fatalf("parsed last_used_step = (%d, %v), want (42, true)", step, ok)
	}
	enc2, err := Encode(extraDoc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(enc2, []byte(`"last_used_step": 42`)) {
		t.Fatalf("encoded store lost last_used_step:\n%s", enc2)
	}
	if !bytes.Contains(enc2, []byte(`"totp_future"`)) {
		t.Fatalf("encoded store lost unknown totp field:\n%s", enc2)
	}
	re2, err := Parse(enc2)
	if err != nil {
		t.Fatal(err)
	}
	if step, ok := re2.Users[0].TOTPLastUsedStep(); !ok || step != 42 {
		t.Fatalf("round-tripped last_used_step = (%d, %v), want (42, true)", step, ok)
	}

	// Invalid last_used_step types fail closed when the credential is decoded.
	badDoc, err := Parse([]byte(`{
		"version": 1,
		"users": [{
			"username": "admin",
			"password": {"algo": "argon2id", "hash": "` + fastHash(t, "h2").Value() + `"},
			"totp": {"enabled": true, "secret_enc": "aes256gcm$v1$AAAA", "last_used_step": "soon"}
		}]
	}`))
	if err != nil {
		t.Fatalf("lenient parse of object-shaped totp section failed: %v", err)
	}
	if _, err := badDoc.GetTOTP("admin"); err == nil {
		t.Fatal("non-numeric last_used_step must be rejected when decoded")
	}

	// Disabling TOTP clears the persisted step with the rest of the section.
	if changed, _, err := reloaded.DisableTOTP("admin"); err != nil || !changed {
		t.Fatalf("DisableTOTP = (%v, %v), want changed=true", changed, err)
	}
	if _, ok := reloaded.Users[0].TOTPLastUsedStep(); ok {
		t.Fatal("DisableTOTP must clear the persisted TOTP step")
	}

	// Writing an existing store creates a 0600 backup first (safe rewrite).
	if err := doc.MarkTOTPStepUsed("admin", 1001); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveFile(storePath, doc, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	backups, err := filepath.Glob(storePath + ".bak-*")
	if err != nil || len(backups) == 0 {
		t.Fatalf("expected a backup of the pre-rewrite store: backups=%v err=%v", backups, err)
	}
	for _, b := range backups {
		info, err := os.Stat(b)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("backup %s has mode %04o, want 0600", b, info.Mode().Perm())
		}
	}
	savedDoc, err := LoadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if step, ok := savedDoc.Users[0].TOTPLastUsedStep(); !ok || step != 1001 {
		t.Fatalf("saved last_used_step = (%d, %v), want (1001, true)", step, ok)
	}
}
