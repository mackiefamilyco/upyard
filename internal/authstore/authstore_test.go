package authstore

import (
	"encoding/json"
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

func fastHash(t *testing.T, pw string) secret.Secret {
	t.Helper()
	h, err := auth.HashPasswordWithParams(pw, auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatalf("HashPasswordWithParams: %v", err)
	}
	return secret.New(h)
}

func TestParseMissingOptionalSectionsAndPreserveUnknownFields(t *testing.T) {
	h1 := fastHash(t, "initial-pass-1")
	h2 := fastHash(t, "reset-pass-2")

	// Minimal document omitting passkeys, totp, recovery_codes must be accepted.
	minimalJSON := []byte(`{
		"version": 1,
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
	minDoc, err := Parse(minimalJSON)
	if err != nil {
		t.Fatalf("Parse minimal document failed: %v", err)
	}
	if len(minDoc.Users) != 1 || minDoc.Users[0].Username != "admin" {
		t.Fatalf("unexpected users: %+v", minDoc.Users)
	}
	ok, err := minDoc.VerifyCredentials("admin", "initial-pass-1")
	if err != nil || !ok {
		t.Fatalf("VerifyCredentials failed: ok=%v err=%v", ok, err)
	}

	// Document with future passkeys, totp, recovery_codes, and unknown fields at every level.
	futureJSON := []byte(`{
		"version": 1,
		"future_top_flag": true,
		"metadata": {"created_by": "upyard-0.2"},
		"users": [
			{
				"username": "admin",
				"display_name": "Primary Operator",
				"password": {
					"algo": "argon2id",
					"hash": "` + h1.Value() + `",
					"updated_at": "2026-12-28T00:00:00Z"
				},
				"passkeys": [
					{"id": "cred-abc", "label": "YubiKey 5"}
				],
				"totp": {
					"enabled": true,
					"issuer": "Upyard"
				},
				"recovery_codes": [
					{"hash": "sha256:deadbeef", "used": false}
				],
				"roles": ["admin"]
			}
		]
	}`)

	doc, err := Parse(futureJSON)
	if err != nil {
		t.Fatalf("Parse future document failed: %v", err)
	}
	if err := doc.SetPasswordHash("admin", h2); err != nil {
		t.Fatalf("SetPasswordHash failed: %v", err)
	}

	encoded, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	// Re-parse raw JSON map to confirm every unknown and future section survived.
	var roundTrip map[string]any
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("re-unmarshal encoded JSON: %v\n%s", err, string(encoded))
	}
	if roundTrip["future_top_flag"] != true {
		t.Errorf("lost future_top_flag: %v", roundTrip["future_top_flag"])
	}
	meta, _ := roundTrip["metadata"].(map[string]any)
	if meta["created_by"] != "upyard-0.2" {
		t.Errorf("lost top-level metadata: %v", roundTrip["metadata"])
	}

	users := roundTrip["users"].([]any)
	u0 := users[0].(map[string]any)
	if u0["display_name"] != "Primary Operator" {
		t.Errorf("lost user display_name: %v", u0["display_name"])
	}
	if roles, ok := u0["roles"].([]any); !ok || len(roles) != 1 || roles[0] != "admin" {
		t.Errorf("lost user roles: %v", u0["roles"])
	}
	pw := u0["password"].(map[string]any)
	if pw["updated_at"] != "2026-12-28T00:00:00Z" {
		t.Errorf("lost password.updated_at: %v", pw["updated_at"])
	}
	if pw["hash"] != h2.Value() {
		t.Errorf("password hash was not updated")
	}
	pks := u0["passkeys"].([]any)
	if len(pks) != 1 || pks[0].(map[string]any)["id"] != "cred-abc" {
		t.Errorf("lost passkeys: %v", u0["passkeys"])
	}
	totp := u0["totp"].(map[string]any)
	if totp["enabled"] != true || totp["issuer"] != "Upyard" {
		t.Errorf("lost totp: %v", u0["totp"])
	}
	rcs := u0["recovery_codes"].([]any)
	if len(rcs) != 1 || rcs[0].(map[string]any)["hash"] != "sha256:deadbeef" {
		t.Errorf("lost recovery_codes: %v", u0["recovery_codes"])
	}

	// Re-parse with Parse() and verify new password works while old fails.
	doc2, err := Parse(encoded)
	if err != nil {
		t.Fatalf("Parse(encoded) failed: %v", err)
	}
	if ok, err := doc2.VerifyCredentials("admin", "reset-pass-2"); err != nil || !ok {
		t.Fatalf("new password should verify: ok=%v err=%v", ok, err)
	}
	if ok, err := doc2.VerifyCredentials("admin", "initial-pass-1"); err != nil || ok {
		t.Fatalf("old password should fail: ok=%v err=%v", ok, err)
	}
}

func TestSaveFileAtomicPermissionsAndBackup(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	now := time.Date(2026, 12, 28, 23, 30, 0, 0, time.UTC)

	h1 := fastHash(t, "first-secret")
	doc1, err := NewSeedDocument("admin", h1)
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}

	// First save creates store file with 0600 and no backup (file didn't exist).
	bak1, err := SaveFile(storePath, doc1, now)
	if err != nil {
		t.Fatalf("SaveFile (initial): %v", err)
	}
	if bak1 != "" {
		t.Errorf("expected no backup on initial create, got %q", bak1)
	}
	info, err := os.Stat(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("store file perm = %04o, want 0600", perm)
	}

	// Second save backs up first version to <file>.bak-<timestamp> (mode 0600) before rewriting.
	h2 := fastHash(t, "second-secret")
	if err := doc1.SetPasswordHash("admin", h2); err != nil {
		t.Fatal(err)
	}
	bak2, err := SaveFile(storePath, doc1, now)
	if err != nil {
		t.Fatalf("SaveFile (update): %v", err)
	}
	wantBak := storePath + ".bak-20261228T233000Z"
	if bak2 != wantBak {
		t.Errorf("backup path = %q, want %q", bak2, wantBak)
	}
	bakInfo, err := os.Stat(bak2)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if perm := bakInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("backup perm = %04o, want 0600", perm)
	}
	bakDoc, err := LoadFile(bak2)
	if err != nil {
		t.Fatalf("LoadFile(backup): %v", err)
	}
	if ok, err := bakDoc.VerifyCredentials("admin", "first-secret"); err != nil || !ok {
		t.Errorf("backup should preserve original password")
	}

	// Third save within the same second must allocate a unique backup path and not overwrite bak2.
	h3 := fastHash(t, "third-secret")
	if err := doc1.SetPasswordHash("admin", h3); err != nil {
		t.Fatal(err)
	}
	bak3, err := SaveFile(storePath, doc1, now)
	if err != nil {
		t.Fatalf("SaveFile (same-second update): %v", err)
	}
	if bak3 == bak2 || !strings.HasPrefix(bak3, wantBak+"-") {
		t.Errorf("expected unique same-second backup path, got %q", bak3)
	}
	// Ensure no leftover temp files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temp file %q", e.Name())
		}
	}
}

func TestValidationRejectionsAndRedaction(t *testing.T) {
	dir := t.TempDir()
	h1 := fastHash(t, "pass1")

	// Verify PasswordCredential redacts Hash when formatted.
	cred := PasswordCredential{Algo: PasswordAlgoArgon2id, Hash: h1}
	formatted := fmt.Sprintf("%+v", cred)
	if strings.Contains(formatted, h1.Value()) || !strings.Contains(formatted, "[redacted]") {
		t.Errorf("PasswordCredential formatting leaked hash or missed redaction: %q", formatted)
	}

	// Insecure permissions (0644) rejected on LoadFile.
	badPermPath := filepath.Join(dir, "insecure.json")
	doc, _ := NewSeedDocument("admin", h1)
	raw, _ := Encode(doc)
	if err := os.WriteFile(badPermPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badPermPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(badPermPath); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Errorf("expected insecure permissions error, got %v", err)
	}

	// Unsupported future version rejected.
	if _, err := Parse([]byte(`{"version": 99, "users": []}`)); err == nil || !strings.Contains(err.Error(), "unsupported auth store version") {
		t.Errorf("expected unsupported version error, got %v", err)
	}

	// Missing version rejected.
	if _, err := Parse([]byte(`{"users": []}`)); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("expected missing version error, got %v", err)
	}

	// Unknown user on SetPasswordHash returns ErrUserNotFound.
	if err := doc.SetPasswordHash("ghost", h1); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("expected ErrUserNotFound, got %v", err)
	}

	// Wrong username with right password fails; right username with wrong password fails.
	if ok, err := doc.VerifyCredentials("wrong-user", "pass1"); err != nil || ok {
		t.Errorf("wrong username should fail: ok=%v err=%v", ok, err)
	}
	if ok, err := doc.VerifyCredentials("admin", "wrong-pass"); err != nil || ok {
		t.Errorf("wrong password should fail: ok=%v err=%v", ok, err)
	}
}

func TestReloaderDetectsHashFileAndStoreFileChanges(t *testing.T) {
	dir := t.TempDir()
	hashPath := filepath.Join(dir, "password.hash")
	storePath := filepath.Join(dir, "auth.json")
	now := time.Date(2026, 12, 28, 23, 45, 0, 0, time.UTC)

	h1 := fastHash(t, "pass-one")
	h2 := fastHash(t, "pass-two")
	h3 := fastHash(t, "pass-three")

	if err := os.WriteFile(hashPath, []byte(h1.Value()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start with storePath not yet existing -> seeds from hashPath.
	rel, err := NewReloader(storePath, hashPath, "ops", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}

	doc, reloaded, err := rel.Current()
	if err != nil || reloaded {
		t.Fatalf("initial Current: reloaded=%v err=%v", reloaded, err)
	}
	if ok, _ := doc.VerifyCredentials("ops", "pass-one"); !ok {
		t.Fatal("expected pass-one to verify")
	}

	// Atomically update password_hash_file -> reloader picks up pass-two.
	if _, err := WriteFileAtomicWithBackup(hashPath, []byte(h2.Value()+"\n"), now); err != nil {
		t.Fatalf("WriteFileAtomicWithBackup: %v", err)
	}
	doc, reloaded, err = rel.Current()
	if err != nil || !reloaded {
		t.Fatalf("Current after hash update: reloaded=%v err=%v", reloaded, err)
	}
	if ok, _ := doc.VerifyCredentials("ops", "pass-two"); !ok {
		t.Fatal("expected pass-two to verify after reload")
	}
	if ok, _ := doc.VerifyCredentials("ops", "pass-one"); ok {
		t.Fatal("expected pass-one to be rejected after reload")
	}

	// Subsequent call without change should not reload.
	_, reloaded, err = rel.Current()
	if err != nil || reloaded {
		t.Fatalf("second Current without change: reloaded=%v err=%v", reloaded, err)
	}

	// Creating storePath supersedes hashPath automatically.
	storeDoc, err := NewSeedDocument("ops", h3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveFile(storePath, storeDoc, now); err != nil {
		t.Fatal(err)
	}
	doc, reloaded, err = rel.Current()
	if err != nil || !reloaded {
		t.Fatalf("Current after store creation: reloaded=%v err=%v", reloaded, err)
	}
	if ok, _ := doc.VerifyCredentials("ops", "pass-three"); !ok {
		t.Fatal("expected pass-three from store_file to verify")
	}
}

func TestPasskeyStorageCompatibilitySignCountRollbackAndReloaderUpdate(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	now := time.Date(2026, 12, 28, 20, 0, 0, 0, time.UTC)
	h1 := fastHash(t, "pass-compat-1")

	// Older store file with NO "passkeys" section at all must load cleanly.
	oldStoreJSON := []byte(`{
		"version": 1,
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
	if err := os.WriteFile(storePath, oldStoreJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	rel, err := NewReloader(storePath, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader on old store: %v", err)
	}
	doc, _, err := rel.Current()
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	list, err := doc.ListPasskeys("admin")
	if err != nil || len(list) != 0 {
		t.Fatalf("expected 0 passkeys on older store, got %d (err=%v)", len(list), err)
	}

	// Add passkey via Reloader.Update -> creates backup, writes 0600, does NOT trigger false external reload.
	cred1 := PasskeyCredential{
		ID:              "Y3JlZC0x",
		Name:            "Laptop Touch ID",
		PublicKey:       "cHVia2V5LTE",
		AttestationType: "none",
		SignCount:       3,
		Transports:      []string{"internal"},
		Flags:           PasskeyFlags{UserPresent: true, UserVerified: true, BackupEligible: true, BackupState: true},
		AAGUID:          "00000000000000000000000000000000",
		CreatedAt:       now,
	}
	bak, extReload, err := rel.Update(now, func(d *Document) error {
		return d.AddPasskey("admin", cred1)
	})
	if err != nil || extReload || bak == "" {
		t.Fatalf("Update(AddPasskey): bak=%q extReload=%v err=%v", bak, extReload, err)
	}
	if _, reloaded, err := rel.Current(); err != nil || reloaded {
		t.Fatalf("Current after own Update should not report external reload: reloaded=%v err=%v", reloaded, err)
	}

	// Duplicate passkey ID rejected.
	if _, _, err := rel.Update(now, func(d *Document) error {
		return d.AddPasskey("admin", cred1)
	}); !errors.Is(err, ErrPasskeyExists) {
		t.Fatalf("duplicate passkey: got %v, want ErrPasskeyExists", err)
	}

	// Updating sign count monotonically (4 > 3) succeeds; rollback (3 <= 4 or 2 < 4) fails.
	if _, _, err := rel.Update(now.Add(time.Minute), func(d *Document) error {
		return d.UpdatePasskeyUsage("admin", cred1.ID, 4, cred1.Flags, now.Add(time.Minute))
	}); err != nil {
		t.Fatalf("UpdatePasskeyUsage(4): %v", err)
	}
	if _, _, err := rel.Update(now.Add(2*time.Minute), func(d *Document) error {
		return d.UpdatePasskeyUsage("admin", cred1.ID, 4, cred1.Flags, now.Add(2*time.Minute))
	}); !errors.Is(err, ErrPasskeySignCountRollback) {
		t.Fatalf("UpdatePasskeyUsage(equal 4): got %v, want ErrPasskeySignCountRollback", err)
	}
	if _, _, err := rel.Update(now.Add(2*time.Minute), func(d *Document) error {
		return d.UpdatePasskeyUsage("admin", cred1.ID, 2, cred1.Flags, now.Add(2*time.Minute))
	}); !errors.Is(err, ErrPasskeySignCountRollback) {
		t.Fatalf("UpdatePasskeyUsage(rollback 2): got %v, want ErrPasskeySignCountRollback", err)
	}

	// Reload fresh from disk and verify stored fields.
	reloadedDoc, err := LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile after updates: %v", err)
	}
	user, foundCred, found, err := reloadedDoc.FindPasskeyByID(cred1.ID)
	if err != nil || !found || user != "admin" || foundCred.SignCount != 4 || foundCred.LastUsedAt == nil {
		t.Fatalf("FindPasskeyByID mismatch: user=%q found=%v cred=%+v err=%v", user, found, foundCred, err)
	}

	// RemoveAllPasskeys clears all entries.
	removed, err := reloadedDoc.RemoveAllPasskeys("admin")
	if err != nil || removed != 1 {
		t.Fatalf("RemoveAllPasskeys: removed=%d err=%v", removed, err)
	}
	afterList, err := reloadedDoc.ListPasskeys("admin")
	if err != nil || len(afterList) != 0 {
		t.Fatalf("expected 0 passkeys after RemoveAllPasskeys, got %d (err=%v)", len(afterList), err)
	}
}
