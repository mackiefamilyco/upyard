package authstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

// TestMarkReadOnlyClassifiesEROFS exercises the read-only classification with
// a real EROFS errno (no read-only mount and no non-root user required):
// write/backup failures from a read-only filesystem or write-permission
// denial are wrapped with ErrReadOnlyStore, while unrelated errors stay
// unchanged. Read permission errors on the store itself never call
// markReadOnly and stay fatal (see TestMigrateUnreadableStoreIsFatalNotReadOnly).
func TestMarkReadOnlyClassifiesEROFS(t *testing.T) {
	erofs := &os.PathError{Op: "open", Path: "/data/auth.json.bak-1", Err: syscall.EROFS}
	renameEROFS := &os.LinkError{Op: "rename", Old: "/data/.upyard-auth-1.tmp", New: "/data/auth.json", Err: syscall.EROFS}
	eacces := &os.PathError{Op: "open", Path: "/data/auth.json.bak-1", Err: syscall.EACCES}
	eperm := &os.LinkError{Op: "rename", Old: "/data/.upyard-auth-1.tmp", New: "/data/auth.json", Err: syscall.EPERM}

	readOnly := []error{
		erofs,
		renameEROFS,
		fmt.Errorf("create backup file: %w", erofs),
		fmt.Errorf("outer: %w", fmt.Errorf("rename temp file: %w", eperm)),
		eacces,
		eperm,
	}
	for _, err := range readOnly {
		got := markReadOnly(err)
		if !errors.Is(got, ErrReadOnlyStore) {
			t.Errorf("markReadOnly(%v) = %v, want wrap of ErrReadOnlyStore", err, got)
		}
		if !errors.Is(got, err) {
			t.Errorf("markReadOnly(%v) = %v, want underlying error preserved", err, got)
		}
	}

	notReadOnly := []error{
		nil,
		&os.PathError{Op: "write", Path: "/data/auth.json", Err: syscall.ENOSPC},
		&os.PathError{Op: "open", Path: "/data/auth.json", Err: syscall.ELOOP},
		&os.PathError{Op: "write", Path: "/data/auth.json", Err: syscall.EIO},
		ErrStoreChanged,
		fs.ErrNotExist,
		errors.New("parse auth store JSON: unexpected input"),
	}
	for _, err := range notReadOnly {
		got := markReadOnly(err)
		if got != err || errors.Is(got, ErrReadOnlyStore) {
			t.Errorf("markReadOnly(%v) = %v, want error unchanged", err, got)
		}
	}
	if got := markReadOnly(nil); got != nil {
		t.Errorf("markReadOnly(nil) = %v, want nil", got)
	}
	if isReadOnlyError(fmt.Errorf("wrap: %w", &os.LinkError{Op: "rename", Old: "a", New: "b", Err: syscall.EROFS})) != true {
		t.Error("isReadOnlyError(nested EROFS) = false, want true")
	}
	if isReadOnlyError(&os.PathError{Op: "open", Path: "x", Err: syscall.ENOSPC}) {
		t.Error("isReadOnlyError(ENOSPC) = true, want false")
	}
	if isReadOnlyError(fs.ErrNotExist) {
		t.Error("isReadOnlyError(fs.ErrNotExist) = true, want false")
	}
}

func writeSeedStore(t *testing.T, dir, username, password string) string {
	t.Helper()
	doc, err := NewSeedDocument(username, fastHash(t, password))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	raw, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	return path
}

func writeLegacySeedStore(t *testing.T, dir, username, password string) (string, []byte) {
	t.Helper()
	doc, err := NewSeedDocument(username, fastHash(t, password))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	legacy := preReleaseBytes(t, doc)
	if bytes.Contains(legacy, []byte(`"timezone"`)) {
		t.Fatalf("legacy fixture unexpectedly contains timezone marker:\n%s", legacy)
	}
	if _, err := Parse(legacy); err != nil {
		t.Fatalf("legacy fixture does not parse: %v\n%s", err, legacy)
	}
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}
	return path, legacy
}

// TestMigrateRefusesSymlinkStore: reads must not follow a symlinked store, and
// the migration rewrite must not replace the link itself — both refuse with a
// clear error while the link and its target stay untouched.
func TestMigrateRefusesSymlinkStore(t *testing.T) {
	dir := t.TempDir()
	seedDoc, err := NewSeedDocument("admin", fastHash(t, "symlink-pass"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	seedRaw, err := Encode(seedDoc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	realPath := filepath.Join(dir, "auth-real.json")
	if err := os.WriteFile(realPath, seedRaw, 0o600); err != nil {
		t.Fatalf("write real store: %v", err)
	}
	linkPath := filepath.Join(dir, "auth.json")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	before, err := os.ReadFile(realPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"LoadFile", func() error { _, err := LoadFile(linkPath); return err }},
		{"Migrate", func() error { _, _, err := Migrate(linkPath, time.Now()); return err }},
		{"SaveFile", func() error {
			doc, err := LoadFile(realPath)
			if err != nil {
				return err
			}
			_, err = SaveFile(linkPath, doc, time.Now())
			return err
		}},
		{"WriteFileAtomicWithBackup", func() error {
			_, err := WriteFileAtomicWithBackup(linkPath, []byte("x"), time.Now())
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			if err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("%s error = %v, want clear symlink refusal", tc.name, err)
			}
		})
	}

	// The link must still be a link and the target must be byte-for-byte intact.
	if info, err := os.Lstat(linkPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: info=%v err=%v", info, err)
	}
	after, err := os.ReadFile(realPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Error("symlink target was modified")
	}
	if backups, _ := filepath.Glob(linkPath + ".bak-*"); len(backups) != 0 {
		t.Errorf("unexpected backups next to symlink: %v", backups)
	}
}

// TestWriteAtomicRefusesConcurrentModification: when the store changed on disk
// after it was read, the rename is aborted with ErrStoreChanged instead of
// overwriting the other writer's change.
func TestWriteAtomicRefusesConcurrentModification(t *testing.T) {
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "concurrent-pass")

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Another writer lands a change after our read: a valid store with a
	// different password, compacted so it cannot equal our canonical encoding
	// byte-for-byte.
	otherDoc, err := NewSeedDocument("admin", fastHash(t, "concurrent-other-pass"))
	if err != nil {
		t.Fatal(err)
	}
	otherEncoded, err := Encode(otherDoc)
	if err != nil {
		t.Fatal(err)
	}
	var otherBuf bytes.Buffer
	if err := json.Compact(&otherBuf, otherEncoded); err != nil {
		t.Fatal(err)
	}
	other := otherBuf.Bytes()
	if err := os.WriteFile(path, other, 0o600); err != nil {
		t.Fatal(err)
	}

	doc, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	encoded, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic0600(path, encoded, info); !errors.Is(err, ErrStoreChanged) {
		t.Fatalf("writeAtomic0600 with stale info = %v, want ErrStoreChanged", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, other) {
		t.Error("concurrent writer's change was overwritten")
	}

	// A matching prevInfo (fresh stat) lets the write through.
	fresh, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic0600(path, encoded, fresh); err != nil {
		t.Fatalf("writeAtomic0600 with fresh info: %v", err)
	}
}

// TestMigrateBlocksOnExternalFlock proves the cross-process serialization: a
// store locked by another descriptor (as a second Upyard process would hold
// it) blocks Migrate until the lock is released, and Migrate takes the same
// exclusive lock itself.
func TestMigrateBlocksOnExternalFlock(t *testing.T) {
	dir := t.TempDir()
	// Make the store unmigrated so Migrate has work to do after waiting.
	path, _ := writeLegacySeedStore(t, dir, "admin", "flock-pass")

	holder, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("hold flock: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, _, err := Migrate(path, time.Now())
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("Migrate did not wait for the external lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Migrate after lock release: %v", err)
	}
	if _, _, err := Migrate(path, time.Now()); err != nil {
		t.Fatalf("second Migrate (should be a schema-current no-op): %v", err)
	}
	doc, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile after migration: %v", err)
	}
	if ok, err := doc.VerifyCredentials("admin", "flock-pass"); err != nil || !ok {
		t.Fatalf("password no longer verifies: ok=%v err=%v", ok, err)
	}
	if backups, _ := filepath.Glob(path + ".bak-*"); len(backups) != 1 {
		t.Errorf("expected exactly 1 backup, got %v", backups)
	}
}

// TestMigrateBackupFailureIsReadOnlyStore: an unwritable data directory makes
// the backup fail; the failure wraps ErrReadOnlyStore (so serve can keep
// running per the documented read-only behavior), the store is untouched and
// no backup is left behind.
func TestMigrateBackupFailureIsReadOnlyStore(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root: a root user can write despite mode 0500")
	}
	dir := t.TempDir()
	path, legacy := writeLegacySeedStore(t, dir, "admin", "readonly-pass")

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, migrated, err := Migrate(path, time.Now())
	if err == nil {
		t.Fatal("Migrate succeeded despite unwritable directory")
	}
	if !errors.Is(err, ErrReadOnlyStore) {
		t.Errorf("Migrate error = %v, want wrap of ErrReadOnlyStore", err)
	}
	if migrated {
		t.Error("migrated=true on backup failure")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, legacy) {
		t.Error("store was modified despite the failed backup")
	}
	if backups, _ := filepath.Glob(path + ".bak-*"); len(backups) != 0 {
		t.Errorf("unexpected backups: %v", backups)
	}
}

// TestMigrateUnreadableStoreIsFatalNotReadOnly: a *read* permission problem on
// the store itself must not be misreported as a read-only store — it stays a
// fatal error in both Migrate and Reloader.Update so the real access problem
// is visible.
func TestMigrateUnreadableStoreIsFatalNotReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root: a root user can read despite mode 0000")
	}
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "unreadable-pass")
	r, err := NewReloader(path, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	_, _, err = Migrate(path, time.Now())
	if err == nil {
		t.Fatal("Migrate succeeded on an unreadable store")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Migrate error = %v, want permission error", err)
	}
	if errors.Is(err, ErrReadOnlyStore) {
		t.Errorf("read permission error misclassified as read-only: %v", err)
	}
	if strings.Contains(err.Error(), "read-only") {
		t.Errorf("read error mentions read-only: %v", err)
	}

	_, _, err = r.Update(time.Now(), func(doc *Document) error {
		return doc.SetUserTimezone("admin", "UTC")
	})
	if err == nil {
		t.Fatal("Update succeeded on an unreadable store")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Update error = %v, want permission error", err)
	}
	if errors.Is(err, ErrReadOnlyStore) {
		t.Errorf("Update read permission error misclassified as read-only: %v", err)
	}
	if strings.Contains(err.Error(), "read-only") {
		t.Errorf("Update read error mentions read-only: %v", err)
	}
}

// TestUpdatePreservesDataWhenMutationFails: a failed mutation must leave both
// the on-disk store and the cached document untouched.
func TestUpdatePreservesDataWhenMutationFails(t *testing.T) {
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "update-pass")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	r, err := NewReloader(path, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	boom := errors.New("mutation rejected")
	if _, _, err := r.Update(time.Now(), func(doc *Document) error {
		doc.Users[0].Timezone = "Europe/Berlin"
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("Update error = %v, want mutation error", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Error("store changed despite failed mutation")
	}
	doc, reloaded, err := r.Current()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded {
		t.Error("unexpected reload after failed mutation")
	}
	if zone, _ := doc.UserTimezone("admin"); zone != "" {
		t.Errorf("cached document was mutated: zone=%q", zone)
	}
	if backups, _ := filepath.Glob(path + ".bak-*"); len(backups) != 0 {
		t.Errorf("backup created for failed mutation: %v", backups)
	}
}

// TestUpdateBacksUpExactPreWriteBytes: the single backup per update holds the
// exact bytes the update started from.
func TestUpdateBacksUpExactPreWriteBytes(t *testing.T) {
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "backup-pass")
	pre, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	r, err := NewReloader(path, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	backupPath, _, err := r.Update(time.Now(), func(doc *Document) error {
		return doc.SetUserTimezone("admin", "America/Phoenix")
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if backupPath == "" {
		t.Fatal("no backup path returned")
	}
	bak, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bak, pre) {
		t.Error("backup does not contain the exact pre-update bytes")
	}
	if info, err := os.Stat(backupPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("backup mode = %v (err %v), want 0600", info, err)
	}
	doc, _, err := r.Current()
	if err != nil {
		t.Fatal(err)
	}
	if zone, _ := doc.UserTimezone("admin"); zone != "America/Phoenix" {
		t.Errorf("zone = %q, want America/Phoenix", zone)
	}
	if ok, err := doc.VerifyCredentials("admin", "backup-pass"); err != nil || !ok {
		t.Fatalf("password no longer verifies: ok=%v err=%v", ok, err)
	}
}

// TestMigrateDataPreservedAfterLockedRewrite re-asserts the core preservation
// guarantee across the new locked/verified rewrite path, including per-user
// overrides added before the migration-shaped rewrite.
func TestMigrateDataPreservedAfterLockedRewrite(t *testing.T) {
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "preserve-pass")

	r, err := NewReloader(path, "", "admin", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	if _, _, err := r.Update(time.Now(), func(doc *Document) error {
		return doc.SetUserTimezone("admin", "Europe/Berlin")
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}

	doc, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if zone, _ := doc.UserTimezone("admin"); zone != "Europe/Berlin" {
		t.Errorf("zone = %q, want Europe/Berlin", zone)
	}
	if ok, err := doc.VerifyCredentials("admin", "preserve-pass"); err != nil || !ok {
		t.Fatalf("password no longer verifies: ok=%v err=%v", ok, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("store mode = %04o, want 0600", info.Mode().Perm())
	}
}

// TestBackupSourceSizeCap: backup reads use the same size cap as the store
// read instead of an unbounded read.
func TestBackupSourceSizeCap(t *testing.T) {
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, make([]byte, maxStoreFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, _, err := readBackupSource(f, bigPath); err == nil || !strings.Contains(err.Error(), "maximum size") {
		t.Fatalf("readBackupSource(oversized) = %v, want size-cap error", err)
	}
}
