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
	"sync"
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
	oldRaw, err := os.ReadFile(path)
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
	if err := writeAtomic0600(path, encoded, info, oldRaw); !errors.Is(err, ErrStoreChanged) {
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
	if err := writeAtomic0600(path, encoded, fresh, other); err != nil {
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

// TestUnsupportedLockingRefusesEveryWritePath verifies that unsupported
// advisory-locking errors (NFS EBADF on O_RDONLY, nolock ENOLCK, FUSE/driver
// ENOTSUP/EOPNOTSUPP/ENOSYS, and EROFS from locking) fail closed with
// ErrLockUnsupported on every write path: no backup, no prune, no temp file
// and no modification of the store.
func TestUnsupportedLockingRefusesEveryWritePath(t *testing.T) {
	unsupported := []struct {
		name  string
		errno syscall.Errno
	}{
		{"EBADF", syscall.EBADF},
		{"ENOLCK", syscall.ENOLCK},
		{"ENOTSUP", syscall.ENOTSUP},
		{"EOPNOTSUPP", syscall.EOPNOTSUPP},
		{"ENOSYS", syscall.ENOSYS},
		{"EROFS", syscall.EROFS},
	}

	for _, tc := range unsupported {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path, before := writeLegacySeedStore(t, dir, "admin", "unsup-pass")
			// Pre-existing backups must survive (no pruning).
			for _, n := range []string{"20200101T000000Z", "20200102T000000Z", "20200103T000000Z", "20200104T000000Z", "20200105T000000Z"} {
				if err := os.WriteFile(path+".bak-"+n, []byte("old"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			listDir := func() []string {
				ents, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				var names []string
				for _, e := range ents {
					names = append(names, e.Name())
				}
				return names
			}
			entriesBefore := listDir()

			r, err := NewReloader(path, "", "admin", secret.Secret{})
			if err != nil {
				t.Fatalf("NewReloader: %v", err)
			}
			doc, snap, err := LoadFileSnapshot(path)
			if err != nil {
				t.Fatalf("LoadFileSnapshot: %v", err)
			}

			origFlock := flockFile
			t.Cleanup(func() { flockFile = origFlock })
			flockFile = func(_ int, how int) error {
				if how == syscall.LOCK_UN {
					t.Errorf("unexpected LOCK_UN after unsupported LOCK_EX (%s)", tc.name)
					return nil
				}
				return tc.errno
			}

			check := func(label string, err error) {
				t.Helper()
				if !errors.Is(err, ErrLockUnsupported) || !errors.Is(err, tc.errno) {
					t.Errorf("%s with %s = %v, want ErrLockUnsupported wrapping %s", label, tc.name, err, tc.name)
				}
				if !strings.Contains(err.Error(), "local filesystem") {
					t.Errorf("%s error %q should tell the operator to use a local filesystem", label, err)
				}
				if errors.Is(err, ErrReadOnlyStore) != (tc.errno == syscall.EROFS) {
					t.Errorf("%s with %s: ErrReadOnlyStore classification wrong: %v", label, tc.name, err)
				}
			}

			_, _, err = Migrate(path, time.Now())
			check("Migrate", err)
			_, err = SaveFile(path, doc, time.Now())
			check("SaveFile", err)
			_, err = WriteFileAtomicWithBackup(path, []byte("new"), time.Now())
			check("WriteFileAtomicWithBackup", err)
			_, _, err = r.Update(time.Now(), func(d *Document) error {
				return d.SetUserTimezone("admin", "America/Phoenix")
			})
			check("Reloader.Update", err)
			_, _, err = SaveFileIfUnchanged(path, doc, snap, time.Now())
			check("SaveFileIfUnchanged", err)

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Error("store was modified despite unsupported locking")
			}
			if got := listDir(); strings.Join(got, ",") != strings.Join(entriesBefore, ",") {
				t.Errorf("directory changed despite unsupported locking: before %v after %v", entriesBefore, got)
			}
		})
	}
}

// TestLockStoreFileOtherErrorsRemainFatal verifies that lock errors other than
// the explicit unsupported-locking errnos remain fatal and are never hidden as
// warnings or read-only errors.
func TestLockStoreFileOtherErrorsRemainFatal(t *testing.T) {
	fatalErrs := []struct {
		name  string
		errno syscall.Errno
	}{
		{"EIO", syscall.EIO},
		{"EINVAL", syscall.EINVAL},
		{"EACCES", syscall.EACCES},
		{"EPERM", syscall.EPERM},
		{"ENOMEM", syscall.ENOMEM},
	}

	for _, tc := range fatalErrs {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path, before := writeLegacySeedStore(t, dir, "admin", "fatal-lock-pass")

			r, err := NewReloader(path, "", "admin", secret.Secret{})
			if err != nil {
				t.Fatalf("NewReloader: %v", err)
			}
			doc, snap, err := LoadFileSnapshot(path)
			if err != nil {
				t.Fatalf("LoadFileSnapshot: %v", err)
			}

			origFlock := flockFile
			t.Cleanup(func() { flockFile = origFlock })
			flockFile = func(_ int, _ int) error { return tc.errno }

			if _, _, err := Migrate(path, time.Now()); !errors.Is(err, tc.errno) || errors.Is(err, ErrReadOnlyStore) {
				t.Errorf("Migrate(%s) = %v, want wrap of %s (and not ErrReadOnlyStore)", tc.name, err, tc.name)
			}
			if _, err := SaveFile(path, doc, time.Now()); !errors.Is(err, tc.errno) {
				t.Errorf("SaveFile(%s) = %v, want wrap of %s", tc.name, err, tc.name)
			}
			if _, err := WriteFileAtomicWithBackup(path, []byte("new"), time.Now()); !errors.Is(err, tc.errno) {
				t.Errorf("WriteFileAtomicWithBackup(%s) = %v, want wrap of %s", tc.name, err, tc.name)
			}
			if _, _, err := r.Update(time.Now(), func(d *Document) error {
				return d.SetUserTimezone("admin", "UTC")
			}); !errors.Is(err, tc.errno) || errors.Is(err, ErrReadOnlyStore) {
				t.Errorf("Reloader.Update(%s) = %v, want wrap of %s (and not ErrReadOnlyStore)", tc.name, err, tc.name)
			}
			if _, _, err := SaveFileIfUnchanged(path, doc, snap, time.Now()); !errors.Is(err, tc.errno) {
				t.Errorf("SaveFileIfUnchanged(%s) = %v, want wrap of %s", tc.name, err, tc.name)
			}

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Error("store was modified despite fatal lock error")
			}
			if backups, _ := filepath.Glob(path + ".bak-*"); len(backups) != 0 {
				t.Errorf("unexpected backups created despite fatal lock error: %v", backups)
			}
		})
	}
}

// TestOpenAndLockReopensWhenInodeReplacedWhileWaiting proves that a process
// waiting on the old inode's flock detects the rename after acquiring the lock,
// reopens the current inode instead of reading stale bytes or writing a stale
// backup, and sees the already-migrated store cleanly.
func TestOpenAndLockReopensWhenInodeReplacedWhileWaiting(t *testing.T) {
	dir := t.TempDir()
	path, _ := writeLegacySeedStore(t, dir, "admin", "reopen-pass")

	holder, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("hold flock: %v", err)
	}

	type migrateRes struct {
		backup   string
		migrated bool
		err      error
	}
	done := make(chan migrateRes, 1)
	go func() {
		bak, mig, err := Migrate(path, time.Now())
		done <- migrateRes{backup: bak, migrated: mig, err: err}
	}()

	select {
	case res := <-done:
		t.Fatalf("Migrate did not wait on holder flock: %+v", res)
	case <-time.After(150 * time.Millisecond):
	}

	// Simulate the holder migrating and atomically replacing path with a new inode.
	migratedDoc, err := NewSeedDocument("admin", fastHash(t, "reopen-pass"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migratedDoc.SetUserTimezone("admin", "Europe/Berlin"); err != nil {
		t.Fatal(err)
	}
	migratedBytes, err := Encode(migratedDoc)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "replacement.tmp")
	if err := os.WriteFile(tmp, migratedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}

	// Release the old inode lock; Migrate must reopen the new inode and see it
	// is already migrated, without writing a stale backup or returning ErrStoreChanged.
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}

	res := <-done
	if res.err != nil {
		t.Fatalf("Migrate after inode replacement = %v, want nil", res.err)
	}
	if res.migrated {
		t.Error("Migrate reported migrated=true even though replacement was already migrated")
	}
	if res.backup != "" {
		t.Errorf("Migrate created unexpected stale backup: %q", res.backup)
	}
	if backups, _ := filepath.Glob(path + ".bak-*"); len(backups) != 0 {
		t.Errorf("expected no stale backups, got %v", backups)
	}
	doc, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if got, _ := doc.UserTimezone("admin"); got != "Europe/Berlin" {
		t.Errorf("replacement store overwritten: timezone=%q, want Europe/Berlin", got)
	}
}

// TestOpenAndLockReopenBoundedOnContinuousReplacement verifies that the reopen
// loop is bounded and returns ErrStoreChanged when path keeps changing on every
// lock attempt.
func TestOpenAndLockReopenBoundedOnContinuousReplacement(t *testing.T) {
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "bounded-pass")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var attempts int
	origFlock := flockFile
	t.Cleanup(func() { flockFile = origFlock })
	flockFile = func(_ int, how int) error {
		if how == syscall.LOCK_EX {
			attempts++
			tmp := filepath.Join(dir, fmt.Sprintf("swap-%d.tmp", attempts))
			if err := os.WriteFile(tmp, raw, 0o600); err != nil {
				return err
			}
			if err := os.Rename(tmp, path); err != nil {
				return err
			}
		}
		return nil
	}

	f, unlock, err := openAndLockStoreFile(path)
	if err == nil {
		unlock()
		_ = f.Close()
		t.Fatal("openAndLockStoreFile succeeded despite continuous inode replacement")
	}
	if !errors.Is(err, ErrStoreChanged) {
		t.Fatalf("openAndLockStoreFile error = %v, want ErrStoreChanged", err)
	}
	if attempts != maxLockReopenAttempts {
		t.Errorf("reopen attempts = %d, want %d", attempts, maxLockReopenAttempts)
	}
}

// TestReloaderUpdateReopensWhenInodeReplacedWhileWaiting proves that a
// concurrent Reloader.Update waiting on the old inode's flock reopens the new
// inode, merges its mutation onto the latest store, and reports externalReload.
func TestReloaderUpdateReopensWhenInodeReplacedWhileWaiting(t *testing.T) {
	dir := t.TempDir()
	doc, err := NewSeedDocument("alice", fastHash(t, "alice-pass"))
	if err != nil {
		t.Fatal(err)
	}
	doc.Users = append(doc.Users, User{
		Username: "bob",
		Password: &PasswordCredential{
			Algo: PasswordAlgoArgon2id,
			Hash: fastHash(t, "bob-pass"),
		},
		Passkeys:      json.RawMessage("[]"),
		TOTP:          json.RawMessage("null"),
		RecoveryCodes: json.RawMessage("[]"),
	})
	raw, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := NewReloader(path, "", "alice", secret.Secret{})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}

	holder, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("hold flock: %v", err)
	}

	type updateRes struct {
		extReload bool
		err       error
	}
	done := make(chan updateRes, 1)
	go func() {
		_, ext, err := r.Update(time.Now(), func(d *Document) error {
			return d.SetUserTimezone("alice", "America/New_York")
		})
		done <- updateRes{extReload: ext, err: err}
	}()

	select {
	case res := <-done:
		t.Fatalf("Update did not wait on holder flock: %+v", res)
	case <-time.After(150 * time.Millisecond):
	}

	// Holder updates bob and atomically replaces path.
	if err := doc.SetUserTimezone("bob", "Asia/Tokyo"); err != nil {
		t.Fatal(err)
	}
	updatedBytes, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "bob.tmp")
	if err := os.WriteFile(tmp, updatedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}

	res := <-done
	if res.err != nil {
		t.Fatalf("Update after inode replacement: %v", res.err)
	}
	if !res.extReload {
		t.Error("expected externalReload=true after concurrent replacement")
	}
	after, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if got, _ := after.UserTimezone("alice"); got != "America/New_York" {
		t.Errorf("alice timezone = %q, want America/New_York", got)
	}
	if got, _ := after.UserTimezone("bob"); got != "Asia/Tokyo" {
		t.Errorf("bob timezone = %q, want Asia/Tokyo (concurrent change lost)", got)
	}
}

// TestWriteFileAtomicWithBackupHoldsLockThroughRename verifies that SaveFile
// and WriteFileAtomicWithBackup hold the exclusive advisory lock continuously
// from backup creation through the atomic rename (and release it afterward),
// with directory fsyncs after backup creation and after the rename.
func TestWriteFileAtomicWithBackupHoldsLockThroughRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target.txt")
	oldBytes := []byte("original-content\n")
	newBytes := []byte("updated-content\n")
	if err := os.WriteFile(path, oldBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu             sync.Mutex
		locked         bool
		syncCalls      int
		lockedAtBackup bool
		lockedAtRename bool
		unlockedCount  int
	)
	origFlock := flockFile
	origSyncDir := syncDir
	t.Cleanup(func() {
		flockFile = origFlock
		syncDir = origSyncDir
	})
	flockFile = func(fd, how int) error {
		err := origFlock(fd, how)
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		switch how {
		case syscall.LOCK_EX:
			locked = true
		case syscall.LOCK_UN:
			locked = false
			unlockedCount++
		}
		return nil
	}
	syncDir = func(d string) {
		origSyncDir(d)
		mu.Lock()
		defer mu.Unlock()
		if d != dir {
			return
		}
		syncCalls++
		cur, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("ReadFile during syncDir #%d: %v", syncCalls, err)
			return
		}
		switch syncCalls {
		case 1:
			// First directory sync must occur after backup creation and BEFORE rename,
			// while the lock is still held.
			lockedAtBackup = locked
			if !bytes.Equal(cur, oldBytes) {
				t.Errorf("syncDir #1 saw replaced target already; want original bytes before rename")
			}
			backups, _ := filepath.Glob(path + ".bak-*")
			if len(backups) != 1 {
				t.Errorf("syncDir #1 expected 1 backup on disk, got %v", backups)
			}
		case 2:
			// Second directory sync must occur after rename, STILL while locked.
			lockedAtRename = locked
			if !bytes.Equal(cur, newBytes) {
				t.Errorf("syncDir #2 did not see renamed target bytes")
			}
		}
	}

	bak, err := WriteFileAtomicWithBackup(path, newBytes, time.Now())
	if err != nil {
		t.Fatalf("WriteFileAtomicWithBackup: %v", err)
	}
	if bak == "" {
		t.Fatal("expected backup path")
	}

	mu.Lock()
	defer mu.Unlock()
	if syncCalls != 2 {
		t.Errorf("syncDir calls = %d, want 2 (after backup and after rename)", syncCalls)
	}
	if !lockedAtBackup {
		t.Error("lock was not held during post-backup directory fsync")
	}
	if !lockedAtRename {
		t.Error("lock was released before rename completed")
	}
	if locked || unlockedCount != 1 {
		t.Errorf("lock state after return: locked=%v unlockedCount=%d, want false and 1", locked, unlockedCount)
	}
}

// TestSaveFileIfUnchangedGuardsAndSingleBackupMigration verifies that
// SaveFileIfUnchanged refuses to overwrite concurrent modifications, creations,
// or removals since LoadFileSnapshot, and migrates an unmigrated store with a
// single 0600 backup while holding the lock through rename.
func TestSaveFileIfUnchangedGuardsAndSingleBackupMigration(t *testing.T) {
	t.Run("refuses concurrent atomic replacement", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "orig-pass")

		doc, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatalf("LoadFileSnapshot: %v", err)
		}

		// Another writer updates the store via atomic replacement.
		otherDoc, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := otherDoc.SetUserTimezone("admin", "Asia/Tokyo"); err != nil {
			t.Fatal(err)
		}
		otherBytes, err := Encode(otherDoc)
		if err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, "other.tmp")
		if err := os.WriteFile(tmp, otherBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}

		if err := doc.SetUserTimezone("admin", "America/New_York"); err != nil {
			t.Fatal(err)
		}
		bak, mig, err := SaveFileIfUnchanged(path, doc, snap, time.Now())
		if !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("SaveFileIfUnchanged after concurrent replacement = %v, want ErrStoreChanged", err)
		}
		if bak != "" || mig {
			t.Errorf("unexpected bak=%q mig=%v on ErrStoreChanged", bak, mig)
		}
		if backups, _ := filepath.Glob(path + ".bak-*"); len(backups) != 0 {
			t.Errorf("unexpected backups on rejected write: %v", backups)
		}
		diskDoc, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := diskDoc.UserTimezone("admin"); got != "Asia/Tokyo" {
			t.Errorf("concurrent change overwritten: got %q, want Asia/Tokyo", got)
		}
	})

	t.Run("refuses concurrent in-place edit with same inode size and mtime", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "inplace-pass")
		initDoc, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := initDoc.SetUserTimezone("admin", "Europe/Berlin"); err != nil {
			t.Fatal(err)
		}
		initBytes, err := Encode(initDoc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, initBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		origInfo, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}

		doc, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatalf("LoadFileSnapshot: %v", err)
		}

		// Replace "Europe/Berlin" with same-length "Europe/Madrid" in place and
		// restore the original mtime so only the content digest differs.
		mutatedBytes := bytes.Replace(initBytes, []byte("Europe/Berlin"), []byte("Europe/Madrid"), 1)
		if len(mutatedBytes) != len(initBytes) {
			t.Fatalf("expected same byte length (%d vs %d)", len(mutatedBytes), len(initBytes))
		}
		if err := os.WriteFile(path, mutatedBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, origInfo.ModTime(), origInfo.ModTime()); err != nil {
			t.Fatal(err)
		}

		if err := doc.SetMustChangePassword("admin", true); err != nil {
			t.Fatal(err)
		}
		if _, _, err := SaveFileIfUnchanged(path, doc, snap, time.Now()); !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("SaveFileIfUnchanged after same-size in-place edit = %v, want ErrStoreChanged", err)
		}
	})

	t.Run("refuses concurrent creation when snapshot expected missing store", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "auth.json")
		seedDoc, err := NewSeedDocument("admin", fastHash(t, "seed-pass"))
		if err != nil {
			t.Fatal(err)
		}

		// Another process creates path before our save runs.
		concurrentDoc, err := NewSeedDocument("admin", fastHash(t, "concurrent-pass"))
		if err != nil {
			t.Fatal(err)
		}
		if err := concurrentDoc.SetUserTimezone("admin", "Europe/Berlin"); err != nil {
			t.Fatal(err)
		}
		if _, err := SaveFile(path, concurrentDoc, time.Now()); err != nil {
			t.Fatal(err)
		}

		var missingSnap FileSnapshot
		if _, _, err := SaveFileIfUnchanged(path, seedDoc, missingSnap, time.Now()); !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("SaveFileIfUnchanged when file appeared = %v, want ErrStoreChanged", err)
		}
		diskDoc, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := diskDoc.UserTimezone("admin"); got != "Europe/Berlin" {
			t.Errorf("concurrently created store overwritten: got %q, want Europe/Berlin", got)
		}
	})

	t.Run("refuses concurrent removal", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "remove-pass")

		doc, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatalf("LoadFileSnapshot: %v", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if _, _, err := SaveFileIfUnchanged(path, doc, snap, time.Now()); !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("SaveFileIfUnchanged after removal = %v, want ErrStoreChanged", err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("removed store was recreated: err=%v", err)
		}
	})

	t.Run("migrates legacy store with single backup while holding lock", func(t *testing.T) {
		dir := t.TempDir()
		path, legacy := writeLegacySeedStore(t, dir, "admin", "legacy-admin-pass")

		doc, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatalf("LoadFileSnapshot: %v", err)
		}
		if err := doc.SetMustChangePassword("admin", true); err != nil {
			t.Fatal(err)
		}

		var (
			mu             sync.Mutex
			locked         bool
			lockedAtBackup bool
			lockedAtRename bool
			syncCalls      int
		)
		origFlock := flockFile
		origSyncDir := syncDir
		t.Cleanup(func() {
			flockFile = origFlock
			syncDir = origSyncDir
		})
		flockFile = func(fd, how int) error {
			err := origFlock(fd, how)
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			locked = (how == syscall.LOCK_EX)
			return nil
		}
		syncDir = func(d string) {
			origSyncDir(d)
			mu.Lock()
			defer mu.Unlock()
			if d != dir {
				return
			}
			syncCalls++
			if syncCalls == 1 {
				lockedAtBackup = locked
			} else if syncCalls == 2 {
				lockedAtRename = locked
			}
		}

		bak, mig, err := SaveFileIfUnchanged(path, doc, snap, time.Now())
		if err != nil {
			t.Fatalf("SaveFileIfUnchanged: %v", err)
		}
		if !mig {
			t.Error("expected migrated=true for legacy store")
		}
		backups, err := filepath.Glob(path + ".bak-*")
		if err != nil || len(backups) != 1 || backups[0] != bak {
			t.Fatalf("expected exactly 1 backup %q, got %v (err=%v)", bak, backups, err)
		}
		bakBytes, err := os.ReadFile(bak)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bakBytes, legacy) {
			t.Error("backup does not hold exact pre-migration bytes")
		}

		mu.Lock()
		defer mu.Unlock()
		if syncCalls != 2 || !lockedAtBackup || !lockedAtRename || locked {
			t.Errorf("lock/sync invariants failed: syncCalls=%d lockedAtBackup=%v lockedAtRename=%v lockedAfter=%v",
				syncCalls, lockedAtBackup, lockedAtRename, locked)
		}
	})
}

// TestBackupFsyncsDirBeforeReplacingStore asserts that Migrate, SaveFile,
// Reloader.Update, and SaveFileIfUnchanged all fsync the directory after
// creating the backup file and before atomically replacing the store.
func TestBackupFsyncsDirBeforeReplacingStore(t *testing.T) {
	checkBarrier := func(t *testing.T, dir, path string, oldBytes []byte, runOp func() error) {
		t.Helper()
		var (
			mu        sync.Mutex
			syncCalls int
		)
		origSyncDir := syncDir
		t.Cleanup(func() { syncDir = origSyncDir })
		syncDir = func(d string) {
			origSyncDir(d)
			mu.Lock()
			defer mu.Unlock()
			if d != dir {
				return
			}
			syncCalls++
			cur, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("ReadFile during syncDir #%d: %v", syncCalls, err)
				return
			}
			switch syncCalls {
			case 1:
				backups, _ := filepath.Glob(path + ".bak-*")
				if len(backups) == 0 {
					t.Error("syncDir #1 ran before backup file existed")
				} else {
					bakBytes, err := os.ReadFile(backups[0])
					if err != nil || !bytes.Equal(bakBytes, oldBytes) {
						t.Errorf("syncDir #1 backup bytes mismatch (err=%v)", err)
					}
				}
				if !bytes.Equal(cur, oldBytes) {
					t.Error("syncDir #1 ran AFTER store was already replaced; must fsync dir before replacing store")
				}
			case 2:
				if bytes.Equal(cur, oldBytes) {
					t.Error("syncDir #2 ran before store was replaced")
				}
			}
		}

		if err := runOp(); err != nil {
			t.Fatalf("operation failed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if syncCalls != 2 {
			t.Errorf("syncDir calls = %d, want 2 (post-backup and post-rename)", syncCalls)
		}
	}

	t.Run("Migrate", func(t *testing.T) {
		dir := t.TempDir()
		path, legacy := writeLegacySeedStore(t, dir, "admin", "fsync-migrate")
		checkBarrier(t, dir, path, legacy, func() error {
			_, _, err := Migrate(path, time.Now())
			return err
		})
	})

	t.Run("SaveFile", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "fsync-save")
		oldBytes, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.SetUserTimezone("admin", "Europe/Berlin"); err != nil {
			t.Fatal(err)
		}
		checkBarrier(t, dir, path, oldBytes, func() error {
			_, err := SaveFile(path, doc, time.Now())
			return err
		})
	})

	t.Run("Reloader.Update", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "fsync-update")
		oldBytes, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		r, err := NewReloader(path, "", "admin", secret.Secret{})
		if err != nil {
			t.Fatal(err)
		}
		checkBarrier(t, dir, path, oldBytes, func() error {
			_, _, err := r.Update(time.Now(), func(d *Document) error {
				return d.SetUserTimezone("admin", "America/Phoenix")
			})
			return err
		})
	})

	t.Run("SaveFileIfUnchanged", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "fsync-unchanged")
		oldBytes, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.SetUserTimezone("admin", "UTC"); err != nil {
			t.Fatal(err)
		}
		checkBarrier(t, dir, path, oldBytes, func() error {
			_, _, err := SaveFileIfUnchanged(path, doc, snap, time.Now())
			return err
		})
	})
}

// oversizedDoc returns a document whose encoding exceeds maxStoreFileBytes.
func oversizedDoc(t *testing.T) *Document {
	t.Helper()
	doc, err := NewSeedDocument("admin", fastHash(t, "size-pass"))
	if err != nil {
		t.Fatalf("NewSeedDocument: %v", err)
	}
	pad, err := json.Marshal(strings.Repeat("x", maxStoreFileBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	doc.Users[0].Extra = map[string]json.RawMessage{"pad": pad}
	return doc
}

func assertUnchangedNoBackup(t *testing.T, dir, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("store file changed after rejected oversized write")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bak-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("unexpected leftover file %q", e.Name())
		}
	}
}

func TestOversizedEncodedStoreRejectedOnAllWritePaths(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	t.Run("SaveFile", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "size-pass")
		orig, _ := os.ReadFile(path)
		if _, err := SaveFile(path, oversizedDoc(t), now); !errors.Is(err, ErrStoreTooLarge) {
			t.Fatalf("SaveFile err = %v, want ErrStoreTooLarge", err)
		}
		assertUnchangedNoBackup(t, dir, path, orig)
	})

	t.Run("WriteFileAtomicWithBackup", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "size-pass")
		orig, _ := os.ReadFile(path)
		if _, err := WriteFileAtomicWithBackup(path, make([]byte, maxStoreFileBytes+1), now); !errors.Is(err, ErrStoreTooLarge) {
			t.Fatalf("err = %v, want ErrStoreTooLarge", err)
		}
		assertUnchangedNoBackup(t, dir, path, orig)
	})

	t.Run("SaveFileIfUnchanged", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "size-pass")
		orig, _ := os.ReadFile(path)
		_, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := SaveFileIfUnchanged(path, oversizedDoc(t), snap, now); !errors.Is(err, ErrStoreTooLarge) {
			t.Fatalf("err = %v, want ErrStoreTooLarge", err)
		}
		assertUnchangedNoBackup(t, dir, path, orig)
	})

	t.Run("ReloaderUpdate", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "size-pass")
		orig, _ := os.ReadFile(path)
		r, err := NewReloader(path, "", "admin", secret.Secret{})
		if err != nil {
			t.Fatal(err)
		}
		pad, _ := json.Marshal(strings.Repeat("x", maxStoreFileBytes+1))
		_, _, err = r.Update(now, func(doc *Document) error {
			doc.Users[0].Extra = map[string]json.RawMessage{"pad": pad}
			return nil
		})
		if !errors.Is(err, ErrStoreTooLarge) {
			t.Fatalf("Update err = %v, want ErrStoreTooLarge", err)
		}
		if !strings.Contains(err.Error(), "not modified") {
			t.Errorf("error %q should say the file was not modified", err)
		}
		assertUnchangedNoBackup(t, dir, path, orig)
	})
}

// TestMigrateRejectsOversizedEncoding: a legacy store that fits under the read
// cap but whose canonical (indented) encoding exceeds it is left unchanged,
// with no backup and a clear error.
func TestMigrateRejectsOversizedEncoding(t *testing.T) {
	dir := t.TempDir()
	path, legacy := writeLegacySeedStore(t, dir, "admin", "size-pass")
	var m map[string]json.RawMessage
	if err := json.Unmarshal(legacy, &m); err != nil {
		t.Fatal(err)
	}
	m["pad"] = json.RawMessage("[" + strings.Repeat("0,", 200000) + "0]") // ~400 KB compact, >1 MiB indented
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxStoreFileBytes {
		t.Fatalf("fixture too large to read: %d", len(raw))
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, migrated, err := Migrate(path, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if !errors.Is(err, ErrStoreTooLarge) {
		t.Fatalf("Migrate err = %v, want ErrStoreTooLarge", err)
	}
	if migrated {
		t.Error("migrated = true, want false")
	}
	assertUnchangedNoBackup(t, dir, path, raw)
}

// TestRenameRefusedWhenSameSizeContentChangedWithRestoredMtime proves that an
// in-place change of identical size whose mtime is restored (same inode, same
// size, same mtime) is still detected by the content hash on every write path.
func TestRenameRefusedWhenSameSizeContentChangedWithRestoredMtime(t *testing.T) {
	tamper := func(t *testing.T, path string) []byte {
		t.Helper()
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		mod := append([]byte(nil), raw...)
		mod[len(mod)-2] ^= 0x01 // same size, different bytes
		if bytes.Equal(mod, raw) {
			t.Fatal("tamper produced identical bytes")
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(mod, 0); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if err := os.Chtimes(path, st.ModTime(), st.ModTime()); err != nil {
			t.Fatal(err)
		}
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !after.ModTime().Equal(st.ModTime()) || after.Size() != st.Size() {
			t.Fatal("tamper changed mtime or size")
		}
		return mod
	}
	assertKept := func(t *testing.T, path string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Error("concurrent same-size change was overwritten")
		}
	}

	t.Run("writeAtomic0600", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "hash-pass")
		info, _ := os.Stat(path)
		raw, _ := os.ReadFile(path)
		mod := tamper(t, path)
		if err := writeAtomic0600(path, []byte("{}"), info, raw); !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("writeAtomic0600 = %v, want ErrStoreChanged", err)
		}
		assertKept(t, path, mod)
	})

	t.Run("WriteFileAtomicWithBackup", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "password_hash")
		if err := os.WriteFile(path, []byte("aaaaaaaaaaaaaaaaaaaa\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var mod []byte
		orig := syncDir
		t.Cleanup(func() { syncDir = orig })
		once := false
		syncDir = func(d string) {
			// The first directory fsync is the backup barrier, after the
			// bytes were read and before the rename: tamper here.
			if !once {
				once = true
				mod = tamper(t, path)
			}
			orig(d)
		}
		_, err := WriteFileAtomicWithBackup(path, []byte("bbbbbbbbbbbbbbbbbbbb\n"), time.Now())
		if !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("WriteFileAtomicWithBackup = %v, want ErrStoreChanged", err)
		}
		assertKept(t, path, mod)
	})

	t.Run("Reloader.Update", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "hash-pass")
		r, err := NewReloader(path, "", "admin", secret.Secret{})
		if err != nil {
			t.Fatal(err)
		}
		var mod []byte
		_, _, err = r.Update(time.Now(), func(d *Document) error {
			mod = tamper(t, path)
			return d.SetUserTimezone("admin", "Europe/Berlin")
		})
		if !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("Update = %v, want ErrStoreChanged", err)
		}
		assertKept(t, path, mod)
	})

	t.Run("Migrate", func(t *testing.T) {
		dir := t.TempDir()
		path, _ := writeLegacySeedStore(t, dir, "admin", "hash-pass")
		var mod []byte
		orig := syncDir
		t.Cleanup(func() { syncDir = orig })
		once := false
		syncDir = func(d string) {
			if !once {
				once = true
				mod = tamper(t, path)
			}
			orig(d)
		}
		if _, _, err := Migrate(path, time.Now()); !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("Migrate = %v, want ErrStoreChanged", err)
		}
		assertKept(t, path, mod)
	})

	t.Run("SaveFileIfUnchanged", func(t *testing.T) {
		dir := t.TempDir()
		path := writeSeedStore(t, dir, "admin", "hash-pass")
		doc, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatal(err)
		}
		var mod []byte
		orig := syncDir
		t.Cleanup(func() { syncDir = orig })
		once := false
		syncDir = func(d string) {
			if !once {
				once = true
				mod = tamper(t, path)
			}
			orig(d)
		}
		if err := doc.SetUserTimezone("admin", "UTC"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := SaveFileIfUnchanged(path, doc, snap, time.Now()); !errors.Is(err, ErrStoreChanged) {
			t.Fatalf("SaveFileIfUnchanged = %v, want ErrStoreChanged", err)
		}
		assertKept(t, path, mod)
	})
}
