package authstore

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/secret"
)

func listBackups(t *testing.T, path string) (ordinary, premigration []string) {
	t.Helper()
	all, err := filepath.Glob(path + ".bak-*")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range all {
		if strings.HasPrefix(filepath.Base(b), filepath.Base(path)+".bak-premigration-") {
			premigration = append(premigration, b)
		} else {
			ordinary = append(ordinary, b)
		}
	}
	return ordinary, premigration
}

func TestRetentionAcrossManySaveFileWritesKeepsPreMigrationBackup(t *testing.T) {
	dir := t.TempDir()
	path, legacy := writeLegacySeedStore(t, dir, "admin", "retain-pass")
	start := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

	bak, migrated, err := Migrate(path, start)
	if err != nil || !migrated {
		t.Fatalf("Migrate = %q, %v, %v", bak, migrated, err)
	}
	if !strings.HasPrefix(filepath.Base(bak), "auth.json.bak-premigration-20260301T100000Z") {
		t.Fatalf("pre-migration backup name = %q", bak)
	}

	doc, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var last string
	for i := 1; i <= 12; i++ {
		last, err = SaveFile(path, doc, start.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("SaveFile %d: %v", i, err)
		}
		if _, statErr := os.Stat(last); statErr != nil {
			t.Fatalf("backup just made is missing: %v", statErr)
		}
	}
	ordinary, pre := listBackups(t, path)
	if len(pre) != 1 || pre[0] != bak {
		t.Fatalf("pre-migration backups = %v, want only %q", pre, bak)
	}
	got, err := os.ReadFile(bak)
	if err != nil || !bytes.Equal(got, legacy) {
		t.Fatalf("pre-migration backup bytes changed (err=%v)", err)
	}
	if len(ordinary) != backupRetainRecent {
		t.Fatalf("ordinary backups = %v, want %d", ordinary, backupRetainRecent)
	}
	for i := 10; i <= 12; i++ {
		want := path + ".bak-" + start.Add(time.Duration(i)*time.Second).Format("20060102T150405Z")
		if _, err := os.Stat(want); err != nil {
			t.Errorf("expected recent backup %q retained: %v", want, err)
		}
	}
}

func TestRetentionReloaderUpdateMigrationAndSaveFileIfUnchanged(t *testing.T) {
	t.Run("Reloader.Update", func(t *testing.T) {
		dir := t.TempDir()
		path, legacy := writeLegacySeedStore(t, dir, "admin", "retain-pass")
		rel, err := NewReloader(path, "", "admin", secret.Secret{})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
		var first string
		for i := 0; i < 9; i++ {
			zone := []string{"UTC", "Asia/Tokyo"}[i%2]
			bak, _, err := rel.Update(start.Add(time.Duration(i)*time.Second), func(d *Document) error {
				return d.SetUserTimezone("admin", zone)
			})
			if err != nil {
				t.Fatalf("Update %d: %v", i, err)
			}
			if i == 0 {
				first = bak
				if !strings.Contains(filepath.Base(bak), ".bak-premigration-") {
					t.Fatalf("migrating Update backup = %q, want premigration marker", bak)
				}
			}
		}
		ordinary, pre := listBackups(t, path)
		if len(pre) != 1 || pre[0] != first || len(ordinary) != backupRetainRecent {
			t.Fatalf("ordinary=%v pre=%v", ordinary, pre)
		}
		if got, _ := os.ReadFile(first); !bytes.Equal(got, legacy) {
			t.Error("pre-migration backup no longer holds the exact legacy bytes")
		}
	})
	t.Run("SaveFileIfUnchanged", func(t *testing.T) {
		dir := t.TempDir()
		path, legacy := writeLegacySeedStore(t, dir, "admin", "retain-pass")
		doc, snap, err := LoadFileSnapshot(path)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
		bak, migrated, err := SaveFileIfUnchanged(path, doc, snap, start)
		if err != nil || !migrated || !strings.Contains(filepath.Base(bak), ".bak-premigration-") {
			t.Fatalf("SaveFileIfUnchanged = %q, %v, %v", bak, migrated, err)
		}
		for i := 1; i <= 6; i++ {
			if _, err := SaveFile(path, doc, start.Add(time.Duration(i)*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
		ordinary, pre := listBackups(t, path)
		if len(pre) != 1 || len(ordinary) != backupRetainRecent {
			t.Fatalf("ordinary=%v pre=%v", ordinary, pre)
		}
		if got, _ := os.ReadFile(bak); !bytes.Equal(got, legacy) {
			t.Error("pre-migration backup changed")
		}
	})
}

func TestRetentionLegacyBuildBackupsNeverDeletePossiblePreMigrationCopy(t *testing.T) {
	dir := t.TempDir()
	doc, err := NewSeedDocument("admin", fastHash(t, "legacy-pass"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := preReleaseBytes(t, doc)
	migrated, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, migrated, 0o600); err != nil {
		t.Fatal(err)
	}
	// Earlier builds named every backup <file>.bak-<ts>. The oldest holds the
	// pre-migration bytes; others are migrated-state copies or ambiguous.
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	preMig := write("auth.json.bak-20260101T000000Z", legacy)
	truncated := write("auth.json.bak-20260101T000001Z", []byte(`{"version": 1, "users": [`))
	var plain []string
	for i := 2; i < 10; i++ {
		plain = append(plain, write("auth.json.bak-20260101T00000"+string(rune('0'+i))+"Z", migrated))
	}
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	last, err := SaveFile(path, mustLoad(t, path), start)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{preMig, truncated, last} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("%q must be preserved: %v", keep, err)
		}
	}
	// Migrated-state legacy copies beyond the 2 newest others are pruned.
	for i, p := range plain {
		_, statErr := os.Stat(p)
		newest := i >= len(plain)-(backupRetainRecent-1)
		if newest && statErr != nil {
			t.Errorf("recent backup %q was pruned", p)
		}
		if !newest && statErr == nil {
			t.Errorf("old migrated-state backup %q should have been pruned", p)
		}
	}
}

func mustLoad(t *testing.T, path string) *Document {
	t.Helper()
	d, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRetentionNeverTouchesUnrelatedFilesDirsOrSymlinks(t *testing.T) {
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "retain-pass")
	other := filepath.Join(dir, "elsewhere.txt")
	if err := os.WriteFile(other, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepFiles := map[string][]byte{
		"auth.json.bak-manual":                        []byte("manual"),
		"auth.json.bak-20200101T000000Z.old":          []byte("suffix"),
		"auth.json.bak-20200101T000000Z-x":            []byte("not numeric"),
		"xauth.json.bak-20200101T000000Z":             []byte("other file"),
		"password.hash.bak-20200101T000000Z":          []byte("hash backup of another file"),
		"auth.json2.bak-20200101T000000Z":             []byte("other file 2"),
		"auth.json.bak-premigration-20200101T000000Z": []byte(`{"users":[{"username":"a"}]}`),
	}
	for n, b := range keepFiles {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dirName := filepath.Join(dir, "auth.json.bak-20200101T000001Z")
	if err := os.Mkdir(dirName, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "auth.json.bak-20200101T000002Z")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, path)
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 8; i++ {
		if _, err := SaveFile(path, doc, start.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("SaveFile %d: %v", i, err)
		}
	}
	for n, want := range keepFiles {
		got, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s was removed or modified (err=%v)", n, err)
		}
	}
	if fi, err := os.Stat(dirName); err != nil || !fi.IsDir() {
		t.Errorf("matching-name directory was removed")
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink was removed or replaced")
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "keep me" {
		t.Errorf("symlink target was touched")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("live store missing: %v", err)
	}
}

func TestRetentionKeepsJustMadeBackupEvenWhenOlderThanExisting(t *testing.T) {
	dir := t.TempDir()
	path := writeSeedStore(t, dir, "admin", "retain-pass")
	for _, ts := range []string{"20300101T000000Z", "20300101T000001Z", "20300101T000002Z", "20300101T000003Z"} {
		if err := os.WriteFile(path+".bak-"+ts, []byte("plain non-json backup"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bak, err := SaveFile(path, mustLoad(t, path), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bak); err != nil {
		t.Fatalf("backup of the current write was pruned: %v", err)
	}
	ordinary, _ := listBackups(t, path)
	if len(ordinary) != backupRetainRecent {
		t.Fatalf("ordinary backups = %v, want %d", ordinary, backupRetainRecent)
	}
}

func TestRetentionPrunesOnlyOwnFileBackupsForPasswordHashStyleWrites(t *testing.T) {
	dir := t.TempDir()
	hashPath := filepath.Join(dir, "password.hash")
	storePathLocal := writeSeedStore(t, dir, "admin", "retain-pass")
	if err := os.WriteFile(hashPath, []byte("hash0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A store backup must survive any number of writes to the hash file.
	if err := os.WriteFile(storePathLocal+".bak-20200101T000000Z", []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 8; i++ {
		if _, err := WriteFileAtomicWithBackup(hashPath, []byte("hash\n"), start.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if m, _ := filepath.Glob(hashPath + ".bak-*"); len(m) != backupRetainRecent {
		t.Errorf("hash backups = %v, want %d", m, backupRetainRecent)
	}
	if _, err := os.Stat(storePathLocal + ".bak-20200101T000000Z"); err != nil {
		t.Errorf("another file's backup was pruned: %v", err)
	}
}
