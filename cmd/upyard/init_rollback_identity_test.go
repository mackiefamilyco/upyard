package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runSetupWithHook(t *testing.T, cfgPath, dataDir string, hook func(stage string) error) (string, error) {
	t.Helper()
	fastInitHash(t)
	setupHook = hook
	t.Cleanup(func() { setupHook = nil })
	var out bytes.Buffer
	err := setup(cfgPath, dataDir, strings.NewReader(wizardAnswersOneHTTPSInstance), &out)
	return out.String(), err
}

var errForced = errors.New("forced failure")

func TestRollbackNormalRemovesEverythingCreated(t *testing.T) {
	root := secureDir(t)
	cfgDir := filepath.Join(root, "a", "cfg")
	dataDir := filepath.Join(root, "a", "data")
	_, err := runSetupWithHook(t, filepath.Join(cfgDir, "config.json"), dataDir, func(stage string) error {
		if stage == "files-published" {
			return errForced
		}
		return nil
	})
	if !errors.Is(err, errForced) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "a")); !os.IsNotExist(err) {
		t.Fatalf("created directories left behind: %v", err)
	}
}

func TestRollbackKeepsSuccessfulRun(t *testing.T) {
	root := secureDir(t)
	cfgDir := filepath.Join(root, "x", "cfg")
	if _, err := runSetupWithHook(t, filepath.Join(cfgDir, "config.json"), "", nil); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"config.json", "auth.json", "store.key", "kuma-1.key"} {
		if _, err := os.Lstat(filepath.Join(cfgDir, n)); err != nil {
			t.Errorf("%s missing after success: %v", n, err)
		}
	}
}

func TestRollbackLeavesReplacedPublishedFile(t *testing.T) {
	root := secureDir(t)
	cfgDir := filepath.Join(root, "cfg")
	storeKey := filepath.Join(cfgDir, "store.key")
	out, err := runSetupWithHook(t, filepath.Join(cfgDir, "config.json"), "", func(stage string) error {
		if stage == "files-published" {
			// Someone replaces a published file with their own.
			if err := os.Remove(storeKey); err != nil {
				return err
			}
			if err := os.WriteFile(storeKey, []byte("someone else's"), 0o600); err != nil {
				return err
			}
			return errForced
		}
		return nil
	})
	if !errors.Is(err, errForced) {
		t.Fatalf("err = %v", err)
	}
	if b, err := os.ReadFile(storeKey); err != nil || string(b) != "someone else's" {
		t.Fatalf("replaced file was deleted or changed: %q %v", b, err)
	}
	if !strings.Contains(out, "left "+storeKey+" in place") {
		t.Errorf("expected a rollback note, output:\n%s", out)
	}
	for _, n := range []string{"auth.json", "kuma-1.key", "config.json"} {
		if _, err := os.Lstat(filepath.Join(cfgDir, n)); !os.IsNotExist(err) {
			t.Errorf("%s should have been rolled back: %v", n, err)
		}
	}
	// The directory is not empty, so it stays too.
	if _, err := os.Lstat(cfgDir); err != nil {
		t.Errorf("directory holding foreign file removed: %v", err)
	}
}

func TestRollbackLeavesReplacedDirectory(t *testing.T) {
	root := secureDir(t)
	fresh := filepath.Join(root, "fresh")
	cfgDir := filepath.Join(fresh, "cfg")
	_, err := runSetupWithHook(t, filepath.Join(cfgDir, "config.json"), "", func(stage string) error {
		if stage == "files-published" {
			// Swap the created (now emptied-by-us later) directory for another
			// one at the same path: first move ours away, then plant a new one.
			if err := os.Rename(fresh, filepath.Join(root, "moved")); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Join(fresh, "cfg"), 0o700); err != nil {
				return err
			}
			return errForced
		}
		return nil
	})
	if !errors.Is(err, errForced) {
		t.Fatalf("err = %v", err)
	}
	if info, err := os.Lstat(cfgDir); err != nil || !info.IsDir() {
		t.Fatalf("foreign directory at the same path was removed: %v", err)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Fatalf("foreign parent removed: %v", err)
	}
}

func TestRollbackSwappedParentSymlinkDoesNotDeleteElsewhere(t *testing.T) {
	root := secureDir(t)
	fresh := filepath.Join(root, "fresh")
	victim := filepath.Join(root, "victim")
	cfgDir := filepath.Join(fresh, "cfg")
	// The victim holds files with the very names the run creates.
	if err := os.MkdirAll(filepath.Join(victim, "cfg"), 0o700); err != nil {
		t.Fatal(err)
	}
	names := []string{"config.json", "auth.json", "store.key", "kuma-1.key"}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(victim, "cfg", n), []byte("victim"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := runSetupWithHook(t, filepath.Join(cfgDir, "config.json"), "", func(stage string) error {
		if stage == "files-published" {
			if err := os.Rename(fresh, filepath.Join(root, "moved")); err != nil {
				return err
			}
			if err := os.Symlink(victim, fresh); err != nil {
				return err
			}
			return errForced
		}
		return nil
	})
	if !errors.Is(err, errForced) {
		t.Fatalf("err = %v", err)
	}
	for _, n := range names {
		if b, err := os.ReadFile(filepath.Join(victim, "cfg", n)); err != nil || string(b) != "victim" {
			t.Errorf("file %s outside the run was deleted or changed: %q %v", n, b, err)
		}
	}
	if info, err := os.Lstat(fresh); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink at the swapped path was removed: %v", err)
	}
	// What the run created lives in the moved directory and is cleaned there.
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(root, "moved", "cfg", n)); !os.IsNotExist(err) {
			t.Errorf("created %s not rolled back in its real directory: %v", n, err)
		}
	}
}

func TestSetupFailsWhenCreatedDirectoryReplacedAfterCreation(t *testing.T) {
	root := secureDir(t)
	cfgDir := filepath.Join(root, "fresh", "cfg")
	sentinel := filepath.Join(cfgDir, "mine.txt")
	_, err := runSetupWithHook(t, filepath.Join(cfgDir, "config.json"), "", func(stage string) error {
		if stage == "dirs-created" {
			// Move the directory setup just created away and plant another
			// one, holding a file of its own, at the same path.
			if err := os.Rename(cfgDir, filepath.Join(root, "moved")); err != nil {
				return err
			}
			if err := os.Mkdir(cfgDir, 0o700); err != nil {
				return err
			}
			return os.WriteFile(sentinel, []byte("not upyard's"), 0o600)
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "was replaced while setting up") {
		t.Fatalf("err = %v, want the replaced-directory refusal", err)
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "not upyard's" {
		t.Fatalf("replacement's file was changed or deleted: %q %v", b, err)
	}
	entries, err := os.ReadDir(cfgDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("replacement directory was written to or removed: %v %v", entries, err)
	}
}
