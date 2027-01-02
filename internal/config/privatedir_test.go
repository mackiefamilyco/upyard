package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mkdirMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestEnsurePrivateDirAncestorSymlinks(t *testing.T) {
	t.Run("symlink owned by user in private parent is accepted", func(t *testing.T) {
		root := secureTestDir(t)
		real := filepath.Join(root, "real")
		mkdirMode(t, real, 0o700)
		link := filepath.Join(root, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(filepath.Join(link, "data")); err != nil {
			t.Fatalf("expected accepted: %v", err)
		}
		if _, err := os.Stat(filepath.Join(real, "data")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("symlink in world-writable non-sticky parent is refused and nothing is created", func(t *testing.T) {
		root := secureTestDir(t)
		shared := filepath.Join(root, "shared")
		mkdirMode(t, shared, 0o777)
		real := filepath.Join(root, "real")
		mkdirMode(t, real, 0o700)
		link := filepath.Join(shared, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		err := EnsurePrivateDir(filepath.Join(link, "data"))
		if err == nil {
			t.Fatal("expected refusal")
		}
		if !strings.Contains(err.Error(), link) || !strings.Contains(err.Error(), "realpath") {
			t.Errorf("error should name the symlinked component and the fix: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(real, "data")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("directory created despite refusal: %v", err)
		}
	})

	t.Run("group-writable parent is refused, sticky parent is accepted", func(t *testing.T) {
		root := secureTestDir(t)
		real := filepath.Join(root, "real")
		mkdirMode(t, real, 0o700)
		for _, tc := range []struct {
			name string
			mode os.FileMode
			ok   bool
		}{{"group", 0o770, false}, {"sticky", 0o777 | os.ModeSticky, true}} {
			parent := filepath.Join(root, tc.name)
			mkdirMode(t, parent, tc.mode)
			if err := os.Symlink(real, filepath.Join(parent, "link")); err != nil {
				t.Fatal(err)
			}
			err := EnsurePrivateDir(filepath.Join(parent, "link", tc.name))
			if (err == nil) != tc.ok {
				t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
			}
		}
	})

	t.Run("symlink inside an accepted link's target is checked too", func(t *testing.T) {
		root := secureTestDir(t)
		shared := filepath.Join(root, "shared")
		mkdirMode(t, shared, 0o777)
		real := filepath.Join(root, "real")
		mkdirMode(t, real, 0o700)
		bad := filepath.Join(shared, "bad")
		if err := os.Symlink(real, bad); err != nil {
			t.Fatal(err)
		}
		good := filepath.Join(root, "good")
		if err := os.Symlink(bad, good); err != nil {
			t.Fatal(err)
		}
		err := EnsurePrivateDir(filepath.Join(good, "data"))
		if err == nil || !strings.Contains(err.Error(), bad) {
			t.Fatalf("expected refusal naming %s, got %v", bad, err)
		}
	})

	t.Run("relative target is resolved against the working directory", func(t *testing.T) {
		root := secureTestDir(t)
		real := filepath.Join(root, "real")
		mkdirMode(t, real, 0o700)
		shared := filepath.Join(root, "shared")
		mkdirMode(t, shared, 0o777)
		if err := os.Symlink(real, filepath.Join(shared, "link")); err != nil {
			t.Fatal(err)
		}
		t.Chdir(shared)
		if err := EnsurePrivateDir(filepath.Join("link", "data")); err == nil {
			t.Fatal("expected refusal through relative symlinked component")
		}
		if err := EnsurePrivateDir(filepath.Join("..", "real", "data")); err != nil {
			t.Fatalf("plain relative path refused: %v", err)
		}
	})

	t.Run("final symlink stays refused", func(t *testing.T) {
		root := secureTestDir(t)
		real := filepath.Join(root, "real")
		mkdirMode(t, real, 0o700)
		link := filepath.Join(root, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(link); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("system-style root-owned sticky symlink dir such as /tmp is accepted", func(t *testing.T) {
		// os.TempDir() is normally /tmp (root-owned, sticky); ensure a normal
		// path below it works regardless of any link in its own ancestry.
		dir, err := os.MkdirTemp("", "upyard-ancestor-*")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(filepath.Join(dir, "a", "b")); err != nil {
			t.Fatal(err)
		}
	})
}

func TestEnsurePrivateDirCreatedRecordsOnlyOwnDirs(t *testing.T) {
	root := secureTestDir(t)
	target := filepath.Join(root, "a", "b", "c")
	racer := filepath.Join(root, "a", "b")
	testBeforeMkdir = func(path string) {
		if path == racer {
			// Another process creates this component first.
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Error(err)
			}
		}
	}
	defer func() { testBeforeMkdir = nil }()
	created, err := EnsurePrivateDirCreated(target)
	for _, c := range created {
		defer func() { _ = c.Parent.Close() }()
	}
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range created {
		got = append(got, c.Path)
		st, err := statComponent(c.Parent, c.Name)
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			t.Errorf("recorded %s not a directory: %v", c.Path, err)
		}
	}
	want := []string{filepath.Join(root, "a"), target}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("recorded %v, want %v (concurrently created %s must not be recorded)", got, want, racer)
	}
}

func TestEnsurePrivateDirCreatedReturnsPartialOnFailure(t *testing.T) {
	root := secureTestDir(t)
	created, err := EnsurePrivateDirCreated(filepath.Join(root, "a", strings.Repeat("x", 300)))
	for _, c := range created {
		defer func() { _ = c.Parent.Close() }()
	}
	if err == nil {
		t.Fatal("expected failure")
	}
	if len(created) != 1 || created[0].Name != "a" {
		t.Fatalf("created = %+v, want only a", created)
	}
}

func TestEnsurePrivateDirCreatedRefusesRacedAncestorSymlink(t *testing.T) {
	// Regression: an ancestor directory inside a world-writable non-sticky
	// parent must not be replaceable by a symlink between the ancestor checks
	// and the open of the deepest existing ancestor. The walk re-vets a
	// component that turns out to be a symlink against its pinned parent, and
	// an untrusted parent makes the swap a refusal instead of a redirect.
	root := secureTestDir(t)
	shared := filepath.Join(root, "shared")
	mkdirMode(t, shared, 0o777)
	victim := filepath.Join(root, "victim")
	mkdirMode(t, victim, 0o700)
	anc := filepath.Join(shared, "anc")
	mkdirMode(t, anc, 0o700)

	testBeforeDescend = func(path string) {
		if path != anc {
			return
		}
		if err := os.Remove(anc); err != nil {
			t.Errorf("swap setup: %v", err)
		}
		if err := os.Symlink(victim, anc); err != nil {
			t.Errorf("swap setup: %v", err)
		}
	}
	defer func() { testBeforeDescend = nil }()

	created, err := EnsurePrivateDirCreated(filepath.Join(anc, "x", "data"))
	for _, c := range created {
		defer func() { _ = c.Parent.Close() }()
	}
	if err == nil {
		t.Fatal("expected refusal when an ancestor is swapped for a symlink")
	}
	if !strings.Contains(err.Error(), anc) || !strings.Contains(err.Error(), "realpath") {
		t.Errorf("error should name the swapped component and the fix: %v", err)
	}
	if _, lerr := os.Lstat(filepath.Join(victim, "x")); !errors.Is(lerr, os.ErrNotExist) {
		t.Errorf("directory created under the swapped symlink target: %v", lerr)
	}
	if _, lerr := os.Lstat(filepath.Join(shared, "x")); !errors.Is(lerr, os.ErrNotExist) {
		t.Errorf("directory created beside the swapped component: %v", lerr)
	}
}

func TestEnsurePrivateDirCreatedKeepsCreationInPinnedAncestor(t *testing.T) {
	// A rename after an ancestor was opened cannot redirect creation: the
	// walk holds the pinned handle of the directory it checked.
	root := secureTestDir(t)
	anc := filepath.Join(root, "anc")
	mkdirMode(t, anc, 0o700)
	moved := filepath.Join(root, "moved")

	testBeforeMkdir = func(path string) {
		if path == filepath.Join(anc, "x") {
			if err := os.Rename(anc, moved); err != nil {
				t.Errorf("rename setup: %v", err)
			}
		}
	}
	defer func() { testBeforeMkdir = nil }()

	created, err := EnsurePrivateDirCreated(filepath.Join(anc, "x", "data"))
	for _, c := range created {
		defer func() { _ = c.Parent.Close() }()
	}
	if err == nil {
		t.Fatal("expected the path-based final check to fail after the rename")
	}
	// Creation landed in the directory that was checked, now at its new path;
	// the caller rolls the returned records back (the handles stay pinned).
	if _, lerr := os.Lstat(filepath.Join(moved, "x", "data")); lerr != nil {
		t.Errorf("created tree missing from the pinned directory: %v", lerr)
	}
	if len(created) == 0 {
		t.Error("expected records for the created tree so the caller can roll it back")
	}
}

func TestCheckAncestorSymlinksRefusesLoopWithoutHanging(t *testing.T) {
	root := secureTestDir(t)
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- checkAncestorSymlinks(filepath.Join(a, "sub", "data")) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "too many symbolic links") {
			t.Fatalf("expected the symlink-limit refusal, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("checkAncestorSymlinks hung on a symlink loop")
	}
}
