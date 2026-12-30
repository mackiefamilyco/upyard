package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// secureTestDir returns a 0700 directory owned by the test user, as t.TempDir
// may create wider directories depending on the Go version.
func secureTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEnsurePrivateDir(t *testing.T) {
	t.Run("creates missing directory with mode 0700", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "fresh")
		if err := EnsurePrivateDir(dir); err != nil {
			t.Fatalf("EnsurePrivateDir(%q): %v", dir, err)
		}
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Errorf("created dir mode = %04o, want 0700 directory", info.Mode().Perm())
		}
	})

	t.Run("creates missing parents with mode 0700", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "a", "b", "c")
		if err := EnsurePrivateDir(dir); err != nil {
			t.Fatalf("EnsurePrivateDir(%q): %v", dir, err)
		}
		base := root
		for _, name := range []string{"a", "b", "c"} {
			base = filepath.Join(base, name)
			info, err := os.Lstat(base)
			if err != nil {
				t.Fatalf("Lstat(%q): %v", base, err)
			}
			if info.Mode().Perm() != 0o700 {
				t.Errorf("parent %q mode = %04o, want 0700", base, info.Mode().Perm())
			}
		}
	})

	t.Run("accepts existing safe directory and preserves data", func(t *testing.T) {
		dir := secureTestDir(t)
		keep := filepath.Join(dir, "keep.txt")
		if err := os.WriteFile(keep, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(dir); err != nil {
			t.Fatalf("EnsurePrivateDir(%q): %v", dir, err)
		}
		data, err := os.ReadFile(keep)
		if err != nil || string(data) != "precious" {
			t.Errorf("existing data changed: data=%q err=%v", data, err)
		}
	})

	t.Run("accepts safe directory via trailing slash", func(t *testing.T) {
		dir := secureTestDir(t)
		if err := EnsurePrivateDir(dir + string(os.PathSeparator)); err != nil {
			t.Fatalf("EnsurePrivateDir(%q/): %v", dir, err)
		}
	})

	t.Run("refuses wrong mode without modifying it", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o777, 0o755} {
			dir := filepath.Join(t.TempDir(), "dir")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			err := EnsurePrivateDir(dir)
			if err == nil {
				t.Errorf("mode %04o: EnsurePrivateDir succeeded, want refusal", mode)
				continue
			}
			if !strings.Contains(err.Error(), "chmod 0700") {
				t.Errorf("mode %04o: error %q does not explain the chmod 0700 fix", mode, err)
			}
			info, statErr := os.Lstat(dir)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if info.Mode().Perm() != mode {
				t.Errorf("mode %04o: refusal changed the directory to %04o", mode, info.Mode().Perm())
			}
		}
	})

	t.Run("refuses symlink", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		err := EnsurePrivateDir(link)
		if err == nil {
			t.Fatal("EnsurePrivateDir accepted a symlink")
		}
		if !strings.Contains(err.Error(), "symlink") {
			t.Errorf("error %q does not name the symlink problem", err)
		}
	})

	t.Run("refuses dangling symlink including trailing slash", func(t *testing.T) {
		base := t.TempDir()
		link := filepath.Join(base, "dangling")
		if err := os.Symlink(filepath.Join(base, "missing"), link); err != nil {
			t.Fatal(err)
		}
		// A trailing slash would make a bare Lstat follow the symlink, so the
		// cleaned path must be checked instead.
		err := EnsurePrivateDir(link + string(os.PathSeparator))
		if err == nil {
			t.Fatal("EnsurePrivateDir accepted a dangling symlink via trailing slash")
		}
		if !strings.Contains(err.Error(), "symlink") {
			t.Errorf("error %q does not name the symlink problem", err)
		}
	})

	t.Run("refuses non-directory path", func(t *testing.T) {
		base := t.TempDir()
		file := filepath.Join(base, "file")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(file); err == nil {
			t.Fatal("EnsurePrivateDir accepted a regular file")
		}
	})

	t.Run("refuses wrong owner when test can chown", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "dir")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		other := uint32(os.Geteuid()) + 1
		if err := syscall.Chown(dir, int(other), -1); err != nil {
			t.Skipf("cannot chown test directory (need root): %v", err)
		}
		err := EnsurePrivateDir(dir)
		if err == nil {
			t.Fatal("EnsurePrivateDir accepted a directory owned by another uid")
		}
		if !strings.Contains(err.Error(), "chown") {
			t.Errorf("error %q does not explain the chown fix", err)
		}
	})

	t.Run("refusals suggest a dedicated directory with -config", func(t *testing.T) {
		// A user running `upyard init` without -config lands in the current
		// directory (e.g. a 0755 project checkout or a root-owned path); the
		// refusal must offer the dedicated-directory escape hatch, not just
		// chmod/chown of the shared location.
		dir := filepath.Join(t.TempDir(), "dir")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		err := EnsurePrivateDir(dir)
		if err == nil {
			t.Fatal("EnsurePrivateDir succeeded against a 0755 directory")
		}
		if !strings.Contains(err.Error(), "-config") || !strings.Contains(err.Error(), "upyard-data") {
			t.Errorf("mode refusal %q does not suggest a dedicated directory with -config", err)
		}
		if err := syscall.Chown(dir, int(uint32(os.Geteuid())+1), -1); err != nil {
			t.Skipf("cannot chown test directory (need root): %v", err)
		}
		err = EnsurePrivateDir(dir)
		if err == nil {
			t.Fatal("EnsurePrivateDir accepted a directory owned by another uid")
		}
		if !strings.Contains(err.Error(), "-config") || !strings.Contains(err.Error(), "upyard-data") {
			t.Errorf("owner refusal %q does not suggest a dedicated directory with -config", err)
		}
	})
}
