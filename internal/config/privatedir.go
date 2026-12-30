package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxAncestorLinks bounds symlink expansion while walking ancestors.
const maxAncestorLinks = 40

// CreatedDir describes one directory a single EnsurePrivateDirCreated call
// actually created (its Mkdir succeeded). Parent is an open handle on the
// directory that contains it, so a later removal can be performed relative to
// that handle even if the parent's path is swapped for a symlink. The caller
// owns Parent and must Close it.
type CreatedDir struct {
	Path   string
	Name   string
	Parent *os.Root
	Dev    uint64
	Ino    uint64
}

// testBeforeMkdir is a test hook invoked just before each Mkdir.
var testBeforeMkdir func(path string)

// EnsurePrivateDir verifies that dir is safe for private files, and creates
// it with mode 0700 when absent. See EnsurePrivateDirCreated.
func EnsurePrivateDir(dir string) error {
	created, err := EnsurePrivateDirCreated(dir)
	for _, c := range created {
		if c.Parent != nil {
			_ = c.Parent.Close()
		}
	}
	return err
}

// EnsurePrivateDirCreated verifies that dir (made absolute and cleaned) is
// safe and creates missing components with mode 0700.
//
// The final directory must be a real directory — never a symlink, even via a
// trailing slash — owned by the current user (geteuid) with mode 0700.
// Every existing ancestor that is a symlink is accepted only when the link is
// owned by root or the current user AND the directory holding the link is
// owned by root or the current user and is not group/other-writable (unless
// sticky). That keeps system links such as /tmp -> private/tmp and Docker or
// systemd paths working while refusing links an unprivileged party could
// plant or retarget. Unsafe paths are refused before anything is created and
// existing ownership, permissions and contents are never modified.
//
// Only components whose Mkdir succeeded are returned (in creation order,
// shallowest first), even alongside an error, so callers can roll back
// exactly what this call created.
func EnsurePrivateDirCreated(dir string) ([]CreatedDir, error) {
	clean, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory %q: %w", dir, err)
	}
	if err := checkAncestorSymlinks(clean); err != nil {
		return nil, err
	}
	var created []CreatedDir
	info, err := os.Lstat(clean)
	switch {
	case errors.Is(err, os.ErrNotExist):
		created, err = mkdirMissing(clean)
		if err != nil {
			return created, fmt.Errorf("create data directory %q: %w", clean, err)
		}
		if info, err = os.Lstat(clean); err != nil {
			return created, fmt.Errorf("stat data directory %q: %w", clean, err)
		}
	case err != nil:
		return nil, fmt.Errorf("stat data directory %q: %w", clean, err)
	}
	if err := checkFinalDir(clean, info); err != nil {
		return created, err
	}
	return created, nil
}

func checkFinalDir(clean string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("data directory %q is a symlink: replace it with a real directory owned by you (move the target aside, then mkdir and chmod 0700 %q); Upyard never follows symlinks here", clean, clean)
	}
	if !info.IsDir() {
		return fmt.Errorf("data directory %q is not a directory", clean)
	}
	uid := uint32(os.Geteuid())
	if owner := info.Sys().(*syscall.Stat_t).Uid; owner != uid {
		return fmt.Errorf("data directory %q is owned by uid %d, not you (uid %d): chown %d %q, choose a directory you own, or give the wizard its own dedicated directory instead, e.g. -config ./upyard-data/config.json", clean, owner, uid, uid, clean)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("data directory %q has mode %04o: chmod 0700 %q so only you can read it, or give the wizard its own dedicated directory instead, e.g. -config ./upyard-data/config.json", clean, perm, clean)
	}
	return nil
}

// mkdirMissing creates every missing component of clean one Mkdir at a time
// relative to an open handle on the deepest existing ancestor, recording only
// the components this call created.
func mkdirMissing(clean string) ([]CreatedDir, error) {
	var missing []string
	base := clean
	for {
		if _, err := os.Lstat(base); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		missing = append([]string{filepath.Base(base)}, missing...)
		parent := filepath.Dir(base)
		if parent == base {
			break
		}
		base = parent
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	var created []CreatedDir
	cur := base
	for _, name := range missing {
		path := filepath.Join(cur, name)
		if testBeforeMkdir != nil {
			testBeforeMkdir(path)
		}
		mkErr := root.Mkdir(name, 0o700)
		if mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			_ = root.Close()
			return created, mkErr
		}
		info, err := root.Lstat(name)
		if err != nil {
			_ = root.Close()
			return created, err
		}
		if mkErr == nil {
			st := info.Sys().(*syscall.Stat_t)
			// Hand the parent handle to the record; it is closed by the caller.
			created = append(created, CreatedDir{Path: path, Name: name, Parent: root, Dev: uint64(st.Dev), Ino: uint64(st.Ino)})
		}
		if !info.IsDir() {
			if mkErr != nil {
				_ = root.Close()
			}
			return created, fmt.Errorf("%q appeared and is not a directory", path)
		}
		child, err := root.OpenRoot(name)
		if err != nil {
			if mkErr != nil {
				_ = root.Close()
			}
			return created, err
		}
		if mkErr != nil {
			// Not created by us: nothing records the parent handle.
			_ = root.Close()
		}
		root = child
		cur = path
	}
	_ = root.Close()
	return created, nil
}

// checkAncestorSymlinks walks every existing ancestor of the absolute path p
// (not p itself), following accepted symlinks so the components of their
// targets are checked too. See EnsurePrivateDirCreated for the rule.
func checkAncestorSymlinks(p string) error {
	uid := uint32(os.Geteuid())
	trusted := func(owner uint32) bool { return owner == 0 || owner == uid }
	links := 0
	for {
		comps := strings.Split(strings.Trim(p, string(os.PathSeparator)), string(os.PathSeparator))
		cur := string(os.PathSeparator)
		restart := false
		for i := 0; i < len(comps)-1; i++ {
			c := comps[i]
			switch c {
			case "", ".":
				continue
			case "..":
				cur = filepath.Dir(cur)
				continue
			}
			next := filepath.Join(cur, c)
			fi, err := os.Lstat(next)
			if err != nil {
				// Missing (to be created) or unreadable: the later steps
				// report real problems; nothing below can be a symlink.
				return nil
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				cur = next
				continue
			}
			links++
			if links > maxAncestorLinks {
				return fmt.Errorf("too many symbolic links in %q: pass the real path (for example from `realpath` or `pwd -P`)", p)
			}
			parent, err := os.Lstat(cur)
			if err != nil {
				return fmt.Errorf("stat %q: %w", cur, err)
			}
			linkOwner := fi.Sys().(*syscall.Stat_t).Uid
			parentOwner := parent.Sys().(*syscall.Stat_t).Uid
			parentMode := parent.Mode()
			if !trusted(linkOwner) || !trusted(parentOwner) ||
				(parentMode.Perm()&0o022 != 0 && parentMode&os.ModeSticky == 0) {
				return fmt.Errorf("directory path %q goes through the symlinked component %q, which this user or another account could have planted or redirected: pass the real path instead (resolve it with `realpath` or `pwd -P`); nothing was created or changed", p, next)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return fmt.Errorf("read symlink %q: %w", next, err)
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(cur, target)
			}
			// Not cleaned: ".." must be walked component by component.
			p = target + string(os.PathSeparator) + strings.Join(comps[i+1:], string(os.PathSeparator))
			restart = true
			break
		}
		if !restart {
			return nil
		}
	}
}
