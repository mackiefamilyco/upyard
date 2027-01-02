package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// maxAncestorLinks bounds symlink expansion while walking ancestors.
const maxAncestorLinks = 40

// CreatedDir describes one directory a single EnsurePrivateDirCreated call
// actually created (its Mkdir succeeded). Parent is a pinned open handle on
// the directory that contains it, so a later removal can be performed
// relative to that handle even if the parent's path is swapped for a symlink.
// The caller owns Parent and must Close it.
type CreatedDir struct {
	Path   string
	Name   string
	Parent *os.File
	Dev    uint64
	Ino    uint64
}

// testBeforeMkdir is a test hook invoked just before each Mkdir.
var testBeforeMkdir func(path string)

// testBeforeDescend is a test hook invoked just before opening each existing
// component during the ancestor walk.
var testBeforeDescend func(path string)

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
// relative to a pinned handle on the deepest existing ancestor, recording
// only the components this call created.
//
// The ancestor handle is reached by walking from / one component at a time
// with openat(O_NOFOLLOW), so a directory that is swapped for a symlink after
// checkAncestorSymlinks vetted the path is refused — or re-vetted against its
// pinned parent — instead of silently followed: a path-based Lstat plus open
// of the deepest ancestor can be raced, and os.OpenRoot follows symlinks.
func mkdirMissing(clean string) ([]CreatedDir, error) {
	comps := strings.Split(strings.TrimPrefix(clean, string(os.PathSeparator)), string(os.PathSeparator))
	root, rest, err := descendExisting(comps)
	if err != nil {
		return nil, err
	}
	var created []CreatedDir
	curPath := string(os.PathSeparator)
	for _, c := range comps[:len(comps)-len(rest)] {
		if c != "" {
			curPath = filepath.Join(curPath, c)
		}
	}
	for _, name := range rest {
		if name == "" {
			continue
		}
		path := filepath.Join(curPath, name)
		if testBeforeMkdir != nil {
			testBeforeMkdir(path)
		}
		mkErr := unix.Mkdirat(int(root.Fd()), name, 0o700)
		if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			_ = root.Close()
			return created, mkErr
		}
		st, err := statComponent(root, name)
		if err != nil {
			_ = root.Close()
			return created, err
		}
		if mkErr == nil {
			// Hand the parent handle to the record; it is closed by the caller.
			created = append(created, CreatedDir{Path: path, Name: name, Parent: root, Dev: uint64(st.Dev), Ino: uint64(st.Ino)})
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			if mkErr != nil {
				_ = root.Close()
			}
			return created, fmt.Errorf("%q appeared and is not a directory", path)
		}
		// A concurrent creator could only have planted a symlink here if it
		// can write the pinned parent; opening the child without following
		// one keeps creation below the real directory.
		nfd, err := unix.Openat(int(root.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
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
		root = os.NewFile(uintptr(nfd), path)
		curPath = path
	}
	_ = root.Close()
	return created, nil
}

// descendExisting walks comps from /, opening each existing component
// relative to the previous component's pinned handle and never following a
// symlink, and returns the pinned handle on the deepest existing component
// together with the components that still need to be created.
func descendExisting(comps []string) (*os.File, []string, error) {
	fd, err := unix.Open(string(os.PathSeparator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	cur := os.NewFile(uintptr(fd), string(os.PathSeparator))
	curPath := string(os.PathSeparator)
	links := 0
	for i, name := range comps {
		if name == "" {
			continue
		}
		if testBeforeDescend != nil {
			testBeforeDescend(filepath.Join(curPath, name))
		}
		nfd, err := unix.Openat(int(cur.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			next := os.NewFile(uintptr(nfd), filepath.Join(curPath, name))
			_ = cur.Close()
			cur = next
			curPath = filepath.Join(curPath, name)
			continue
		}
		// O_NOFOLLOW makes a symlink fail here, as ELOOP or ENOTDIR
		// depending on the OS; classify through the pinned parent, which
		// cannot be swapped, so a raced rename cannot change the answer.
		var st unix.Stat_t
		serr := unix.Fstatat(int(cur.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
		switch {
		case serr != nil && errors.Is(serr, unix.ENOENT):
			return cur, comps[i:], nil
		case serr != nil:
			_ = cur.Close()
			return nil, nil, serr
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			// A symlink sits at this component: either one
			// checkAncestorSymlinks accepted, or one planted or retargeted
			// after that check. Re-vet it against the pinned parent before
			// following it, so a raced swap cannot redirect the walk.
			links++
			if links > maxAncestorLinks {
				_ = cur.Close()
				return nil, nil, fmt.Errorf("too many symbolic links: pass the real path (for example from `realpath` or `pwd -P`)")
			}
			if err := checkPinnedSymlink(cur, name); err != nil {
				_ = cur.Close()
				return nil, nil, err
			}
			nfd, err = unix.Openat(int(cur.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				_ = cur.Close()
				return nil, nil, fmt.Errorf("follow accepted symlink component %q: %w", filepath.Join(curPath, name), err)
			}
			next := os.NewFile(uintptr(nfd), filepath.Join(curPath, name))
			_ = cur.Close()
			cur = next
			curPath = filepath.Join(curPath, name)
			continue
		case st.Mode&unix.S_IFMT != unix.S_IFDIR:
			_ = cur.Close()
			return nil, nil, fmt.Errorf("a parent of the data directory is not a directory")
		default:
			// A real directory the open refused (for example permissions).
			_ = cur.Close()
			return nil, nil, err
		}
	}
	return cur, nil, nil
}

// checkPinnedSymlink re-applies the ancestor-symlink trust rule to the
// symlink name inside the pinned directory dir: the link and dir must both be
// owned by root or the current user, and dir must not be group/other-writable
// unless sticky. Because dir is a pinned handle, its ownership and mode were
// read after the path resolved, so a symlink another account planted or
// retargeted after the path-based check is refused here.
func checkPinnedSymlink(dir *os.File, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	var dst unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &dst); err != nil {
		return err
	}
	if !trustedAncestorLink(st.Uid, dst.Uid, uint32(dst.Mode)) {
		return fmt.Errorf("directory path goes through the symlinked component %q, which this user or another account could have planted or redirected: pass the real path instead (resolve it with `realpath` or `pwd -P`); nothing was created or changed", filepath.Join(dir.Name(), name))
	}
	return nil
}

// trustedAncestorLink reports whether a symlink owned by linkOwner inside a
// directory owned by parentOwner with raw mode bits parentRawMode may be
// followed: both must be owned by root or the current user, and the directory
// must not be group/other-writable unless sticky.
func trustedAncestorLink(linkOwner, parentOwner, parentRawMode uint32) bool {
	uid := uint32(os.Geteuid())
	trusted := func(owner uint32) bool { return owner == 0 || owner == uid }
	return trusted(linkOwner) && trusted(parentOwner) &&
		(parentRawMode&0o022 == 0 || parentRawMode&unix.S_ISVTX != 0)
}

// statComponent returns the raw stat for name inside the pinned directory
// dir, not following a final symlink.
func statComponent(dir *os.File, name string) (*unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	return &st, nil
}

// checkAncestorSymlinks walks every existing ancestor of the absolute path p
// (not p itself), following accepted symlinks so the components of their
// targets are checked too. See EnsurePrivateDirCreated for the rule.
func checkAncestorSymlinks(p string) error {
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
			parentMode := uint32(parent.Sys().(*syscall.Stat_t).Mode)
			if !trustedAncestorLink(linkOwner, parentOwner, parentMode) {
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
