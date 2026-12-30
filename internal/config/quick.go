package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

// LockVolume holds the directory lock for the lifetime of the server.
func LockVolume(dir string) (*os.File, error) {
	real, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("quick-start directory is missing: mount a named volume at /quickstart with a service-owned data directory")
	}
	if err != nil || real != dir || !filepath.IsAbs(dir) {
		return nil, errors.New("expected an absolute volume path without symlinks")
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		err = errors.New("volume must be service-owned and mode 0700")
	}
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// EnsurePrivateDir verifies that dir is a real directory — never a symlink,
// even via a trailing slash — owned by the current user (geteuid) with mode
// 0700, and creates it with mode 0700 when absent. Unsafe existing
// directories are refused with an error that names the fix; their ownership,
// permissions, and contents are never modified.
func EnsurePrivateDir(dir string) error {
	clean := filepath.Clean(dir)
	info, err := os.Lstat(clean)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return fmt.Errorf("create data directory %q: %w", clean, err)
		}
		if info, err = os.Lstat(clean); err != nil {
			return fmt.Errorf("stat data directory %q: %w", clean, err)
		}
	case err != nil:
		return fmt.Errorf("stat data directory %q: %w", clean, err)
	}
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

// QuickStart initializes only an empty, exclusively locked volume. No hash
// fallback is configured, so losing the store cannot restore the first login.
func QuickStart(volume *os.File, readPassword func() (string, error)) (*Config, error) {
	dir := volume.Name()
	instances, _, err := quickInstances()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		pw, err := readPassword()
		if err != nil {
			return nil, fmt.Errorf("empty quick-start volume requires an admin password on stdin: %w", err)
		}
		if err := seedVolume(volume, pw); err != nil {
			return nil, err
		}
	}
	for _, entry := range entries {
		if entry.Name() == "initial-password" {
			return nil, errors.New("legacy quick-start volume contains initial-password; back up the entire volume privately and use the previous version for recovery")
		}
	}
	for _, name := range []string{"auth.json", "store.key", "ready"} {
		info, e := os.Lstat(filepath.Join(dir, name))
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, fmt.Errorf("missing or unsafe quick-start file %s", name)
		}
	}
	key, err := readBootstrapFile(dir, "store.key", 64)
	if err != nil {
		return nil, err
	}
	marker, err := readBootstrapFile(dir, "ready", 67)
	if err != nil || marker != volumeMarker(key) {
		return nil, errors.New("inconsistent quick-start credentials")
	}
	doc, err := authstore.LoadFile(filepath.Join(dir, "auth.json"))
	if err != nil || doc.FindUser("admin") < 0 {
		return nil, errors.New("invalid quick-start admin store")
	}
	auditPath := filepath.Join(dir, "audit.log")
	if info, e := os.Lstat(auditPath); !errors.Is(e, os.ErrNotExist) && (e != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		return nil, errors.New("unsafe audit file")
	}
	addr := ":8080"
	secure := true
	raw := rawConfig{
		ListenAddr: &addr, Instances: instances,
		Audit: &rawAuditConfig{File: auditPath},
		Auth: &rawAuthConfig{
			Mode: "password", StoreFile: "auth.json", StoreKeyFile: "store.key",
			CookieSecure: &secure, Passkeys: &rawPasskeysConfig{Enabled: true},
		},
	}
	cfg, err := buildConfig(raw, dir, os.LookupEnv, true)
	if err == nil && !cfg.Auth.CookieSecure {
		return nil, errors.New("quick start requires UPYARD_COOKIE_SECURE=true")
	}
	if err != nil {
		return nil, errors.New("invalid quick-start configuration or auth store; check UPYARD_ overrides and the volume")
	}
	return cfg, nil
}

func readBootstrapFile(dir, name string, size int64) (string, error) {
	f, err := secret.OpenPrivate(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil || int64(len(data)) != size {
		return "", fmt.Errorf("invalid quick-start file %s", name)
	}
	return string(data), nil
}

func volumeMarker(key string) string {
	return fmt.Sprintf("v2 %x", sha256.Sum256([]byte(key)))
}

func seedVolume(volume *os.File, pw string) error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	encoded := hex.EncodeToString(key)
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	doc, err := authstore.NewSeedDocument("admin", secret.New(hash))
	if err != nil {
		return err
	}
	data, err := authstore.Encode(doc)
	if err != nil {
		return err
	}
	// Persist the completion marker last. Interrupted writes require recovery,
	// never an automatic reseed over potentially live credentials.
	for _, item := range []struct{ name, value string }{
		{"store.key", encoded}, {"auth.json", string(data)}, {"ready", volumeMarker(encoded)},
	} {
		f, e := os.OpenFile(filepath.Join(volume.Name(), item.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return e
		}
		_, e = f.WriteString(item.value)
		if e == nil {
			e = f.Sync()
		}
		if closeErr := f.Close(); e == nil {
			e = closeErr
		}
		if e != nil {
			return e
		}
		if e = volume.Sync(); e != nil {
			return e
		}
	}
	return nil
}

// QuickInstances validates monitoring settings without opening or initializing credentials.
func QuickInstances() ([]InstanceConfig, error) {
	_, instances, err := quickInstances()
	return instances, err
}

func quickInstances() ([]rawInstanceConfig, []InstanceConfig, error) {
	var instances []rawInstanceConfig
	if v, ok := os.LookupEnv("UPYARD_INSTANCES"); ok {
		dec := json.NewDecoder(strings.NewReader(v))
		dec.DisallowUnknownFields()
		if dec.Decode(&instances) != nil || instances == nil || dec.Decode(new(any)) != io.EOF {
			return nil, nil, errors.New("invalid UPYARD_INSTANCES: expected a JSON array of instances with name, url and api_key_env; check field names and types")
		}
	}
	for i, inst := range instances {
		if inst.APIKeyFile != "" || inst.CAFile != "" || strings.TrimSpace(inst.APIKeyEnv) == "" {
			return nil, nil, fmt.Errorf("instances[%d]: quick start requires api_key_env and disallows ca_file", i)
		}
	}

	seen := map[string]struct{}{}
	var out []InstanceConfig
	for i, r := range instances {
		inst, err := buildInstance(i, r, "", seen, os.LookupEnv)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, inst)
	}
	return instances, out, nil
}
