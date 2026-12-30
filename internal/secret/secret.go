// Package secret provides a redacted secret wrapper and permission-checked
// secret loading from files and environment variables, plus bounded reads of
// non-secret files such as PEM CA bundles.
package secret

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"
)

// Redacted is the placeholder emitted whenever a Secret is formatted,
// serialized, or logged.
const Redacted = "[redacted]"

// maxSecretFileBytes bounds secret file reads to prevent accidental memory
// exhaustion from misconfigured paths.
const maxSecretFileBytes = 64 * 1024

// MaxPublicFileBytes bounds reads of non-secret files such as PEM CA bundles
// to 1 MiB; larger files are rejected, never silently truncated.
const MaxPublicFileBytes = 1 << 20

// Secret wraps a sensitive string so that formatting, logging, and text/JSON
// serialization never reveal its contents.
type Secret struct {
	value string
}

// New wraps a raw secret value.
func New(val string) Secret {
	return Secret{value: val}
}

// Value returns the underlying secret value for deliberate use at the boundary
// (for example, setting an HTTP Authorization header).
func (s Secret) Value() string {
	return s.value
}

// IsZero reports whether the secret is empty.
func (s Secret) IsZero() bool {
	return s.value == ""
}

// String implements fmt.Stringer and always returns "[redacted]".
func (s Secret) String() string {
	return Redacted
}

// GoString implements fmt.GoStringer and always returns "[redacted]".
func (s Secret) GoString() string {
	return Redacted
}

// Format implements fmt.Formatter so all fmt verbs (%s, %v, %+v, %#v, %q)
// emit "[redacted]" instead of the underlying value.
func (s Secret) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, Redacted)
}

// MarshalText implements encoding.TextMarshaler and always emits "[redacted]".
func (s Secret) MarshalText() ([]byte, error) {
	return []byte(Redacted), nil
}

// MarshalJSON implements json.Marshaler and always emits "[redacted]".
func (s Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(Redacted)
}

// LogValue implements slog.LogValuer and always logs "[redacted]".
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(Redacted)
}

// CheckFilePermissions verifies that path exists, refers to a regular file,
// and has no group or other permission bits set (mode & 0077 == 0).
// It can be reused for API key files, password hash files, and bearer token files.
func CheckFilePermissions(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("secret file path is empty")
	}
	f, err := OpenPrivate(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// OpenPrivate validates the descriptor used for subsequent reads.
// Nonblocking open prevents a FIFO from hanging validation.
func OpenPrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%q: replace symlink with a regular file", path)
	}
	if err != nil {
		return nil, fmt.Errorf("open %q: check ownership (chown %d) and chmod 0600: %w", path, os.Geteuid(), err)
	}
	info, err := f.Stat()
	if err == nil {
		err = checkFileInfo(path, info)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkFileInfo(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("file %q must be a regular file", path)
	}
	if info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%q: wrong owner, chown %d", path, os.Geteuid())
	}
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf(
			"file %q has insecure permissions %04o: must not be accessible by group or others (mode & 0077 must be 0, chmod 0600)",
			path, perm,
		)
	}
	return nil
}

// ReadPublicFile reads a non-secret file such as a PEM CA bundle. The open
// refuses symlinks (O_NOFOLLOW) and cannot block on a FIFO (O_NONBLOCK),
// fstat on the open descriptor requires a regular file, and the read is
// capped at maxBytes — a larger file is rejected, never silently truncated.
// Unlike OpenPrivate, no ownership or permission check is applied: public CA
// bundles are often world-readable system files. Errors name the path but
// never include file contents.
func ReadPublicFile(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("file path is empty")
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid size limit %d", maxBytes)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%q: replace symlink with a regular file", path)
	}
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %q must be a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q is %d bytes, exceeding the %d byte limit", path, info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", path, maxBytes)
	}
	return data, nil
}

// LoadFile opens a secret file, verifies its permissions (mode & 0077 == 0)
// on the open file descriptor, trims surrounding whitespace, and rejects empty
// values. Errors name the file path but never include file contents.
func LoadFile(path string) (Secret, error) {
	if strings.TrimSpace(path) == "" {
		return Secret{}, errors.New("secret file path is empty")
	}

	f, err := OpenPrivate(path)
	if err != nil {
		return Secret{}, fmt.Errorf("open secret file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return Secret{}, fmt.Errorf("read secret file %q: %w", path, err)
	}
	if len(raw) > maxSecretFileBytes {
		return Secret{}, fmt.Errorf("secret file %q exceeds maximum size of %d bytes", path, maxSecretFileBytes)
	}

	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return Secret{}, fmt.Errorf("secret file %q is empty", path)
	}

	return New(trimmed), nil
}

// LoadEnv loads a secret from the named environment variable, trims surrounding
// whitespace, and rejects unset or empty values. Errors name the variable but
// never include its value.
func LoadEnv(name string) (Secret, error) {
	return LoadEnvWithLookup(name, os.LookupEnv)
}

// LoadEnvWithLookup is like LoadEnv but uses the provided lookup function.
func LoadEnvWithLookup(name string, lookup func(string) (string, bool)) (Secret, error) {
	if strings.TrimSpace(name) == "" {
		return Secret{}, errors.New("secret environment variable name is empty")
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	raw, ok := lookup(name)
	if !ok {
		return Secret{}, fmt.Errorf("secret environment variable %q is not set", name)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Secret{}, fmt.Errorf("secret environment variable %q is empty", name)
	}
	return New(trimmed), nil
}
