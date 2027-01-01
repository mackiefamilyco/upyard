// Package authstore implements a versioned, forward-compatible authentication
// store designed for Release 0 username+password credentials and future
// WebAuthn passkeys, TOTP secrets, and hashed recovery codes without breaking
// migrations.
package authstore

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/tz"
)

const (
	// CurrentVersion is the auth store JSON schema version written by this release.
	CurrentVersion = 1

	// DefaultUsername is the default username used when auth.username is omitted.
	DefaultUsername = "admin"

	// PasswordAlgoArgon2id is the only password hashing algorithm supported in R0.
	PasswordAlgoArgon2id = "argon2id"

	maxStoreFileBytes     = 1024 * 1024 // 1 MiB
	maxLockReopenAttempts = 8
)

var (
	// ErrUserNotFound is returned when a requested username does not exist.
	ErrUserNotFound = errors.New("user not found")

	// ErrReadOnlyStore is returned (wrapped) when the auth store was read
	// successfully but its backup or rewrite failed because the store or its
	// data directory is read-only (EROFS) or denies writes (EACCES/EPERM).
	// Callers detect it with errors.Is and may keep serving the previous
	// schema; every other migration or write error is a genuine access or data
	// problem and must stay fatal so real access problems are never hidden.
	ErrReadOnlyStore = errors.New("auth store is read-only or denies writes")

	// ErrStoreChanged is returned when the store file changed on disk after it
	// was read but before it could be replaced. The pending write is aborted
	// (the on-disk store is left as the other writer left it) so an unrelated
	// writer's change is never overwritten; reload and retry.
	ErrStoreChanged = errors.New("auth store changed on disk since it was read")

	// ErrLockUnsupported is returned when the auth store's filesystem does not
	// support advisory file locking (typical of some network filesystems and
	// volume drivers). Every write path fails closed with it: nothing is
	// backed up, pruned, created or modified without the lock, because the
	// auth store requires file locking and must live on a local filesystem.
	ErrLockUnsupported = errors.New("auth store requires file locking, which this filesystem does not support; place the auth store on a local filesystem")

	usernameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// ErrStoreTooLarge is returned when the encoded auth store would exceed the
// maximum size the reader accepts; the existing file is left untouched.
var ErrStoreTooLarge = errors.New("encoded auth store exceeds maximum size")

// checkEncodedSize rejects data larger than maxStoreFileBytes so a write can
// never produce a store that LoadFile would refuse to read back.
func checkEncodedSize(path string, data []byte) error {
	if len(data) > maxStoreFileBytes {
		return fmt.Errorf("%w: refusing to write %d bytes to %q (limit %d bytes); the existing file was not modified", ErrStoreTooLarge, len(data), path, maxStoreFileBytes)
	}
	return nil
}

// isReadOnlyError reports whether err is a write/backup failure caused by a
// read-only filesystem (EROFS) or a write-permission denial (EACCES/EPERM).
// Read *permission* errors on the store itself never reach this: reads fail
// before any backup is attempted and stay fatal.
func isReadOnlyError(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS)
}

// markReadOnly wraps err with ErrReadOnlyStore when it is a read-only
// write/backup failure; every other error (full disk, symlink refusal, I/O)
// passes through unchanged.
func markReadOnly(err error) error {
	if err != nil && isReadOnlyError(err) {
		return fmt.Errorf("%w: %w", ErrReadOnlyStore, err)
	}
	return err
}

// ValidateUsername validates that username is non-empty and matches the
// allowed character set (ASCII letters, digits, '.', '_', '-', 1-64 chars).
func ValidateUsername(username string) error {
	if !usernameRE.MatchString(username) {
		return fmt.Errorf("invalid username %q: must match [A-Za-z0-9._-]{1,64}", username)
	}
	return nil
}

// Document is the versioned on-disk representation of Upyard's auth store.
// Unknown top-level fields are preserved in Extra across rewrites.
type Document struct {
	Version int
	Users   []User
	Extra   map[string]json.RawMessage
}

// User represents one account entry in the auth store.
// Optional sections (Passkeys, TOTP, RecoveryCodes) may be omitted
// when reading and are preserved along with any unknown fields in Extra on
// rewrite. Timezone is always written explicitly, even when empty: an empty
// string means the user inherits the instance display zone from the config,
// and the explicit marker keeps "no override yet" distinguishable from
// "predates the per-user time-zone format" across releases.
type User struct {
	Username           string
	Password           *PasswordCredential
	MustChangePassword bool
	Passkeys           json.RawMessage // JSON array (or omitted on read); WebAuthn passkeys
	TOTP               json.RawMessage // JSON object or null (or omitted on read); TOTP 2FA
	RecoveryCodes      json.RawMessage // JSON array (or omitted on read); hashed recovery codes
	// Timezone is the per-user display time-zone override ("UTC" or a
	// canonical IANA name such as "Europe/Berlin"); empty means the user
	// inherits the instance display zone from the config.
	Timezone string
	Extra    map[string]json.RawMessage
}

// PasswordCredential holds a user's password hash metadata.
// Hash is wrapped in secret.Secret so logging or default formatting always
// emits "[redacted]".
type PasswordCredential struct {
	Algo  string
	Hash  secret.Secret
	Extra map[string]json.RawMessage
}

// NewSeedDocument creates a version 1 Document seeded with a single user and
// Argon2id password hash.
func NewSeedDocument(username string, passwordHash secret.Secret) (*Document, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := auth.ValidatePHCHash(passwordHash.Value()); err != nil {
		return nil, fmt.Errorf("invalid password hash: %w", err)
	}
	return &Document{
		Version: CurrentVersion,
		Users: []User{
			{
				Username: username,
				Password: &PasswordCredential{
					Algo: PasswordAlgoArgon2id,
					Hash: passwordHash,
				},
				Passkeys:      json.RawMessage("[]"),
				TOTP:          json.RawMessage("null"),
				RecoveryCodes: json.RawMessage("[]"),
			},
		},
	}, nil
}

// Parse parses and validates a versioned auth store JSON document.
// Missing optional sections (passkeys, totp, recovery_codes) are accepted and
// unknown future fields at the document, user, and password levels are preserved.
func Parse(data []byte) (*Document, error) {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, fmt.Errorf("parse auth store JSON: %w", err)
	}
	if rawMap == nil {
		return nil, errors.New("auth store JSON must be an object")
	}

	verRaw, ok := rawMap["version"]
	if !ok {
		return nil, errors.New("auth store missing required \"version\" field")
	}
	var version int
	if err := json.Unmarshal(verRaw, &version); err != nil {
		return nil, fmt.Errorf("auth store invalid \"version\" field: %w", err)
	}
	if version < 1 {
		return nil, fmt.Errorf("auth store version %d is invalid", version)
	}
	if version > CurrentVersion {
		return nil, fmt.Errorf("unsupported auth store version %d (maximum supported by this Upyard version is %d)", version, CurrentVersion)
	}

	usersRaw, ok := rawMap["users"]
	if !ok {
		return nil, errors.New("auth store missing required \"users\" field")
	}
	var rawUsers []json.RawMessage
	if err := json.Unmarshal(usersRaw, &rawUsers); err != nil {
		return nil, fmt.Errorf("auth store invalid \"users\" field: %w", err)
	}
	if len(rawUsers) == 0 {
		return nil, errors.New("auth store must contain at least one user")
	}

	seen := make(map[string]struct{}, len(rawUsers))
	users := make([]User, 0, len(rawUsers))
	for i, ru := range rawUsers {
		u, badZone, err := parseUser(ru)
		if err != nil {
			return nil, fmt.Errorf("auth store users[%d]: %w", i, err)
		}
		if badZone != nil {
			warnInvalidStoredTimezone(i, *badZone)
		}
		if _, dup := seen[u.Username]; dup {
			return nil, fmt.Errorf("auth store users[%d]: duplicate username %q", i, u.Username)
		}
		seen[u.Username] = struct{}{}
		users = append(users, u)
	}

	var extra map[string]json.RawMessage
	for k, v := range rawMap {
		if k == "version" || k == "users" {
			continue
		}
		if extra == nil {
			extra = make(map[string]json.RawMessage)
		}
		extra[k] = cloneRaw(v)
	}

	return &Document{
		Version: version,
		Users:   users,
		Extra:   extra,
	}, nil
}

// parseUser parses one user object. An unsupported stored "timezone" string is
// a soft field: the user loads with the explicit "UTC" zone and the offending
// value is returned in badZone so the caller can warn. Every other problem is
// a hard error.
func parseUser(data []byte) (User, *string, error) {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return User{}, nil, fmt.Errorf("invalid user object: %w", err)
	}
	if rawMap == nil {
		return User{}, nil, errors.New("user entry must be a JSON object")
	}

	nameRaw, ok := rawMap["username"]
	if !ok {
		return User{}, nil, errors.New("missing \"username\"")
	}
	var username string
	if err := json.Unmarshal(nameRaw, &username); err != nil {
		return User{}, nil, fmt.Errorf("invalid \"username\": %w", err)
	}
	if err := ValidateUsername(username); err != nil {
		return User{}, nil, err
	}

	u := User{
		Username: username,
	}
	var bad *string

	if pwRaw, exists := rawMap["password"]; exists && !isJSONNull(pwRaw) {
		pw, err := parsePassword(pwRaw)
		if err != nil {
			return User{}, nil, fmt.Errorf("password: %w", err)
		}
		u.Password = pw
	} else {
		return User{}, nil, errors.New("missing \"password\" credential")
	}

	if mcpRaw, exists := rawMap["must_change_password"]; exists && !isJSONNull(mcpRaw) {
		var mustChange bool
		if err := json.Unmarshal(mcpRaw, &mustChange); err != nil {
			return User{}, nil, fmt.Errorf("invalid \"must_change_password\" field: %w", err)
		}
		u.MustChangePassword = mustChange
	}

	if pkRaw, exists := rawMap["passkeys"]; exists {
		if !isJSONNull(pkRaw) {
			var arr []json.RawMessage
			if err := json.Unmarshal(pkRaw, &arr); err != nil {
				return User{}, nil, fmt.Errorf("invalid \"passkeys\" field: %w", err)
			}
		}
		u.Passkeys = cloneRaw(pkRaw)
	}

	if totpRaw, exists := rawMap["totp"]; exists {
		if !isJSONNull(totpRaw) {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(totpRaw, &obj); err != nil {
				return User{}, nil, fmt.Errorf("invalid \"totp\" field: %w", err)
			}
		}
		u.TOTP = cloneRaw(totpRaw)
	}

	if rcRaw, exists := rawMap["recovery_codes"]; exists {
		if !isJSONNull(rcRaw) {
			var arr []json.RawMessage
			if err := json.Unmarshal(rcRaw, &arr); err != nil {
				return User{}, nil, fmt.Errorf("invalid \"recovery_codes\" field: %w", err)
			}
		}
		u.RecoveryCodes = cloneRaw(rcRaw)
	}

	if tzRaw, exists := rawMap["timezone"]; exists && !isJSONNull(tzRaw) {
		var zone string
		if err := json.Unmarshal(tzRaw, &zone); err != nil {
			return User{}, nil, fmt.Errorf("invalid \"timezone\" field: %w", err)
		}
		if zone != "" {
			validated, err := tz.Validate(zone)
			if err != nil {
				// Soft field: fall back to explicit UTC; the next write
				// persists it (Encode writes u.Timezone).
				u.Timezone = "UTC"
				bad = &zone
			} else {
				u.Timezone = validated
			}
		}
	}

	for k, v := range rawMap {
		switch k {
		case "username", "password", "must_change_password", "passkeys", "totp", "recovery_codes", "timezone":
			continue
		default:
			if u.Extra == nil {
				u.Extra = make(map[string]json.RawMessage)
			}
			u.Extra[k] = cloneRaw(v)
		}
	}

	return u, bad, nil
}

// maxLoggedZoneRunes bounds how much of an invalid stored zone is logged.
const maxLoggedZoneRunes = 64

// maxWarnedZones bounds the de-duplication set so it cannot grow unbounded.
const maxWarnedZones = 256

var (
	warnedZonesMu sync.Mutex
	warnedZones   = map[string]struct{}{}
)

// ResetTimezoneWarnings forgets which invalid stored time zones were already
// warned about, so the next read warns again. Each process normally warns once
// per user index and value however often the store is re-read; tests and
// commands that start a fresh logical run use this.
func ResetTimezoneWarnings() {
	warnedZonesMu.Lock()
	warnedZones = map[string]struct{}{}
	warnedZonesMu.Unlock()
}

// warnInvalidStoredTimezone logs (once per index and value) that a user's
// stored time zone is unsupported and is treated as UTC. Only the user index
// and the quoted, length-limited value are logged — never the username or any
// credential.
func warnInvalidStoredTimezone(index int, value string) {
	key := strconv.Itoa(index) + "\x00" + value
	warnedZonesMu.Lock()
	if _, seen := warnedZones[key]; seen || len(warnedZones) >= maxWarnedZones {
		warnedZonesMu.Unlock()
		return
	}
	warnedZones[key] = struct{}{}
	warnedZonesMu.Unlock()

	r := []rune(strings.ToValidUTF8(value, "\uFFFD"))
	truncated := false
	if len(r) > maxLoggedZoneRunes {
		r = r[:maxLoggedZoneRunes]
		truncated = true
	}
	quoted := strconv.Quote(string(r))
	if truncated {
		quoted += "..."
	}
	slog.Warn("auth store has an unsupported time zone for a user; displaying UTC until the store is next saved",
		slog.Int("user_index", index),
		slog.String("timezone", quoted),
	)
}

func parsePassword(data []byte) (*PasswordCredential, error) {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, fmt.Errorf("invalid password object: %w", err)
	}
	if rawMap == nil {
		return nil, errors.New("password must be a JSON object")
	}

	algoRaw, ok := rawMap["algo"]
	if !ok {
		return nil, errors.New("missing \"algo\"")
	}
	var algo string
	if err := json.Unmarshal(algoRaw, &algo); err != nil {
		return nil, fmt.Errorf("invalid \"algo\": %w", err)
	}
	if algo != PasswordAlgoArgon2id {
		return nil, fmt.Errorf("unsupported password algorithm %q (expected %q)", algo, PasswordAlgoArgon2id)
	}

	hashRaw, ok := rawMap["hash"]
	if !ok {
		return nil, errors.New("missing \"hash\"")
	}
	var hashStr string
	if err := json.Unmarshal(hashRaw, &hashStr); err != nil {
		return nil, errors.New("invalid \"hash\" field")
	}
	if err := auth.ValidatePHCHash(hashStr); err != nil {
		return nil, err
	}

	var extra map[string]json.RawMessage
	for k, v := range rawMap {
		if k == "algo" || k == "hash" {
			continue
		}
		if extra == nil {
			extra = make(map[string]json.RawMessage)
		}
		extra[k] = cloneRaw(v)
	}

	return &PasswordCredential{
		Algo:  algo,
		Hash:  secret.New(strings.TrimSpace(hashStr)),
		Extra: extra,
	}, nil
}

// Encode serializes doc into indented JSON suitable for writing to a 0600 auth
// store file. It intentionally writes raw password hashes only through this
// explicit store-serialization entrypoint and preserves all unknown fields.
func Encode(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, errors.New("auth store document is nil")
	}
	if doc.Version < 1 || doc.Version > CurrentVersion {
		return nil, fmt.Errorf("invalid auth store version %d", doc.Version)
	}
	if len(doc.Users) == 0 {
		return nil, errors.New("auth store must contain at least one user")
	}

	var buf bytes.Buffer
	buf.WriteString("{\n")
	writeKeyValue(&buf, "  ", "version", jsonInt(doc.Version), true)

	buf.WriteString("  \"users\": [\n")
	for i, u := range doc.Users {
		uBytes, err := encodeUser(u)
		if err != nil {
			return nil, fmt.Errorf("encode user[%d]: %w", i, err)
		}
		buf.Write(indentBlock(uBytes, "    "))
		if i < len(doc.Users)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString("  ]")

	extraKeys := sortedKeys(doc.Extra)
	if len(extraKeys) > 0 {
		buf.WriteString(",\n")
		for i, k := range extraKeys {
			compacted, err := formatRaw(doc.Extra[k], "  ")
			if err != nil {
				return nil, fmt.Errorf("encode extra field %q: %w", k, err)
			}
			writeKeyValue(&buf, "  ", k, compacted, i < len(extraKeys)-1)
		}
	} else {
		buf.WriteByte('\n')
	}
	buf.WriteString("}\n")

	return buf.Bytes(), nil
}

func encodeUser(u User) ([]byte, error) {
	if err := ValidateUsername(u.Username); err != nil {
		return nil, err
	}
	if u.Password == nil {
		return nil, errors.New("user missing password credential")
	}
	pwBytes, err := encodePassword(u.Password)
	if err != nil {
		return nil, err
	}

	passkeys := u.Passkeys
	if len(bytes.TrimSpace(passkeys)) == 0 {
		passkeys = json.RawMessage("[]")
	}
	totp := u.TOTP
	if len(bytes.TrimSpace(totp)) == 0 {
		totp = json.RawMessage("null")
	}
	recoveryCodes := u.RecoveryCodes
	if len(bytes.TrimSpace(recoveryCodes)) == 0 {
		recoveryCodes = json.RawMessage("[]")
	}

	nameJSON, _ := json.Marshal(u.Username)
	pkFormatted, err := formatRaw(passkeys, "  ")
	if err != nil {
		return nil, fmt.Errorf("encode passkeys: %w", err)
	}
	totpFormatted, err := formatRaw(totp, "  ")
	if err != nil {
		return nil, fmt.Errorf("encode totp: %w", err)
	}
	rcFormatted, err := formatRaw(recoveryCodes, "  ")
	if err != nil {
		return nil, fmt.Errorf("encode recovery_codes: %w", err)
	}

	extraKeys := sortedKeys(u.Extra)
	// The per-user time zone is written explicitly on every user — including
	// the empty "inherit the instance default" marker — so the on-disk schema
	// is unambiguous and migrations can be detected per user.
	timezone := strings.TrimSpace(u.Timezone)
	if timezone != "" {
		if _, err := tz.Validate(timezone); err != nil {
			return nil, fmt.Errorf("invalid timezone: %w", err)
		}
	}

	var buf bytes.Buffer
	buf.WriteString("{\n")
	writeKeyValue(&buf, "  ", "username", nameJSON, true)
	writeKeyValue(&buf, "  ", "password", indentSubsequent(pwBytes, "  "), true)
	if u.MustChangePassword {
		writeKeyValue(&buf, "  ", "must_change_password", []byte("true"), true)
	}
	writeKeyValue(&buf, "  ", "passkeys", pkFormatted, true)
	writeKeyValue(&buf, "  ", "totp", totpFormatted, true)
	writeKeyValue(&buf, "  ", "recovery_codes", rcFormatted, true)
	zoneJSON, _ := json.Marshal(timezone)
	writeKeyValue(&buf, "  ", "timezone", zoneJSON, len(extraKeys) > 0)

	for i, k := range extraKeys {
		val, err := formatRaw(u.Extra[k], "  ")
		if err != nil {
			return nil, fmt.Errorf("encode extra user field %q: %w", k, err)
		}
		writeKeyValue(&buf, "  ", k, val, i < len(extraKeys)-1)
	}

	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func encodePassword(p *PasswordCredential) ([]byte, error) {
	if p.Algo != PasswordAlgoArgon2id {
		return nil, fmt.Errorf("unsupported password algorithm %q", p.Algo)
	}
	if err := auth.ValidatePHCHash(p.Hash.Value()); err != nil {
		return nil, err
	}
	algoJSON, _ := json.Marshal(p.Algo)
	hashJSON, _ := json.Marshal(p.Hash.Value())
	extraKeys := sortedKeys(p.Extra)

	var buf bytes.Buffer
	buf.WriteString("{\n")
	writeKeyValue(&buf, "  ", "algo", algoJSON, true)
	writeKeyValue(&buf, "  ", "hash", hashJSON, len(extraKeys) > 0)
	for i, k := range extraKeys {
		val, err := formatRaw(p.Extra[k], "  ")
		if err != nil {
			return nil, fmt.Errorf("encode extra password field %q: %w", k, err)
		}
		writeKeyValue(&buf, "  ", k, val, i < len(extraKeys)-1)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// FindUser returns the index of username in doc.Users or -1 if not present.
func (d *Document) FindUser(username string) int {
	if d == nil {
		return -1
	}
	for i := range d.Users {
		if d.Users[i].Username == username {
			return i
		}
	}
	return -1
}

// SetPasswordHash updates an existing user's Argon2id password hash while
// preserving all other fields on the user and document.
func (d *Document) SetPasswordHash(username string, newHash secret.Secret) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	if err := auth.ValidatePHCHash(newHash.Value()); err != nil {
		return err
	}
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	if d.Users[idx].Password == nil {
		d.Users[idx].Password = &PasswordCredential{}
	}
	d.Users[idx].Password.Algo = PasswordAlgoArgon2id
	d.Users[idx].Password.Hash = newHash
	return nil
}

// SetMustChangePassword updates a user's forced-password-change flag while
// preserving all other credentials (2FA, passkeys, recovery codes, extra fields).
func (d *Document) SetMustChangePassword(username string, required bool) error {
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	d.Users[idx].MustChangePassword = required
	return nil
}

// MustChangePassword reports whether username must set a new password before
// accessing the dashboard (set after a local CLI password reset).
func (d *Document) MustChangePassword(username string) bool {
	idx := d.FindUser(username)
	if idx < 0 {
		return false
	}
	return d.Users[idx].MustChangePassword
}

// UserTimezone returns the per-user display time-zone override for username
// ("UTC" or a canonical IANA name such as "Europe/Berlin"). An empty string
// means the user inherits the instance display zone from the config; it is
// returned both for users without an override and (with ErrUserNotFound) for
// unknown users so callers can distinguish the two cases.
func (d *Document) UserTimezone(username string) (string, error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return "", fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	return d.Users[idx].Timezone, nil
}

// SetUserTimezone stores a per-user display time-zone override, validating
// that zone is "UTC" or a canonical IANA name. Only the named user's timezone
// changes; passwords, passkeys, TOTP, recovery codes and every other user and
// document field are untouched.
func (d *Document) SetUserTimezone(username, zone string) error {
	validated, err := tz.Validate(zone)
	if err != nil {
		return fmt.Errorf("invalid timezone: %w", err)
	}
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	d.Users[idx].Timezone = validated
	return nil
}

// ClearUserTimezone removes the per-user display time-zone override so the
// user falls back to the instance display zone. It is idempotent: clearing an
// already-absent override succeeds and changes nothing.
func (d *Document) ClearUserTimezone(username string) error {
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	d.Users[idx].Timezone = ""
	return nil
}

// VerifyCredentials checks username and password against the document in a way
// that avoids revealing whether username exists via timing:
//   - All usernames are compared using constant-time comparison over fixed-size
//     SHA-256 digests without short-circuiting.
//   - Argon2id password verification ALWAYS executes (using the matched user's
//     hash, or the first user's hash as a same-cost fallback when no username
//     matched) so timing does not leak username existence.
func (d *Document) VerifyCredentials(username, password string) (bool, error) {
	if d == nil || len(d.Users) == 0 {
		return false, errors.New("auth store contains no users")
	}

	submittedDigest := sha256.Sum256([]byte(username))
	matched := 0
	targetHash := d.Users[0].Password.Hash.Value()

	for i := range d.Users {
		userDigest := sha256.Sum256([]byte(d.Users[i].Username))
		eq := subtle.ConstantTimeCompare(submittedDigest[:], userDigest[:])
		if eq == 1 {
			matched = 1
			targetHash = d.Users[i].Password.Hash.Value()
		}
	}

	pwOK, err := auth.VerifyPassword(password, targetHash)
	if err != nil {
		return false, err
	}
	return matched == 1 && pwOK, nil
}

// FileSnapshot captures the on-disk auth store state observed when a caller
// loaded it. The zero value represents a store file that did not exist yet.
// Pass the snapshot to SaveFileIfUnchanged so a later write refuses to
// overwrite changes made by another writer after the read.
type FileSnapshot struct {
	existed bool
	info    os.FileInfo
	digest  [sha256.Size]byte
}

// LoadFile opens an auth store file, checks that it is a regular file with
// mode & 0077 == 0 (e.g. 0600), reads it with a size cap, and parses it.
func LoadFile(path string) (*Document, error) {
	doc, _, err := loadFileWithInfo(path)
	return doc, err
}

// LoadFileSnapshot opens an auth store file with the same safety checks as
// LoadFile and returns both the parsed Document and a FileSnapshot representing
// the exact on-disk file that was read.
func LoadFileSnapshot(path string) (*Document, FileSnapshot, error) {
	raw, info, err := readStoreFile(path)
	if err != nil {
		return nil, FileSnapshot{}, err
	}
	doc, err := Parse(raw)
	if err != nil {
		return nil, FileSnapshot{}, fmt.Errorf("auth store %q: %w", path, err)
	}
	return doc, FileSnapshot{
		existed: true,
		info:    info,
		digest:  sha256.Sum256(raw),
	}, nil
}

func loadFileWithInfo(path string) (*Document, os.FileInfo, error) {
	raw, info, err := readStoreFile(path)
	if err != nil {
		return nil, nil, err
	}
	doc, err := Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("auth store %q: %w", path, err)
	}
	return doc, info, nil
}

// readStoreFile opens path, requires a regular file with mode & 0077 == 0,
// and reads it with the store size cap. It returns the exact bytes on disk
// together with the file info so callers can compare or rewrite the file
// safely.
func readStoreFile(path string) ([]byte, os.FileInfo, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, errors.New("auth store file path is empty")
	}
	f, err := openStoreFile(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	return readStoreFromFile(f, path)
}

// openStoreFile opens path read-only without following symlinks (O_NOFOLLOW)
// and without blocking on a FIFO (O_NONBLOCK). It is the single entrypoint for
// touching an existing auth store: reads, backups and writes all refuse a
// symlinked store instead of disagreeing about which file they target (a plain
// rename would replace the link itself and leave the pointed-to file stale,
// while reads and stats silently followed it).
func openStoreFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("auth store %q is a symlink: replace it with a regular file (mode 0600); symlinks are refused so reads, backups and writes always target the same file", path)
		}
		return nil, fmt.Errorf("open auth store %q: %w", path, err)
	}
	return f, nil
}

// readStoreFromFile requires f to be a regular file with mode & 0077 == 0 and
// reads it with the store size cap, returning the exact bytes and the file
// info at read time.
func readStoreFromFile(f *os.File, path string) ([]byte, os.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat auth store %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("auth store %q must be a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, nil, fmt.Errorf(
			"auth store %q has insecure permissions %04o: must not be accessible by group or others (mode & 0077 must be 0, e.g. 0600)",
			path, perm,
		)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStoreFileBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read auth store %q: %w", path, err)
	}
	if len(raw) > maxStoreFileBytes {
		return nil, nil, fmt.Errorf("auth store %q exceeds maximum size of %d bytes", path, maxStoreFileBytes)
	}
	return raw, info, nil
}

// readBackupSource reads an existing target file for backup with the same size
// cap as the store read. Unlike readStoreFromFile it applies no ownership or
// permission policy: backups also cover files such as password_hash_file that
// carry their own validation elsewhere.
func readBackupSource(f *os.File, path string) ([]byte, os.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat %q for backup: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("backup source %q must be a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStoreFileBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read %q for backup: %w", path, err)
	}
	if len(raw) > maxStoreFileBytes {
		return nil, nil, fmt.Errorf("backup source %q exceeds maximum size of %d bytes", path, maxStoreFileBytes)
	}
	return raw, info, nil
}

// flockFile defaults to syscall.Flock (retrying EINTR) and may be overridden
// in tests to simulate filesystems that reject advisory locking or fail with
// unexpected lock errors.
var flockFile = func(fd, how int) error {
	for {
		err := syscall.Flock(fd, how)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// isUnsupportedLockError reports whether err indicates that advisory flock
// locking is unsupported on the store's filesystem or mount (for example NFS
// exclusive flock on an O_RDONLY descriptor returning EBADF, nolock mounts
// returning ENOLCK, FUSE/volume drivers returning ENOTSUP/EOPNOTSUPP/ENOSYS,
// or a read-only mount returning EROFS from locking). All other lock errors
// remain errors so real locking or OS failures are never hidden.
func isUnsupportedLockError(err error) bool {
	return errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.ENOLCK) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EROFS)
}

// lockStoreFile takes an exclusive advisory lock (flock) on the open store
// file and returns it held; the caller MUST run the returned unlock function.
// The lock serializes migrations and writes across Upyard processes (serve,
// mcp, admin CLI) sharing one store, so one process cannot rewrite the file
// between another's read and rename.
//
// If flock fails with an unsupported-locking error (EBADF, ENOLCK, ENOTSUP,
// EOPNOTSUPP, ENOSYS, EROFS), lockStoreFile fails closed with an error
// wrapping ErrLockUnsupported (and also ErrReadOnlyStore for EROFS): there is
// never an unlocked write. Other lock errors are returned as-is.
func lockStoreFile(f *os.File) (unlock func(), err error) {
	if err := flockFile(int(f.Fd()), syscall.LOCK_EX); err != nil {
		if isUnsupportedLockError(err) {
			if errors.Is(err, syscall.EROFS) {
				return nil, fmt.Errorf("%w: %w: lock %q: %w", ErrLockUnsupported, ErrReadOnlyStore, f.Name(), err)
			}
			return nil, fmt.Errorf("%w: lock %q: %w", ErrLockUnsupported, f.Name(), err)
		}
		return nil, fmt.Errorf("lock auth store %q: %w", f.Name(), err)
	}
	return func() { _ = flockFile(int(f.Fd()), syscall.LOCK_UN) }, nil
}

// openAndLockStoreFile opens path (refusing symlinks via O_NOFOLLOW) and
// acquires the exclusive advisory lock on the current inode. Because atomic
// rename replaces the inode at path, a process waiting on the old inode
// compares fstat with os.Lstat(path) after acquiring the lock and reopens/
// retries (bounded) if path was replaced in the meantime.
func openAndLockStoreFile(path string) (*os.File, func(), error) {
	for attempt := 0; attempt < maxLockReopenAttempts; attempt++ {
		f, err := openStoreFile(path)
		if err != nil {
			return nil, nil, err
		}
		unlock, err := lockStoreFile(f)
		if err != nil {
			_ = f.Close()
			return nil, nil, err
		}

		fdInfo, err := f.Stat()
		if err != nil {
			unlock()
			_ = f.Close()
			return nil, nil, fmt.Errorf("stat auth store %q: %w", path, err)
		}
		pathInfo, err := os.Lstat(path)
		if err != nil {
			unlock()
			_ = f.Close()
			return nil, nil, fmt.Errorf("lstat auth store %q: %w", path, err)
		}
		if os.SameFile(fdInfo, pathInfo) {
			return f, unlock, nil
		}

		// Another writer replaced path (for example via atomic rename) while we
		// waited on the previous inode; release and reopen the current file.
		unlock()
		_ = f.Close()
	}
	return nil, nil, fmt.Errorf("%w: %q kept changing while acquiring lock", ErrStoreChanged, path)
}

// SaveFile atomically writes doc to path with mode 0600. If path already
// exists, a backup copy is first written to <path>.bak-<timestamp> (mode 0600)
// and its path is returned.
func SaveFile(path string, doc *Document, now time.Time) (backupPath string, err error) {
	data, err := Encode(doc)
	if err != nil {
		return "", err
	}
	return WriteFileAtomicWithBackup(path, data, now)
}

// WriteFileAtomicWithBackup backs up path — from the exact bytes read at
// backup time, never a re-read that could observe a swapped file — to
// <path>.bak-<timestamp> (mode 0600) if path already exists, fsyncs the
// directory so the backup entry is durable, then writes data to a temporary
// file in the same directory (mode 0600), fsyncs it, verifies the target is
// still the file that was backed up, atomically renames it over path, and
// fsyncs the directory again. When path already exists, the exclusive advisory
// lock is held continuously from the backup read through the rename.
func WriteFileAtomicWithBackup(path string, data []byte, now time.Time) (backupPath string, err error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("target file path is empty")
	}
	if now.IsZero() {
		now = time.Now()
	}
	if err := checkEncodedSize(path, data); err != nil {
		return "", err
	}

	var (
		srcInfo  os.FileInfo
		srcBytes []byte
	)
	f, unlock, err := openAndLockStoreFile(path)
	switch {
	case err == nil:
		defer func() { unlock(); _ = f.Close() }()
		var info os.FileInfo
		var rerr error
		srcBytes, info, rerr = readBackupSource(f, path)
		if rerr != nil {
			return "", rerr
		}
		backupPath, err = createBackupFile(path, srcBytes, now)
		if err != nil {
			return "", err
		}
		srcInfo = info
	case errors.Is(err, os.ErrNotExist):
		// Target does not exist yet: no backup needed and no existing inode to lock.
	default:
		return "", err
	}

	if err := writeAtomic0600(path, data, srcInfo, srcBytes); err != nil {
		return backupPath, err
	}
	pruneBackupsBestEffort(path, backupPath)
	return backupPath, nil
}

// backupRetainRecent is how many recent ordinary backups are kept per file in
// addition to every pre-migration backup.
const backupRetainRecent = 3

// preMigrationMarker distinguishes the backup of a store that predates the
// per-user time-zone format: <file>.bak-premigration-<UTC timestamp>[-N].
// Such backups are never pruned.
const preMigrationMarker = "premigration-"

// isPreMigrationBytes reports whether raw is a JSON auth store whose users do
// not all carry an explicit "timezone" field, i.e. a backup of it would be a
// pre-migration backup. Anything unparseable is not.
func isPreMigrationBytes(raw []byte) bool {
	explicit, err := hasExplicitPerUserTimezones(raw)
	return err == nil && !explicit
}

type backupCandidate struct {
	name string
	ts   string
	n    int
}

// pruneBackupsBestEffort prunes after a successful write; a pruning failure
// never fails or undoes the write, it is only logged and the files are left.
func pruneBackupsBestEffort(path, keepPath string) {
	if keepPath == "" {
		return
	}
	if err := pruneBackups(path, keepPath); err != nil {
		slog.Warn("could not prune old auth-store backups", slog.String("file", filepath.Base(path)), slog.String("error", err.Error()))
	}
}

// pruneBackups keeps keepPath (the backup just made) plus the newest
// backupRetainRecent-1 other ordinary backups of path, and removes older ones.
// Only regular files named exactly <file>.bak-<UTC timestamp>[-N] are
// considered: symlinks, directories, the live file, manual backups, other
// files' backups and pre-migration (".bak-premigration-") backups are never
// touched. Legacy ordinary backups from earlier builds may be the only
// pre-migration copy, so an older candidate is deleted only if its bounded
// contents parse as a store that already carries explicit per-user time zones
// or are not an auth store at all; unreadable, oversized or possibly
// pre-migration candidates are preserved. Callers hold the store lock.
func pruneBackups(path, keepPath string) error {
	dir, base := filepath.Dir(path), filepath.Base(path)
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(base) + `\.bak-(\d{8}T\d{6}Z)(?:-(\d+))?$`)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list backups of %q: %w", base, err)
	}
	var cands []backupCandidate
	for _, e := range entries {
		m := re.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		n := 0
		if m[2] != "" {
			v, convErr := strconv.Atoi(m[2])
			if convErr != nil {
				continue
			}
			n = v
		}
		cands = append(cands, backupCandidate{name: e.Name(), ts: m[1], n: n})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].ts != cands[j].ts {
			return cands[i].ts > cands[j].ts
		}
		return cands[i].n > cands[j].n
	})
	keepName := filepath.Base(keepPath)
	// The just-made backup always survives and takes one of the recent slots;
	// the newest others fill the remaining slots.
	slots := backupRetainRecent - 1
	var errs []error
	for _, c := range cands {
		if c.name == keepName {
			continue
		}
		if slots > 0 {
			slots--
			continue
		}
		full := filepath.Join(dir, c.name)
		if !prunableOrdinary(full) {
			continue
		}
		if rerr := os.Remove(full); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			errs = append(errs, rerr)
		}
	}
	return errors.Join(errs...)
}

// prunableOrdinary re-checks (without following symlinks) that full is
// still a regular file and that its bounded contents are not a possible
// pre-migration store.
func prunableOrdinary(full string) (prunable bool) {
	fi, err := os.Lstat(full)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() {
		if f.Close() != nil {
			prunable = false
		}
	}()
	raw, _, err := readBackupSource(f, full)
	if err != nil {
		return false
	}
	if isPreMigrationBytes(raw) {
		return false
	}
	// A JSON-looking backup that does not parse as an already-migrated store is
	// ambiguous (possibly truncated or odd pre-migration data): keep it. Non-JSON
	// backups, such as a password hash file's, are safe to prune.
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '{' {
		explicit, perr := hasExplicitPerUserTimezones(raw)
		return perr == nil && explicit
	}
	return true
}

// createBackupFile writes srcBytes — the exact bytes the caller already read
// and validated — to <srcPath>.bak-<timestamp> (mode 0600), fsyncing the
// backup before close so the copy is durable.
func createBackupFile(srcPath string, srcBytes []byte, now time.Time) (string, error) {
	ts := now.UTC().Format("20060102T150405Z")
	base := srcPath + ".bak-" + ts
	if isPreMigrationBytes(srcBytes) {
		base = srcPath + ".bak-" + preMigrationMarker + ts
	}

	var dst *os.File
	var dstPath string
	for attempt := 0; attempt < 100; attempt++ {
		candidate := base
		if attempt > 0 {
			candidate = fmt.Sprintf("%s-%d", base, attempt)
		}
		f, openErr := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr == nil {
			dst = f
			dstPath = candidate
			break
		}
		if !errors.Is(openErr, os.ErrExist) {
			return "", fmt.Errorf("create backup file %q: %w", candidate, openErr)
		}
	}
	if dst == nil {
		return "", fmt.Errorf("could not allocate unique backup filename for %q", srcPath)
	}

	if err := dst.Chmod(0o600); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("chmod backup file %q: %w", dstPath, err)
	}
	if _, err := dst.Write(srcBytes); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("write backup file %q: %w", dstPath, err)
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("sync backup file %q: %w", dstPath, err)
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("close backup file %q: %w", dstPath, err)
	}
	syncDir(filepath.Dir(dstPath))
	return dstPath, nil
}

// Migrate normalizes the auth store file at path to the current on-disk
// schema in place, safely and idempotently. Schema additions are additive and
// forward-compatible, so this never bumps the store version: every user,
// password hash, passkey, TOTP secret, recovery code and unknown field is
// preserved byte-for-byte semantically. Sessions live in server memory, not in
// the store, so none are touched.
//
// The current schema is defined by an explicit per-user "timezone" field on
// every user: either a validated zone name (the per-user override) or the
// empty string ("inherit the instance display zone"). Detection is schema
// driven, not byte driven:
//   - A store in which every user already carries an explicit "timezone"
//     string is left completely untouched — no rewrite and no backup — even
//     when its bytes are not the canonical encoding (for example unusual
//     whitespace). Repeated migrations are no-ops.
//   - Every other existing store — including one written canonically by a
//     pre-release build that predates the per-user field, or one that merely
//     differs in whitespace — is migrated exactly once: a private (0600)
//     backup of the exact on-disk bytes is written next to it first, then the store is
//     rewritten atomically (temp file, fsync, rename, mode 0600) so each user
//     gains the explicit marker. If the backup fails, the store is left
//     untouched and the error is returned.
//   - A missing path is a graceful no-op (fresh installs and auth modes
//     without a store), reporting migrated == false and no error.
//   - Invalid or insecure-permission stores are refused without modification.
//
// The migration runs under an exclusive advisory lock (flock) on the store, so
// concurrent Upyard processes cannot interleave; the target is also verified
// unchanged since it was read immediately before the rename, and a writer that
// bypasses the lock is caught there instead of being overwritten. Read,
// backup and rewrite all refuse symlinks, so a symlinked store can never be
// read through on one side and replaced on the other.
//
// A read-only store or data directory (EROFS, or write permission denied on
// backup/rename) fails with an error wrapping ErrReadOnlyStore while leaving
// the store byte-for-byte untouched; permission errors while merely *reading*
// the store stay fatal and are never reported as read-only. Rollback: stop
// Upyard and copy the returned backupPath over path (preserving mode 0600),
// or restore the whole data directory from a pre-upgrade backup.
func Migrate(path string, now time.Time) (backupPath string, migrated bool, err error) {
	backupPath, migrated, _, err = migrate(path, now)
	return backupPath, migrated, err
}

// migrate is Migrate with the info of the store file it observed, for
// in-package callers that continue operating on that exact on-disk state.
func migrate(path string, now time.Time) (backupPath string, migrated bool, info os.FileInfo, err error) {
	if strings.TrimSpace(path) == "" {
		return "", false, nil, errors.New("auth store file path is empty")
	}
	if now.IsZero() {
		now = time.Now()
	}
	f, unlock, err := openAndLockStoreFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil, nil
		}
		return "", false, nil, err
	}
	defer func() { unlock(); _ = f.Close() }()

	raw, info, err := readStoreFromFile(f, path)
	if err != nil {
		return "", false, nil, err
	}
	doc, err := Parse(raw)
	if err != nil {
		return "", false, nil, fmt.Errorf("auth store %q: %w", path, err)
	}
	explicit, err := hasExplicitPerUserTimezones(raw)
	if err != nil {
		return "", false, nil, fmt.Errorf("auth store %q: %w", path, err)
	}
	if explicit {
		return "", false, info, nil
	}
	encoded, err := Encode(doc)
	if err != nil {
		return "", false, info, err
	}
	if err := checkEncodedSize(path, encoded); err != nil {
		return "", false, info, err
	}

	// The store needs normalizing: back up the exact bytes that were read and
	// validated — never a re-read — so the backup always matches the parsed
	// document. If the backup fails, the store must not be modified.
	backupPath, err = createBackupFile(path, raw, now)
	if err != nil {
		return "", false, info, markReadOnly(err)
	}
	if err := writeAtomic0600(path, encoded, info, raw); err != nil {
		return backupPath, false, info, markReadOnly(err)
	}
	pruneBackupsBestEffort(path, backupPath)
	after, err := os.Stat(path)
	if err != nil {
		return backupPath, true, info, fmt.Errorf("stat migrated auth store %q: %w", path, err)
	}
	return backupPath, true, after, nil
}

// hasExplicitPerUserTimezones reports whether every user object in the raw
// store document carries an explicit "timezone" string field. An absent or
// null field marks a store that predates the per-user time-zone format and
// must be migrated. Parse has already validated the document before this
// probe runs, so structurally unexpected values are treated as "not explicit"
// and simply get normalized by the migration rewrite.
func hasExplicitPerUserTimezones(raw []byte) (bool, error) {
	var probe struct {
		Users []map[string]json.RawMessage `json:"users"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false, fmt.Errorf("probe per-user timezone fields: %w", err)
	}
	for _, user := range probe.Users {
		tzRaw, ok := user["timezone"]
		if !ok || isJSONNull(tzRaw) {
			return false, nil
		}
		var zone string
		if err := json.Unmarshal(tzRaw, &zone); err != nil {
			return false, nil
		}
	}
	return true, nil
}

// CheckMigrated opens path with all store safety checks (regular file, no
// symlinks, mode & 0077 == 0, size cap, valid JSON/schema) and reports whether
// every user already carries an explicit per-user "timezone" string field. It
// performs no locking and writes nothing.
func CheckMigrated(path string) (bool, error) {
	raw, _, err := readStoreFile(path)
	if err != nil {
		return false, err
	}
	if _, err := Parse(raw); err != nil {
		return false, fmt.Errorf("auth store %q: %w", path, err)
	}
	explicit, err := hasExplicitPerUserTimezones(raw)
	if err != nil {
		return false, fmt.Errorf("auth store %q: %w", path, err)
	}
	return explicit, nil
}

// SaveFileIfUnchanged atomically writes doc to path with mode 0600 only if
// path still matches expected (as returned by LoadFileSnapshot, or the zero
// value when the store did not exist yet).
//
// When the store exists, the exclusive advisory lock is held continuously from
// verifying the on-disk state through the backup and atomic rename. If another
// writer modified, created, or removed path after expected was captured,
// SaveFileIfUnchanged aborts with ErrStoreChanged without writing a backup or
// modifying path. Otherwise a single 0600 backup of the exact on-disk bytes
// (preserving pre-migration bytes when the store lacked explicit per-user
// timezone fields) is written and its directory fsynced before the atomic
// replacement. migrated reports whether the replaced store lacked explicit
// per-user timezone fields and was migrated by this write.
func SaveFileIfUnchanged(path string, doc *Document, expected FileSnapshot, now time.Time) (backupPath string, migrated bool, err error) {
	if strings.TrimSpace(path) == "" {
		return "", false, errors.New("target file path is empty")
	}
	if now.IsZero() {
		now = time.Now()
	}
	encoded, err := Encode(doc)
	if err != nil {
		return "", false, err
	}
	if err := checkEncodedSize(path, encoded); err != nil {
		return "", false, err
	}

	if !expected.existed {
		if _, statErr := os.Lstat(path); statErr == nil {
			return "", false, fmt.Errorf("%w: refusing to overwrite %q created by another writer", ErrStoreChanged, path)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", false, fmt.Errorf("stat auth store %q: %w", path, statErr)
		}
		if err := writeAtomic0600Checked(path, encoded, nil, nil, true); err != nil {
			return "", false, markReadOnly(err)
		}
		return "", false, nil
	}

	if expected.info == nil {
		return "", false, errors.New("auth store snapshot is missing file info")
	}

	f, unlock, err := openAndLockStoreFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, fmt.Errorf("%w: %q was removed since it was read", ErrStoreChanged, path)
		}
		return "", false, err
	}
	defer func() { unlock(); _ = f.Close() }()

	raw, curInfo, err := readStoreFromFile(f, path)
	if err != nil {
		return "", false, err
	}
	if fileChanged(expected.info, curInfo) || sha256.Sum256(raw) != expected.digest {
		return "", false, fmt.Errorf("%w: refusing to overwrite %q modified by another writer", ErrStoreChanged, path)
	}
	explicit, err := hasExplicitPerUserTimezones(raw)
	if err != nil {
		return "", false, fmt.Errorf("auth store %q: %w", path, err)
	}

	backupPath, err = createBackupFile(path, raw, now)
	if err != nil {
		return "", false, markReadOnly(err)
	}
	if err := writeAtomic0600(path, encoded, curInfo, raw); err != nil {
		return backupPath, false, markReadOnly(err)
	}
	pruneBackupsBestEffort(path, backupPath)
	return backupPath, !explicit, nil
}

// writeAtomic0600 writes data to a temporary file in the target directory
// (mode 0600), fsyncs it, and atomically renames it over targetPath. When
// prevInfo is non-nil, the target is verified — same file, mtime and size —
// immediately before the rename: if another writer modified or replaced the
// store after the caller read it, the rename is aborted with ErrStoreChanged
// so that writer's change is never overwritten. The directory is fsynced
// after the rename where the filesystem supports it, so the new name survives
// a power loss.
//
// prevRaw is the exact bytes read (and backed up) at prevInfo time; the
// current file's SHA-256 must match it too, so an in-place same-size change
// with a restored mtime is detected.
func writeAtomic0600(targetPath string, data []byte, prevInfo os.FileInfo, prevRaw []byte) error {
	return writeAtomic0600Checked(targetPath, data, prevInfo, prevRaw, false)
}

func writeAtomic0600Checked(targetPath string, data []byte, prevInfo os.FileInfo, prevRaw []byte, mustNotExist bool) error {
	if err := checkEncodedSize(targetPath, data); err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	// Create the parent directory (mode 0700) if it does not yet exist so a
	// freshly mounted empty data volume works without manual subdirectories.
	// Existing directories are left untouched.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create auth store directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".upyard-auth-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if mustNotExist {
		if _, err := os.Lstat(targetPath); err == nil {
			return fmt.Errorf("%w: refusing to overwrite %q created by another writer", ErrStoreChanged, targetPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat %q before create: %w", targetPath, err)
		}
	} else if err := verifyUnchanged(targetPath, prevInfo, prevRaw); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", targetPath, err)
	}
	cleanup = false
	syncDir(dir)
	return nil
}

// verifyUnchanged returns an error wrapping ErrStoreChanged when targetPath no
// longer matches prevInfo — same underlying file, mtime and size — because
// another writer replaced, modified, or removed it after the caller read it.
// A nil prevInfo skips the check (callers without a prior read, e.g. first
// creation of the file).
func verifyUnchanged(targetPath string, prevInfo os.FileInfo, prevRaw []byte) error {
	if prevInfo == nil {
		return nil
	}
	cur, err := os.Lstat(targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q was removed by another writer", ErrStoreChanged, targetPath)
		}
		return fmt.Errorf("stat %q before replace: %w", targetPath, err)
	}
	if !os.SameFile(prevInfo, cur) || !prevInfo.ModTime().Equal(cur.ModTime()) || prevInfo.Size() != cur.Size() {
		return fmt.Errorf("%w: refusing to overwrite %q modified by another writer", ErrStoreChanged, targetPath)
	}
	return verifyContentUnchanged(targetPath, prevInfo, prevRaw)
}

// verifyContentUnchanged compares the SHA-256 of the file currently at
// targetPath with prevRaw, the exact bytes that were read and backed up. The
// file is opened with O_NOFOLLOW|O_NONBLOCK, must be the same regular file as
// prevInfo, and is read bounded to the store size cap, so a symlink, a FIFO
// or a huge file can neither be followed, block, nor exhaust memory.
func verifyContentUnchanged(targetPath string, prevInfo os.FileInfo, prevRaw []byte) error {
	changed := func() error {
		return fmt.Errorf("%w: refusing to overwrite %q modified by another writer", ErrStoreChanged, targetPath)
	}
	f, err := os.OpenFile(targetPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q was removed by another writer", ErrStoreChanged, targetPath)
		}
		if errors.Is(err, syscall.ELOOP) {
			return changed()
		}
		return fmt.Errorf("open %q to verify content before replace: %w", targetPath, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %q before replace: %w", targetPath, err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(prevInfo, info) {
		return changed()
	}
	cur, err := io.ReadAll(io.LimitReader(f, maxStoreFileBytes+1))
	if err != nil {
		return fmt.Errorf("read %q to verify content before replace: %w", targetPath, err)
	}
	if len(cur) > maxStoreFileBytes || sha256.Sum256(cur) != sha256.Sum256(prevRaw) {
		return changed()
	}
	return nil
}

// syncDir defaults to fsyncDir and may be overridden in tests to observe
// directory durability barriers around backup creation and atomic replacement.
var syncDir = fsyncDir

// fsyncDir best-effort fsyncs dir so a rename into it is durable. Some
// filesystems reject directory fsync; that is not an error here.
func fsyncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Reloader caches the active auth store Document and reloads it automatically
// when the backing store_file or password_hash_file changes (mtime, size, or
// inode via atomic rename).
type Reloader struct {
	mu           sync.Mutex
	storeFile    string
	hashFile     string
	seedUsername string
	storeKey     []byte
	doc          *Document
	lastSource   string // "store", "hash", or "static"
	lastInfo     os.FileInfo
}

// NewReloader constructs a Reloader from either an existing storeFile, a
// passwordHashFile, or a static seed (username + passwordHash).
func NewReloader(storeFile, passwordHashFile, username string, seedHash secret.Secret) (*Reloader, error) {
	if username == "" {
		username = DefaultUsername
	}
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}

	r := &Reloader{
		storeFile:    strings.TrimSpace(storeFile),
		hashFile:     strings.TrimSpace(passwordHashFile),
		seedUsername: username,
	}

	if r.storeFile != "" {
		doc, info, err := loadFileWithInfo(r.storeFile)
		if err == nil {
			r.doc = doc
			r.lastSource = "store"
			r.lastInfo = info
			return r, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	if r.hashFile != "" {
		info, err := os.Stat(r.hashFile)
		if err != nil {
			return nil, fmt.Errorf("stat password_hash_file %q: %w", r.hashFile, err)
		}
		hashSec, err := secret.LoadFile(r.hashFile)
		if err != nil {
			return nil, fmt.Errorf("load password_hash_file: %w", err)
		}
		doc, err := NewSeedDocument(username, hashSec)
		if err != nil {
			return nil, err
		}
		r.doc = doc
		r.lastSource = "hash"
		r.lastInfo = info
		return r, nil
	}

	doc, err := NewSeedDocument(username, seedHash)
	if err != nil {
		return nil, err
	}
	r.doc = doc
	r.lastSource = "static"
	return r, nil
}

// StoreFile returns the configured auth store file path, if any.
func (r *Reloader) StoreFile() string {
	return r.storeFile
}

// SetStoreKey configures the 32-byte encryption key used to automatically
// migrate any legacy plaintext TOTP secrets to AES-256-GCM on the next write
// (with a 0600 backup created first).
func (r *Reloader) SetStoreKey(key []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(key) == 0 {
		r.storeKey = nil
		return
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	r.storeKey = cp
}

// Current returns the active Document, reloading from disk if store_file or
// password_hash_file was created or modified since the last load. The boolean
// reloaded is true whenever the credentials were refreshed from disk.
func (r *Reloader) Current() (doc *Document, reloaded bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.currentLocked()
}

func (r *Reloader) currentLocked() (doc *Document, reloaded bool, err error) {
	if r.storeFile != "" {
		info, statErr := os.Stat(r.storeFile)
		if statErr == nil {
			if r.lastSource != "store" || fileChanged(r.lastInfo, info) {
				loaded, loadedInfo, loadErr := loadFileWithInfo(r.storeFile)
				if loadErr != nil {
					return nil, false, loadErr
				}
				r.doc = loaded
				r.lastSource = "store"
				r.lastInfo = loadedInfo
				return r.doc, true, nil
			}
			return r.doc, false, nil
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return nil, false, fmt.Errorf("stat auth store %q: %w", r.storeFile, statErr)
		}
		if r.lastSource == "store" {
			return nil, false, fmt.Errorf("auth store %q is no longer accessible", r.storeFile)
		}
	}

	if r.hashFile != "" {
		info, statErr := os.Stat(r.hashFile)
		if statErr != nil {
			return nil, false, fmt.Errorf("stat password_hash_file %q: %w", r.hashFile, statErr)
		}
		if r.lastSource != "hash" || fileChanged(r.lastInfo, info) {
			hashSec, loadErr := secret.LoadFile(r.hashFile)
			if loadErr != nil {
				return nil, false, fmt.Errorf("reload password_hash_file: %w", loadErr)
			}
			seeded, seedErr := NewSeedDocument(r.seedUsername, hashSec)
			if seedErr != nil {
				return nil, false, fmt.Errorf("reload password_hash_file: %w", seedErr)
			}
			r.doc = seeded
			r.lastSource = "hash"
			r.lastInfo = info
			return r.doc, true, nil
		}
	}

	return r.doc, false, nil
}

// Update applies fn to the store's exact current document and atomically
// writes it back (a single 0600 backup of the exact bytes that were read,
// taken before any rewrite).
//
// The whole read-modify-write cycle runs under an exclusive advisory lock
// (flock) on the store, so concurrent Upyard processes (serve, mcp, admin
// CLI) cannot interleave; writers that bypass the lock are still caught by
// the unchanged-since-read check immediately before rename, which aborts with
// ErrStoreChanged instead of overwriting their change. externalReload is true
// whenever the credentials were refreshed from disk (callers clear sessions).
// A store not yet migrated to the per-user time-zone format is migrated in
// the same locked cycle with the usual single backup of the exact
// pre-operation bytes, so an unmigrated store is never modified without its
// pre-migration backup.
func (r *Reloader) Update(now time.Time, fn func(doc *Document) error) (backupPath string, externalReload bool, err error) {
	if r.storeFile == "" {
		return "", false, ErrStoreFileNotConfigured
	}
	if fn == nil {
		return "", false, errors.New("update function is nil")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	externalReload = r.lastSource != "store"

	var (
		base    *Document
		raw     []byte
		info    os.FileInfo
		closeFn func()
	)
	f, unlock, ferr := openAndLockStoreFile(r.storeFile)
	switch {
	case ferr == nil:
		closeFn = func() { unlock(); _ = f.Close() }
		raw, info, err = readStoreFromFile(f, r.storeFile)
		if err != nil {
			closeFn()
			return "", externalReload, err
		}
		externalReload = externalReload || fileChanged(r.lastInfo, info)
		base, err = Parse(raw)
		if err != nil {
			closeFn()
			return "", externalReload, fmt.Errorf("auth store %q: %w", r.storeFile, err)
		}
	case errors.Is(ferr, os.ErrNotExist):
		if r.lastSource == "store" {
			return "", externalReload, fmt.Errorf("auth store %q is no longer accessible", r.storeFile)
		}
		// No store on disk yet (e.g. password_hash_file mode gaining a store):
		// clone the cached document so a failed mutation never corrupts it.
		base, err = cloneDocument(r.doc)
		if err != nil {
			return "", externalReload, err
		}
		externalReload = false
	default:
		return "", externalReload, ferr
	}
	if closeFn != nil {
		defer closeFn()
	}

	if err := fn(base); err != nil {
		return "", externalReload, err
	}

	// Automatically migrate any legacy plaintext TOTP secrets to AES-256-GCM on
	// write if a store key is configured; refuse to write plaintext TOTP secrets
	// without a store key.
	if len(r.storeKey) > 0 {
		if _, merr := base.MigratePlaintextTOTPSecrets(r.storeKey); merr != nil {
			return "", externalReload, merr
		}
	} else {
		_, hasPlain, herr := base.HasAnyTOTP()
		if herr != nil {
			return "", externalReload, herr
		}
		if hasPlain {
			return "", externalReload, ErrTOTPPlaintextUnsupported
		}
	}

	encoded, err := Encode(base)
	if err != nil {
		return "", externalReload, err
	}
	if err := checkEncodedSize(r.storeFile, encoded); err != nil {
		return "", externalReload, err
	}

	if raw != nil {
		// One backup per update, holding the exact bytes the mutation was based
		// on — for an unmigrated store those are the pre-migration bytes.
		backupPath, err = createBackupFile(r.storeFile, raw, now)
		if err != nil {
			return "", externalReload, markReadOnly(err)
		}
	}
	if err := writeAtomic0600Checked(r.storeFile, encoded, info, raw, raw == nil); err != nil {
		return backupPath, externalReload, markReadOnly(err)
	}
	pruneBackupsBestEffort(r.storeFile, backupPath)

	after, err := os.Stat(r.storeFile)
	if err != nil {
		return backupPath, externalReload, fmt.Errorf("stat updated auth store %q: %w", r.storeFile, err)
	}
	r.doc = base
	r.lastSource = "store"
	r.lastInfo = after
	return backupPath, externalReload, nil
}

// cloneDocument deep-copies doc via Encode+Parse so a failed mutation never
// corrupts a cached document.
func cloneDocument(doc *Document) (*Document, error) {
	raw, err := Encode(doc)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

func fileChanged(prev, cur os.FileInfo) bool {
	if prev == nil || cur == nil {
		return true
	}
	if !os.SameFile(prev, cur) {
		return true
	}
	if !prev.ModTime().Equal(cur.ModTime()) {
		return true
	}
	return prev.Size() != cur.Size()
}

func cloneRaw(b json.RawMessage) json.RawMessage {
	if b == nil {
		return nil
	}
	cp := make(json.RawMessage, len(b))
	copy(cp, b)
	return cp
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func sortedKeys(m map[string]json.RawMessage) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func jsonInt(v int) []byte {
	b, _ := json.Marshal(v)
	return b
}

func formatRaw(raw json.RawMessage, prefix string) ([]byte, error) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, bytes.TrimSpace(raw), prefix, "  "); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func indentBlock(b []byte, prefix string) []byte {
	lines := bytes.Split(b, []byte("\n"))
	var out bytes.Buffer
	for i, line := range lines {
		out.WriteString(prefix)
		out.Write(line)
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

func indentSubsequent(b []byte, prefix string) []byte {
	lines := bytes.Split(b, []byte("\n"))
	var out bytes.Buffer
	for i, line := range lines {
		if i > 0 {
			out.WriteString(prefix)
		}
		out.Write(line)
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

func writeKeyValue(buf *bytes.Buffer, indent, key string, val []byte, trailingComma bool) {
	kBytes, _ := json.Marshal(key)
	buf.WriteString(indent)
	buf.Write(kBytes)
	buf.WriteString(": ")
	buf.Write(val)
	if trailingComma {
		buf.WriteByte(',')
	}
	buf.WriteByte('\n')
}
