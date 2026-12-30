package authstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

var (
	// ErrTOTPNotEnabled is returned when an operation requires TOTP to be enabled.
	ErrTOTPNotEnabled = errors.New("TOTP 2FA is not enabled for this user")
	// ErrTOTPKeyRequired is returned when TOTP is enabled/used without a valid
	// 32-byte auth.store_key_file configured outside the auth store.
	ErrTOTPKeyRequired = errors.New("auth.store_key_file (mode 0600, 32-byte key outside auth.store_file) is required for TOTP 2FA")
	// ErrTOTPPlaintextUnsupported is returned when an existing auth store contains
	// a plaintext TOTP secret and auth.store_key_file is not configured to migrate it.
	ErrTOTPPlaintextUnsupported = errors.New("auth store contains plaintext TOTP secret(s); configure a 0600 32-byte auth.store_key_file outside auth.store_file to encrypt and migrate them")
)

// TOTPCredential represents a user's optional TOTP 2FA settings stored inside
// the versioned auth store's "totp" section. Secret and SecretEnc are wrapped
// in secret.Secret so formatting/logging always emits "[redacted]".
type TOTPCredential struct {
	Enabled   bool
	Algo      string
	Digits    int
	Period    int
	Issuer    string
	Secret    secret.Secret // Legacy plaintext field (read-only for migration when auth.store_key_file is configured)
	SecretEnc secret.Secret // AES-256-GCM encrypted TOTP secret (required for all TOTP writes)
	EnabledAt *time.Time
	// LastUsedStep is the highest accepted TOTP time step (Unix time / 30s) for
	// this user, persisted so replay protection survives auth-store reloads and
	// restarts. It never moves backwards (monotonic) and holds no secret data.
	LastUsedStep *int64
	Extra        map[string]json.RawMessage
}

// RecoveryCodeEntry represents one hashed one-time recovery code stored inside
// the versioned auth store's "recovery_codes" array.
type RecoveryCodeEntry struct {
	Hash      string                     `json:"hash"`
	CreatedAt *time.Time                 `json:"created_at,omitempty"`
	Extra     map[string]json.RawMessage `json:"-"`
}

func decodeTOTPCredential(raw json.RawMessage) (*TOTPCredential, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return nil, fmt.Errorf("invalid totp object: %w", err)
	}
	if rawMap == nil {
		return nil, nil
	}

	cred := &TOTPCredential{
		Algo:   auth.TOTPAlgorithm,
		Digits: auth.TOTPDigits,
		Period: auth.TOTPPeriodSeconds,
		Issuer: auth.TOTPIssuer,
	}

	if v, ok := rawMap["enabled"]; ok && !isJSONNull(v) {
		if err := json.Unmarshal(v, &cred.Enabled); err != nil {
			return nil, fmt.Errorf("invalid totp.enabled: %w", err)
		}
	}
	if v, ok := rawMap["algo"]; ok && !isJSONNull(v) {
		if err := json.Unmarshal(v, &cred.Algo); err != nil {
			return nil, fmt.Errorf("invalid totp.algo: %w", err)
		}
	}
	if v, ok := rawMap["digits"]; ok && !isJSONNull(v) {
		if err := json.Unmarshal(v, &cred.Digits); err != nil {
			return nil, fmt.Errorf("invalid totp.digits: %w", err)
		}
	}
	if v, ok := rawMap["period"]; ok && !isJSONNull(v) {
		if err := json.Unmarshal(v, &cred.Period); err != nil {
			return nil, fmt.Errorf("invalid totp.period: %w", err)
		}
	}
	if v, ok := rawMap["issuer"]; ok && !isJSONNull(v) {
		if err := json.Unmarshal(v, &cred.Issuer); err != nil {
			return nil, fmt.Errorf("invalid totp.issuer: %w", err)
		}
	}
	if v, ok := rawMap["secret"]; ok && !isJSONNull(v) {
		var sec string
		if err := json.Unmarshal(v, &sec); err != nil {
			return nil, errors.New("invalid totp.secret field")
		}
		if strings.TrimSpace(sec) != "" {
			cred.Secret = secret.New(strings.TrimSpace(sec))
		}
	}
	if v, ok := rawMap["secret_enc"]; ok && !isJSONNull(v) {
		var enc string
		if err := json.Unmarshal(v, &enc); err != nil {
			return nil, errors.New("invalid totp.secret_enc field")
		}
		if strings.TrimSpace(enc) != "" {
			cred.SecretEnc = secret.New(strings.TrimSpace(enc))
		}
	}
	if v, ok := rawMap["enabled_at"]; ok && !isJSONNull(v) {
		var ts time.Time
		if err := json.Unmarshal(v, &ts); err != nil {
			return nil, fmt.Errorf("invalid totp.enabled_at: %w", err)
		}
		utc := ts.UTC()
		cred.EnabledAt = &utc
	}
	if v, ok := rawMap["last_used_step"]; ok && !isJSONNull(v) {
		var step int64
		if err := json.Unmarshal(v, &step); err != nil {
			return nil, fmt.Errorf("invalid totp.last_used_step: %w", err)
		}
		if step >= 0 {
			cp := step
			cred.LastUsedStep = &cp
		}
	}

	for k, v := range rawMap {
		switch k {
		case "enabled", "algo", "digits", "period", "issuer", "secret", "secret_enc", "enabled_at", "last_used_step":
			continue
		default:
			if cred.Extra == nil {
				cred.Extra = make(map[string]json.RawMessage)
			}
			cred.Extra[k] = cloneRaw(v)
		}
	}
	return cred, nil
}

func encodeTOTPCredential(cred *TOTPCredential) (json.RawMessage, error) {
	if cred == nil {
		return json.RawMessage("null"), nil
	}
	m := make(map[string]any)
	m["enabled"] = cred.Enabled
	if cred.Algo != "" {
		m["algo"] = cred.Algo
	}
	if cred.Digits > 0 {
		m["digits"] = cred.Digits
	}
	if cred.Period > 0 {
		m["period"] = cred.Period
	}
	if cred.Issuer != "" {
		m["issuer"] = cred.Issuer
	}
	if !cred.SecretEnc.IsZero() {
		m["secret_enc"] = cred.SecretEnc.Value()
	} else if !cred.Secret.IsZero() {
		m["secret"] = cred.Secret.Value()
	}
	if cred.EnabledAt != nil && !cred.EnabledAt.IsZero() {
		m["enabled_at"] = cred.EnabledAt.UTC()
	}
	if cred.LastUsedStep != nil {
		m["last_used_step"] = *cred.LastUsedStep
	}

	baseBytes, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(cred.Extra) == 0 {
		return json.RawMessage(baseBytes), nil
	}

	var merged map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &merged); err != nil {
		return nil, err
	}
	for k, v := range cred.Extra {
		if _, exists := merged[k]; !exists {
			merged[k] = cloneRaw(v)
		}
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// GetTOTP decodes u.TOTP. Older auth store documents where "totp" is omitted
// or null return (nil, nil).
func (u User) GetTOTP() (*TOTPCredential, error) {
	return decodeTOTPCredential(u.TOTP)
}

// HasTOTPEnabled reports whether username has TOTP 2FA enabled in doc.
func (d *Document) HasTOTPEnabled(username string) bool {
	idx := d.FindUser(username)
	if idx < 0 {
		return false
	}
	cred, err := d.Users[idx].GetTOTP()
	return err == nil && cred != nil && cred.Enabled
}

// GetTOTP returns the decoded TOTP configuration for username (nil if unset).
func (d *Document) GetTOTP(username string) (*TOTPCredential, error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return nil, fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	return d.Users[idx].GetTOTP()
}

// ResolveTOTPSecret returns the base32 TOTP secret for username, requiring a
// valid 32-byte storeKey. Encrypted secrets are decrypted with AES-256-GCM;
// legacy plaintext secrets are readable ONLY when storeKey is configured (so
// they can be migrated to encrypted form on the next write with a backup first).
func (d *Document) ResolveTOTPSecret(username string, storeKey []byte) (string, error) {
	cred, err := d.GetTOTP(username)
	if err != nil {
		return "", err
	}
	if cred == nil || !cred.Enabled {
		return "", ErrTOTPNotEnabled
	}
	if len(storeKey) != auth.StoreKeyBytes {
		if !cred.Secret.IsZero() && cred.SecretEnc.IsZero() {
			return "", ErrTOTPPlaintextUnsupported
		}
		return "", ErrTOTPKeyRequired
	}
	if !cred.SecretEnc.IsZero() {
		return auth.DecryptTOTPSecret(storeKey, username, cred.SecretEnc.Value())
	}
	if !cred.Secret.IsZero() {
		if _, err := auth.ValidateTOTPSecret(cred.Secret.Value()); err != nil {
			return "", err
		}
		return cred.Secret.Value(), nil
	}
	return "", auth.ErrInvalidTOTPSecret
}

// HasAnyTOTP reports whether any user in doc has TOTP enabled or stores a TOTP
// secret, and whether any user still has a legacy plaintext TOTP secret.
func (d *Document) HasAnyTOTP() (hasAny bool, hasPlaintext bool, err error) {
	if d == nil {
		return false, false, nil
	}
	for i := range d.Users {
		cred, cerr := d.Users[i].GetTOTP()
		if cerr != nil {
			return false, false, fmt.Errorf("user %q totp: %w", d.Users[i].Username, cerr)
		}
		if cred == nil {
			continue
		}
		if cred.Enabled || !cred.SecretEnc.IsZero() || !cred.Secret.IsZero() {
			hasAny = true
		}
		if !cred.Secret.IsZero() && cred.SecretEnc.IsZero() {
			hasPlaintext = true
		}
	}
	return hasAny, hasPlaintext, nil
}

// ValidateTOTPAtStartup enforces that whenever any user in doc has TOTP enabled
// or stores a TOTP secret (encrypted or legacy plaintext), a valid 32-byte
// storeKey is configured, and every encrypted secret decrypts cleanly.
func (d *Document) ValidateTOTPAtStartup(storeKey []byte) error {
	if d == nil {
		return nil
	}
	for i := range d.Users {
		cred, err := d.Users[i].GetTOTP()
		if err != nil {
			return fmt.Errorf("user %q totp: %w", d.Users[i].Username, err)
		}
		if cred == nil {
			continue
		}
		hasSecret := !cred.SecretEnc.IsZero() || !cred.Secret.IsZero()
		if !cred.Enabled && !hasSecret {
			continue
		}
		if len(storeKey) != auth.StoreKeyBytes {
			if !cred.Secret.IsZero() && cred.SecretEnc.IsZero() {
				return fmt.Errorf("user %q: %w", d.Users[i].Username, ErrTOTPPlaintextUnsupported)
			}
			return fmt.Errorf("user %q: %w", d.Users[i].Username, ErrTOTPKeyRequired)
		}
		if !cred.SecretEnc.IsZero() {
			if _, err := auth.DecryptTOTPSecret(storeKey, d.Users[i].Username, cred.SecretEnc.Value()); err != nil {
				return fmt.Errorf("user %q: %w", d.Users[i].Username, err)
			}
		} else if !cred.Secret.IsZero() {
			if _, err := auth.ValidateTOTPSecret(cred.Secret.Value()); err != nil {
				return fmt.Errorf("user %q: %w", d.Users[i].Username, err)
			}
		}
	}
	return nil
}

// MigratePlaintextTOTPSecrets encrypts any legacy plaintext TOTP secrets in doc
// using AES-256-GCM with storeKey and removes the plaintext field. It requires
// a valid 32-byte storeKey and returns the number of migrated user entries.
func (d *Document) MigratePlaintextTOTPSecrets(storeKey []byte) (int, error) {
	if d == nil {
		return 0, nil
	}
	migrated := 0
	for i := range d.Users {
		cred, err := d.Users[i].GetTOTP()
		if err != nil {
			return migrated, fmt.Errorf("user %q totp: %w", d.Users[i].Username, err)
		}
		if cred == nil || cred.Secret.IsZero() || !cred.SecretEnc.IsZero() {
			continue
		}
		if len(storeKey) != auth.StoreKeyBytes {
			return migrated, ErrTOTPKeyRequired
		}
		enc, err := auth.EncryptTOTPSecret(storeKey, d.Users[i].Username, cred.Secret.Value())
		if err != nil {
			return migrated, fmt.Errorf("encrypt legacy TOTP secret for %q: %w", d.Users[i].Username, err)
		}
		cred.SecretEnc = secret.New(enc)
		cred.Secret = secret.Secret{}
		encoded, err := encodeTOTPCredential(cred)
		if err != nil {
			return migrated, err
		}
		d.Users[i].TOTP = encoded
		migrated++
	}
	return migrated, nil
}

// TOTPLastUsedStep returns the persisted highest accepted TOTP time step for
// the user and whether one is recorded. It seeds the in-memory replay guard
// across auth-store reloads and process restarts; it never exposes secrets.
func (u User) TOTPLastUsedStep() (int64, bool) {
	cred, err := u.GetTOTP()
	if err != nil || cred == nil || cred.LastUsedStep == nil {
		return 0, false
	}
	return *cred.LastUsedStep, true
}

// MarkTOTPStepUsed records step as the highest accepted TOTP time step for
// username so code-replay protection survives auth-store reloads and restarts.
// The marker is monotonic (it never moves backwards), holds no secret data,
// and does not enable TOTP or create credentials. Writing goes through the
// versioned store's atomic update path, which creates a 0600 backup first.
func (d *Document) MarkTOTPStepUsed(username string, step int64) error {
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	if step < 0 {
		return errors.New("TOTP time step must be non-negative")
	}
	cred, err := d.Users[idx].GetTOTP()
	if err != nil {
		return err
	}
	if cred == nil {
		cred = &TOTPCredential{Algo: auth.TOTPAlgorithm, Digits: auth.TOTPDigits, Period: auth.TOTPPeriodSeconds, Issuer: auth.TOTPIssuer}
	}
	if cred.LastUsedStep != nil && *cred.LastUsedStep >= step {
		return nil // idempotent: keep the highest step
	}
	cp := step
	cred.LastUsedStep = &cp
	encoded, err := encodeTOTPCredential(cred)
	if err != nil {
		return err
	}
	d.Users[idx].TOTP = encoded
	return nil
}

// EnableTOTP stores an AES-256-GCM encrypted TOTP secret (requiring a valid
// 32-byte storeKey — plaintext fallback is not supported) and replaces the
// user's recovery codes with recoveryHashes.
func (d *Document) EnableTOTP(username, secretB32 string, storeKey []byte, recoveryHashes []string, now time.Time) error {
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	if len(storeKey) != auth.StoreKeyBytes {
		return ErrTOTPKeyRequired
	}
	if _, err := auth.ValidateTOTPSecret(secretB32); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	enc, err := auth.EncryptTOTPSecret(storeKey, username, secretB32)
	if err != nil {
		return err
	}

	ts := now
	cred := &TOTPCredential{
		Enabled:   true,
		Algo:      auth.TOTPAlgorithm,
		Digits:    auth.TOTPDigits,
		Period:    auth.TOTPPeriodSeconds,
		Issuer:    auth.TOTPIssuer,
		SecretEnc: secret.New(enc),
		EnabledAt: &ts,
	}

	encoded, err := encodeTOTPCredential(cred)
	if err != nil {
		return err
	}
	d.Users[idx].TOTP = encoded
	return d.SetRecoveryCodeHashes(username, recoveryHashes, now)
}

// DisableTOTP disables TOTP 2FA and clears all recovery codes for username.
// Returns changed=true if TOTP was set/enabled or any recovery codes were cleared,
// and the number of recovery codes cleared.
func (d *Document) DisableTOTP(username string) (changed bool, clearedCodes int, err error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return false, 0, fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}

	existingTOTP, err := d.Users[idx].GetTOTP()
	if err != nil {
		// Even if the existing TOTP block was malformed, clearing it recovers the account.
		changed = true
	} else if existingTOTP != nil && (existingTOTP.Enabled || !existingTOTP.Secret.IsZero() || !existingTOTP.SecretEnc.IsZero()) {
		changed = true
	}

	existingCodes, codeErr := d.Users[idx].ListRecoveryCodes()
	if codeErr != nil {
		// If recovery_codes was malformed, clear it during recovery.
		trimmed := bytes.TrimSpace(d.Users[idx].RecoveryCodes)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("[]")) && !bytes.Equal(trimmed, []byte("null")) {
			changed = true
		}
	} else if len(existingCodes) > 0 {
		clearedCodes = len(existingCodes)
		changed = true
	}

	d.Users[idx].TOTP = json.RawMessage("null")
	d.Users[idx].RecoveryCodes = json.RawMessage("[]")
	return changed, clearedCodes, nil
}

func decodeRecoveryCodeEntry(raw json.RawMessage) (RecoveryCodeEntry, error) {
	trimmed := bytes.TrimSpace(raw)
	// Support plain string hashes if externally written, as well as structured objects.
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var h string
		if err := json.Unmarshal(trimmed, &h); err != nil {
			return RecoveryCodeEntry{}, fmt.Errorf("invalid recovery code entry: %w", err)
		}
		return RecoveryCodeEntry{Hash: strings.TrimSpace(h)}, nil
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return RecoveryCodeEntry{}, fmt.Errorf("invalid recovery code entry: %w", err)
	}
	if rawMap == nil {
		return RecoveryCodeEntry{}, errors.New("recovery code entry must be a JSON object")
	}

	var entry RecoveryCodeEntry
	if err := json.Unmarshal(trimmed, &entry); err != nil {
		return RecoveryCodeEntry{}, fmt.Errorf("parse recovery code entry: %w", err)
	}
	for k, v := range rawMap {
		switch k {
		case "hash", "created_at":
			continue
		default:
			if entry.Extra == nil {
				entry.Extra = make(map[string]json.RawMessage)
			}
			entry.Extra[k] = cloneRaw(v)
		}
	}
	return entry, nil
}

func encodeRecoveryCodeEntry(entry RecoveryCodeEntry) (json.RawMessage, error) {
	type entryAlias RecoveryCodeEntry
	baseBytes, err := json.Marshal(entryAlias(entry))
	if err != nil {
		return nil, err
	}
	if len(entry.Extra) == 0 {
		return json.RawMessage(baseBytes), nil
	}

	var merged map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &merged); err != nil {
		return nil, err
	}
	for k, v := range entry.Extra {
		if _, exists := merged[k]; !exists {
			merged[k] = cloneRaw(v)
		}
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// ListRecoveryCodes decodes u.RecoveryCodes. Older auth store documents where
// "recovery_codes" is omitted or null return (nil, nil).
func (u User) ListRecoveryCodes() ([]RecoveryCodeEntry, error) {
	trimmed := bytes.TrimSpace(u.RecoveryCodes)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var rawArr []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawArr); err != nil {
		return nil, fmt.Errorf("parse recovery_codes array: %w", err)
	}
	if len(rawArr) == 0 {
		return nil, nil
	}
	entries := make([]RecoveryCodeEntry, 0, len(rawArr))
	for i, raw := range rawArr {
		e, err := decodeRecoveryCodeEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("recovery_codes[%d]: %w", i, err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// SetRecoveryCodes serializes entries into u.RecoveryCodes.
func (u *User) SetRecoveryCodes(entries []RecoveryCodeEntry) error {
	if len(entries) == 0 {
		u.RecoveryCodes = json.RawMessage("[]")
		return nil
	}
	rawArr := make([]json.RawMessage, 0, len(entries))
	for i, e := range entries {
		enc, err := encodeRecoveryCodeEntry(e)
		if err != nil {
			return fmt.Errorf("encode recovery_codes[%d]: %w", i, err)
		}
		rawArr = append(rawArr, enc)
	}
	encoded, err := json.Marshal(rawArr)
	if err != nil {
		return err
	}
	u.RecoveryCodes = json.RawMessage(encoded)
	return nil
}

// RecoveryCodeCount returns the number of remaining unused recovery codes for username.
func (d *Document) RecoveryCodeCount(username string) (int, error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return 0, fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	list, err := d.Users[idx].ListRecoveryCodes()
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

// SetRecoveryCodeHashes replaces all recovery code hashes for username.
func (d *Document) SetRecoveryCodeHashes(username string, hashes []string, createdAt time.Time) error {
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	} else {
		createdAt = createdAt.UTC()
	}
	ts := createdAt
	entries := make([]RecoveryCodeEntry, 0, len(hashes))
	for _, h := range hashes {
		if strings.TrimSpace(h) == "" {
			continue
		}
		entries = append(entries, RecoveryCodeEntry{
			Hash:      strings.TrimSpace(h),
			CreatedAt: &ts,
		})
	}
	return d.Users[idx].SetRecoveryCodes(entries)
}

// ConsumeRecoveryCode checks candidateCode against all stored recovery code
// hashes for username in constant time. If matched, it removes that hash from
// the user's recovery_codes list so it can never be reused, returning
// (true, remainingCount, nil).
func (d *Document) ConsumeRecoveryCode(username, candidateCode string) (matched bool, remaining int, err error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return false, 0, fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	entries, err := d.Users[idx].ListRecoveryCodes()
	if err != nil {
		return false, 0, err
	}
	if len(entries) == 0 {
		return false, 0, nil
	}

	hashes := make([]string, len(entries))
	for i, e := range entries {
		hashes[i] = e.Hash
	}
	matchIdx := auth.MatchRecoveryCodeIndex(candidateCode, hashes)
	if matchIdx < 0 {
		return false, len(entries), nil
	}

	kept := make([]RecoveryCodeEntry, 0, len(entries)-1)
	for i, e := range entries {
		if i == matchIdx {
			continue
		}
		kept = append(kept, e)
	}
	if err := d.Users[idx].SetRecoveryCodes(kept); err != nil {
		return false, len(entries), err
	}
	return true, len(kept), nil
}
