package authstore

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	// DefaultPasskeyName is used when a user registers a passkey without a label.
	DefaultPasskeyName = "Passkey"
	// MaxPasskeyNameRunes caps the user-provided passkey display name.
	MaxPasskeyNameRunes = 64
)

var (
	// ErrPasskeyExists is returned when attempting to register a duplicate credential ID.
	ErrPasskeyExists = errors.New("passkey credential already registered")
	// ErrPasskeyNotFound is returned when a requested passkey credential ID does not exist.
	ErrPasskeyNotFound = errors.New("passkey not found")
	// ErrPasskeySignCountRollback is returned when an authenticator reports a non-increasing
	// sign count after previously reporting a non-zero sign count.
	ErrPasskeySignCountRollback = errors.New("passkey sign count rollback detected")
	// ErrStoreFileNotConfigured is returned when a write operation requires auth.store_file.
	ErrStoreFileNotConfigured = errors.New("auth store_file is not configured")
)

// PasskeyFlags records WebAuthn authenticator flags stored with a passkey.
type PasskeyFlags struct {
	UserPresent    bool `json:"user_present"`
	UserVerified   bool `json:"user_verified"`
	BackupEligible bool `json:"backup_eligible"`
	BackupState    bool `json:"backup_state"`
}

// PasskeyCredential represents one registered WebAuthn passkey stored in a
// user's "passkeys" array in the versioned auth store.
type PasskeyCredential struct {
	ID              string                     `json:"id"`
	Name            string                     `json:"name"`
	PublicKey       string                     `json:"public_key"`
	AttestationType string                     `json:"attestation_type,omitempty"`
	SignCount       uint32                     `json:"sign_count"`
	Transports      []string                   `json:"transports,omitempty"`
	Flags           PasskeyFlags               `json:"flags"`
	AAGUID          string                     `json:"aaguid,omitempty"`
	CreatedAt       time.Time                  `json:"created_at"`
	LastUsedAt      *time.Time                 `json:"last_used_at,omitempty"`
	Extra           map[string]json.RawMessage `json:"-"`
}

// SanitizePasskeyName strips control/format characters, trims whitespace, caps
// length, and falls back to DefaultPasskeyName if empty.
func SanitizePasskeyName(raw string) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			continue
		}
		if count >= MaxPasskeyNameRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return DefaultPasskeyName
	}
	return cleaned
}

// PasskeyFromWebAuthn converts a verified *webauthn.Credential into a
// persistable PasskeyCredential.
func PasskeyFromWebAuthn(name string, cred *webauthn.Credential, createdAt time.Time) PasskeyCredential {
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	} else {
		createdAt = createdAt.UTC()
	}
	transports := make([]string, 0, len(cred.Transport))
	seen := make(map[string]struct{}, len(cred.Transport))
	for _, t := range cred.Transport {
		s := strings.TrimSpace(string(t))
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		transports = append(transports, s)
	}
	sort.Strings(transports)

	return PasskeyCredential{
		ID:              base64.RawURLEncoding.EncodeToString(cred.ID),
		Name:            SanitizePasskeyName(name),
		PublicKey:       base64.RawURLEncoding.EncodeToString(cred.PublicKey),
		AttestationType: cred.AttestationType,
		SignCount:       cred.Authenticator.SignCount,
		Transports:      transports,
		Flags: PasskeyFlags{
			UserPresent:    cred.Flags.UserPresent,
			UserVerified:   cred.Flags.UserVerified,
			BackupEligible: cred.Flags.BackupEligible,
			BackupState:    cred.Flags.BackupState,
		},
		AAGUID:    hex.EncodeToString(cred.Authenticator.AAGUID),
		CreatedAt: createdAt,
	}
}

// ToWebAuthnCredential converts a stored PasskeyCredential into a
// webauthn.Credential for go-webauthn verification.
func (p PasskeyCredential) ToWebAuthnCredential() (webauthn.Credential, error) {
	if strings.TrimSpace(p.ID) == "" {
		return webauthn.Credential{}, errors.New("passkey credential missing id")
	}
	credID, err := base64.RawURLEncoding.DecodeString(p.ID)
	if err != nil {
		return webauthn.Credential{}, fmt.Errorf("decode passkey id: %w", err)
	}
	if strings.TrimSpace(p.PublicKey) == "" {
		return webauthn.Credential{}, errors.New("passkey credential missing public_key")
	}
	pubKey, err := base64.RawURLEncoding.DecodeString(p.PublicKey)
	if err != nil {
		// Fall back to standard base64 for compatibility if externally encoded.
		pubKey, err = base64.StdEncoding.DecodeString(p.PublicKey)
		if err != nil {
			return webauthn.Credential{}, fmt.Errorf("decode passkey public_key: %w", err)
		}
	}
	var aaguid []byte
	if strings.TrimSpace(p.AAGUID) != "" {
		aaguid, err = hex.DecodeString(strings.TrimSpace(p.AAGUID))
		if err != nil {
			return webauthn.Credential{}, fmt.Errorf("decode passkey aaguid: %w", err)
		}
	}
	var transports []protocol.AuthenticatorTransport
	for _, t := range p.Transports {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			transports = append(transports, protocol.AuthenticatorTransport(trimmed))
		}
	}

	return webauthn.Credential{
		ID:              credID,
		PublicKey:       pubKey,
		AttestationType: p.AttestationType,
		Transport:       transports,
		Flags: webauthn.CredentialFlags{
			UserPresent:    p.Flags.UserPresent,
			UserVerified:   p.Flags.UserVerified,
			BackupEligible: p.Flags.BackupEligible,
			BackupState:    p.Flags.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:    aaguid,
			SignCount: p.SignCount,
		},
	}, nil
}

func decodePasskeyCredential(raw json.RawMessage) (PasskeyCredential, error) {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return PasskeyCredential{}, fmt.Errorf("invalid passkey entry: %w", err)
	}
	if rawMap == nil {
		return PasskeyCredential{}, errors.New("passkey entry must be a JSON object")
	}

	var cred PasskeyCredential
	if err := json.Unmarshal(raw, &cred); err != nil {
		return PasskeyCredential{}, fmt.Errorf("parse passkey entry: %w", err)
	}

	for k, v := range rawMap {
		switch k {
		case "id", "name", "public_key", "attestation_type", "sign_count", "transports", "flags", "aaguid", "created_at", "last_used_at":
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

func encodePasskeyCredential(cred PasskeyCredential) (json.RawMessage, error) {
	type passkeyAlias PasskeyCredential
	baseBytes, err := json.Marshal(passkeyAlias(cred))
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

// ListPasskeys decodes and returns all passkey credentials registered for u.
// Older auth store documents where "passkeys" is omitted or null return an
// empty slice with no error.
func (u User) ListPasskeys() ([]PasskeyCredential, error) {
	trimmed := bytes.TrimSpace(u.Passkeys)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var rawArr []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawArr); err != nil {
		return nil, fmt.Errorf("parse passkeys array: %w", err)
	}
	if len(rawArr) == 0 {
		return nil, nil
	}
	creds := make([]PasskeyCredential, 0, len(rawArr))
	for i, raw := range rawArr {
		c, err := decodePasskeyCredential(raw)
		if err != nil {
			return nil, fmt.Errorf("passkeys[%d]: %w", i, err)
		}
		creds = append(creds, c)
	}
	return creds, nil
}

// SetPasskeys serializes creds into u.Passkeys, preserving any Extra fields on
// individual entries.
func (u *User) SetPasskeys(creds []PasskeyCredential) error {
	if len(creds) == 0 {
		u.Passkeys = json.RawMessage("[]")
		return nil
	}
	rawArr := make([]json.RawMessage, 0, len(creds))
	for i, c := range creds {
		enc, err := encodePasskeyCredential(c)
		if err != nil {
			return fmt.Errorf("encode passkeys[%d]: %w", i, err)
		}
		rawArr = append(rawArr, enc)
	}
	encoded, err := json.Marshal(rawArr)
	if err != nil {
		return err
	}
	u.Passkeys = json.RawMessage(encoded)
	return nil
}

// ListPasskeys returns all passkeys registered for username.
func (d *Document) ListPasskeys(username string) ([]PasskeyCredential, error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return nil, fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	return d.Users[idx].ListPasskeys()
}

// WebAuthnCredentials returns username's registered passkeys converted into
// go-webauthn credentials.
func (d *Document) WebAuthnCredentials(username string) ([]webauthn.Credential, error) {
	list, err := d.ListPasskeys(username)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(list))
	for _, p := range list {
		c, err := p.ToWebAuthnCredential()
		if err != nil {
			return nil, err
		}
		creds = append(creds, c)
	}
	return creds, nil
}

// FindPasskeyByID searches all users in doc for a passkey matching credID
// (base64url-encoded without padding).
func (d *Document) FindPasskeyByID(credID string) (string, PasskeyCredential, bool, error) {
	if d == nil || strings.TrimSpace(credID) == "" {
		return "", PasskeyCredential{}, false, nil
	}
	for i := range d.Users {
		list, err := d.Users[i].ListPasskeys()
		if err != nil {
			return "", PasskeyCredential{}, false, err
		}
		for _, p := range list {
			if p.ID == credID {
				return d.Users[i].Username, p, true, nil
			}
		}
	}
	return "", PasskeyCredential{}, false, nil
}

// AddPasskey registers a new passkey credential on username, rejecting
// duplicate credential IDs across all users in doc.
func (d *Document) AddPasskey(username string, cred PasskeyCredential) error {
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	if strings.TrimSpace(cred.ID) == "" || strings.TrimSpace(cred.PublicKey) == "" {
		return errors.New("passkey credential requires id and public_key")
	}
	if _, _, exists, err := d.FindPasskeyByID(cred.ID); err != nil {
		return err
	} else if exists {
		return ErrPasskeyExists
	}

	cred.Name = SanitizePasskeyName(cred.Name)
	list, err := d.Users[idx].ListPasskeys()
	if err != nil {
		return err
	}
	list = append(list, cred)
	return d.Users[idx].SetPasskeys(list)
}

// RemovePasskey deletes a single passkey by credential ID for username.
func (d *Document) RemovePasskey(username, credID string) (bool, error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return false, fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	list, err := d.Users[idx].ListPasskeys()
	if err != nil {
		return false, err
	}
	kept := make([]PasskeyCredential, 0, len(list))
	removed := false
	for _, p := range list {
		if p.ID == credID {
			removed = true
			continue
		}
		kept = append(kept, p)
	}
	if !removed {
		return false, nil
	}
	if err := d.Users[idx].SetPasskeys(kept); err != nil {
		return false, err
	}
	return true, nil
}

// RemoveAllPasskeys removes all passkeys for username and returns how many
// entries were removed.
func (d *Document) RemoveAllPasskeys(username string) (int, error) {
	idx := d.FindUser(username)
	if idx < 0 {
		return 0, fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	trimmed := bytes.TrimSpace(d.Users[idx].Passkeys)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		d.Users[idx].Passkeys = json.RawMessage("[]")
		return 0, nil
	}
	var rawArr []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawArr); err != nil {
		return 0, fmt.Errorf("parse passkeys array: %w", err)
	}
	count := len(rawArr)
	d.Users[idx].Passkeys = json.RawMessage("[]")
	return count, nil
}

// UpdatePasskeyUsage updates a passkey's sign count, flags, and last-used
// timestamp after a successful WebAuthn assertion. If the stored sign count
// was non-zero and newSignCount does not strictly increase, it rejects the
// update with ErrPasskeySignCountRollback to detect cloned authenticators.
func (d *Document) UpdatePasskeyUsage(username, credID string, newSignCount uint32, flags PasskeyFlags, usedAt time.Time) error {
	idx := d.FindUser(username)
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrUserNotFound, username)
	}
	list, err := d.Users[idx].ListPasskeys()
	if err != nil {
		return err
	}
	found := false
	for i := range list {
		if list[i].ID != credID {
			continue
		}
		found = true
		if list[i].SignCount > 0 && newSignCount <= list[i].SignCount {
			return ErrPasskeySignCountRollback
		}
		list[i].SignCount = newSignCount
		list[i].Flags.UserPresent = flags.UserPresent
		list[i].Flags.UserVerified = flags.UserVerified
		list[i].Flags.BackupEligible = flags.BackupEligible
		list[i].Flags.BackupState = flags.BackupState
		if usedAt.IsZero() {
			usedAt = time.Now().UTC()
		} else {
			usedAt = usedAt.UTC()
		}
		ts := usedAt
		list[i].LastUsedAt = &ts
		break
	}
	if !found {
		return ErrPasskeyNotFound
	}
	return d.Users[idx].SetPasskeys(list)
}
