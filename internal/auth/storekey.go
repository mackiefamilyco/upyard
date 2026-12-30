package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// StoreKeyBytes is the required AES-256 key length (32 bytes = 256 bits).
	StoreKeyBytes = 32

	encryptedTOTPSecretPrefix = "aes256gcm$v1$"
	totpSecretAADPrefix       = "upyard-totp-v1:"
)

var (
	// ErrInvalidStoreKey is returned when auth.store_key_file does not contain a valid 32-byte key.
	ErrInvalidStoreKey = errors.New("auth store key must be 32 bytes encoded as 64 hex characters or base64")
	// ErrTOTPSecretDecrypt is returned when an encrypted TOTP secret cannot be decrypted.
	ErrTOTPSecretDecrypt = errors.New("failed to decrypt TOTP secret (check auth.store_key_file)")
)

// DecodeStoreKey decodes a 32-byte AES-256 key from either 64 hex characters
// or standard/URL-safe base64 (with or without padding). Errors never echo the key.
func DecodeStoreKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrInvalidStoreKey
	}

	if len(trimmed) == StoreKeyBytes*2 {
		if key, err := hex.DecodeString(trimmed); err == nil && len(key) == StoreKeyBytes {
			return key, nil
		}
	}

	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if key, err := enc.DecodeString(trimmed); err == nil && len(key) == StoreKeyBytes {
			return key, nil
		}
	}

	return nil, ErrInvalidStoreKey
}

// EncryptTOTPSecret encrypts a base32 TOTP secret using AES-256-GCM with a
// random 96-bit nonce and username-bound associated data.
func EncryptTOTPSecret(key []byte, username, secretB32 string) (string, error) {
	if len(key) != StoreKeyBytes {
		return "", ErrInvalidStoreKey
	}
	if strings.TrimSpace(username) == "" {
		return "", errors.New("username is required for TOTP secret encryption")
	}
	if _, err := ValidateTOTPSecret(secretB32); err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init AES-GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	aad := []byte(totpSecretAADPrefix + username)
	cleaned := normalizeBase32Secret(secretB32)
	ciphertext := gcm.Seal(nil, nonce, []byte(cleaned), aad)

	return encryptedTOTPSecretPrefix +
		base64.RawURLEncoding.EncodeToString(nonce) + "$" +
		base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// DecryptTOTPSecret decrypts a TOTP secret encrypted by EncryptTOTPSecret.
// Associated data binds the ciphertext to username so secrets cannot be
// transplanted between accounts.
func DecryptTOTPSecret(key []byte, username, encrypted string) (string, error) {
	if len(key) != StoreKeyBytes {
		return "", ErrInvalidStoreKey
	}
	trimmed := strings.TrimSpace(encrypted)
	if !strings.HasPrefix(trimmed, encryptedTOTPSecretPrefix) {
		return "", ErrTOTPSecretDecrypt
	}
	rest := strings.TrimPrefix(trimmed, encryptedTOTPSecretPrefix)
	nonceB64, ctB64, ok := strings.Cut(rest, "$")
	if !ok || nonceB64 == "" || ctB64 == "" {
		return "", ErrTOTPSecretDecrypt
	}

	nonce, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil {
		return "", ErrTOTPSecretDecrypt
	}
	ct, err := base64.RawURLEncoding.DecodeString(ctB64)
	if err != nil {
		return "", ErrTOTPSecretDecrypt
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", ErrTOTPSecretDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrTOTPSecretDecrypt
	}
	if len(nonce) != gcm.NonceSize() {
		return "", ErrTOTPSecretDecrypt
	}

	aad := []byte(totpSecretAADPrefix + username)
	plaintext, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return "", ErrTOTPSecretDecrypt
	}

	sec := string(plaintext)
	if _, err := ValidateTOTPSecret(sec); err != nil {
		return "", ErrTOTPSecretDecrypt
	}
	return normalizeBase32Secret(sec), nil
}
