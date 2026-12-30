package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mackiefamilyco/upyard/internal/auth"
)

func TestStoreKeyFileConfigValidation(t *testing.T) {
	dir := t.TempDir()
	apiKeyPath := filepath.Join(dir, "kuma.key")
	pwHashPath := filepath.Join(dir, "password.hash")
	storeKeyHexPath := filepath.Join(dir, "store.key")
	storeKeyB64Path := filepath.Join(dir, "store-b64.key")
	badPermKeyPath := filepath.Join(dir, "store-badperm.key")
	badContentKeyPath := filepath.Join(dir, "store-bad.key")

	pwHash, err := auth.HashPasswordWithParams("secret-pass", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawKey := bytes.Repeat([]byte{0x5C}, 32)

	if err := os.WriteFile(apiKeyPath, []byte("uk2_test_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwHashPath, []byte(pwHash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(storeKeyHexPath, []byte(hex.EncodeToString(rawKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(storeKeyB64Path, []byte(base64.StdEncoding.EncodeToString(rawKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPermKeyPath, []byte(hex.EncodeToString(rawKey)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badPermKeyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badContentKeyPath, []byte("not-a-32-byte-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid hex store_key_file with store_file.
	validJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"username": "admin",
			"store_file": "auth.json",
			"store_key_file": "store.key",
			"password_hash_file": "password.hash"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	cfg, err := LoadBytes(validJSON, dir, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("LoadBytes valid store_key_file (hex): %v", err)
	}
	if cfg.Auth.StoreKeyFile != storeKeyHexPath || cfg.Auth.StoreKey.IsZero() {
		t.Fatalf("StoreKeyFile not loaded properly: %q", cfg.Auth.StoreKeyFile)
	}

	// Valid base64 store_key_file.
	validB64JSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_file": "auth.json",
			"store_key_file": "store-b64.key",
			"password_hash_file": "password.hash"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	if _, err := LoadBytes(validB64JSON, dir, func(string) (string, bool) { return "", false }); err != nil {
		t.Fatalf("LoadBytes valid store_key_file (base64): %v", err)
	}

	// Rejects store_key_file without store_file.
	noStoreJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_key_file": "store.key",
			"password_hash_file": "password.hash"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	if _, err := LoadBytes(noStoreJSON, dir, func(string) (string, bool) { return "", false }); err == nil || !strings.Contains(err.Error(), "store_file") {
		t.Errorf("expected error requiring store_file, got %v", err)
	}

	// Rejects insecure permissions (0644) on store_key_file.
	badPermJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_file": "auth.json",
			"store_key_file": "store-badperm.key",
			"password_hash_file": "password.hash"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	if _, err := LoadBytes(badPermJSON, dir, func(string) (string, bool) { return "", false }); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Errorf("expected insecure permissions error, got %v", err)
	}

	// Rejects invalid key contents without echoing key contents.
	badContentJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_file": "auth.json",
			"store_key_file": "store-bad.key",
			"password_hash_file": "password.hash"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	if _, err := LoadBytes(badContentJSON, dir, func(string) (string, bool) { return "", false }); err == nil || strings.Contains(err.Error(), "not-a-32-byte-key") {
		t.Errorf("expected invalid key error without leaking key, got %v", err)
	}

	// Rejects store_key_file pointing to the same file as store_file.
	sameFileJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_file": "store.key",
			"store_key_file": "store.key",
			"password_hash_file": "password.hash"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	if _, err := LoadBytes(sameFileJSON, dir, func(string) (string, bool) { return "", false }); err == nil {
		t.Errorf("expected error when store_key_file equals store_file")
	}

	// Existing auth store with plaintext TOTP secret MUST fail to start without store_key_file,
	// and MUST succeed when store_key_file IS configured (ready for migration on next write).
	totpSec, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	legacyStorePath := filepath.Join(dir, "legacy-totp.json")
	legacyStore := `{
		"version": 1,
		"users": [{
			"username": "admin",
			"password": {"algo": "argon2id", "hash": "` + pwHash + `"},
			"totp": {"enabled": true, "algo": "SHA1", "digits": 6, "period": 30, "issuer": "Upyard", "secret": "` + totpSec + `"}
		}]
	}`
	if err := os.WriteFile(legacyStorePath, []byte(legacyStore), 0o600); err != nil {
		t.Fatal(err)
	}

	noKeyLegacyJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_file": "legacy-totp.json"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	if _, err := LoadBytes(noKeyLegacyJSON, dir, func(string) (string, bool) { return "", false }); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Errorf("expected plaintext TOTP refusal without store_key_file, got %v", err)
	}

	withKeyLegacyJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_file": "legacy-totp.json",
			"store_key_file": "store.key"
		},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`)
	if _, err := LoadBytes(withKeyLegacyJSON, dir, func(string) (string, bool) { return "", false }); err != nil {
		t.Errorf("expected legacy plaintext TOTP store to load when store_key_file is configured, got %v", err)
	}
}

func TestAuditConfigValidation(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "k.key", "uk2_key", 0o600)

	// Default retention is 90 days.
	defaultJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"audit": {"file": "audit.log"},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "k.key"}]
	}`)
	cfg, err := LoadBytes(defaultJSON, dir, emptyLookup)
	if err != nil {
		t.Fatalf("LoadBytes audit defaults: %v", err)
	}
	if cfg.Audit.RetentionDays != 90 || cfg.Audit.File != filepath.Join(dir, "audit.log") {
		t.Fatalf("unexpected audit config: %+v", cfg.Audit)
	}

	// Rejects retention_days below 90-day floor.
	lowRetentionJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"audit": {"file": "audit.log", "retention_days": 30},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "k.key"}]
	}`)
	if _, err := LoadBytes(lowRetentionJSON, dir, emptyLookup); err == nil || !strings.Contains(err.Error(), "90") {
		t.Errorf("expected retention_days floor error, got %v", err)
	}

	// Rejects insecure permissions on existing audit.file.
	badAudit := filepath.Join(dir, "bad-audit.log")
	if err := os.WriteFile(badAudit, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badAudit, 0o644); err != nil {
		t.Fatal(err)
	}
	badPermJSON := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"audit": {"file": "bad-audit.log"},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "k.key"}]
	}`)
	if _, err := LoadBytes(badPermJSON, dir, emptyLookup); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Errorf("expected insecure permissions error for audit.file, got %v", err)
	}
}
