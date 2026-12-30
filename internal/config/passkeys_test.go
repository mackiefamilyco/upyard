package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mackiefamilyco/upyard/internal/auth"
)

func TestPasskeysConfigValidation(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "k.key", "uk2_key", 0o600)
	h, err := auth.HashPasswordWithParams("pw", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeSecretFile(t, dir, "pw.hash", h+"\n", 0o600)

	validConfigs := []struct {
		name      string
		passkeys  string
		wantRPID  string
		wantOrig0 string
	}{
		{
			name:      "https domain exact match",
			passkeys:  `{"enabled": true, "rp_id": "upyard.example.com", "rp_origins": ["https://upyard.example.com"], "rp_display_name": "Upyard Ops"}`,
			wantRPID:  "upyard.example.com",
			wantOrig0: "https://upyard.example.com",
		},
		{
			name:      "https subdomain of rp_id",
			passkeys:  `{"enabled": true, "rp_id": "example.com", "rp_origins": ["https://upyard.example.com"]}`,
			wantRPID:  "example.com",
			wantOrig0: "https://upyard.example.com",
		},
		{
			name:      "http localhost allowed",
			passkeys:  `{"enabled": true, "rp_id": "localhost", "rp_origins": ["http://localhost:8080"]}`,
			wantRPID:  "localhost",
			wantOrig0: "http://localhost:8080",
		},
		{
			name:      "http 127.0.0.1 allowed",
			passkeys:  `{"enabled": true, "rp_id": "127.0.0.1", "rp_origins": ["http://127.0.0.1:8080"]}`,
			wantRPID:  "127.0.0.1",
			wantOrig0: "http://127.0.0.1:8080",
		},
		{
			name:      "http ::1 allowed",
			passkeys:  `{"enabled": true, "rp_id": "::1", "rp_origins": ["http://[::1]:8080"]}`,
			wantRPID:  "::1",
			wantOrig0: "http://[::1]:8080",
		},
	}

	for _, tc := range validConfigs {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{
				"listen_addr": "127.0.0.1:8080",
				"auth": {
					"mode": "password",
					"username": "admin",
					"store_file": "auth.json",
					"password_hash_file": "pw.hash",
					"passkeys": ` + tc.passkeys + `
				},
				"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
			}`
			cfg, err := LoadBytes([]byte(raw), dir, emptyLookup)
			if err != nil {
				t.Fatalf("LoadBytes(%s) unexpected error: %v", tc.name, err)
			}
			if !cfg.Auth.Passkeys.Enabled || cfg.Auth.Passkeys.RPID != tc.wantRPID || len(cfg.Auth.Passkeys.RPOrigins) == 0 || cfg.Auth.Passkeys.RPOrigins[0] != tc.wantOrig0 {
				t.Fatalf("unexpected passkeys config: %+v", cfg.Auth.Passkeys)
			}
		})
	}

	invalidConfigs := []struct {
		name    string
		authObj string
		wantErr string
	}{
		{
			name:    "non-https non-localhost origin rejected",
			authObj: `{"mode": "password", "store_file": "auth.json", "password_hash_file": "pw.hash", "passkeys": {"enabled": true, "rp_id": "upyard.example.com", "rp_origins": ["http://upyard.example.com"]}}`,
			wantErr: "plain http://",
		},
		{
			name:    "non-https LAN IP rejected",
			authObj: `{"mode": "password", "store_file": "auth.json", "password_hash_file": "pw.hash", "passkeys": {"enabled": true, "rp_id": "192.168.1.5", "rp_origins": ["http://192.168.1.5:8080"]}}`,
			wantErr: "auth.passkeys",
		},
		{
			name:    "origin host does not match rp_id",
			authObj: `{"mode": "password", "store_file": "auth.json", "password_hash_file": "pw.hash", "passkeys": {"enabled": true, "rp_id": "upyard.example.com", "rp_origins": ["https://other.example.com"]}}`,
			wantErr: "subdomain of rp_id",
		},
		{
			name:    "missing store_file rejected when passkeys enabled",
			authObj: `{"mode": "password", "password_hash_file": "pw.hash", "passkeys": {"enabled": true, "rp_id": "upyard.example.com", "rp_origins": ["https://upyard.example.com"]}}`,
			wantErr: "auth.store_file",
		},
		{
			name:    "passkeys rejected in none mode",
			authObj: `{"mode": "none", "passkeys": {"enabled": true, "rp_id": "localhost", "rp_origins": ["http://localhost:8080"]}}`,
			wantErr: "must not be combined",
		},
		{
			name:    "passkeys rejected in trusted_proxy mode",
			authObj: `{"mode": "trusted_proxy", "trusted_proxies": ["127.0.0.1/32"], "passkeys": {"enabled": true, "rp_id": "upyard.example.com", "rp_origins": ["https://upyard.example.com"]}}`,
			wantErr: "must not be combined",
		},
	}

	for _, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{
				"listen_addr": "127.0.0.1:8080",
				"auth": ` + tc.authObj + `,
				"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
			}`
			if _, err := LoadBytes([]byte(raw), dir, emptyLookup); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			} else if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	// Ensure existing configs without passkeys keep working unchanged.
	legacyPath := filepath.Join(dir, "legacy.json")
	legacyJSON := `{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"password_hash_file": "pw.hash"
		},
		"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
	}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyCfg, err := LoadFile(legacyPath)
	if err != nil {
		t.Fatalf("legacy config without passkeys failed: %v", err)
	}
	if legacyCfg.Auth.Passkeys.Enabled {
		t.Errorf("expected passkeys disabled by default")
	}
}

func TestPublicURLDerivationAndLocalhostOnlyPasskeys(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "k.key", "uk2_key", 0o600)
	h, err := auth.HashPasswordWithParams("pw", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeSecretFile(t, dir, "pw.hash", h+"\n", 0o600)

	// 1. Top-level public_url derives rp_id and rp_origins when omitted.
	topRaw := `{
		"listen_addr": "127.0.0.1:8080",
		"public_url": "https://upyard.example.com",
		"auth": {
			"mode": "password",
			"store_file": "auth.json",
			"password_hash_file": "pw.hash",
			"passkeys": {"enabled": true}
		},
		"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
	}`
	cfg, err := LoadBytes([]byte(topRaw), dir, emptyLookup)
	if err != nil {
		t.Fatalf("top-level public_url failed: %v", err)
	}
	if cfg.Auth.Passkeys.LocalhostOnly || cfg.Auth.Passkeys.RPID != "upyard.example.com" || len(cfg.Auth.Passkeys.RPOrigins) != 1 || cfg.Auth.Passkeys.RPOrigins[0] != "https://upyard.example.com" {
		t.Fatalf("unexpected derived passkeys config: %+v", cfg.Auth.Passkeys)
	}

	// 2. auth.public_url also derives rp_id and rp_origins when omitted.
	authRaw := `{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"public_url": "https://status.example.com:8443",
			"store_file": "auth.json",
			"password_hash_file": "pw.hash",
			"passkeys": {"enabled": true}
		},
		"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
	}`
	cfg2, err := LoadBytes([]byte(authRaw), dir, emptyLookup)
	if err != nil {
		t.Fatalf("auth.public_url failed: %v", err)
	}
	if cfg2.Auth.Passkeys.RPID != "status.example.com" || cfg2.Auth.Passkeys.RPOrigins[0] != "https://status.example.com:8443" {
		t.Fatalf("unexpected auth.public_url passkeys config: %+v", cfg2.Auth.Passkeys)
	}

	// 3. Conflicting top-level public_url and auth.public_url rejected.
	conflictRaw := `{
		"listen_addr": "127.0.0.1:8080",
		"public_url": "https://one.example.com",
		"auth": {
			"mode": "password",
			"public_url": "https://two.example.com",
			"store_file": "auth.json",
			"password_hash_file": "pw.hash"
		},
		"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
	}`
	if _, err := LoadBytes([]byte(conflictRaw), dir, emptyLookup); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("expected disagree error for conflicting public_url, got %v", err)
	}

	// 4. No public_url and no rp_id/rp_origins => LocalhostOnly mode.
	localRaw := `{
		"listen_addr": "127.0.0.1:8080",
		"auth": {
			"mode": "password",
			"store_file": "auth.json",
			"password_hash_file": "pw.hash",
			"passkeys": {"enabled": true}
		},
		"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
	}`
	cfgLocal, err := LoadBytes([]byte(localRaw), dir, emptyLookup)
	if err != nil {
		t.Fatalf("localhost-only passkeys config failed: %v", err)
	}
	if !cfgLocal.Auth.Passkeys.Enabled || !cfgLocal.Auth.Passkeys.LocalhostOnly {
		t.Fatalf("expected Enabled=true LocalhostOnly=true, got %+v", cfgLocal.Auth.Passkeys)
	}
}
