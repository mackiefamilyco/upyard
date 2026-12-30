package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

func writeSecretFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeTestCAFile(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(p, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeTestTLSKeyPair(t *testing.T, dir, prefix string, keyMode os.FileMode) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, prefix+".crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	keyPath := writeSecretFile(t, dir, prefix+".key", string(keyPEM), keyMode)
	return certPath, keyPath
}

func emptyLookup(string) (string, bool) { return "", false }

func TestResolvePath(t *testing.T) {
	lookup := func(k string) (string, bool) {
		if k == EnvConfigPath {
			return "/etc/upyard/config.json", true
		}
		return "", false
	}

	got, err := ResolvePathWithLookup("/custom/path.json", lookup)
	if err != nil || got != "/custom/path.json" {
		t.Fatalf("flag precedence failed: got %q, %v", got, err)
	}

	got, err = ResolvePathWithLookup("", lookup)
	if err != nil || got != "/etc/upyard/config.json" {
		t.Fatalf("env fallback failed: got %q, %v", got, err)
	}

	if _, err := ResolvePathWithLookup("", emptyLookup); err == nil {
		t.Fatal("expected error when neither flag nor env is set")
	}
}

func TestLoadValidConfigAndDefaults(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeSecretFile(t, dir, "prod.key", "uk2_prod_secret_123\n", 0o600)
	caPath := writeTestCAFile(t, dir)

	cfgJSON := `{
		"instances": [
			{
				"name": "prod-kuma_01.main",
				"url": "https://kuma.example.com:3001",
				"api_key_file": "prod.key",
				"ca_file": "` + filepath.Base(caPath) + `"
			},
			{
				"name": "local-dev",
				"url": "http://127.0.0.1:3001",
				"api_key_env": "DEV_KUMA_KEY",
				"allow_http": true
			}
		]
	}`

	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEV_KUMA_KEY", "  uk2_dev_secret_456  ")
	if err := os.Chmod(cfgPath, 0400); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}

	if cfg.CertExpiryDays != 14 {
		t.Fatal("certificate default")
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.PollInterval != DefaultPollInterval {
		t.Errorf("PollInterval = %s, want %s", cfg.PollInterval, DefaultPollInterval)
	}
	if cfg.RequestTimeout != DefaultRequestTimeout {
		t.Errorf("RequestTimeout = %s, want %s", cfg.RequestTimeout, DefaultRequestTimeout)
	}
	if cfg.HistoryLength != DefaultHistoryLength {
		t.Errorf("HistoryLength = %d, want %d", cfg.HistoryLength, DefaultHistoryLength)
	}
	if len(cfg.Instances) != 2 {
		t.Fatalf("len(Instances) = %d, want 2", len(cfg.Instances))
	}
	if cfg.Instances[0].APIKey.Value() != "uk2_prod_secret_123" {
		t.Errorf("instance 0 key mismatch")
	}
	if cfg.Instances[0].APIKeyFile != keyPath {
		t.Errorf("instance 0 APIKeyFile = %q, want %q", cfg.Instances[0].APIKeyFile, keyPath)
	}
	if cfg.Instances[0].CAFile != caPath {
		t.Errorf("instance 0 CAFile = %q, want %q", cfg.Instances[0].CAFile, caPath)
	}
	if cfg.Instances[1].APIKey.Value() != "uk2_dev_secret_456" {
		t.Errorf("instance 1 key mismatch")
	}
}

func TestEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "k.key", "uk2_key", 0o600)

	raw := []byte(`{
		"listen_addr": "127.0.0.1:8080",
		"poll_interval": "60s",
		"request_timeout": "10s",
		"history_length": 60,
		"instances": [{"name": "a", "url": "https://a.example.com", "api_key_file": "k.key"}]
	}`)

	env := map[string]string{
		EnvListenAddr:     "127.0.0.1:9090",
		EnvPollInterval:   "2m",
		EnvRequestTimeout: "25s",
		EnvCertExpiryDays: "7",
		EnvHistoryLength:  "120",
		EnvCookieSecure:   "true",
		EnvSessionTTL:     "4h",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	cfg, err := LoadBytes(raw, dir, lookup)
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.PollInterval != 2*time.Minute {
		t.Errorf("PollInterval = %s", cfg.PollInterval)
	}
	if cfg.RequestTimeout != 25*time.Second {
		t.Errorf("RequestTimeout = %s", cfg.RequestTimeout)
	}
	if cfg.CertExpiryDays != 7 {
		t.Fatal("certificate override")
	}
	if cfg.HistoryLength != 120 {
		t.Errorf("HistoryLength = %d", cfg.HistoryLength)
	}
	if !cfg.Auth.CookieSecure {
		t.Errorf("CookieSecure = false, want true")
	}
	if cfg.Auth.SessionTTL != 4*time.Hour {
		t.Errorf("SessionTTL = %s, want 4h", cfg.Auth.SessionTTL)
	}

	// Env override to non-loopback without auth must be rejected (fail closed).
	env[EnvListenAddr] = "0.0.0.0:9090"
	if _, err := LoadBytes(raw, dir, lookup); err == nil {
		t.Fatal("expected error for non-loopback env listen_addr without auth")
	}
	env[EnvListenAddr] = "127.0.0.1:9090"

	// Env override below minimum poll interval must be rejected.
	env[EnvPollInterval] = "30s"
	if _, err := LoadBytes(raw, dir, lookup); err == nil {
		t.Fatal("expected error for env poll_interval < 60s")
	}
}

func TestConfigValidationRejections(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "good.key", "uk2_good_secret", 0o600)
	insecurePath := writeSecretFile(t, dir, "insecure.key", "uk2_never_leak_this_key", 0o644)
	badCA := filepath.Join(dir, "badca.pem")
	if err := os.WriteFile(badCA, []byte("not a pem cert"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name           string
		json           string
		wantErrContain string
		forbidInErr    string
	}{
		{
			name:           "zero certificate window",
			json:           `{"cert_expiry_days":0,"instances":[]}`,
			wantErrContain: "cert_expiry_days",
		},
		{
			name:           "excessive certificate window",
			json:           `{"cert_expiry_days":3651,"instances":[]}`,
			wantErrContain: "cert_expiry_days",
		},
		{
			name: "http without allow_http rejected",
			json: `{
				"instances": [{"name": "k1", "url": "http://kuma.local:3001", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "allow_http",
		},
		{
			name: "duplicate instance names rejected",
			json: `{
				"instances": [
					{"name": "dup", "url": "https://a.example.com", "api_key_file": "good.key"},
					{"name": "dup", "url": "https://b.example.com", "api_key_file": "good.key"}
				]
			}`,
			wantErrContain: "duplicate",
		},
		{
			name: "poll interval below 60s rejected",
			json: `{
				"poll_interval": "59s",
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "below minimum",
		},
		{
			name: "poll interval zero rejected",
			json: `{
				"poll_interval": "0s",
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "below minimum",
		},
		{
			name: "request timeout above 30s rejected",
			json: `{
				"request_timeout": "31s",
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "exceeds maximum",
		},
		{
			name: "request timeout zero rejected",
			json: `{
				"request_timeout": "0s",
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "greater than 0",
		},
		{
			name: "history length zero rejected",
			json: `{
				"history_length": 0,
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "history_length",
		},
		{
			name: "url with userinfo rejected without leaking password",
			json: `{
				"instances": [{"name": "k1", "url": "https://admin:SecretPass99@a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "userinfo",
			forbidInErr:    "SecretPass99",
		},
		{
			name: "url with path rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com/metrics", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "path",
		},
		{
			name: "url with trailing slash rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com/", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "path",
		},
		{
			name: "url with query rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com?foo=bar", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "query",
		},
		{
			name: "url with fragment rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com#frag", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "fragment",
		},
		{
			name: "invalid instance name rejected",
			json: `{
				"instances": [{"name": "bad name/1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "invalid name",
		},
		{
			name: "instance name over 64 chars rejected",
			json: `{
				"instances": [{"name": "` + strings.Repeat("a", 65) + `", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`,
			wantErrContain: "invalid name",
		},
		{
			name: "neither api_key_file nor api_key_env rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com"}]
			}`,
			wantErrContain: "exactly one",
		},
		{
			name: "both api_key_file and api_key_env rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key", "api_key_env": "SOME_KEY"}]
			}`,
			wantErrContain: "exactly one",
		},
		{
			name: "unknown inline api_key field rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key": "raw-inline-secret"}]
			}`,
			wantErrContain: "unknown field",
		},
		{
			name: "insecure key file permissions rejected without leaking key",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "` + insecurePath + `"}]
			}`,
			wantErrContain: insecurePath,
			forbidInErr:    "uk2_never_leak_this_key",
		},
		{
			name: "invalid ca_file rejected",
			json: `{
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key", "ca_file": "badca.pem"}]
			}`,
			wantErrContain: "PEM",
		},
		{
			name:           "empty instances rejected",
			json:           `{"instances": []}`,
			wantErrContain: "at least one instance",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.json), dir, emptyLookup)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrContain)
			}
			if !strings.Contains(err.Error(), tc.wantErrContain) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErrContain)
			}
			if tc.forbidInErr != "" && strings.Contains(err.Error(), tc.forbidInErr) {
				t.Errorf("error leaked sensitive data %q: %q", tc.forbidInErr, err.Error())
			}
		})
	}
}

func TestIsLoopbackListenAddr(t *testing.T) {
	loopback := []string{
		"127.0.0.1:8080",
		"127.0.1.1:8080",
		"[::1]:8080",
		"localhost:8080",
		"LOCALHOST:9000",
	}
	for _, addr := range loopback {
		if !IsLoopbackListenAddr(addr) {
			t.Errorf("IsLoopbackListenAddr(%q) = false, want true", addr)
		}
	}

	nonLoopback := []string{
		":8080",
		"0.0.0.0:8080",
		"[::]:8080",
		"192.168.1.10:8080",
		"10.0.0.5:8080",
		"example.com:8080",
		"not-an-addr",
	}
	for _, addr := range nonLoopback {
		if IsLoopbackListenAddr(addr) {
			t.Errorf("IsLoopbackListenAddr(%q) = true, want false", addr)
		}
	}
}

func TestAuthConfigurationAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "good.key", "uk2_good_secret", 0o600)

	validHash, err := auth.HashPasswordWithParams("s3cure-test-pass", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatalf("HashPasswordWithParams failed: %v", err)
	}
	writeSecretFile(t, dir, "pass.hash", validHash+"\n", 0o600)
	insecureHash := writeSecretFile(t, dir, "badperm.hash", validHash+"\n", 0o644)
	writeSecretFile(t, dir, "invalid.hash", "plaintext_secret_never_leak", 0o600)

	t.Run("loopback without auth is allowed", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "127.0.0.1:8080",
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("expected loopback without auth to succeed: %v", err)
		}
		if cfg.Auth.Mode != AuthModeNone {
			t.Errorf("Auth.Mode = %q, want %q", cfg.Auth.Mode, AuthModeNone)
		}
	})

	t.Run("non-loopback without auth is rejected fail-closed", func(t *testing.T) {
		for _, addr := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "192.168.1.50:8080"} {
			raw := []byte(`{
				"listen_addr": "` + addr + `",
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`)
			_, err := LoadBytes(raw, dir, emptyLookup)
			if err == nil || !strings.Contains(err.Error(), "non-loopback") {
				t.Errorf("addr %q: expected non-loopback rejection, got %v", addr, err)
			}
		}
	})

	t.Run("non-loopback with password_hash_file succeeds", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"password_hash_file": "pass.hash",
				"cookie_secure": true,
				"session_ttl": "6h"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("expected valid password auth config: %v", err)
		}
		if cfg.Auth.Mode != AuthModePassword {
			t.Errorf("Auth.Mode = %q", cfg.Auth.Mode)
		}
		if cfg.Auth.PasswordHash.Value() != validHash {
			t.Errorf("PasswordHash mismatch")
		}
		if cfg.Auth.PasswordHash.String() != "[redacted]" {
			t.Errorf("PasswordHash must redact String()")
		}
		if !cfg.Auth.CookieSecure || cfg.Auth.SessionTTL != 6*time.Hour {
			t.Errorf("unexpected cookie/session settings: %+v", cfg.Auth)
		}
	})

	t.Run("password_hash_env succeeds", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"password_hash_env": "UPYARD_PW_HASH"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		lookup := func(k string) (string, bool) {
			if k == "UPYARD_PW_HASH" {
				return validHash, true
			}
			return "", false
		}
		cfg, err := LoadBytes(raw, dir, lookup)
		if err != nil {
			t.Fatalf("expected valid password_hash_env config: %v", err)
		}
		if cfg.Auth.Mode != AuthModePassword || cfg.Auth.PasswordHash.Value() != validHash {
			t.Fatalf("unexpected password env config")
		}
	})

	t.Run("non-loopback with trusted_proxy succeeds", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "trusted_proxy",
				"trusted_proxies": ["127.0.0.1/32", "10.0.0.0/8", "::1/128"],
				"required_header": "Remote-User"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("expected valid trusted_proxy config: %v", err)
		}
		if cfg.Auth.Mode != AuthModeTrustedProxy || len(cfg.Auth.TrustedProxies) != 3 || cfg.Auth.RequiredHeader != "Remote-User" {
			t.Fatalf("unexpected trusted_proxy config: %+v", cfg.Auth)
		}
	})

	t.Run("auth validation rejections", func(t *testing.T) {
		cases := []struct {
			name        string
			json        string
			wantContain string
			forbid      string
		}{
			{
				name: "insecure password_hash_file permissions rejected",
				json: `{
					"auth": {"mode": "password", "password_hash_file": "` + insecureHash + `"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "insecure permissions",
				forbid:      validHash,
			},
			{
				name: "invalid PHC hash rejected without leaking content",
				json: `{
					"auth": {"mode": "password", "password_hash_file": "invalid.hash"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "argon2id",
				forbid:      "plaintext_secret_never_leak",
			},
			{
				name: "password mode without hash source rejected",
				json: `{
					"auth": {"mode": "password"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "exactly one",
			},
			{
				name: "password mode with both hash file and env rejected",
				json: `{
					"auth": {"mode": "password", "password_hash_file": "pass.hash", "password_hash_env": "X"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "exactly one",
			},
			{
				name: "trusted_proxy without CIDRs rejected",
				json: `{
					"auth": {"mode": "trusted_proxy"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "at least one CIDR",
			},
			{
				name: "trusted_proxy with invalid CIDR rejected",
				json: `{
					"auth": {"mode": "trusted_proxy", "trusted_proxies": ["not-a-cidr"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "invalid CIDR",
			},
			{
				name: "trusted_proxy with 0.0.0.0/0 rejected",
				json: `{
					"auth": {"mode": "trusted_proxy", "trusted_proxies": ["0.0.0.0/0"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "prefix length 0",
			},
			{
				name: "trusted_proxy with ::/0 rejected",
				json: `{
					"auth": {"mode": "trusted_proxy", "trusted_proxies": ["::/0"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "prefix length 0",
			},
			{
				name: "trusted_proxy with IPv4-mapped ::ffff:0.0.0.0/96 rejected",
				json: `{
					"auth": {"mode": "trusted_proxy", "trusted_proxies": ["::ffff:0.0.0.0/96"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "prefix length 0",
			},
			{
				name: "trusted_proxy with invalid required_header rejected",
				json: `{
					"auth": {"mode": "trusted_proxy", "trusted_proxies": ["127.0.0.1/32"], "required_header": "Bad Header:Name"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "required_header",
			},
			{
				name: "auth fields without mode rejected",
				json: `{
					"auth": {"password_hash_file": "pass.hash"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "auth.mode is required",
			},
			{
				name: "unknown auth mode rejected",
				json: `{
					"auth": {"mode": "magic"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "invalid auth.mode",
			},
			{
				name: "session_ttl below minimum rejected",
				json: `{
					"auth": {"mode": "none", "session_ttl": "1m"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "session_ttl",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := LoadBytes([]byte(tc.json), dir, emptyLookup)
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantContain)
				}
				if !strings.Contains(err.Error(), tc.wantContain) {
					t.Errorf("error = %q, want substring %q", err.Error(), tc.wantContain)
				}
				if tc.forbid != "" && strings.Contains(err.Error(), tc.forbid) {
					t.Errorf("error leaked secret %q: %q", tc.forbid, err.Error())
				}
			})
		}
	})
}

func TestPasswordModeTrustedProxiesForClientIPResolution(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "pass.hash", "$argon2id$v=19$m=65536,t=3,p=2$ZGlmZnNhbHQ$S3JlY2s4d2FpdGJ5dGVzZm9yYXJnb24yaWQ", 0o600)
	writeSecretFile(t, dir, "good.key", "uk_good_secret", 0o600)

	t.Run("password mode accepts trusted_proxies for client IP resolution", func(t *testing.T) {
		raw := []byte(`{
			"auth": {
				"mode": "password",
				"password_hash_file": "pass.hash",
				"trusted_proxies": ["192.0.2.0/24", "2001:db8::/48"]
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("password mode with trusted_proxies must be accepted: %v", err)
		}
		if len(cfg.Auth.TrustedProxies) != 2 || cfg.Auth.RequiredHeader != "" {
			t.Fatalf("unexpected client-IP proxy config: %+v", cfg.Auth)
		}
	})

	t.Run("password mode still rejects wildcard and invalid CIDRs", func(t *testing.T) {
		for _, cidrs := range []string{`["0.0.0.0/0"]`, `["not-a-cidr"]`} {
			raw := []byte(`{
				"auth": {"mode": "password", "password_hash_file": "pass.hash", "trusted_proxies": ` + cidrs + `},
				"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
			}`)
			if _, err := LoadBytes(raw, dir, emptyLookup); err == nil {
				t.Fatalf("password mode trusted_proxies %s must be rejected", cidrs)
			}
		}
	})

	t.Run("password mode still rejects required_header", func(t *testing.T) {
		raw := []byte(`{
			"auth": {
				"mode": "password",
				"password_hash_file": "pass.hash",
				"trusted_proxies": ["192.0.2.0/24"],
				"required_header": "Remote-User"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		if _, err := LoadBytes(raw, dir, emptyLookup); err == nil || !strings.Contains(err.Error(), "required_header") {
			t.Fatalf("password mode with required_header must be rejected, got %v", err)
		}
	})
}

func TestMCPHTTPConfiguration(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "good.key", "uk2_good_secret", 0o600)
	writeSecretFile(t, dir, "mcp.token", "mcp-secret-token-value-for-testing\n", 0o600)
	insecureTok := writeSecretFile(t, dir, "mcp-insecure.token", "mcp-never-leak-token", 0o644)
	mcpCert, mcpKey := writeTestTLSKeyPair(t, dir, "mcp-tls", 0o600)
	_, mcpInsecureKey := writeTestTLSKeyPair(t, dir, "mcp-badperm", 0o644)

	t.Run("disabled by default", func(t *testing.T) {
		raw := []byte(`{
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.MCP.HTTPEnabled {
			t.Fatal("expected MCP HTTP disabled by default")
		}
	})

	t.Run("valid MCP HTTP with file token", func(t *testing.T) {
		raw := []byte(`{
			"mcp": {
				"http_enabled": true,
				"listen_addr": "127.0.0.1:8081",
				"bearer_token_file": "mcp.token",
				"allowed_hosts": ["127.0.0.1:8081", "LOCALHOST:8081"],
				"allowed_origins": ["http://localhost:3000", "https://mcp.example.com"]
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if !cfg.MCP.HTTPEnabled || cfg.MCP.ListenAddr != "127.0.0.1:8081" {
			t.Fatalf("unexpected MCP config: %+v", cfg.MCP)
		}
		if cfg.MCP.BearerToken.Value() != "mcp-secret-token-value-for-testing" {
			t.Errorf("bearer token mismatch")
		}
		if cfg.MCP.BearerToken.String() != "[redacted]" {
			t.Errorf("bearer token must redact")
		}
		if len(cfg.MCP.AllowedHosts) != 2 || cfg.MCP.AllowedHosts[1] != "localhost:8081" {
			t.Errorf("unexpected allowed_hosts: %v", cfg.MCP.AllowedHosts)
		}
		if len(cfg.MCP.AllowedOrigins) != 2 {
			t.Errorf("unexpected allowed_origins: %v", cfg.MCP.AllowedOrigins)
		}
	})

	t.Run("valid MCP HTTP with env token on shared listener", func(t *testing.T) {
		raw := []byte(`{
			"mcp": {
				"http_enabled": true,
				"bearer_token_env": "UPYARD_MCP_TOKEN",
				"allowed_hosts": ["127.0.0.1:8080"]
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		lookup := func(k string) (string, bool) {
			if k == "UPYARD_MCP_TOKEN" {
				return "env-bearer-secret-for-testing-only", true
			}
			return "", false
		}
		cfg, err := LoadBytes(raw, dir, lookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.MCP.ListenAddr != "" || cfg.MCP.BearerToken.Value() != "env-bearer-secret-for-testing-only" {
			t.Fatalf("unexpected MCP env config")
		}
	})

	t.Run("non-loopback dedicated mcp.listen_addr allowed with MCP TLS", func(t *testing.T) {
		raw := []byte(`{
			"mcp": {
				"http_enabled": true,
				"listen_addr": "0.0.0.0:8081",
				"tls_cert_file": "` + filepath.Base(mcpCert) + `",
				"tls_key_file": "` + filepath.Base(mcpKey) + `",
				"bearer_token_file": "mcp.token",
				"allowed_hosts": ["mcp.example.com:8081"]
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("expected non-loopback MCP with TLS to succeed: %v", err)
		}
		if cfg.MCP.TLSCertFile != mcpCert || cfg.MCP.TLSKeyFile != mcpKey {
			t.Fatalf("unexpected MCP TLS paths: %+v", cfg.MCP)
		}
	})

	t.Run("non-loopback dedicated mcp.listen_addr allowed with top-level TLS", func(t *testing.T) {
		raw := []byte(`{
			"tls_cert_file": "` + filepath.Base(mcpCert) + `",
			"tls_key_file": "` + filepath.Base(mcpKey) + `",
			"mcp": {
				"http_enabled": true,
				"listen_addr": "0.0.0.0:8081",
				"bearer_token_file": "mcp.token",
				"allowed_hosts": ["mcp.example.com:8081"]
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		if _, err := LoadBytes(raw, dir, emptyLookup); err != nil {
			t.Fatalf("expected non-loopback MCP inheriting top-level TLS to succeed: %v", err)
		}
	})

	t.Run("non-loopback dedicated mcp.listen_addr allowed with behind_tls_proxy", func(t *testing.T) {
		raw := []byte(`{
			"mcp": {
				"http_enabled": true,
				"listen_addr": "0.0.0.0:8081",
				"behind_tls_proxy": true,
				"bearer_token_file": "mcp.token",
				"allowed_hosts": ["mcp.example.com"]
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("expected non-loopback MCP with behind_tls_proxy to succeed: %v", err)
		}
		if !cfg.MCP.BehindTLSProxy {
			t.Fatalf("expected BehindTLSProxy=true")
		}
	})

	t.Run("MCP HTTP validation rejections", func(t *testing.T) {
		cases := []struct {
			name        string
			json        string
			wantContain string
			forbid      string
		}{
			{
				name: "missing bearer token rejected",
				json: `{
					"mcp": {"http_enabled": true, "allowed_hosts": ["127.0.0.1:8080"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "exactly one",
			},
			{
				name: "insecure bearer token file permissions rejected without leaking token",
				json: `{
					"mcp": {"http_enabled": true, "bearer_token_file": "` + insecureTok + `", "allowed_hosts": ["127.0.0.1:8080"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "insecure permissions",
				forbid:      "mcp-never-leak-token",
			},
			{
				name: "missing allowed_hosts rejected",
				json: `{
					"mcp": {"http_enabled": true, "bearer_token_file": "mcp.token"},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "allowed_hosts",
			},
			{
				name: "invalid allowed_hosts entry rejected",
				json: `{
					"mcp": {"http_enabled": true, "bearer_token_file": "mcp.token", "allowed_hosts": ["https://evil.example"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "invalid host",
			},
			{
				name: "invalid allowed_origins entry with path rejected",
				json: `{
					"mcp": {"http_enabled": true, "bearer_token_file": "mcp.token", "allowed_hosts": ["127.0.0.1:8080"], "allowed_origins": ["https://client.example/path"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "path",
			},
			{
				name: "invalid mcp.listen_addr rejected",
				json: `{
					"mcp": {"http_enabled": true, "listen_addr": "bad-addr", "bearer_token_file": "mcp.token", "allowed_hosts": ["127.0.0.1:8080"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "mcp.listen_addr",
			},
			{
				name: "non-loopback mcp.listen_addr without TLS or behind_tls_proxy rejected",
				json: `{
					"mcp": {"http_enabled": true, "listen_addr": "0.0.0.0:8081", "bearer_token_file": "mcp.token", "allowed_hosts": ["mcp.example.com:8081"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "refusing non-loopback mcp.listen_addr",
			},
			{
				name: "mcp tls_cert_file without dedicated mcp.listen_addr rejected",
				json: `{
					"mcp": {"http_enabled": true, "tls_cert_file": "` + filepath.Base(mcpCert) + `", "tls_key_file": "` + filepath.Base(mcpKey) + `", "bearer_token_file": "mcp.token", "allowed_hosts": ["127.0.0.1:8080"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "require a dedicated mcp.listen_addr",
			},
			{
				name: "mcp tls_key_file with insecure permissions rejected",
				json: `{
					"mcp": {"http_enabled": true, "listen_addr": "0.0.0.0:8081", "tls_cert_file": "` + filepath.Base(mcpCert) + `", "tls_key_file": "` + filepath.Base(mcpInsecureKey) + `", "bearer_token_file": "mcp.token", "allowed_hosts": ["mcp.example.com:8081"]},
					"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
				}`,
				wantContain: "insecure permissions",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := LoadBytes([]byte(tc.json), dir, emptyLookup)
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantContain)
				}
				if !strings.Contains(err.Error(), tc.wantContain) {
					t.Errorf("error = %q, want substring %q", err.Error(), tc.wantContain)
				}
				if tc.forbid != "" && strings.Contains(err.Error(), tc.forbid) {
					t.Errorf("error leaked secret %q", tc.forbid)
				}
			})
		}
	})
}

func TestAuthUsernameAndStoreFileConfig(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "good.key", "uk2_good_secret", 0o600)

	validHash, err := auth.HashPasswordWithParams("test-pass-123", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeSecretFile(t, dir, "pass.hash", validHash+"\n", 0o600)

	storePath := filepath.Join(dir, "auth.json")
	doc, err := authstore.NewSeedDocument("ops", secret.New(validHash))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, time.Now()); err != nil {
		t.Fatal(err)
	}

	t.Run("omitted username defaults to admin for backward compatibility", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"password_hash_file": "pass.hash"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Auth.Username != DefaultAuthUsername {
			t.Errorf("Auth.Username = %q, want %q", cfg.Auth.Username, DefaultAuthUsername)
		}
	})

	t.Run("custom username accepted", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"username": "ops.admin-1",
				"password_hash_file": "pass.hash"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Auth.Username != "ops.admin-1" {
			t.Errorf("Auth.Username = %q, want ops.admin-1", cfg.Auth.Username)
		}
	})

	t.Run("existing store_file works without password_hash_file", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"store_file": "auth.json"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Auth.StoreFile != storePath {
			t.Errorf("Auth.StoreFile = %q, want %q", cfg.Auth.StoreFile, storePath)
		}
	})

	t.Run("missing store_file allowed when seeded by password_hash_file", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"username": "admin",
				"store_file": "future-auth.json",
				"password_hash_file": "pass.hash"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		cfg, err := LoadBytes(raw, dir, emptyLookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Auth.StoreFile != filepath.Join(dir, "future-auth.json") {
			t.Errorf("unexpected StoreFile: %q", cfg.Auth.StoreFile)
		}
	})

	t.Run("missing store_file without seed hash rejected", func(t *testing.T) {
		raw := []byte(`{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"store_file": "nonexistent-auth.json"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		if _, err := LoadBytes(raw, dir, emptyLookup); err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("expected missing store_file error, got %v", err)
		}
	})

	t.Run("invalid username rejected", func(t *testing.T) {
		raw := []byte(`{
			"auth": {
				"mode": "password",
				"username": "bad user/name",
				"password_hash_file": "pass.hash"
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		if _, err := LoadBytes(raw, dir, emptyLookup); err == nil || !strings.Contains(err.Error(), "auth.username") {
			t.Errorf("expected invalid username error, got %v", err)
		}
	})

	t.Run("username with trusted_proxy rejected", func(t *testing.T) {
		raw := []byte(`{
			"auth": {
				"mode": "trusted_proxy",
				"username": "admin",
				"trusted_proxies": ["127.0.0.1/32"]
			},
			"instances": [{"name": "k1", "url": "https://a.example.com", "api_key_file": "good.key"}]
		}`)
		if _, err := LoadBytes(raw, dir, emptyLookup); err == nil || !strings.Contains(err.Error(), "trusted_proxy") {
			t.Errorf("expected trusted_proxy rejection, got %v", err)
		}
	})
}

func TestPrivateConfig(t *testing.T) {
	dir := t.TempDir()
	path := writeSecretFile(t, dir, "config.json", "invalid-private-content", 0600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0640, 0604} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		for file, fix := range map[string]string{path: "chmod 0600", link: "regular file", dir: "regular file"} {
			_, err := LoadFile(file)
			if err == nil || !strings.Contains(err.Error(), fix) || !strings.Contains(err.Error(), file) || strings.Contains(err.Error(), "invalid-private-content") {
				t.Error("expected actionable private file error", file)
			}
		}
	}
}

func TestMCPTokenLength(t *testing.T) {
	for _, n := range []int{31, 32} {
		dir := t.TempDir()
		tok := strings.Repeat("x", n)
		path := writeSecretFile(t, dir, "token", tok, 0600)
		for _, raw := range []rawMCPConfig{{BearerTokenFile: path}, {BearerTokenEnv: "TEST_TOKEN"}} {
			raw.HTTPEnabled = true
			raw.AllowedHosts = []string{"localhost"}
			_, err := buildMCP(&raw, dir, func(string) (string, bool) { return tok, true })
			if n == 32 && err != nil {
				t.Fatal(err)
			}
			if n == 31 && (err == nil || !strings.Contains(err.Error(), "openssl rand -hex 32") || strings.Contains(err.Error(), tok)) {
				t.Error("bad short token error")
			}
		}
	}
}

func TestUpdateCheckConfig(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "k.key", "uk2_key", 0o600)
	base := `"instances":[{"name":"k","url":"https://kuma.example.com","api_key_file":"k.key"}]`

	// Off by default; the field is accepted explicitly.
	for _, tc := range []struct {
		name  string
		extra string
		want  bool
	}{
		{"omitted", "", false},
		{"enabled", `"update_check":true,`, true},
		{"disabled", `"update_check":false,`, false},
	} {
		cfg, err := LoadBytes([]byte(`{`+tc.extra+base+`}`), dir, nil)
		if err != nil {
			t.Fatalf("%s: LoadBytes: %v", tc.name, err)
		}
		if cfg.UpdateCheck != tc.want {
			t.Errorf("%s: UpdateCheck = %v, want %v", tc.name, cfg.UpdateCheck, tc.want)
		}
		if snap := cfg.AuditSnapshot(); snap.UpdateCheck != tc.want {
			t.Errorf("%s: AuditSnapshot.UpdateCheck = %v, want %v", tc.name, snap.UpdateCheck, tc.want)
		}
	}
}

func TestValidateCAFileSafety(t *testing.T) {
	dir := t.TempDir()
	valid := writeTestCAFile(t, dir)

	t.Run("valid regular file accepted", func(t *testing.T) {
		if err := validateCAFile(valid); err != nil {
			t.Fatalf("validateCAFile(valid): %v", err)
		}
	})

	t.Run("oversized file rejected", func(t *testing.T) {
		p := filepath.Join(dir, "oversized.pem")
		if err := os.WriteFile(p, bytes.Repeat([]byte("a"), secret.MaxPublicFileBytes+1), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := validateCAFile(p); err == nil || !strings.Contains(err.Error(), "limit") {
			t.Fatalf("validateCAFile(oversized) = %v, want size-limit error", err)
		}
	})

	t.Run("symlink rejected", func(t *testing.T) {
		p := filepath.Join(dir, "ca-link.pem")
		if err := os.Symlink(valid, p); err != nil {
			t.Fatal(err)
		}
		if err := validateCAFile(p); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("validateCAFile(symlink) = %v, want symlink refusal", err)
		}
	})

	t.Run("directory rejected", func(t *testing.T) {
		if err := validateCAFile(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("validateCAFile(directory) = %v, want regular-file refusal", err)
		}
	})

	t.Run("fifo rejected without blocking", func(t *testing.T) {
		p := filepath.Join(dir, "ca.fifo")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := validateCAFile(p); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("validateCAFile(fifo) = %v, want regular-file refusal", err)
		}
	})
}

func TestTimeZoneConfig(t *testing.T) {
	// The lookup only answers for the instance API-key variable; the UPYARD_*
	// override lookups must see an unset environment.
	lookup := func(k string) (string, bool) {
		if k == "K1_KEY" {
			return "uk2_test_secret", true
		}
		return "", false
	}
	instance := `"instances":[{"name":"k1","url":"https://kuma.example.com","api_key_env":"K1_KEY"}]`

	t.Run("defaults to UTC", func(t *testing.T) {
		cfg, err := LoadBytes([]byte(`{`+instance+`}`), "", lookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Timezone != "UTC" || cfg.LogTimezone != "UTC" {
			t.Fatalf("defaults: Timezone=%q LogTimezone=%q, want UTC/UTC", cfg.Timezone, cfg.LogTimezone)
		}
		if cfg.TimezoneLocation != time.UTC || cfg.LogTimezoneLocation != time.UTC {
			t.Fatalf("default locations = %v/%v, want time.UTC", cfg.TimezoneLocation, cfg.LogTimezoneLocation)
		}
	})

	t.Run("null means unset", func(t *testing.T) {
		cfg, err := LoadBytes([]byte(`{"timezone":null,"log_timezone":null,`+instance+`}`), "", lookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Timezone != "UTC" || cfg.LogTimezone != "UTC" {
			t.Fatalf("null fields: Timezone=%q LogTimezone=%q, want UTC/UTC", cfg.Timezone, cfg.LogTimezone)
		}
	})

	t.Run("valid IANA names", func(t *testing.T) {
		cfg, err := LoadBytes([]byte(`{"timezone":"Europe/Berlin","log_timezone":"America/New_York",`+instance+`}`), "", lookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Timezone != "Europe/Berlin" || cfg.LogTimezone != "America/New_York" {
			t.Fatalf("Timezone=%q LogTimezone=%q", cfg.Timezone, cfg.LogTimezone)
		}
		if cfg.TimezoneLocation == time.UTC || cfg.LogTimezoneLocation == time.UTC {
			t.Fatal("IANA names must not resolve to time.UTC locations")
		}
		// DST sanity: Berlin is +1 in January, +2 in July.
		if _, off := time.Date(2026, 1, 15, 0, 0, 0, 0, cfg.TimezoneLocation).Zone(); off != 3600 {
			t.Errorf("Berlin January offset = %d, want 3600", off)
		}
		if _, off := time.Date(2026, 7, 15, 0, 0, 0, 0, cfg.TimezoneLocation).Zone(); off != 7200 {
			t.Errorf("Berlin July offset = %d, want 7200", off)
		}
	})

	t.Run("rejected values", func(t *testing.T) {
		// Each fragment is a partial top-level object closed by the instance
		// fragment appended below.
		cases := []struct {
			json    string
			wantErr string
		}{
			{`{"timezone":"Local"`, "timezone"},
			{`{"timezone":"local"`, "timezone"},
			{`{"timezone":"CET"`, "timezone"},
			{`{"timezone":"EST"`, "timezone"},
			{`{"timezone":"GMT"`, "timezone"},
			{`{"timezone":"+02:00"`, "timezone"},
			{`{"timezone":"-0500"`, "timezone"},
			{`{"timezone":""`, "timezone"},
			{`{"timezone":"Nope/Nowhere"`, "timezone"},
			{`{"timezone":"Europe//Berlin"`, "timezone"},
			{`{"log_timezone":"Local"`, "log_timezone"},
			{`{"log_timezone":"CET"`, "log_timezone"},
			{`{"log_timezone":"+02:00"`, "log_timezone"},
			{`{"log_timezone":""`, "log_timezone"},
			{`{"log_timezone":"Nope/Nowhere"`, "log_timezone"},
		}
		for _, tc := range cases {
			_, err := LoadBytes([]byte(tc.json+`,`+instance+`}`), "", lookup)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("LoadBytes(%s) err = %v, want %q rejection", tc.json, err, tc.wantErr)
			}
		}
	})

	t.Run("audit snapshot carries zones", func(t *testing.T) {
		cfg, err := LoadBytes([]byte(`{"timezone":"Europe/Berlin","log_timezone":"UTC",`+instance+`}`), "", lookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		snap := cfg.AuditSnapshot()
		if snap.Timezone != "Europe/Berlin" || snap.LogTimezone != "UTC" {
			t.Fatalf("snapshot zones = %q/%q", snap.Timezone, snap.LogTimezone)
		}
		prev := cfg.AuditSnapshot()
		if diff := audit.DiffConfig(prev, snap); len(diff) != 0 {
			t.Fatalf("self diff = %v, want empty", diff)
		}
		other, err := LoadBytes([]byte(`{"timezone":"UTC","log_timezone":"America/New_York",`+instance+`}`), "", lookup)
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		diff := audit.DiffConfig(prev, other.AuditSnapshot())
		if diff["timezone"].(map[string]string)["to"] != "UTC" {
			t.Fatalf("diff timezone = %v", diff["timezone"])
		}
		if diff["log_timezone"].(map[string]string)["to"] != "America/New_York" {
			t.Fatalf("diff log_timezone = %v", diff["log_timezone"])
		}
	})
}
