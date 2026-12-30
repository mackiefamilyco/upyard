// Package config loads and validates Upyard JSON configuration files with
// optional environment variable overrides for non-secret settings.
package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/httpclient"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/tz"
)

const (
	DefaultListenAddr     = "127.0.0.1:8080"
	DefaultPollInterval   = 60 * time.Second
	MinPollInterval       = 60 * time.Second
	DefaultRequestTimeout = 10 * time.Second
	MaxRequestTimeout     = 30 * time.Second
	DefaultCertExpiryDays = 14
	DefaultHistoryLength  = 60
	MinHistoryLength      = 1
	MaxHistoryLength      = 10000
	DefaultSessionTTL     = 12 * time.Hour
	MinSessionTTL         = 5 * time.Minute
	MaxSessionTTL         = 30 * 24 * time.Hour
	DefaultAuthUsername   = authstore.DefaultUsername

	EnvConfigPath     = "UPYARD_CONFIG"
	EnvListenAddr     = "UPYARD_LISTEN_ADDR"
	EnvPollInterval   = "UPYARD_POLL_INTERVAL"
	EnvRequestTimeout = "UPYARD_REQUEST_TIMEOUT"
	EnvCertExpiryDays = "UPYARD_CERT_EXPIRY_DAYS"
	EnvHistoryLength  = "UPYARD_HISTORY_LENGTH"
	EnvCookieSecure   = "UPYARD_COOKIE_SECURE"
	EnvSessionTTL     = "UPYARD_SESSION_TTL"
)

// AuthMode specifies how dashboard HTTP requests are authenticated.
type AuthMode string

const (
	AuthModeNone         AuthMode = "none"
	AuthModePassword     AuthMode = "password"
	AuthModeTrustedProxy AuthMode = "trusted_proxy"
)

const maxConfigFileBytes = 1024 * 1024 // 1 MiB

var (
	instanceNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	headerNameRE   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// Duration wraps time.Duration for human-readable JSON strings such as "60s".
type Duration struct {
	time.Duration
}

// UnmarshalJSON parses a JSON string using time.ParseDuration.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var raw string
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("duration must be a string (e.g. \"60s\"): %w", err)
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

// MarshalJSON encodes the duration as a Go duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

// Config holds the validated runtime configuration for Upyard.
type Config struct {
	UpdateCheck         bool
	ListenAddr          string
	PublicURL           string
	Timezone            string         // display time zone: "UTC" or an IANA name
	LogTimezone         string         // application log time zone: "UTC" or an IANA name
	TimezoneLocation    *time.Location // parsed Timezone
	LogTimezoneLocation *time.Location // parsed LogTimezone
	PollInterval        time.Duration
	RequestTimeout      time.Duration
	CertExpiryDays      int
	HistoryLength       int
	TLSCertFile         string
	TLSKeyFile          string
	Auth                AuthConfig
	Audit               AuditConfig
	MCP                 MCPConfig
	Alerts              AlertsConfig
	Instances           []InstanceConfig
}

// AuditConfig holds validated append-only audit log settings.
type AuditConfig struct {
	File          string
	RetentionDays int
	MaxFileBytes  int64
}

// AuditSnapshot returns a secret-free snapshot of the effective runtime
// configuration suitable for audit config load/reload diffing. Secret values
// are represented only by their source (file/env) and a non-reversible digest
// so key rotation is detectable without ever logging secrets.
func (c *Config) AuditSnapshot() audit.ConfigSnapshot {
	if c == nil {
		return audit.ConfigSnapshot{}
	}
	snap := audit.ConfigSnapshot{
		ListenAddr:         c.ListenAddr,
		PublicURL:          c.PublicURL,
		AuthMode:           string(c.Auth.Mode),
		AuthUsername:       c.Auth.Username,
		AuthStoreFile:      c.Auth.StoreFile,
		AuthStoreKeyFile:   c.Auth.StoreKeyFile,
		PasskeysEnabled:    c.Auth.Passkeys.Enabled,
		PasskeysRPID:       c.Auth.Passkeys.RPID,
		PasskeysLocalhost:  c.Auth.Passkeys.LocalhostOnly,
		AuditRetentionDays: c.Audit.RetentionDays,
		UpdateCheck:        c.UpdateCheck,
		Timezone:           c.Timezone,
		LogTimezone:        c.LogTimezone,
		Instances:          make([]audit.InstanceSnapshot, 0, len(c.Instances)),
	}
	if v := c.Auth.StoreKey.Value(); v != "" {
		snap.AuthStoreKeyDigest = audit.DigestSecret("store_key", v)
	}
	for _, inst := range c.Instances {
		is := audit.InstanceSnapshot{
			Name:                 inst.Name,
			URL:                  inst.URL,
			TLSSkipVerify:        inst.TLSSkipVerify,
			TLSFingerprintSHA256: inst.TLSFingerprintSHA256,
			CAFile:               inst.CAFile,
			AllowHTTP:            inst.AllowHTTP,
		}
		switch {
		case inst.APIKeyFile != "":
			is.APIKeySource = "file:" + inst.APIKeyFile
		case inst.APIKeyEnv != "":
			is.APIKeySource = "env:" + inst.APIKeyEnv
		default:
			is.APIKeySource = "none"
		}
		if v := inst.APIKey.Value(); v != "" {
			is.APIKeyDigest = audit.DigestSecret("instance:"+inst.Name, v)
		}
		snap.Instances = append(snap.Instances, is)
	}
	if c.Alerts.Enabled {
		as := &audit.AlertsSnapshot{
			Enabled:      true,
			QueueSize:    c.Alerts.QueueSize,
			MaxPerPeriod: c.Alerts.MaxPerPeriod,
			Period:       c.Alerts.Period.String(),
		}
		for _, d := range c.Alerts.Destinations {
			files := d.SecretFiles()
			as.Destinations = append(as.Destinations, audit.AlertDestinationSnapshot{
				Label:               d.Label(),
				Type:                d.Type(),
				IncludeMonitorNames: d.IncludeMonitorNames(),
				AllowPrivateNetwork: d.AllowPrivateNetwork(),
				AllowHTTP:           d.AllowHTTP(),
				CAFileSet:           d.CAFile() != "",
				ServerScheme:        d.ServerScheme(),
				ServerHost:          d.ServerHost(),
				URLFile:             files.URL,
				TopicFile:           files.Topic,
				TokenFile:           files.Token,
			})
		}
		snap.Alerts = as
	}
	return snap
}

// MCPConfig holds optional read-only MCP over HTTP settings.
// MCP over HTTP is disabled unless HTTPEnabled is true.
type MCPConfig struct {
	HTTPEnabled     bool
	ListenAddr      string        // empty = mount /mcp on the dashboard listener
	TLSCertFile     string        // optional dedicated TLS cert for mcp.listen_addr
	TLSKeyFile      string        // optional dedicated TLS key for mcp.listen_addr
	BehindTLSProxy  bool          // explicit acknowledgement for non-loopback mcp.listen_addr behind a TLS-terminating trusted proxy
	BearerToken     secret.Secret // loaded from BearerTokenFile or BearerTokenEnv
	BearerTokenFile string
	BearerTokenEnv  string
	AllowedHosts    []string
	AllowedOrigins  []string
}

// PasskeysConfig holds validated WebAuthn passkey settings.
// RPID and RPOrigins come strictly from explicit configuration (or public_url),
// never from HTTP Host headers. When LocalhostOnly is true (no public_url and
// no explicit rp_id/rp_origins configured), passkeys work only on localhost
// (localhost, 127.0.0.1, ::1).
type PasskeysConfig struct {
	Enabled       bool
	LocalhostOnly bool
	RPID          string
	RPOrigins     []string
	RPDisplayName string
}

// AuthConfig holds validated authentication settings for the web dashboard.
type AuthConfig struct {
	Mode             AuthMode
	PublicURL        string
	Username         string
	StoreFile        string
	StoreKeyFile     string
	StoreKey         secret.Secret
	PasswordHash     secret.Secret
	PasswordHashFile string
	PasswordHashEnv  string
	SessionTTL       time.Duration
	CookieSecure     bool
	Passkeys         PasskeysConfig
	TrustedProxies   []netip.Prefix
	RequiredHeader   string
}

// InstanceConfig holds the validated configuration for one Uptime Kuma instance.
type InstanceConfig struct {
	LinkURL              string // resolved browser base
	Name                 string
	URL                  string        // normalized origin: scheme://host[:port]
	APIKey               secret.Secret // loaded from APIKeyFile or APIKeyEnv
	APIKeyFile           string
	APIKeyEnv            string
	AllowHTTP            bool
	CAFile               string
	TLSSkipVerify        bool
	TLSFingerprintSHA256 string
}

type rawConfig struct {
	UpdateCheck    bool                `json:"update_check"`
	ListenAddr     *string             `json:"listen_addr"`
	PublicURL      string              `json:"public_url"`
	Timezone       *string             `json:"timezone"`
	LogTimezone    *string             `json:"log_timezone"`
	PollInterval   *Duration           `json:"poll_interval"`
	RequestTimeout *Duration           `json:"request_timeout"`
	CertExpiryDays *int                `json:"cert_expiry_days"`
	HistoryLength  *int                `json:"history_length"`
	TLSCertFile    string              `json:"tls_cert_file"`
	TLSKeyFile     string              `json:"tls_key_file"`
	Auth           *rawAuthConfig      `json:"auth"`
	Audit          *rawAuditConfig     `json:"audit"`
	MCP            *rawMCPConfig       `json:"mcp"`
	Alerts         *rawAlertsConfig    `json:"alerts"`
	Instances      []rawInstanceConfig `json:"instances"`
}

type rawAuditConfig struct {
	File          string `json:"file"`
	RetentionDays *int   `json:"retention_days"`
	MaxFileBytes  *int64 `json:"max_file_bytes"`
}

type rawMCPConfig struct {
	HTTPEnabled     bool     `json:"http_enabled"`
	ListenAddr      string   `json:"listen_addr"`
	TLSCertFile     string   `json:"tls_cert_file"`
	TLSKeyFile      string   `json:"tls_key_file"`
	BehindTLSProxy  bool     `json:"behind_tls_proxy"`
	BearerTokenFile string   `json:"bearer_token_file"`
	BearerTokenEnv  string   `json:"bearer_token_env"`
	AllowedHosts    []string `json:"allowed_hosts"`
	AllowedOrigins  []string `json:"allowed_origins"`
}

type rawPasskeysConfig struct {
	Enabled       bool     `json:"enabled"`
	RPID          string   `json:"rp_id"`
	RPOrigins     []string `json:"rp_origins"`
	RPDisplayName string   `json:"rp_display_name"`
}

type rawAuthConfig struct {
	Mode             string             `json:"mode"`
	PublicURL        string             `json:"public_url"`
	Username         string             `json:"username"`
	StoreFile        string             `json:"store_file"`
	StoreKeyFile     string             `json:"store_key_file"`
	PasswordHashFile string             `json:"password_hash_file"`
	PasswordHashEnv  string             `json:"password_hash_env"`
	SessionTTL       *Duration          `json:"session_ttl"`
	CookieSecure     *bool              `json:"cookie_secure"`
	Passkeys         *rawPasskeysConfig `json:"passkeys"`
	TrustedProxies   []string           `json:"trusted_proxies"`
	RequiredHeader   string             `json:"required_header"`
}

type rawInstanceConfig struct {
	LinkURL              json.RawMessage `json:"link_url"`
	Name                 string          `json:"name"`
	URL                  string          `json:"url"`
	APIKeyFile           string          `json:"api_key_file"`
	APIKeyEnv            string          `json:"api_key_env"`
	AllowHTTP            bool            `json:"allow_http"`
	CAFile               string          `json:"ca_file"`
	TLSSkipVerify        bool            `json:"tls_skip_verify"`
	TLSFingerprintSHA256 json.RawMessage `json:"tls_fingerprint_sha256"`
}

// IsLoopbackListenAddr reports whether addr binds strictly to a loopback
// interface (127.0.0.0/8, ::1, or localhost). Wildcard binds such as ":8080",
// "0.0.0.0:8080", "[::]:8080", and any non-loopback IP or hostname return false.
func IsLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// ResolvePath determines the config file path from the -config CLI flag value
// or, if empty, the UPYARD_CONFIG environment variable.
func ResolvePath(flagPath string) (string, error) {
	return ResolvePathWithLookup(flagPath, os.LookupEnv)
}

// ResolvePathWithLookup resolves the config path using the provided env lookup.
func ResolvePathWithLookup(flagPath string, lookup func(string) (string, bool)) (string, error) {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p, nil
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if envPath, ok := lookup(EnvConfigPath); ok && strings.TrimSpace(envPath) != "" {
		return strings.TrimSpace(envPath), nil
	}
	return "", fmt.Errorf("config path is required: set -config or %s", EnvConfigPath)
}

// LoadFile reads, parses, applies non-secret environment overrides, validates,
// and loads secrets for the JSON config file at path.
func LoadFile(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config file path is empty")
	}
	f, err := secret.OpenPrivate(path)
	if err != nil {
		return nil, fmt.Errorf("open config file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("config file %q exceeds maximum size of %d bytes", path, maxConfigFileBytes)
	}

	return LoadBytes(data, filepath.Dir(path), os.LookupEnv)
}

// LoadBytes parses JSON config bytes, resolves relative file paths against
// baseDir, applies non-secret environment overrides using lookup, validates all
// settings, and loads instance API keys and auth secrets.
func LoadBytes(data []byte, baseDir string, lookup func(string) (string, bool)) (*Config, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	var raw rawConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	// Ensure no trailing JSON tokens exist.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("parse config JSON: unexpected trailing data")
	}

	return buildConfig(raw, baseDir, lookup, false)
}

func buildConfig(raw rawConfig, baseDir string, lookup func(string) (string, bool), allowEmpty bool) (*Config, error) {
	cfg := &Config{
		ListenAddr:     DefaultListenAddr,
		UpdateCheck:    raw.UpdateCheck,
		Timezone:       tz.UTC,
		LogTimezone:    tz.UTC,
		PollInterval:   DefaultPollInterval,
		RequestTimeout: DefaultRequestTimeout,
		CertExpiryDays: DefaultCertExpiryDays,
		HistoryLength:  DefaultHistoryLength,
		Auth: AuthConfig{
			Mode:       AuthModeNone,
			SessionTTL: DefaultSessionTTL,
		},
	}

	if raw.Timezone != nil {
		name, err := tz.Validate(*raw.Timezone)
		if err != nil {
			return nil, fmt.Errorf("timezone: %w", err)
		}
		cfg.Timezone = name
	}
	if raw.LogTimezone != nil {
		name, err := tz.Validate(*raw.LogTimezone)
		if err != nil {
			return nil, fmt.Errorf("log_timezone: %w", err)
		}
		cfg.LogTimezone = name
	}
	displayLoc, err := tz.Load(cfg.Timezone)
	if err != nil {
		return nil, fmt.Errorf("timezone: %w", err)
	}
	cfg.TimezoneLocation = displayLoc
	logLoc, err := tz.Load(cfg.LogTimezone)
	if err != nil {
		return nil, fmt.Errorf("log_timezone: %w", err)
	}
	cfg.LogTimezoneLocation = logLoc

	if raw.ListenAddr != nil {
		cfg.ListenAddr = strings.TrimSpace(*raw.ListenAddr)
	}
	if raw.PollInterval != nil {
		cfg.PollInterval = raw.PollInterval.Duration
	}
	if raw.RequestTimeout != nil {
		cfg.RequestTimeout = raw.RequestTimeout.Duration
	}
	if raw.CertExpiryDays != nil {
		cfg.CertExpiryDays = *raw.CertExpiryDays
	}
	if raw.HistoryLength != nil {
		cfg.HistoryLength = *raw.HistoryLength
	}

	if err := buildTLS(cfg, raw.TLSCertFile, raw.TLSKeyFile, baseDir); err != nil {
		return nil, err
	}

	topPublicURL := ""
	if strings.TrimSpace(raw.PublicURL) != "" {
		_, normOrigin, err := auth.DerivePasskeyFromPublicURL(raw.PublicURL)
		if err != nil {
			return nil, fmt.Errorf("public_url: %w", err)
		}
		topPublicURL = normOrigin
		cfg.PublicURL = normOrigin
	}

	authCfg, err := buildAuth(raw.Auth, topPublicURL, baseDir, lookup)
	if err != nil {
		return nil, err
	}
	cfg.Auth = authCfg
	if cfg.PublicURL == "" && cfg.Auth.PublicURL != "" {
		cfg.PublicURL = cfg.Auth.PublicURL
	}

	auditCfg, err := buildAudit(raw.Audit, baseDir)
	if err != nil {
		return nil, err
	}
	cfg.Audit = auditCfg

	mcpCfg, err := buildMCP(raw.MCP, baseDir, lookup)
	if err != nil {
		return nil, err
	}
	cfg.MCP = mcpCfg

	alertsCfg, err := buildAlerts(raw.Alerts, baseDir)
	if err != nil {
		return nil, err
	}
	cfg.Alerts = alertsCfg

	if err := applyEnvOverrides(cfg, lookup); err != nil {
		return nil, err
	}

	if err := validateGlobals(cfg); err != nil {
		return nil, err
	}

	if !allowEmpty && len(raw.Instances) == 0 {
		return nil, errors.New("config must define at least one instance")
	}

	seenNames := make(map[string]struct{}, len(raw.Instances))
	cfg.Instances = make([]InstanceConfig, 0, len(raw.Instances))

	for i, ri := range raw.Instances {
		inst, err := buildInstance(i, ri, baseDir, seenNames, lookup)
		if err != nil {
			return nil, err
		}
		cfg.Instances = append(cfg.Instances, inst)
	}

	return cfg, nil
}

func buildTLS(cfg *Config, certFile, keyFile, baseDir string) error {
	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	if certFile == "" && keyFile == "" {
		return nil
	}
	if certFile == "" || keyFile == "" {
		return errors.New("tls_cert_file and tls_key_file must both be set when TLS is enabled")
	}
	certFile = resolveRelativePath(baseDir, certFile)
	keyFile = resolveRelativePath(baseDir, keyFile)

	if err := secret.CheckFilePermissions(keyFile); err != nil {
		return fmt.Errorf("tls_key_file: %w", err)
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return fmt.Errorf("load TLS keypair: %w", err)
	}
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	return nil
}

func buildAuth(raw *rawAuthConfig, topPublicURL, baseDir string, lookup func(string) (string, bool)) (AuthConfig, error) {
	ac := AuthConfig{
		Mode:       AuthModeNone,
		PublicURL:  topPublicURL,
		SessionTTL: DefaultSessionTTL,
	}
	if raw == nil {
		return ac, nil
	}

	if strings.TrimSpace(raw.PublicURL) != "" {
		_, normAuthPublicURL, err := auth.DerivePasskeyFromPublicURL(raw.PublicURL)
		if err != nil {
			return AuthConfig{}, fmt.Errorf("auth.public_url: %w", err)
		}
		if topPublicURL != "" && topPublicURL != normAuthPublicURL {
			return AuthConfig{}, fmt.Errorf("public_url (%q) and auth.public_url (%q) disagree; configure only one or ensure they match", topPublicURL, normAuthPublicURL)
		}
		ac.PublicURL = normAuthPublicURL
	}

	if raw.SessionTTL != nil {
		ac.SessionTTL = raw.SessionTTL.Duration
	}
	if raw.CookieSecure != nil {
		ac.CookieSecure = *raw.CookieSecure
	}

	modeStr := strings.ToLower(strings.TrimSpace(raw.Mode))
	username := strings.TrimSpace(raw.Username)
	storeFile := strings.TrimSpace(raw.StoreFile)
	storeKeyFile := strings.TrimSpace(raw.StoreKeyFile)
	hashFile := strings.TrimSpace(raw.PasswordHashFile)
	hashEnv := strings.TrimSpace(raw.PasswordHashEnv)
	reqHeader := strings.TrimSpace(raw.RequiredHeader)
	hasPasswordFields := hashFile != "" || hashEnv != "" || username != "" || storeFile != "" || storeKeyFile != ""
	hasPasskeyFields := raw.Passkeys != nil && (raw.Passkeys.Enabled ||
		strings.TrimSpace(raw.Passkeys.RPID) != "" ||
		len(raw.Passkeys.RPOrigins) > 0 ||
		strings.TrimSpace(raw.Passkeys.RPDisplayName) != "")
	hasProxyFields := len(raw.TrustedProxies) > 0 || reqHeader != ""

	if modeStr == "" {
		if hasPasswordFields || hasPasskeyFields || hasProxyFields {
			return AuthConfig{}, errors.New("auth.mode is required when auth settings are specified (use \"password\" or \"trusted_proxy\")")
		}
		return ac, nil
	}

	switch AuthMode(modeStr) {
	case AuthModeNone:
		if hasPasswordFields || hasPasskeyFields || hasProxyFields {
			return AuthConfig{}, errors.New("auth.mode \"none\" must not be combined with password, passkey, or trusted_proxy settings")
		}
		ac.Mode = AuthModeNone
		return ac, nil

	case AuthModePassword:
		if reqHeader != "" {
			return AuthConfig{}, errors.New("auth.required_header is only valid in \"trusted_proxy\" mode")
		}
		if len(raw.TrustedProxies) > 0 {
			// In password mode, trusted_proxies does NOT authenticate anyone; it
			// only marks which direct peers' X-Forwarded-For headers are trusted
			// when resolving the client IP for rate limiting and audit logging
			// (see docs/authentication.md). Without it, the direct peer is used.
			prefixes, err := parseTrustedProxyCIDRs(raw.TrustedProxies)
			if err != nil {
				return AuthConfig{}, err
			}
			ac.TrustedProxies = prefixes
		}
		if username == "" {
			username = DefaultAuthUsername
		}
		if err := authstore.ValidateUsername(username); err != nil {
			return AuthConfig{}, fmt.Errorf("auth.username: %w", err)
		}
		if hashFile != "" && hashEnv != "" {
			return AuthConfig{}, errors.New("auth.mode \"password\" requires exactly one of password_hash_file or password_hash_env")
		}

		var loadedStoreDoc *authstore.Document
		storeExists := false
		if storeFile != "" {
			resolvedStore := resolveRelativePath(baseDir, storeFile)
			ac.StoreFile = resolvedStore
			if _, statErr := os.Stat(resolvedStore); statErr == nil {
				doc, err := authstore.LoadFile(resolvedStore)
				if err != nil {
					return AuthConfig{}, fmt.Errorf("auth.store_file: %w", err)
				}
				loadedStoreDoc = doc
				storeExists = true
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return AuthConfig{}, fmt.Errorf("auth.store_file: %w", statErr)
			}
		}

		if hashFile == "" && hashEnv == "" {
			if !storeExists {
				if storeFile != "" {
					return AuthConfig{}, fmt.Errorf("auth.store_file %q does not exist and neither password_hash_file nor password_hash_env is configured", ac.StoreFile)
				}
				return AuthConfig{}, errors.New("auth.mode \"password\" requires exactly one of password_hash_file or password_hash_env")
			}
		} else {
			var hashSecret secret.Secret
			var err error
			if hashFile != "" {
				resolved := resolveRelativePath(baseDir, hashFile)
				hashSecret, err = secret.LoadFile(resolved)
				if err != nil {
					return AuthConfig{}, fmt.Errorf("auth.password_hash_file: %w", err)
				}
				ac.PasswordHashFile = resolved
			} else {
				hashSecret, err = secret.LoadEnvWithLookup(hashEnv, lookup)
				if err != nil {
					return AuthConfig{}, fmt.Errorf("auth.password_hash_env: %w", err)
				}
				ac.PasswordHashEnv = hashEnv
			}
			if err := auth.ValidatePHCHash(hashSecret.Value()); err != nil {
				return AuthConfig{}, fmt.Errorf("auth password hash is invalid: %w", err)
			}
			ac.PasswordHash = hashSecret
		}

		var decodedStoreKey []byte
		if storeKeyFile != "" {
			if ac.StoreFile == "" {
				return AuthConfig{}, errors.New("auth.store_key_file requires auth.store_file to be configured")
			}
			resolvedKey := resolveRelativePath(baseDir, storeKeyFile)
			if samePathOrFile(ac.StoreFile, resolvedKey) {
				return AuthConfig{}, errors.New("auth.store_key_file must be a separate file outside auth.store_file")
			}
			keySec, err := secret.LoadFile(resolvedKey)
			if err != nil {
				return AuthConfig{}, fmt.Errorf("auth.store_key_file: %w", err)
			}
			decodedStoreKey, err = auth.DecodeStoreKey(keySec.Value())
			if err != nil {
				return AuthConfig{}, fmt.Errorf("auth.store_key_file: %w", err)
			}
			ac.StoreKeyFile = resolvedKey
			ac.StoreKey = keySec
		}

		// Refuse to start if existing auth store contains any TOTP secret (plaintext or
		// encrypted) without a valid 32-byte auth.store_key_file configured.
		if loadedStoreDoc != nil {
			if err := loadedStoreDoc.ValidateTOTPAtStartup(decodedStoreKey); err != nil {
				return AuthConfig{}, fmt.Errorf("auth.store_file: %w", err)
			}
		}

		if raw.Passkeys != nil && raw.Passkeys.Enabled {
			if ac.StoreFile == "" {
				return AuthConfig{}, errors.New("auth.passkeys.enabled requires auth.store_file so registered passkeys can be persisted")
			}
			rpID := strings.TrimSpace(raw.Passkeys.RPID)
			rpOrigins := raw.Passkeys.RPOrigins
			localhostOnly := false

			if rpID == "" && len(rpOrigins) == 0 {
				if ac.PublicURL != "" {
					derivedRPID, derivedOrigin, err := auth.DerivePasskeyFromPublicURL(ac.PublicURL)
					if err != nil {
						return AuthConfig{}, fmt.Errorf("auth.passkeys: %w", err)
					}
					rpID = derivedRPID
					rpOrigins = []string{derivedOrigin}
				} else {
					localhostOnly = true
				}
			} else if ac.PublicURL != "" {
				derivedRPID, derivedOrigin, err := auth.DerivePasskeyFromPublicURL(ac.PublicURL)
				if err != nil {
					return AuthConfig{}, fmt.Errorf("auth.passkeys: %w", err)
				}
				if rpID == "" {
					rpID = derivedRPID
				}
				if len(rpOrigins) == 0 {
					rpOrigins = []string{derivedOrigin}
				}
			}

			validated, err := auth.ValidatePasskeyConfig(auth.PasskeyConfig{
				RPID:          rpID,
				RPOrigins:     rpOrigins,
				RPDisplayName: raw.Passkeys.RPDisplayName,
				LocalhostOnly: localhostOnly,
			})
			if err != nil {
				return AuthConfig{}, fmt.Errorf("auth.passkeys: %w", err)
			}
			ac.Passkeys = PasskeysConfig{
				Enabled:       true,
				LocalhostOnly: validated.LocalhostOnly,
				RPID:          validated.RPID,
				RPOrigins:     validated.RPOrigins,
				RPDisplayName: validated.RPDisplayName,
			}
		}

		ac.Mode = AuthModePassword
		ac.Username = username
		return ac, nil

	case AuthModeTrustedProxy:
		if hasPasswordFields || hasPasskeyFields {
			return AuthConfig{}, errors.New("auth.mode \"trusted_proxy\" must not be combined with password or passkey auth settings (username, store_file, password_hash_file, password_hash_env, or passkeys)")
		}
		if len(raw.TrustedProxies) == 0 {
			return AuthConfig{}, errors.New("auth.mode \"trusted_proxy\" requires at least one CIDR in trusted_proxies")
		}
		prefixes, err := parseTrustedProxyCIDRs(raw.TrustedProxies)
		if err != nil {
			return AuthConfig{}, err
		}
		if reqHeader != "" && !headerNameRE.MatchString(reqHeader) {
			return AuthConfig{}, fmt.Errorf("auth.required_header %q is not a valid HTTP header name", reqHeader)
		}
		ac.Mode = AuthModeTrustedProxy
		ac.TrustedProxies = prefixes
		ac.RequiredHeader = reqHeader
		return ac, nil

	default:
		return AuthConfig{}, fmt.Errorf("invalid auth.mode %q: must be \"none\", \"password\", or \"trusted_proxy\"", raw.Mode)
	}
}

// parseTrustedProxyCIDRs parses and validates a trusted_proxies CIDR list for
// both "password" (client-IP resolution only) and "trusted_proxy" (request
// authentication) modes. IPv4-mapped IPv6 prefixes are normalized and wildcard
// prefix-length-0 CIDRs (0.0.0.0/0, ::/0) are rejected.
func parseTrustedProxyCIDRs(cidrs []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for i, cidr := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return nil, fmt.Errorf("auth.trusted_proxies[%d]: invalid CIDR %q: %w", i, cidr, err)
		}
		// Normalize IPv4-mapped IPv6 prefixes if present.
		addr := p.Addr().Unmap()
		bits := p.Bits()
		if p.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		if bits == 0 {
			return nil, fmt.Errorf("auth.trusted_proxies[%d]: wildcard CIDR %q (prefix length 0) is not allowed", i, cidr)
		}
		p = netip.PrefixFrom(addr, bits).Masked()
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

func buildAudit(raw *rawAuditConfig, baseDir string) (AuditConfig, error) {
	ac := AuditConfig{
		RetentionDays: audit.DefaultRetentionDays,
		MaxFileBytes:  audit.DefaultMaxFileBytes,
	}
	if raw == nil {
		return ac, nil
	}

	if raw.RetentionDays != nil {
		if *raw.RetentionDays < audit.MinRetentionDays {
			return AuditConfig{}, fmt.Errorf("audit.retention_days %d is below minimum floor of %d days", *raw.RetentionDays, audit.MinRetentionDays)
		}
		ac.RetentionDays = *raw.RetentionDays
	}

	if raw.MaxFileBytes != nil {
		if *raw.MaxFileBytes < audit.MinMaxFileBytes {
			return AuditConfig{}, fmt.Errorf("audit.max_file_bytes %d must be at least %d", *raw.MaxFileBytes, audit.MinMaxFileBytes)
		}
		ac.MaxFileBytes = *raw.MaxFileBytes
	}

	if f := strings.TrimSpace(raw.File); f != "" {
		resolved := resolveRelativePath(baseDir, f)
		if info, err := os.Lstat(resolved); err == nil {
			if !info.Mode().IsRegular() {
				return AuditConfig{}, fmt.Errorf("audit.file %q must be a regular file", resolved)
			}
			if perm := info.Mode().Perm(); perm&0o077 != 0 {
				return AuditConfig{}, fmt.Errorf("audit.file %q has insecure permissions %04o (must be 0600 / mode & 0077 == 0)", resolved, perm)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return AuditConfig{}, fmt.Errorf("audit.file: %w", err)
		}
		ac.File = resolved
	}

	return ac, nil
}

func samePathOrFile(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	ia, errA := os.Stat(ca)
	ib, errB := os.Stat(cb)
	if errA == nil && errB == nil && os.SameFile(ia, ib) {
		return true
	}
	return false
}

func buildMCP(raw *rawMCPConfig, baseDir string, lookup func(string) (string, bool)) (MCPConfig, error) {
	if raw == nil || !raw.HTTPEnabled {
		return MCPConfig{}, nil
	}

	mc := MCPConfig{
		HTTPEnabled:    true,
		ListenAddr:     strings.TrimSpace(raw.ListenAddr),
		BehindTLSProxy: raw.BehindTLSProxy,
	}

	if mc.ListenAddr != "" {
		_, portStr, err := net.SplitHostPort(mc.ListenAddr)
		if err != nil {
			return MCPConfig{}, fmt.Errorf("invalid mcp.listen_addr %q: %w", mc.ListenAddr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return MCPConfig{}, fmt.Errorf("invalid mcp.listen_addr port %q: must be 1-65535", portStr)
		}
	}

	mcpCert := strings.TrimSpace(raw.TLSCertFile)
	mcpKey := strings.TrimSpace(raw.TLSKeyFile)
	if mcpCert != "" || mcpKey != "" {
		if mc.ListenAddr == "" {
			return MCPConfig{}, errors.New("mcp.tls_cert_file and mcp.tls_key_file require a dedicated mcp.listen_addr")
		}
		if mcpCert == "" || mcpKey == "" {
			return MCPConfig{}, errors.New("mcp.tls_cert_file and mcp.tls_key_file must both be set when MCP TLS is enabled")
		}
		mcpCert = resolveRelativePath(baseDir, mcpCert)
		mcpKey = resolveRelativePath(baseDir, mcpKey)
		if err := secret.CheckFilePermissions(mcpKey); err != nil {
			return MCPConfig{}, fmt.Errorf("mcp.tls_key_file: %w", err)
		}
		if _, err := tls.LoadX509KeyPair(mcpCert, mcpKey); err != nil {
			return MCPConfig{}, fmt.Errorf("load MCP TLS keypair: %w", err)
		}
		mc.TLSCertFile = mcpCert
		mc.TLSKeyFile = mcpKey
	}

	tokFile := strings.TrimSpace(raw.BearerTokenFile)
	tokEnv := strings.TrimSpace(raw.BearerTokenEnv)
	if (tokFile == "" && tokEnv == "") || (tokFile != "" && tokEnv != "") {
		return MCPConfig{}, errors.New("mcp over HTTP requires exactly one of bearer_token_file or bearer_token_env")
	}

	var tok secret.Secret
	var err error
	if tokFile != "" {
		resolved := resolveRelativePath(baseDir, tokFile)
		tok, err = secret.LoadFile(resolved)
		if err != nil {
			return MCPConfig{}, fmt.Errorf("mcp.bearer_token_file: %w (use at least 32 bytes, generate with openssl rand -hex 32)", err)
		}
		mc.BearerTokenFile = resolved
	} else {
		tok, err = secret.LoadEnvWithLookup(tokEnv, lookup)
		if err != nil {
			return MCPConfig{}, fmt.Errorf("mcp.bearer_token_env: %w (use at least 32 bytes, generate with openssl rand -hex 32)", err)
		}
		mc.BearerTokenEnv = tokEnv
	}
	if len(tok.Value()) < 32 {
		return MCPConfig{}, errors.New("MCP bearer token must be at least 32 bytes, generate with openssl rand -hex 32")
	}
	mc.BearerToken = tok

	if len(raw.AllowedHosts) == 0 {
		return MCPConfig{}, errors.New("mcp.allowed_hosts must contain at least one allowed Host value when mcp.http_enabled is true")
	}
	seenHosts := make(map[string]struct{}, len(raw.AllowedHosts))
	for i, h := range raw.AllowedHosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/\\?#@") || strings.Contains(trimmed, "://") {
			return MCPConfig{}, fmt.Errorf("mcp.allowed_hosts[%d]: invalid host %q", i, h)
		}
		if _, dup := seenHosts[trimmed]; dup {
			continue
		}
		seenHosts[trimmed] = struct{}{}
		mc.AllowedHosts = append(mc.AllowedHosts, trimmed)
	}

	seenOrigins := make(map[string]struct{}, len(raw.AllowedOrigins))
	for i, o := range raw.AllowedOrigins {
		origin, err := ValidateOriginURL(o, true)
		if err != nil {
			return MCPConfig{}, fmt.Errorf("mcp.allowed_origins[%d]: %w", i, err)
		}
		origin = strings.ToLower(origin)
		if _, dup := seenOrigins[origin]; dup {
			continue
		}
		seenOrigins[origin] = struct{}{}
		mc.AllowedOrigins = append(mc.AllowedOrigins, origin)
	}

	return mc, nil
}

func applyEnvOverrides(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup(EnvListenAddr); ok && strings.TrimSpace(v) != "" {
		cfg.ListenAddr = strings.TrimSpace(v)
	}
	if v, ok := lookup(EnvPollInterval); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", EnvPollInterval, v, err)
		}
		cfg.PollInterval = d
	}
	if v, ok := lookup(EnvRequestTimeout); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", EnvRequestTimeout, v, err)
		}
		cfg.RequestTimeout = d
	}
	if v, ok := lookup(EnvCertExpiryDays); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", EnvCertExpiryDays, v, err)
		}
		cfg.CertExpiryDays = n
	}
	if v, ok := lookup(EnvHistoryLength); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", EnvHistoryLength, v, err)
		}
		cfg.HistoryLength = n
	}
	if v, ok := lookup(EnvCookieSecure); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", EnvCookieSecure, v, err)
		}
		cfg.Auth.CookieSecure = b
	}
	if v, ok := lookup(EnvSessionTTL); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", EnvSessionTTL, v, err)
		}
		cfg.Auth.SessionTTL = d
	}
	return nil
}

func validateGlobals(cfg *Config) error {
	if cfg.ListenAddr == "" {
		return errors.New("listen_addr must not be empty")
	}
	_, portStr, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen_addr %q: %w", cfg.ListenAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid listen_addr port %q: must be 1-65535", portStr)
	}

	if cfg.Auth.SessionTTL < MinSessionTTL || cfg.Auth.SessionTTL > MaxSessionTTL {
		return fmt.Errorf("auth.session_ttl %s must be between %s and %s", cfg.Auth.SessionTTL, MinSessionTTL, MaxSessionTTL)
	}

	if !IsLoopbackListenAddr(cfg.ListenAddr) && cfg.Auth.Mode == AuthModeNone {
		return fmt.Errorf(
			"refusing non-loopback listen_addr %q without authentication configured (configure auth.mode \"password\" or \"trusted_proxy\", or bind a loopback address such as %s)",
			cfg.ListenAddr, DefaultListenAddr,
		)
	}

	if cfg.MCP.HTTPEnabled && cfg.MCP.ListenAddr != "" && !IsLoopbackListenAddr(cfg.MCP.ListenAddr) {
		mcpTLSEnabled := (cfg.MCP.TLSCertFile != "" && cfg.MCP.TLSKeyFile != "") ||
			(cfg.TLSCertFile != "" && cfg.TLSKeyFile != "")
		if !mcpTLSEnabled && !cfg.MCP.BehindTLSProxy {
			return fmt.Errorf(
				"refusing non-loopback mcp.listen_addr %q without TLS (configure mcp.tls_cert_file/mcp.tls_key_file or top-level tls_cert_file/tls_key_file, set mcp.behind_tls_proxy: true if behind a TLS-terminating trusted proxy, or bind a loopback address)",
				cfg.MCP.ListenAddr,
			)
		}
	}

	if cfg.PollInterval < MinPollInterval {
		return fmt.Errorf("poll_interval %s is below minimum %s (required to respect Uptime Kuma's 60 req/min limit)", cfg.PollInterval, MinPollInterval)
	}

	if cfg.RequestTimeout <= 0 {
		return fmt.Errorf("request_timeout %s must be greater than 0", cfg.RequestTimeout)
	}
	if cfg.RequestTimeout > MaxRequestTimeout {
		return fmt.Errorf("request_timeout %s exceeds maximum %s", cfg.RequestTimeout, MaxRequestTimeout)
	}

	if cfg.CertExpiryDays < 1 || cfg.CertExpiryDays > 3650 {
		return fmt.Errorf("cert_expiry_days must be between 1 and 3650")
	}
	if cfg.HistoryLength < MinHistoryLength || cfg.HistoryLength > MaxHistoryLength {
		return fmt.Errorf("history_length %d must be between %d and %d", cfg.HistoryLength, MinHistoryLength, MaxHistoryLength)
	}

	return nil
}

func buildInstance(
	idx int,
	ri rawInstanceConfig,
	baseDir string,
	seenNames map[string]struct{},
	lookup func(string) (string, bool),
) (InstanceConfig, error) {
	if !instanceNameRE.MatchString(ri.Name) {
		return InstanceConfig{}, fmt.Errorf("instances[%d]: invalid name: must match [A-Za-z0-9._-]{1,64}", idx)
	}
	if _, exists := seenNames[ri.Name]; exists {
		return InstanceConfig{}, fmt.Errorf("instances[%d]: duplicate instance name %q", idx, ri.Name)
	}
	seenNames[ri.Name] = struct{}{}

	origin, err := ValidateOriginURL(ri.URL, ri.AllowHTTP)
	if err != nil {
		return InstanceConfig{}, fmt.Errorf("instance %q: %w", ri.Name, err)
	}
	linkURL := origin
	if ri.LinkURL != nil {
		var raw string
		invalid := fmt.Errorf("instance %q: invalid link_url: expected HTTP(S) URL without credentials, query or fragment", ri.Name)
		if json.Unmarshal(ri.LinkURL, &raw) != nil || strings.ContainsAny(raw, "?#\\") || raw != strings.TrimSpace(raw) {
			return InstanceConfig{}, invalid
		}
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" {
			return InstanceConfig{}, invalid
		}
		if _, err := ValidateOriginURL(u.Scheme+"://"+u.Host, true); err != nil {
			return InstanceConfig{}, invalid
		}
		linkURL = strings.TrimRight(u.String(), "/")
	}

	keyFile := strings.TrimSpace(ri.APIKeyFile)
	keyEnv := strings.TrimSpace(ri.APIKeyEnv)
	if (keyFile == "" && keyEnv == "") || (keyFile != "" && keyEnv != "") {
		return InstanceConfig{}, fmt.Errorf("instance %q: must specify exactly one of api_key_file or api_key_env", ri.Name)
	}

	var apiKey secret.Secret
	if keyFile != "" {
		resolvedKeyFile := resolveRelativePath(baseDir, keyFile)
		apiKey, err = secret.LoadFile(resolvedKeyFile)
		if err != nil {
			return InstanceConfig{}, fmt.Errorf("instance %q: %w", ri.Name, err)
		}
		keyFile = resolvedKeyFile
	} else {
		apiKey, err = secret.LoadEnvWithLookup(keyEnv, lookup)
		if err != nil {
			return InstanceConfig{}, fmt.Errorf("instance %q: api_key_env must name a non-empty environment variable", ri.Name)
		}
	}

	var pin string
	if ri.TLSFingerprintSHA256 != nil {
		if json.Unmarshal(ri.TLSFingerprintSHA256, &pin) != nil || pin == "" {
			return InstanceConfig{}, fmt.Errorf("instance %q: expected nonempty tls_fingerprint_sha256 string", ri.Name)
		}
		if _, err := httpclient.ParseFingerprint(pin); err != nil {
			return InstanceConfig{}, fmt.Errorf("instance %q: %w", ri.Name, err)
		}
	}
	caFile := strings.TrimSpace(ri.CAFile)
	if caFile != "" {
		caFile = resolveRelativePath(baseDir, caFile)
		if err := validateCAFile(caFile); err != nil {
			return InstanceConfig{}, fmt.Errorf("instance %q: %w", ri.Name, err)
		}
	}

	return InstanceConfig{
		Name:                 ri.Name,
		URL:                  origin,
		LinkURL:              linkURL,
		APIKey:               apiKey,
		APIKeyFile:           keyFile,
		APIKeyEnv:            keyEnv,
		AllowHTTP:            ri.AllowHTTP,
		CAFile:               caFile,
		TLSSkipVerify:        ri.TLSSkipVerify,
		TLSFingerprintSHA256: pin,
	}, nil
}

// ValidateOriginURL checks that raw is a valid origin URL (scheme://host[:port])
// with no userinfo, path, query, or fragment. Only https:// is allowed unless
// allowHTTP is true, in which case http:// is also permitted.
func ValidateOriginURL(raw string, allowHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("url is required")
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("invalid url")
	}

	// Reject userinfo before including anything from the URL in an error message.
	if u.User != nil {
		return "", errors.New("url must be an origin only and must not contain userinfo")
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// always allowed
	case "http":
		if !allowHTTP {
			return "", errors.New("plain http:// url is rejected unless allow_http is true")
		}
	default:
		return "", errors.New("unsupported url scheme: must be https (or http with allow_http: true)")
	}

	if u.Opaque != "" {
		return "", errors.New("url must be an origin only (scheme://host[:port])")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("url must include a host")
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("url has invalid port: expected 1-65535")
		}
	}
	if u.Path != "" || u.RawPath != "" {
		return "", errors.New("url must be an origin only and must not include a path")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", errors.New("url must be an origin only and must not include a query string")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("url must be an origin only and must not include a fragment")
	}

	return scheme + "://" + u.Host, nil
}

func resolveRelativePath(baseDir, p string) string {
	if filepath.IsAbs(p) || baseDir == "" {
		return p
	}
	return filepath.Join(baseDir, p)
}

func validateCAFile(path string) error {
	pemBytes, err := secret.ReadPublicFile(path, secret.MaxPublicFileBytes)
	if err != nil {
		return fmt.Errorf("read ca_file %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("ca_file %q contains no valid PEM certificates", path)
	}
	return nil
}
