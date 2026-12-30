// Package audit provides an append-only, secret-free security audit logger
// writing structured JSON lines to an O_APPEND 0600 file and stderr, with
// IP prefix truncation, OS/container actor metadata, config change diffing,
// and retention-floor-safe log rotation.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MinRetentionDays is the mandatory minimum retention floor for audit logs.
	MinRetentionDays = 90
	// DefaultRetentionDays is the default retention floor when omitted.
	DefaultRetentionDays = 90
	// DefaultMaxFileBytes is the default size threshold before rotating the active audit file.
	DefaultMaxFileBytes int64 = 10 * 1024 * 1024 // 10 MiB
	// MinMaxFileBytes is the minimum allowed rotation threshold when explicitly configured.
	MinMaxFileBytes int64 = 4096

	// Event types recorded in the audit log.
	EventLoginSuccess             = "login_success"
	EventLoginFailure             = "login_failure"
	EventLoginPending2FA          = "login_pending_2fa"
	EventPasskeyCloneWarning      = "passkey_clone_warning"
	EventPasskeyAdded             = "passkey_added"
	EventPasskeyRemoved           = "passkey_removed"
	EventTOTPEnabled              = "totp_enabled"
	EventTOTPDisabled             = "totp_disabled"
	EventRecoveryCodesRegenerated = "recovery_codes_regenerated"
	EventRecoveryCodeUsed         = "recovery_code_used"
	EventReauthSuccess            = "reauth_success"
	EventReauthFailure            = "reauth_failure"
	EventPasswordChanged          = "password_changed"
	EventUserTimezoneChanged      = "user_timezone_changed"
	EventSessionRevoked           = "session_revoked"
	EventCLIResetPassword         = "cli_reset_password"
	EventCLIRemovePasskeys        = "cli_remove_passkeys"
	EventCLIDisable2FA            = "cli_disable_2fa"
	EventConfigLoaded             = "config_loaded"
	EventConfigChanged            = "config_changed"
)

// Actor identifies the local OS user and container execution context for CLI
// recovery and administrative operations.
type Actor struct {
	OSUser      string `json:"os_user,omitempty"`
	OSUID       int    `json:"os_uid"`
	InContainer bool   `json:"in_container"`
}

// CurrentActor inspects the current OS user (uid/username) and detects whether
// the process is running inside a container.
func CurrentActor() Actor {
	uid := os.Getuid()
	username := ""
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
		username = strings.TrimSpace(u.Username)
	} else if envUser := strings.TrimSpace(os.Getenv("USER")); envUser != "" {
		username = envUser
	} else {
		username = "uid:" + strconv.Itoa(uid)
	}
	return Actor{
		OSUser:      username,
		OSUID:       uid,
		InContainer: DetectContainer(),
	}
}

// DetectContainer reports whether the current process appears to be running
// inside a container (Docker, Podman, containerd, Kubernetes, or LXC).
func DetectContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		lower := strings.ToLower(string(data))
		for _, tok := range []string{"docker", "containerd", "kubepods", "podman", "lxc", "libpod"} {
			if strings.Contains(lower, tok) {
				return true
			}
		}
	}
	return false
}

// TruncateIP anonymizes a client IP or host:port so full IP addresses are
// never stored long-term in audit logs: IPv4 is truncated to /24 and IPv6 to /48.
func TruncateIP(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return "unknown"
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	return netip.PrefixFrom(addr, 48).Masked().String()
}

// Event is a single structured security audit log entry serialized as one JSON line.
type Event struct {
	Timestamp string         `json:"timestamp"`
	Event     string         `json:"event"`
	Outcome   string         `json:"outcome"`
	Username  string         `json:"username,omitempty"`
	ClientNet string         `json:"client_net,omitempty"`
	Actor     *Actor         `json:"actor,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// InstanceSnapshot captures non-secret configuration metadata for one Uptime Kuma
// instance so config load/reload differences can be audited without logging secrets.
type InstanceSnapshot struct {
	Name                 string `json:"name"`
	URL                  string `json:"url"`
	AllowHTTP            bool   `json:"allow_http"`
	TLSSkipVerify        bool   `json:"tls_skip_verify,omitempty"`
	TLSFingerprintSHA256 string `json:"tls_fingerprint_sha256,omitempty"`
	CAFile               string `json:"ca_file,omitempty"`
	APIKeySource         string `json:"api_key_source"`
	APIKeyDigest         string `json:"api_key_digest"`
}

// AlertDestinationSnapshot holds only non-secret facts about one alert
// destination. Webhook URLs, topics, tokens and their contents (or digests)
// are never recorded; the secret FILE PATHS are, like API key file paths.
type AlertDestinationSnapshot struct {
	Label               string `json:"label"`
	Type                string `json:"type"`
	IncludeMonitorNames bool   `json:"include_monitor_names"`
	AllowPrivateNetwork bool   `json:"allow_private_network,omitempty"`
	AllowHTTP           bool   `json:"allow_http,omitempty"`
	CAFileSet           bool   `json:"ca_file_set,omitempty"`
	ServerScheme        string `json:"server_scheme,omitempty"`
	ServerHost          string `json:"server_host,omitempty"`
	URLFile             string `json:"url_file,omitempty"`
	TopicFile           string `json:"topic_file,omitempty"`
	TokenFile           string `json:"token_file,omitempty"`
}

// AlertsSnapshot is nil in ConfigSnapshot when alerts are disabled or absent
// (which is also how snapshots written before alerts existed read back).
type AlertsSnapshot struct {
	Enabled      bool                       `json:"enabled"`
	QueueSize    int                        `json:"queue_size,omitempty"`
	MaxPerPeriod int                        `json:"max_per_period,omitempty"`
	Period       string                     `json:"period,omitempty"`
	Destinations []AlertDestinationSnapshot `json:"destinations,omitempty"`
}

// ConfigSnapshot captures non-secret runtime configuration metadata for auditing
// config load and reload differences without ever recording secret values.
type ConfigSnapshot struct {
	ListenAddr         string             `json:"listen_addr"`
	PublicURL          string             `json:"public_url,omitempty"`
	AuthMode           string             `json:"auth_mode"`
	AuthUsername       string             `json:"auth_username,omitempty"`
	AuthStoreFile      string             `json:"auth_store_file,omitempty"`
	AuthStoreKeyFile   string             `json:"auth_store_key_file,omitempty"`
	AuthStoreKeyDigest string             `json:"auth_store_key_digest,omitempty"`
	PasskeysEnabled    bool               `json:"passkeys_enabled"`
	PasskeysRPID       string             `json:"passkeys_rp_id,omitempty"`
	PasskeysLocalhost  bool               `json:"passkeys_localhost_only,omitempty"`
	AuditRetentionDays int                `json:"audit_retention_days"`
	UpdateCheck        bool               `json:"update_check"`
	Timezone           string             `json:"timezone"`
	LogTimezone        string             `json:"log_timezone"`
	Instances          []InstanceSnapshot `json:"instances"`
	Alerts             *AlertsSnapshot    `json:"alerts,omitempty"`
}

// DigestSecret computes a truncated, domain-separated, non-reversible SHA-256
// fingerprint of a secret value purely for detecting key rotation in audit diffs.
// It returns "" for empty input.
func DigestSecret(domain, value string) string {
	if value == "" {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte("upyard-audit-fp-v1:"))
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(value))
	sum := h.Sum(nil)
	return "sha256:" + hex.EncodeToString(sum[:8])
}

// normalizeSnapshotTimezone treats an empty timezone field (as found in audit
// snapshots written before timezone and log_timezone were added) as "UTC" so
// the first startup after upgrading does not emit a spurious config_changed
// diff while keeping existing audit log data untouched.
func normalizeSnapshotTimezone(zone string) string {
	if strings.TrimSpace(zone) == "" {
		return "UTC"
	}
	return zone
}

// normalizeAlerts treats a nil or disabled alerts snapshot (absent in audit
// files written before alerts existed) as the single "off" state.
func normalizeAlerts(a *AlertsSnapshot) AlertsSnapshot {
	if a == nil || !a.Enabled {
		return AlertsSnapshot{}
	}
	return *a
}

func diffAlerts(prevP, curP *AlertsSnapshot, diff map[string]any) {
	prev, cur := normalizeAlerts(prevP), normalizeAlerts(curP)
	if prev.Enabled != cur.Enabled {
		diff["alerts_enabled"] = map[string]bool{"from": prev.Enabled, "to": cur.Enabled}
	}
	if !prev.Enabled && !cur.Enabled {
		return
	}
	if prev.Enabled && cur.Enabled &&
		(prev.QueueSize != cur.QueueSize || prev.MaxPerPeriod != cur.MaxPerPeriod || prev.Period != cur.Period) {
		diff["alerts_limits_changed"] = true
	}
	pm := map[string]AlertDestinationSnapshot{}
	for _, d := range prev.Destinations {
		pm[d.Label] = d
	}
	cm := map[string]AlertDestinationSnapshot{}
	for _, d := range cur.Destinations {
		cm[d.Label] = d
	}
	var added, removed, changed []string
	for l, c := range cm {
		p, ok := pm[l]
		switch {
		case !ok:
			added = append(added, l)
		case p != c:
			changed = append(changed, l)
		}
	}
	for l := range pm {
		if _, ok := cm[l]; !ok {
			removed = append(removed, l)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	if len(added) > 0 {
		diff["alert_destinations_added"] = added
	}
	if len(removed) > 0 {
		diff["alert_destinations_removed"] = removed
	}
	if len(changed) > 0 {
		diff["alert_destinations_changed"] = changed
	}
}

// DiffConfig compares two ConfigSnapshots and returns a secret-free summary of
// differences (empty map if identical).
func DiffConfig(prev, cur ConfigSnapshot) map[string]any {
	diff := make(map[string]any)

	if prev.ListenAddr != cur.ListenAddr {
		diff["listen_addr"] = map[string]string{"from": prev.ListenAddr, "to": cur.ListenAddr}
	}
	if prev.PublicURL != cur.PublicURL {
		diff["public_url"] = map[string]string{"from": prev.PublicURL, "to": cur.PublicURL}
	}
	if prev.AuthMode != cur.AuthMode {
		diff["auth_mode"] = map[string]string{"from": prev.AuthMode, "to": cur.AuthMode}
	}
	if prev.AuthUsername != cur.AuthUsername {
		diff["auth_username"] = map[string]string{"from": prev.AuthUsername, "to": cur.AuthUsername}
	}
	if prev.AuthStoreFile != cur.AuthStoreFile {
		diff["auth_store_file"] = map[string]string{"from": prev.AuthStoreFile, "to": cur.AuthStoreFile}
	}
	if prev.AuthStoreKeyFile != cur.AuthStoreKeyFile {
		diff["auth_store_key_file"] = map[string]string{"from": prev.AuthStoreKeyFile, "to": cur.AuthStoreKeyFile}
	}
	if prev.AuthStoreKeyDigest != cur.AuthStoreKeyDigest {
		diff["auth_store_key_rotated"] = true
	}
	if prev.PasskeysEnabled != cur.PasskeysEnabled || prev.PasskeysRPID != cur.PasskeysRPID || prev.PasskeysLocalhost != cur.PasskeysLocalhost {
		diff["passkeys_changed"] = true
	}
	if prev.AuditRetentionDays != cur.AuditRetentionDays {
		diff["audit_retention_days"] = map[string]int{"from": prev.AuditRetentionDays, "to": cur.AuditRetentionDays}
	}
	if prevTZ, curTZ := normalizeSnapshotTimezone(prev.Timezone), normalizeSnapshotTimezone(cur.Timezone); prevTZ != curTZ {
		diff["timezone"] = map[string]string{"from": prevTZ, "to": curTZ}
	}
	if prevLogTZ, curLogTZ := normalizeSnapshotTimezone(prev.LogTimezone), normalizeSnapshotTimezone(cur.LogTimezone); prevLogTZ != curLogTZ {
		diff["log_timezone"] = map[string]string{"from": prevLogTZ, "to": curLogTZ}
	}

	diffAlerts(prev.Alerts, cur.Alerts, diff)

	prevInst := make(map[string]InstanceSnapshot, len(prev.Instances))
	for _, inst := range prev.Instances {
		prevInst[inst.Name] = inst
	}
	curInst := make(map[string]InstanceSnapshot, len(cur.Instances))
	for _, inst := range cur.Instances {
		curInst[inst.Name] = inst
	}

	var added, removed, changed, keysRotated []string
	for name, ci := range curInst {
		pi, ok := prevInst[name]
		if !ok {
			added = append(added, name)
			continue
		}
		if pi.TLSSkipVerify != ci.TLSSkipVerify || pi.TLSFingerprintSHA256 != ci.TLSFingerprintSHA256 || pi.URL != ci.URL || pi.AllowHTTP != ci.AllowHTTP || pi.CAFile != ci.CAFile || pi.APIKeySource != ci.APIKeySource {
			changed = append(changed, name)
		}
		if pi.APIKeyDigest != ci.APIKeyDigest {
			keysRotated = append(keysRotated, name)
		}
	}
	for name := range prevInst {
		if _, ok := curInst[name]; !ok {
			removed = append(removed, name)
		}
	}

	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	sort.Strings(keysRotated)

	if len(added) > 0 {
		diff["instances_added"] = added
	}
	if len(removed) > 0 {
		diff["instances_removed"] = removed
	}
	if len(changed) > 0 {
		diff["instances_changed"] = changed
	}
	if len(keysRotated) > 0 {
		diff["instance_keys_changed"] = keysRotated
	}

	return diff
}

// Options configures an audit Logger.
type Options struct {
	FilePath      string
	Stderr        io.Writer
	RetentionDays int
	MaxFileBytes  int64
	Now           func() time.Time
}

// Logger writes append-only JSON-lines security audit events to an optional
// 0600 O_APPEND file and to stderr.
type Logger struct {
	mu            sync.Mutex
	filePath      string
	file          *os.File
	stderr        io.Writer
	retentionDays int
	maxFileBytes  int64
	now           func() time.Time
}

// New constructs an audit Logger. If opts.FilePath is non-empty, the file is
// opened append-only (O_CREATE|O_WRONLY|O_APPEND) with mode 0600.
// RetentionDays is strictly clamped/validated against MinRetentionDays (90).
func New(opts Options) (*Logger, error) {
	retention := opts.RetentionDays
	if retention == 0 {
		retention = DefaultRetentionDays
	}
	if retention < MinRetentionDays {
		return nil, fmt.Errorf("audit retention_days %d is below minimum floor of %d days", retention, MinRetentionDays)
	}

	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	if maxBytes < MinMaxFileBytes {
		return nil, fmt.Errorf("audit max_file_bytes %d must be at least %d", maxBytes, MinMaxFileBytes)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	l := &Logger{
		filePath:      strings.TrimSpace(opts.FilePath),
		stderr:        stderr,
		retentionDays: retention,
		maxFileBytes:  maxBytes,
		now:           nowFn,
	}

	if l.filePath != "" {
		f, err := openAppendOnly0600(l.filePath)
		if err != nil {
			return nil, err
		}
		l.file = f
	}
	return l, nil
}

// RetentionDays returns the effective retention floor in days (always >= 90).
func (l *Logger) RetentionDays() int {
	if l == nil {
		return DefaultRetentionDays
	}
	return l.retentionDays
}

// FilePath returns the configured audit log file path, if any.
func (l *Logger) FilePath() string {
	if l == nil {
		return ""
	}
	return l.filePath
}

// Close closes the underlying audit file handle if one is open.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

// Log writes a single audit event as a JSON line to the append-only audit file
// (if configured) and to stderr.
func (l *Logger) Log(ev Event) error {
	if l == nil {
		return nil
	}
	now := l.now().UTC()
	if ev.Timestamp == "" {
		ev.Timestamp = now.Format(time.RFC3339Nano)
	}
	if ev.Outcome == "" {
		ev.Outcome = "info"
	}

	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	var fileErr error
	if l.filePath != "" {
		if l.file == nil {
			f, openErr := openAppendOnly0600(l.filePath)
			if openErr != nil {
				fileErr = openErr
			} else {
				l.file = f
			}
		}
		if l.file != nil {
			if _, werr := l.file.Write(line); werr != nil {
				fileErr = werr
			} else {
				_ = l.rotateIfNeededLocked(now)
			}
		}
	}

	if l.stderr != nil {
		_, _ = l.stderr.Write(line)
	}
	return fileErr
}

// RecordConfigLoad compares cur against the most recent config_loaded snapshot
// stored in the audit file (if any), emits a config_changed event if differences
// exist, and then records the new config_loaded snapshot.
func (l *Logger) RecordConfigLoad(cur ConfigSnapshot) error {
	if l == nil {
		return nil
	}
	if prev, ok := l.lastConfigSnapshot(); ok {
		diff := DiffConfig(prev, cur)
		if len(diff) > 0 {
			if err := l.Log(Event{
				Event:   EventConfigChanged,
				Outcome: "info",
				Details: diff,
			}); err != nil {
				return err
			}
		}
	}
	return l.Log(Event{
		Event:   EventConfigLoaded,
		Outcome: "success",
		Details: map[string]any{
			"snapshot": cur,
		},
	})
}

// Rotate forces rotation of the active audit file (if configured and non-empty)
// and prunes only rotated archive files whose newest entry is strictly older
// than the retention floor (at least 90 days).
func (l *Logger) Rotate() (string, error) {
	if l == nil || l.filePath == "" {
		return "", nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotateLocked(l.now().UTC())
}

// PruneExpired deletes rotated audit archive files ONLY when every entry in the
// archive is strictly older than now - retentionDays (always >= 90 days).
// Entries younger than the retention floor are never deleted.
func (l *Logger) PruneExpired() (int, error) {
	if l == nil || l.filePath == "" {
		return 0, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pruneExpiredLocked(l.now().UTC())
}

func (l *Logger) rotateIfNeededLocked(now time.Time) error {
	if l.file == nil {
		return nil
	}
	info, err := l.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < l.maxFileBytes {
		return nil
	}
	_, err = l.rotateLocked(now)
	return err
}

func (l *Logger) rotateLocked(now time.Time) (string, error) {
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}

	info, err := os.Stat(l.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			f, openErr := openAppendOnly0600(l.filePath)
			if openErr != nil {
				return "", openErr
			}
			l.file = f
			return "", nil
		}
		return "", err
	}
	if info.Size() == 0 {
		f, openErr := openAppendOnly0600(l.filePath)
		if openErr != nil {
			return "", openErr
		}
		l.file = f
		return "", nil
	}

	ts := now.UTC().Format("20060102T150405Z")
	archivePath := l.filePath + "." + ts
	for i := 1; i < 100; i++ {
		if _, statErr := os.Stat(archivePath); errors.Is(statErr, os.ErrNotExist) {
			break
		}
		archivePath = fmt.Sprintf("%s.%s-%d", l.filePath, ts, i)
	}

	if err := os.Rename(l.filePath, archivePath); err != nil {
		// Reopen original file on failure so logging continues.
		if f, openErr := openAppendOnly0600(l.filePath); openErr == nil {
			l.file = f
		}
		return "", fmt.Errorf("rotate audit log: %w", err)
	}
	_ = os.Chmod(archivePath, 0o600)

	f, openErr := openAppendOnly0600(l.filePath)
	if openErr != nil {
		return archivePath, openErr
	}
	l.file = f

	_, _ = l.pruneExpiredLocked(now)
	return archivePath, nil
}

func (l *Logger) pruneExpiredLocked(now time.Time) (int, error) {
	retentionDays := l.retentionDays
	if retentionDays < MinRetentionDays {
		retentionDays = MinRetentionDays
	}
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)

	matches, err := filepath.Glob(l.filePath + ".*")
	if err != nil {
		return 0, err
	}
	sort.Strings(matches)

	deleted := 0
	for _, candidate := range matches {
		if candidate == l.filePath {
			continue
		}
		info, statErr := os.Stat(candidate)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		newest, hasEntries, scanErr := newestTimestampInFile(candidate)
		if scanErr != nil {
			// Fail safe: never delete an archive we cannot verify is older than the retention floor.
			continue
		}
		if hasEntries {
			// Retain if ANY entry is at or younger than the retention cutoff.
			if !newest.Before(cutoff) {
				continue
			}
		} else {
			// Empty/unparseable file: fall back conservatively to mtime.
			if !info.ModTime().UTC().Before(cutoff) {
				continue
			}
		}
		if rmErr := os.Remove(candidate); rmErr == nil {
			deleted++
		}
	}
	return deleted, nil
}

func newestTimestampInFile(path string) (newest time.Time, hasEntries bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}, false, err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var hdr struct {
			Timestamp string `json:"timestamp"`
		}
		if json.Unmarshal([]byte(line), &hdr) != nil || hdr.Timestamp == "" {
			// Fail safe: if a line is corrupt/unreadable, refuse to deem it expired.
			return time.Now().UTC(), true, nil
		}
		ts, parseErr := time.Parse(time.RFC3339Nano, hdr.Timestamp)
		if parseErr != nil {
			return time.Now().UTC(), true, nil
		}
		if !hasEntries || ts.After(newest) {
			newest = ts
			hasEntries = true
		}
	}
	if err := scanner.Err(); err != nil {
		return time.Time{}, false, err
	}
	return newest, hasEntries, nil
}

func (l *Logger) lastConfigSnapshot() (ConfigSnapshot, bool) {
	if l.filePath == "" {
		return ConfigSnapshot{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	// Search active file first; if none found, search rotated archives newest-first.
	candidates := []string{l.filePath}
	if archives, err := filepath.Glob(l.filePath + ".*"); err == nil && len(archives) > 0 {
		sort.Sort(sort.Reverse(sort.StringSlice(archives)))
		candidates = append(candidates, archives...)
	}

	for _, p := range candidates {
		if snap, ok := findLastConfigSnapshotInFile(p); ok {
			return snap, true
		}
	}
	return ConfigSnapshot{}, false
}

func findLastConfigSnapshotInFile(path string) (ConfigSnapshot, bool) {
	f, err := os.Open(path)
	if err != nil {
		return ConfigSnapshot{}, false
	}
	defer func() { _ = f.Close() }()

	var last ConfigSnapshot
	found := false
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var env struct {
			Event   string `json:"event"`
			Details struct {
				Snapshot *ConfigSnapshot `json:"snapshot"`
			} `json:"details"`
		}
		if json.Unmarshal([]byte(line), &env) != nil {
			continue
		}
		if env.Event == EventConfigLoaded && env.Details.Snapshot != nil {
			last = *env.Details.Snapshot
			found = true
		}
	}
	return last, found
}

func openAppendOnly0600(path string) (*os.File, error) {
	// Create the parent directory (mode 0700) if it does not yet exist so the
	// documented Docker Compose quick start works with only the data volume
	// root present. Existing directories are left untouched.
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create audit log directory %q: %w", dir, err)
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("audit log path %q must be a regular file", path)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return nil, fmt.Errorf("audit log %q has insecure permissions %04o (must be 0600 / mode & 0077 == 0)", path, perm)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat audit log %q: %w", path, err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod audit log %q: %w", path, err)
	}
	return f, nil
}
