// Command upyard runs Upyard, by SteadyHarden — a read-only central dashboard
// that polls Uptime Kuma instances via their Prometheus /metrics endpoint.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // embedded IANA database: minimal images need no tzdata package

	"golang.org/x/term"

	"github.com/mackiefamilyco/upyard/internal/alerts"
	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/httpclient"
	"github.com/mackiefamilyco/upyard/internal/mcp"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/poller"
	"github.com/mackiefamilyco/upyard/internal/secret"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/web"
)

// adminHashPassword defaults to auth.HashPassword and may be overridden in tests.
var adminHashPassword = auth.HashPassword

// migrateAuthStore defaults to authstore.Migrate and may be overridden in tests.
var migrateAuthStore = authstore.Migrate

const maxMigrateRetries = 5

// openAdminAudit opens the configured append-only audit log for CLI recovery
// commands. It is best-effort: recovery must never be blocked by an audit log
// problem, so on failure it falls back to a stderr-only logger and warns.
// No secrets are ever written; events carry the OS user/container actor.
func openAdminAudit(cfg *config.Config, stderr io.Writer) *audit.Logger {
	l, err := audit.New(audit.Options{
		FilePath:      cfg.Audit.File,
		Stderr:        stderr,
		RetentionDays: cfg.Audit.RetentionDays,
		MaxFileBytes:  cfg.Audit.MaxFileBytes,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: could not open audit log %q (%v); continuing with stderr-only audit\n", cfg.Audit.File, err)
		l, _ = audit.New(audit.Options{Stderr: stderr})
	}
	return l
}

// auditFileMissingWarning returns the startup warning logged when password
// authentication is enabled without a configured audit.file: the 90-day
// retention floor then applies to nothing because events go to stderr only
// (which container runtimes typically discard). An empty string means no
// warning is needed. A warning (not a silent default path) is used so
// read-only container setups are never broken by unexpected writes.
func auditFileMissingWarning(cfg *config.Config) string {
	if cfg == nil || cfg.Auth.Mode != config.AuthModePassword || strings.TrimSpace(cfg.Audit.File) != "" {
		return ""
	}
	return "audit.file is not configured: security audit events are written only to stderr and are not covered by the 90-day retention floor; set audit.file to a writable path (for example /var/lib/upyard/audit/audit.log on the Docker Compose data volume)"
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "init":
			return runInit(args[1:], stdin, stdout, stderr)
		case "check":
			return runCheck(args[1:], stdout, stderr)
		case "serve":
			return runServe(args[1:], stdin, stderr)
		case "mcp":
			return runMCP(args[1:], stdin, stdout, stderr)
		case "hash-password":
			return runHashPassword(args[1:], stdin, stdout, stderr)
		case "admin":
			return runAdmin(args[1:], stdin, stdout, stderr)
		case "healthcheck":
			return runHealthcheck(args[1:], stderr)
		case "help", "-h", "--help":
			printUsage(stdout)
			return 0
		default:
			if !strings.HasPrefix(args[0], "-") {
				_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
				printUsage(stderr)
				return 2
			}
		}
	}
	return runServe(args, stdin, stderr)
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  upyard init [-config config.json] [-data-dir /var/lib/upyard]
  upyard check [-config /path/to/config.json | --quick-start]
  upyard [serve] [-config /path/to/config.json | --quick-start]
  upyard mcp [-config /path/to/config.json]
  upyard hash-password
  upyard admin <reset-password|remove-passkeys|disable-2fa> --user <name> [-config /path/to/config.json | --quick-start]
  upyard healthcheck [-config /path/to/config.json] [-timeout 5s]

Subcommands:
  init            Interactive first-run setup: write a validated config with private auth store, store key and API key files, then check connections (-data-dir puts the auth store on a writable mount, e.g. /var/lib/upyard in Docker)
  check           Test each Kuma metrics endpoint once
  serve           Run the Upyard poller and read-only web dashboard (default)
  mcp             Run the read-only MCP server over stdio (newline-delimited JSON)
  hash-password   Read a password from stdin and print an Argon2id PHC hash
  admin           Local operator recovery commands (reset-password, remove-passkeys, disable-2fa)
  healthcheck     Perform a local GET /healthz check against the configured listener
`)
}

// newLogHandler returns a slog text handler that formats every time value as
// RFC 3339 with sub-second precision, so logs never depend on the container or
// host local timezone. A nil or UTC loc keeps the historical RFC 3339 UTC
// output with a trailing Z exactly; any other (validated IANA) location renders
// the explicit numeric offset of that zone at the logged instant, so DST
// transitions are visible as offset changes.
func newLogHandler(w io.Writer, loc *time.Location) *slog.TextHandler {
	if loc == nil {
		loc = time.UTC
	}
	return slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Value.Kind() == slog.KindTime {
				a.Value = slog.StringValue(a.Value.Time().In(loc).Format(time.RFC3339Nano))
			}
			return a
		},
	})
}

// withLogTimezone rebuilds logger with the configured log time zone once the
// config has been loaded. Unset or "UTC" log_timezone keeps the default UTC
// (Z) handler byte-for-byte, so this is a no-op for existing configurations;
// errors logged before the config loads already use the UTC handler.
func withLogTimezone(w io.Writer, cfg *config.Config, logger *slog.Logger) *slog.Logger {
	if cfg == nil || cfg.LogTimezoneLocation == nil || cfg.LogTimezoneLocation == time.UTC {
		return logger
	}
	return slog.New(newLogHandler(w, cfg.LogTimezoneLocation))
}

// migrateStoreFile normalizes the auth store to the current per-user
// time-zone schema before anything caches it. This is a no-op for fresh
// installs, auth modes without a store, and already-migrated stores (no
// rewrite, no backup); an unmigrated store is backed up (0600) first and
// rewritten atomically, and a backup failure leaves the store untouched.
//
// A read-only store or data directory is not fatal: the store could be read
// and the previous schema stays fully readable, so startup continues with a
// warning and every user inherits the instance display zone until the store
// is migrated (fix the permissions and restart, or run an admin command once
// the directory is writable). Such failures are reported wrapped in
// authstore.ErrReadOnlyStore — portable across read-only mounts (EROFS) and
// write-permission denials (EACCES/EPERM). Errors while merely *reading* the
// store (permissions, symlink, corruption) stay fatal: they are genuine
// access problems and are never hidden as read-only.
//
// If another writer replaces the store concurrently (authstore.ErrStoreChanged),
// migrateStoreFile retries a bounded number of times and continues only if
// re-checking confirms the current store is safe, readable and migrated;
// invalid or insecure stores are never hidden. Returns false when startup must
// stop.
func migrateStoreFile(logger *slog.Logger, storeFile string) bool {
	if logger != nil {
		prev := slog.Default()
		slog.SetDefault(logger)
		defer slog.SetDefault(prev)
	}

	var lastErr error
	for attempt := 0; attempt < maxMigrateRetries; attempt++ {
		backupPath, migrated, err := migrateAuthStore(storeFile, time.Now())
		if err == nil {
			if migrated {
				logger.Info("migrated auth store to current schema",
					slog.String("store_file", storeFile),
					slog.String("backup", backupPath),
				)
			}
			return true
		}
		if errors.Is(err, authstore.ErrReadOnlyStore) {
			logger.Warn("auth store is read-only; continuing without migration",
				slog.String("store_file", storeFile),
				slog.String("error", err.Error()),
			)
			return true
		}
		if errors.Is(err, authstore.ErrStoreChanged) {
			lastErr = err
			continue
		}
		logger.Error("auth store migration failed",
			slog.String("store_file", storeFile),
			slog.String("error", err.Error()),
		)
		return false
	}

	// All bounded retries saw ErrStoreChanged. Continue only if a fresh
	// safety-checked read confirms the current store is valid, secure,
	// readable and already migrated.
	migrated, checkErr := authstore.CheckMigrated(storeFile)
	if checkErr != nil {
		logger.Error("auth store migration failed after concurrent changes",
			slog.String("store_file", storeFile),
			slog.String("error", checkErr.Error()),
		)
		return false
	}
	if !migrated {
		logger.Error("auth store migration failed",
			slog.String("store_file", storeFile),
			slog.String("error", lastErr.Error()),
		)
		return false
	}
	logger.Warn("auth store changed concurrently during migration; current store is already migrated",
		slog.String("store_file", storeFile),
	)
	return true
}

// saveAdminStore writes doc to the configured auth store for an admin
// recovery command only if the on-disk store still matches snap (captured when
// the admin command originally read it). An unmigrated store is migrated in
// the same locked write with a single 0600 backup holding the exact
// pre-migration bytes; a concurrent modification or write error leaves the
// store untouched and is returned.
func saveAdminStore(logger *slog.Logger, storeFile string, doc *authstore.Document, snap authstore.FileSnapshot) (backupPath string, err error) {
	backupPath, migrated, err := authstore.SaveFileIfUnchanged(storeFile, doc, snap, time.Now())
	if err != nil {
		return "", err
	}
	if migrated {
		logger.Info("migrated auth store to current schema",
			slog.String("store_file", storeFile),
			slog.String("backup", backupPath),
		)
	}
	return backupPath, nil
}

func printAdminUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  upyard admin reset-password --user <name> [-config /path/to/config.json | --quick-start]
  upyard admin remove-passkeys --user <name> [-config /path/to/config.json | --quick-start]
  upyard admin disable-2fa --user <name> [-config /path/to/config.json | --quick-start]

Commands:
  reset-password   Read a new password from stdin, hash with Argon2id, back up, and atomically update the configured auth store or password hash file
  remove-passkeys  Remove all registered WebAuthn passkeys for a user from the configured auth store (creates a backup before rewriting)
  disable-2fa      Disable TOTP 2FA and clear all recovery codes for a user in the configured auth store (creates a backup before rewriting)
`)
}

func runAdmin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	parentConfig := fs.String("config", "", "path to JSON config file (or set "+config.EnvConfigPath+")")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		printAdminUsage(stderr)
		return 2
	}

	switch rest[0] {
	case "reset-password":
		return runAdminResetPassword(rest[1:], *parentConfig, "/quickstart/data", stdin, stdout, stderr)
	case "remove-passkeys":
		return runAdminRemovePasskeys(rest[1:], *parentConfig, "/quickstart/data", stdout, stderr)
	case "disable-2fa":
		return runAdminDisable2FA(rest[1:], *parentConfig, "/quickstart/data", stdout, stderr)
	case "help", "-h", "--help":
		printAdminUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown admin command %q\n\n", rest[0])
		printAdminUsage(stderr)
		return 2
	}
}

// Keep the volume locked through the entire read, backup and rewrite.
func recoveryConfig(path string, quick bool, dir string) (*config.Config, func(), error) {
	noop := func() {}
	if !quick {
		file, err := config.ResolvePath(path)
		if err != nil {
			return nil, noop, err
		}
		cfg, err := config.LoadFile(file)
		return cfg, noop, err
	}
	volume, err := config.LockVolume(dir)
	if err != nil {
		return nil, noop, fmt.Errorf("cannot lock quick-start volume: %w", err)
	}
	cfg, err := config.QuickStart(volume, func() (string, error) { return "", errors.New("cannot recover an uninitialized volume") })
	return cfg, func() { _ = volume.Close() }, err
}

func runAdminResetPassword(args []string, parentConfig, volumeDir string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin reset-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick-start", false, "reset on an existing /quickstart volume")
	userFlag := fs.String("user", "", "username whose password should be reset")
	configFlag := fs.String("config", parentConfig, "path to JSON config file (or set "+config.EnvConfigPath+")")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "error: reset-password does not accept positional arguments; pass the new password via stdin")
		return 2
	}

	username := strings.TrimSpace(*userFlag)
	if username == "" {
		_, _ = fmt.Fprintln(stderr, "error: --user is required")
		return 2
	}
	if err := authstore.ValidateUsername(username); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	prevDefault := slog.Default()
	defer slog.SetDefault(prevDefault)
	logger := slog.New(newLogHandler(stderr, nil))
	slog.SetDefault(logger)

	if _, set := os.LookupEnv(config.EnvConfigPath); *quick && (set || parentConfig != "" || *configFlag != "") {
		_, _ = fmt.Fprintln(stderr, "--quick-start conflicts with config path")
		return 2
	}
	cfg, unlock, err := recoveryConfig(*configFlag, *quick, volumeDir)
	defer unlock()
	if err != nil {
		logger.Error("admin recovery failed",
			slog.String("action", "reset-password"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		return 1
	}
	logger = withLogTimezone(stderr, cfg, logger)
	slog.SetDefault(logger)

	if cfg.Auth.Mode != config.AuthModePassword {
		logger.Error("admin recovery failed: password auth is not enabled",
			slog.String("action", "reset-password"),
			slog.String("username", username),
			slog.String("auth_mode", string(cfg.Auth.Mode)),
		)
		return 1
	}

	auditLog := openAdminAudit(cfg, stderr)
	defer func() { _ = auditLog.Close() }()
	actor := audit.CurrentActor()
	auditFailure := func(errMsg string) {
		_ = auditLog.Log(audit.Event{
			Event:    audit.EventCLIResetPassword,
			Outcome:  "failure",
			Username: username,
			Actor:    &actor,
			Details:  map[string]any{"error": errMsg},
		})
	}

	if cfg.Auth.StoreFile != "" {
		doc, snap, err := authstore.LoadFileSnapshot(cfg.Auth.StoreFile)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				doc, err = authstore.NewSeedDocument(cfg.Auth.Username, cfg.Auth.PasswordHash)
				if err != nil {
					logger.Error("admin recovery failed",
						slog.String("action", "reset-password"),
						slog.String("username", username),
						slog.String("error", err.Error()),
					)
					return 1
				}
			} else {
				logger.Error("admin recovery failed",
					slog.String("action", "reset-password"),
					slog.String("username", username),
					slog.String("error", err.Error()),
				)
				return 1
			}
		}

		if doc.FindUser(username) < 0 {
			logger.Error("admin recovery failed: user not found",
				slog.String("action", "reset-password"),
				slog.String("username", username),
			)
			auditFailure("user not found")
			return 1
		}

		pw, err := readPasswordFromStdin(stdin, stderr)
		if err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			return 1
		}

		newHash, err := adminHashPassword(pw)
		if err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			return 1
		}

		if err := doc.SetPasswordHash(username, secret.New(newHash)); err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			auditFailure(err.Error())
			return 1
		}

		// Force a password change at next login. This intentionally does NOT
		// remove TOTP 2FA, recovery codes, or passkeys — those stay separate
		// admin commands (disable-2fa, remove-passkeys).
		if err := doc.SetMustChangePassword(username, true); err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			auditFailure(err.Error())
			return 1
		}

		backupPath, err := saveAdminStore(logger, cfg.Auth.StoreFile, doc, snap)
		if err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			auditFailure(err.Error())
			return 1
		}

		logger.Info("admin password reset completed",
			slog.String("action", "reset-password"),
			slog.String("username", username),
			slog.String("target", cfg.Auth.StoreFile),
			slog.String("backup", backupPath),
		)
		_ = auditLog.Log(audit.Event{
			Event:    audit.EventCLIResetPassword,
			Outcome:  "success",
			Username: username,
			Actor:    &actor,
			Details: map[string]any{
				"target":                cfg.Auth.StoreFile,
				"backup":                backupPath,
				"must_change_password":  true,
				"two_factor_preserved":  true,
				"passkeys_preserved":    true,
				"sessions_revoked_note": "running server revokes all sessions on next auth store reload",
			},
		})
		_, _ = fmt.Fprintf(stdout, "Password reset for user %q.\n", username)
		_, _ = fmt.Fprintln(stdout, "The user must set a new password at next login. TOTP 2FA, recovery codes, and passkeys were left unchanged.")
		if backupPath != "" {
			_, _ = fmt.Fprintf(stdout, "Backup written to %s\n", backupPath)
		}
		return 0
	}

	if cfg.Auth.PasswordHashFile != "" {
		if username != cfg.Auth.Username {
			logger.Error("admin recovery failed: user not found",
				slog.String("action", "reset-password"),
				slog.String("username", username),
			)
			return 1
		}

		pw, err := readPasswordFromStdin(stdin, stderr)
		if err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			return 1
		}

		newHash, err := adminHashPassword(pw)
		if err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			return 1
		}

		backupPath, err := authstore.WriteFileAtomicWithBackup(cfg.Auth.PasswordHashFile, []byte(newHash+"\n"), time.Now())
		if err != nil {
			logger.Error("admin recovery failed",
				slog.String("action", "reset-password"),
				slog.String("username", username),
				slog.String("error", err.Error()),
			)
			auditFailure(err.Error())
			return 1
		}

		logger.Info("admin password reset completed",
			slog.String("action", "reset-password"),
			slog.String("username", username),
			slog.String("target", cfg.Auth.PasswordHashFile),
			slog.String("backup", backupPath),
		)
		_ = auditLog.Log(audit.Event{
			Event:    audit.EventCLIResetPassword,
			Outcome:  "success",
			Username: username,
			Actor:    &actor,
			Details: map[string]any{
				"target":               cfg.Auth.PasswordHashFile,
				"backup":               backupPath,
				"must_change_password": false,
				"note":                 "password_hash_file mode has no auth store; configure auth.store_file to enforce forced password change and 2FA",
			},
		})
		_, _ = fmt.Fprintf(stdout, "Password reset for user %q.\n", username)
		_, _ = fmt.Fprintln(stdout, "Warning: no auth.store_file is configured, so a forced password change at next login cannot be enforced; consider migrating to auth.store_file.")
		if backupPath != "" {
			_, _ = fmt.Fprintf(stdout, "Backup written to %s\n", backupPath)
		}
		return 0
	}

	logger.Error("admin recovery failed: password hash comes from environment variable, not a writable file",
		slog.String("action", "reset-password"),
		slog.String("username", username),
		slog.String("env", cfg.Auth.PasswordHashEnv),
	)
	_, _ = fmt.Fprintf(stderr, "error: auth.password_hash_env (%s) cannot be modified in place; generate a new hash with `upyard hash-password` and update the environment variable, or configure auth.store_file / auth.password_hash_file\n", cfg.Auth.PasswordHashEnv)
	return 1
}

func runAdminRemovePasskeys(args []string, parentConfig, volumeDir string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin remove-passkeys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick-start", false, "use existing quick-start volume")
	userFlag := fs.String("user", "", "username whose passkeys should be removed")
	configFlag := fs.String("config", parentConfig, "path to JSON config file (or set "+config.EnvConfigPath+")")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "error: remove-passkeys does not accept positional arguments")
		return 2
	}

	username := strings.TrimSpace(*userFlag)
	if username == "" {
		_, _ = fmt.Fprintln(stderr, "error: --user is required")
		return 2
	}
	if err := authstore.ValidateUsername(username); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	prevDefault := slog.Default()
	defer slog.SetDefault(prevDefault)
	logger := slog.New(newLogHandler(stderr, nil))
	slog.SetDefault(logger)

	if _, set := os.LookupEnv(config.EnvConfigPath); *quick && (set || parentConfig != "" || *configFlag != "") {
		_, _ = fmt.Fprintln(stderr, "--quick-start conflicts with config path")
		return 2
	}
	cfg, unlock, err := recoveryConfig(*configFlag, *quick, volumeDir)
	defer unlock()
	if err != nil {
		logger.Error("admin recovery failed",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		return 1
	}
	logger = withLogTimezone(stderr, cfg, logger)
	slog.SetDefault(logger)

	if cfg.Auth.Mode != config.AuthModePassword {
		logger.Error("admin recovery failed: password auth is not enabled",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
			slog.String("auth_mode", string(cfg.Auth.Mode)),
		)
		return 1
	}

	auditLog := openAdminAudit(cfg, stderr)
	defer func() { _ = auditLog.Close() }()
	actor := audit.CurrentActor()
	auditRemovePasskeys := func(outcome, errMsg string, removed int) {
		details := map[string]any{"target": cfg.Auth.StoreFile, "removed": removed}
		if errMsg != "" {
			details["error"] = errMsg
		}
		_ = auditLog.Log(audit.Event{
			Event:    audit.EventCLIRemovePasskeys,
			Outcome:  outcome,
			Username: username,
			Actor:    &actor,
			Details:  details,
		})
	}

	if cfg.Auth.StoreFile == "" {
		logger.Error("admin recovery failed: auth.store_file is not configured",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
		)
		_, _ = fmt.Fprintln(stderr, "error: auth.store_file is not configured; passkeys are stored only in auth.store_file")
		return 1
	}

	doc, snap, err := authstore.LoadFileSnapshot(cfg.Auth.StoreFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if username != cfg.Auth.Username {
				logger.Error("admin recovery failed: user not found",
					slog.String("action", "remove-passkeys"),
					slog.String("username", username),
				)
				return 1
			}
			logger.Info("admin passkey removal completed",
				slog.String("action", "remove-passkeys"),
				slog.String("username", username),
				slog.Int("removed", 0),
				slog.String("target", cfg.Auth.StoreFile),
			)
			_, _ = fmt.Fprintf(stdout, "No passkeys registered for user %q.\n", username)
			return 0
		}
		logger.Error("admin recovery failed",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		auditRemovePasskeys("failure", err.Error(), 0)
		return 1
	}

	if doc.FindUser(username) < 0 {
		logger.Error("admin recovery failed: user not found",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
		)
		auditRemovePasskeys("failure", "user not found", 0)
		return 1
	}

	removed, err := doc.RemoveAllPasskeys(username)
	if err != nil {
		logger.Error("admin recovery failed",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		auditRemovePasskeys("failure", err.Error(), 0)
		return 1
	}

	if removed == 0 {
		logger.Info("admin passkey removal completed",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
			slog.Int("removed", 0),
			slog.String("target", cfg.Auth.StoreFile),
		)
		auditRemovePasskeys("success", "", 0)
		_, _ = fmt.Fprintf(stdout, "No passkeys registered for user %q.\n", username)
		return 0
	}

	backupPath, err := saveAdminStore(logger, cfg.Auth.StoreFile, doc, snap)
	if err != nil {
		logger.Error("admin recovery failed",
			slog.String("action", "remove-passkeys"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		auditRemovePasskeys("failure", err.Error(), removed)
		return 1
	}

	logger.Info("admin passkey removal completed",
		slog.String("action", "remove-passkeys"),
		slog.String("username", username),
		slog.Int("removed", removed),
		slog.String("target", cfg.Auth.StoreFile),
		slog.String("backup", backupPath),
	)
	auditRemovePasskeys("success", "", removed)
	_ = auditLog.Log(audit.Event{
		Event:    audit.EventSessionRevoked,
		Outcome:  "info",
		Username: username,
		Actor:    &actor,
		Details:  map[string]any{"reason": "passkeys_removed_cli"},
	})
	_, _ = fmt.Fprintf(stdout, "Removed %d passkey(s) for user %q.\n", removed, username)
	if backupPath != "" {
		_, _ = fmt.Fprintf(stdout, "Backup written to %s\n", backupPath)
	}
	return 0
}

func runAdminDisable2FA(args []string, parentConfig, volumeDir string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin disable-2fa", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick-start", false, "use existing quick-start volume")
	userFlag := fs.String("user", "", "username whose TOTP 2FA should be disabled")
	configFlag := fs.String("config", parentConfig, "path to JSON config file (or set "+config.EnvConfigPath+")")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "error: disable-2fa does not accept positional arguments")
		return 2
	}

	username := strings.TrimSpace(*userFlag)
	if username == "" {
		_, _ = fmt.Fprintln(stderr, "error: --user is required")
		return 2
	}
	if err := authstore.ValidateUsername(username); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	prevDefault := slog.Default()
	defer slog.SetDefault(prevDefault)
	logger := slog.New(newLogHandler(stderr, nil))
	slog.SetDefault(logger)

	if _, set := os.LookupEnv(config.EnvConfigPath); *quick && (set || parentConfig != "" || *configFlag != "") {
		_, _ = fmt.Fprintln(stderr, "--quick-start conflicts with config path")
		return 2
	}
	cfg, unlock, err := recoveryConfig(*configFlag, *quick, volumeDir)
	defer unlock()
	if err != nil {
		logger.Error("admin recovery failed",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		return 1
	}
	logger = withLogTimezone(stderr, cfg, logger)
	slog.SetDefault(logger)

	if cfg.Auth.Mode != config.AuthModePassword {
		logger.Error("admin recovery failed: password auth is not enabled",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
			slog.String("auth_mode", string(cfg.Auth.Mode)),
		)
		return 1
	}

	auditLog := openAdminAudit(cfg, stderr)
	defer func() { _ = auditLog.Close() }()
	actor := audit.CurrentActor()
	auditDisable2FA := func(outcome, errMsg string, changed bool, cleared int) {
		details := map[string]any{"target": cfg.Auth.StoreFile, "changed": changed, "recovery_codes_cleared": cleared}
		if errMsg != "" {
			details["error"] = errMsg
		}
		_ = auditLog.Log(audit.Event{
			Event:    audit.EventCLIDisable2FA,
			Outcome:  outcome,
			Username: username,
			Actor:    &actor,
			Details:  details,
		})
	}

	if cfg.Auth.StoreFile == "" {
		logger.Error("admin recovery failed: auth.store_file is not configured",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
		)
		_, _ = fmt.Fprintln(stderr, "error: auth.store_file is not configured; TOTP 2FA is stored only in auth.store_file")
		return 1
	}

	doc, snap, err := authstore.LoadFileSnapshot(cfg.Auth.StoreFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if username != cfg.Auth.Username {
				logger.Error("admin recovery failed: user not found",
					slog.String("action", "disable-2fa"),
					slog.String("username", username),
				)
				return 1
			}
			logger.Info("admin 2FA disable completed",
				slog.String("action", "disable-2fa"),
				slog.String("username", username),
				slog.Bool("changed", false),
				slog.String("target", cfg.Auth.StoreFile),
			)
			_, _ = fmt.Fprintf(stdout, "Two-factor authentication is not enabled for user %q.\n", username)
			return 0
		}
		logger.Error("admin recovery failed",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		auditDisable2FA("failure", err.Error(), false, 0)
		return 1
	}

	if doc.FindUser(username) < 0 {
		logger.Error("admin recovery failed: user not found",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
		)
		auditDisable2FA("failure", "user not found", false, 0)
		return 1
	}

	changed, clearedCodes, err := doc.DisableTOTP(username)
	if err != nil {
		logger.Error("admin recovery failed",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		auditDisable2FA("failure", err.Error(), false, 0)
		return 1
	}

	if !changed {
		logger.Info("admin 2FA disable completed",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
			slog.Bool("changed", false),
			slog.String("target", cfg.Auth.StoreFile),
		)
		auditDisable2FA("success", "", false, 0)
		_, _ = fmt.Fprintf(stdout, "Two-factor authentication is not enabled for user %q.\n", username)
		return 0
	}

	backupPath, err := saveAdminStore(logger, cfg.Auth.StoreFile, doc, snap)
	if err != nil {
		logger.Error("admin recovery failed",
			slog.String("action", "disable-2fa"),
			slog.String("username", username),
			slog.String("error", err.Error()),
		)
		auditDisable2FA("failure", err.Error(), true, clearedCodes)
		return 1
	}

	logger.Info("admin 2FA disable completed",
		slog.String("action", "disable-2fa"),
		slog.String("username", username),
		slog.Bool("changed", true),
		slog.Int("recovery_codes_cleared", clearedCodes),
		slog.String("target", cfg.Auth.StoreFile),
		slog.String("backup", backupPath),
	)
	auditDisable2FA("success", "", true, clearedCodes)
	_ = auditLog.Log(audit.Event{
		Event:    audit.EventSessionRevoked,
		Outcome:  "info",
		Username: username,
		Actor:    &actor,
		Details:  map[string]any{"reason": "totp_disabled_cli"},
	})
	_, _ = fmt.Fprintf(stdout, "Disabled two-factor authentication and cleared recovery codes for user %q.\n", username)
	if backupPath != "" {
		_, _ = fmt.Fprintf(stdout, "Backup written to %s\n", backupPath)
	}
	return 0
}

func runHashPassword(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "error: hash-password does not accept positional arguments; pass the password via stdin")
		return 2
	}

	pw, err := readPasswordFromStdin(stdin, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	hash, err := auth.HashPassword(pw)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	_, err = fmt.Fprintln(stdout, hash)
	if err != nil {
		return 1
	}
	return 0
}

func readPasswordFromStdin(stdin io.Reader, promptOut io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		_, _ = fmt.Fprint(promptOut, "Password: ")
		pw1, err := term.ReadPassword(fd)
		_, _ = fmt.Fprintln(promptOut)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		if len(pw1) == 0 {
			return "", errors.New("password must not be empty")
		}
		if len(pw1) > auth.MaxPasswordBytes {
			return "", fmt.Errorf("password exceeds maximum length of %d bytes", auth.MaxPasswordBytes)
		}

		_, _ = fmt.Fprint(promptOut, "Confirm password: ")
		pw2, err := term.ReadPassword(fd)
		_, _ = fmt.Fprintln(promptOut)
		if err != nil {
			return "", fmt.Errorf("read password confirmation: %w", err)
		}
		if string(pw1) != string(pw2) {
			return "", errors.New("passwords do not match")
		}
		return string(pw1), nil
	}

	limited := io.LimitReader(stdin, auth.MaxPasswordBytes+2)
	reader := bufio.NewReader(limited)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		return "", errors.New("password must not be empty")
	}
	if len(pw) > auth.MaxPasswordBytes {
		return "", fmt.Errorf("password exceeds maximum length of %d bytes", auth.MaxPasswordBytes)
	}
	return pw, nil
}

func runServe(args []string, stdin io.Reader, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick-start", false, "initialize or reuse a private /quickstart volume")
	configFlag := fs.String("config", "", "path to JSON config file (or set "+config.EnvConfigPath+")")
	dataDirFlag := fs.String("data-dir", "", "writable directory for the auth store created by first-run browser setup (or set "+EnvDataDir+"; e.g. "+defaultInitDataDir+" in the container)")
	adoptFlag := fs.Bool("setup-existing-config", false, "let browser setup create the missing auth store for an existing config that asks for password sign-in (or set "+EnvSetupExistingConfig+"=true)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	prevDefault := slog.Default()
	defer slog.SetDefault(prevDefault)
	logger := slog.New(newLogHandler(stderr, nil))
	slog.SetDefault(logger)

	var cfg *config.Config
	var err error
	_, explicit := os.LookupEnv(config.EnvConfigPath)
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicit = true
		}
	})
	if *quick && explicit {
		logger.Error("--quick-start cannot be combined with --config or " + config.EnvConfigPath)
		return 2
	}
	if *quick && (*dataDirFlag != "" || *adoptFlag) {
		logger.Error("--quick-start cannot be combined with --data-dir or --setup-existing-config")
		return 2
	}
	if *quick {
		volume, e := config.LockVolume("/quickstart/data")
		if e != nil {
			logger.Error("cannot lock private quick-start volume", "error", e)
			return 1
		}
		defer func() { _ = volume.Close() }()
		cfg, err = config.QuickStart(volume, func() (string, error) { return readPasswordFromStdin(stdin, stderr) })
	} else {
		path, e := config.ResolvePath(*configFlag)
		if e != nil {
			logger.Error("configuration error", "error", e)
			return 1
		}
		if code := firstRunSetup(logger, stderr, path, *dataDirFlag, *adoptFlag); code >= 0 {
			return code
		}
		cfg, err = config.LoadFile(path)
	}
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		return 1
	}
	logger = withLogTimezone(stderr, cfg, logger)
	slog.SetDefault(logger)

	// Normalize the auth store to the current additive schema before anything
	// caches it (see migrateStoreFile); a read-only store only produces a
	// warning, never a startup failure.
	if cfg.Auth.StoreFile != "" {
		if !migrateStoreFile(logger, cfg.Auth.StoreFile) {
			return 1
		}
	}

	auditLogger, err := audit.New(audit.Options{
		FilePath:      cfg.Audit.File,
		Stderr:        stderr,
		RetentionDays: cfg.Audit.RetentionDays,
		MaxFileBytes:  cfg.Audit.MaxFileBytes,
	})
	if err != nil {
		logger.Error("failed to initialize audit log", slog.String("error", err.Error()))
		return 1
	}
	defer func() { _ = auditLogger.Close() }()
	for _, inst := range cfg.Instances {
		if msg := tlsWarning(inst); msg != "" {
			logger.Warn(msg, "instance", inst.Name)
		}
	}
	if warn := auditFileMissingWarning(cfg); warn != "" {
		logger.Warn(warn)
	}
	if err := auditLogger.RecordConfigLoad(cfg.AuditSnapshot()); err != nil {
		logger.Error("failed to record config audit snapshot", slog.String("error", err.Error()))
	}

	metas, targets, clients, instanceNames, err := buildInstanceClients(cfg, logger)
	if err != nil {
		return 1
	}
	defer func() {
		for _, c := range clients {
			c.CloseIdleConnections()
		}
	}()

	store := state.NewStore(metas, cfg.PollInterval, cfg.HistoryLength)
	alertObs, dispatcher, err := setupAlerts(cfg.Alerts, logger)
	if err != nil {
		logger.Error("failed to initialize alert delivery")
		return 1
	}
	p := poller.New(store, targets, poller.Options{
		Interval: cfg.PollInterval,
		Logger:   logger,
		Observer: alertObs,
	})

	var sharedMCPHandler http.Handler
	var separateMCPServer *http.Server
	if cfg.MCP.HTTPEnabled {
		mcpProvider := mcp.NewStoreProvider(store, instanceNames, nil)
		mcpSrv, err := mcp.NewServer(mcpProvider, logger)
		if err != nil {
			logger.Error("failed to initialize MCP server", slog.String("error", err.Error()))
			return 1
		}
		mcpHTTPHandler, err := mcp.NewHTTPHandler(mcp.HTTPHandlerOptions{
			Server:         mcpSrv,
			BearerToken:    cfg.MCP.BearerToken,
			AllowedHosts:   cfg.MCP.AllowedHosts,
			AllowedOrigins: cfg.MCP.AllowedOrigins,
			Logger:         logger,
		})
		if err != nil {
			logger.Error("failed to initialize MCP HTTP handler", slog.String("error", err.Error()))
			return 1
		}
		if cfg.MCP.ListenAddr == "" {
			sharedMCPHandler = mcpHTTPHandler
		} else {
			separateMCPServer = mcp.NewStandaloneHTTPServer(cfg.MCP.ListenAddr, mcpHTTPHandler)
		}
	}

	tlsEnabled := cfg.TLSCertFile != "" && cfg.TLSKeyFile != ""
	mcpCertFile, mcpKeyFile := cfg.MCP.TLSCertFile, cfg.MCP.TLSKeyFile
	if mcpCertFile == "" && mcpKeyFile == "" {
		mcpCertFile, mcpKeyFile = cfg.TLSCertFile, cfg.TLSKeyFile
	}
	mcpTLSEnabled := separateMCPServer != nil && mcpCertFile != "" && mcpKeyFile != ""

	webSrv, err := web.New(web.Options{
		ListenAddr:     cfg.ListenAddr,
		Auth:           cfg.Auth,
		Timezone:       cfg.TimezoneLocation,
		CertExpiryDays: cfg.CertExpiryDays,
		PollInterval:   cfg.PollInterval,
		TLSEnabled:     tlsEnabled,
		Store:          store,
		MCPHandler:     sharedMCPHandler,
		Logger:         logger,
		Audit:          auditLogger,
		AlertStatus:    dispatcher.Status,
	})
	if err != nil {
		logger.Error("failed to initialize web server", slog.String("error", err.Error()))
		return 1
	}
	httpSrv := webSrv.HTTPServer()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go webSrv.RunUpdates(ctx, cfg.UpdateCheck)

	logger.Info(fmt.Sprintf("starting Upyard (%d instances)", len(targets)),
		slog.String("listen_addr", cfg.ListenAddr),
		slog.String("auth_mode", string(cfg.Auth.Mode)),
		slog.Bool("passkeys", cfg.Auth.Passkeys.Enabled),
		slog.Bool("tls", tlsEnabled),
		slog.Bool("mcp_http", cfg.MCP.HTTPEnabled),
		slog.String("mcp_listen_addr", cfg.MCP.ListenAddr),
		slog.Bool("mcp_tls", mcpTLSEnabled),
		slog.Duration("poll_interval", cfg.PollInterval),
		slog.Duration("request_timeout", cfg.RequestTimeout),
		slog.Int("history_length", cfg.HistoryLength),
	)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.Run(ctx)
	}()
	if dispatcher != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dispatcher.Run(ctx)
		}()
	}

	srvErrCh := make(chan error, 2)
	go func() {
		var err error
		if tlsEnabled {
			err = httpSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
			return
		}
		srvErrCh <- nil
	}()

	if separateMCPServer != nil {
		go func() {
			var err error
			if mcpTLSEnabled {
				err = separateMCPServer.ListenAndServeTLS(mcpCertFile, mcpKeyFile)
			} else {
				err = separateMCPServer.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				srvErrCh <- err
				return
			}
			srvErrCh <- nil
		}()
	}

	exitCode := 0
	select {
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("http server shutdown error", slog.String("error", err.Error()))
			exitCode = 1
		}
		if separateMCPServer != nil {
			if err := separateMCPServer.Shutdown(shutdownCtx); err != nil {
				logger.Error("mcp http server shutdown error", slog.String("error", err.Error()))
				exitCode = 1
			}
		}
		expected := 1
		if separateMCPServer != nil {
			expected = 2
		}
		for i := 0; i < expected; i++ {
			if err := <-srvErrCh; err != nil {
				logger.Error("http server error", slog.String("error", err.Error()))
				exitCode = 1
			}
		}
	case err := <-srvErrCh:
		stop()
		if err != nil {
			logger.Error("http server failed", slog.String("error", err.Error()))
			exitCode = 1
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		if separateMCPServer != nil {
			_ = separateMCPServer.Shutdown(shutdownCtx)
		}
	}

	wg.Wait()
	logger.Info("shutdown complete")
	return exitCode
}

func runMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFlag := fs.String("config", "", "path to JSON config file (or set "+config.EnvConfigPath+")")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	// Logs MUST go exclusively to stderr so stdout carries only newline-delimited JSON-RPC.
	prevDefault := slog.Default()
	defer slog.SetDefault(prevDefault)
	logger := slog.New(newLogHandler(stderr, nil))
	slog.SetDefault(logger)

	cfgPath, err := config.ResolvePath(*configFlag)
	if err != nil {
		logger.Error("configuration error", slog.String("error", err.Error()))
		return 1
	}

	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		logger.Error("failed to load configuration", slog.String("error", err.Error()))
		return 1
	}
	logger = withLogTimezone(stderr, cfg, logger)
	slog.SetDefault(logger)

	// Normalize the auth store to the current additive schema before anything
	// caches it (see migrateStoreFile); a read-only store only produces a
	// warning, never a startup failure.
	if cfg.Auth.StoreFile != "" {
		if !migrateStoreFile(logger, cfg.Auth.StoreFile) {
			return 1
		}
	}

	metas, targets, clients, _, err := buildInstanceClients(cfg, logger)
	if err != nil {
		return 1
	}
	defer func() {
		for _, c := range clients {
			c.CloseIdleConnections()
		}
	}()

	store := state.NewStore(metas, cfg.PollInterval, cfg.HistoryLength)
	provider := mcp.NewOnDemandProvider(store, targets, cfg.PollInterval, nil, logger)
	mcpSrv, err := mcp.NewServer(provider, logger)
	if err != nil {
		logger.Error("failed to initialize MCP server", slog.String("error", err.Error()))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("starting Upyard read-only MCP stdio server",
		slog.Int("instances", len(targets)),
		slog.Duration("cache_interval", max(cfg.PollInterval, mcp.MinOnDemandPollInterval)),
	)

	if err := mcpSrv.ServeStdio(ctx, stdin, stdout); err != nil {
		logger.Error("MCP stdio server error", slog.String("error", err.Error()))
		return 1
	}
	return 0
}

func tlsWarning(inst config.InstanceConfig) string {
	if !inst.TLSSkipVerify {
		return ""
	}
	if inst.TLSFingerprintSHA256 != "" {
		return "tls_fingerprint_sha256 overrides tls_skip_verify"
	}
	return "TLS not verified (tls_skip_verify)"
}

func buildInstanceClients(cfg *config.Config, logger *slog.Logger) ([]state.InstanceMeta, []poller.Target, []*httpclient.Client, []string, error) {
	metas := make([]state.InstanceMeta, 0, len(cfg.Instances))
	targets := make([]poller.Target, 0, len(cfg.Instances))
	clients := make([]*httpclient.Client, 0, len(cfg.Instances))
	names := make([]string, 0, len(cfg.Instances))

	for _, inst := range cfg.Instances {
		var expiry atomic.Pointer[time.Time]
		client, err := httpclient.New(httpclient.Options{
			TLSSkipVerify:        inst.TLSSkipVerify,
			TLSFingerprintSHA256: inst.TLSFingerprintSHA256,
			PinnedExpiry:         func(t time.Time) { expiry.Store(&t) },
			BaseURL:              inst.URL,
			APIKey:               inst.APIKey,
			AllowHTTP:            inst.AllowHTTP,
			CAFile:               inst.CAFile,
			Timeout:              cfg.RequestTimeout,
		})
		if err != nil {
			for _, c := range clients {
				c.CloseIdleConnections()
			}
			logger.Error("failed to initialize instance client",
				slog.String("instance", inst.Name),
				slog.String("error", err.Error()),
			)
			return nil, nil, nil, nil, err
		}
		clients = append(clients, client)
		metas = append(metas, state.InstanceMeta{
			AllowHTTP:     inst.AllowHTTP,
			Name:          inst.Name,
			URL:           inst.LinkURL,
			TLSSkipVerify: inst.TLSSkipVerify && inst.TLSFingerprintSHA256 == "",
			PinnedExpiry:  expiry.Load,
		})
		targets = append(targets, poller.Target{
			Name:    inst.Name,
			Fetcher: client,
		})
		names = append(names, inst.Name)
	}
	return metas, targets, clients, names, nil
}

func runHealthcheck(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFlag := fs.String("config", "", "path to JSON config file (or set "+config.EnvConfigPath+")")
	timeoutFlag := fs.Duration("timeout", 5*time.Second, "health check request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *timeoutFlag <= 0 || *timeoutFlag > 30*time.Second {
		_, _ = fmt.Fprintln(stderr, "error: timeout must be > 0s and <= 30s")
		return 2
	}

	listenAddr := config.DefaultListenAddr
	tlsCertFile := ""

	cfgPath, err := config.ResolvePath(*configFlag)
	if err == nil {
		if addr, cert, ok := healthcheckSetupTarget(cfgPath); ok {
			listenAddr, tlsCertFile = addr, cert
		} else {
			cfg, loadErr := config.LoadFile(cfgPath)
			if loadErr != nil {
				_, _ = fmt.Fprintf(stderr, "healthcheck config error: %v\n", loadErr)
				return 1
			}
			listenAddr = cfg.ListenAddr
			tlsCertFile = cfg.TLSCertFile
		}
	} else if envAddr := strings.TrimSpace(os.Getenv(config.EnvListenAddr)); envAddr != "" {
		listenAddr = envAddr
	}

	dialAddr, err := healthcheckLoopbackAddr(listenAddr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck address error: %v\n", err)
		return 1
	}

	scheme := "http"
	var tlsCfg *tls.Config
	if tlsCertFile != "" {
		scheme = "https"
		tlsCfg, err = healthcheckTLSConfig(tlsCertFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "healthcheck TLS config error: %v\n", err)
			return 1
		}
	}

	dialer := &net.Dialer{Timeout: *timeoutFlag}
	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, dialAddr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   *timeoutFlag,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+dialAddr+"/healthz", nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck request error: %v\n", err)
		return 1
	}

	resp, err := client.Do(req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "healthcheck failed: unexpected HTTP %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

// healthcheckLoopbackAddr maps a configured listen address to the loopback
// address to probe on the same port.
func healthcheckLoopbackAddr(listenAddr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "", fmt.Errorf("invalid listen_addr %q: %w", listenAddr, err)
	}
	if host == "" || host == "0.0.0.0" || strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	if host == "::" {
		return net.JoinHostPort("::1", port), nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		u := ip.Unmap()
		if u.IsLoopback() {
			return net.JoinHostPort(u.String(), port), nil
		}
		if u.Is6() {
			return net.JoinHostPort("::1", port), nil
		}
	}
	return net.JoinHostPort("127.0.0.1", port), nil
}

func healthcheckTLSConfig(certFile string) (*tls.Config, error) {
	pemBytes, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read tls_cert_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("tls_cert_file contains no valid PEM certificates")
	}

	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            pool,
		InsecureSkipVerify: false,
	}

	// Extract the leaf certificate's primary SAN so TLS hostname verification
	// succeeds when dialing the local server over loopback.
	for rest := pemBytes; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if len(cert.DNSNames) > 0 {
			cfg.ServerName = cert.DNSNames[0]
		} else if len(cert.IPAddresses) > 0 {
			cfg.ServerName = cert.IPAddresses[0].String()
		}
		break
	}
	return cfg, nil
}

func runCheck(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	quick := fs.Bool("quick-start", false, "")
	path := fs.String("config", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		printUsage(diag)
		return 2
	}
	cfg := &config.Config{RequestTimeout: config.DefaultRequestTimeout}
	var err error
	if *quick {
		if _, set := os.LookupEnv(config.EnvConfigPath); set || *path != "" {
			_, _ = fmt.Fprintln(diag, "--quick-start conflicts with config path")
			return 2
		}
		cfg.Instances, err = config.QuickInstances()
		if err != nil {
			_, _ = fmt.Fprintln(diag, err)
			return 1
		}
	} else {
		var file string
		file, err = config.ResolvePath(*path)
		if err == nil {
			cfg, err = config.LoadFile(file)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(diag, "Invalid configuration:", safeConfigError(err))
		return 1
	}
	if len(cfg.Instances) == 0 {
		_, _ = fmt.Fprintln(diag, "No instances configured")
		return 1
	}
	for _, inst := range cfg.Instances {
		if msg := tlsWarning(inst); msg != "" {
			_, _ = fmt.Fprintf(diag, "%s: %s\n", inst.Name, msg)
		}
	}
	logger := slog.New(newLogHandler(io.Discard, nil))
	metas, targets, clients, _, err := buildInstanceClients(cfg, logger)
	if err != nil {
		_, _ = fmt.Fprintln(diag, "Cannot initialize clients. Check TLS CA files.")
		return 1
	}
	store := state.NewStore(metas, cfg.PollInterval, 1)
	poller.New(store, targets, poller.Options{Logger: logger}).PollAllOnce(context.Background())
	for _, c := range clients {
		c.CloseIdleConnections()
	}
	code := 0
	for _, i := range store.Snapshot(time.Now()).Instances {
		_, _ = fmt.Fprintln(out, i.Name, i.ConnectionLabel())
		if i.Status != state.InstanceStatusHealthy {
			code = 1
		}
	}
	return code
}

// Hide quoted config values and filesystem paths, including nested OS errors.
func safeConfigError(err error) string {
	var pathErr *os.PathError
	message := err.Error()
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		message = strings.ReplaceAll(message, addrErr.Error(), addrErr.Err)
	}
	if errors.As(err, &pathErr) {
		message = strings.ReplaceAll(message, pathErr.Error(), pathErr.Err.Error())
	}
	return regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'[^']*'`).ReplaceAllString(message, "[redacted]")
}

// setupAlerts returns the poller hook and delivery dispatcher, or nil, nil
// (nothing created, no outbound alert traffic possible) when alerts are
// disabled. Plain-http destinations log a startup warning.
func setupAlerts(cfg config.AlertsConfig, logger *slog.Logger) (func(string, time.Time, bool, []metrics.Monitor), *alerts.Dispatcher, error) {
	if !cfg.Enabled {
		return nil, nil, nil
	}
	for _, d := range cfg.Destinations {
		if msg := d.StartupWarning(); msg != "" {
			logger.Warn(msg)
		}
	}
	disp, err := alerts.NewDispatcher(cfg.Destinations, alerts.DispatcherOptions{
		QueueSize:    cfg.QueueSize,
		MaxPerPeriod: cfg.MaxPerPeriod,
		Period:       cfg.Period,
		Logger:       logger,
	})
	if err != nil {
		return nil, nil, err
	}
	logger.Info("webhook alerts enabled", slog.Int("destinations", len(cfg.Destinations)))
	engine := alerts.NewEngine()
	return func(instance string, at time.Time, ok bool, monitors []metrics.Monitor) {
		disp.Submit(engine.Observe(alerts.Observation{Instance: instance, At: at, OK: ok, Monitors: monitors}))
	}, disp, nil
}

// firstRunSetup runs browser first-run setup when the resolved config path
// calls for it. It returns -1 to continue with normal startup (nothing to do,
// or setup just completed in this process) and otherwise the exit code.
func firstRunSetup(logger *slog.Logger, stderr io.Writer, path, dataDirFlag string, optInFlag bool) int {
	abs, err := filepath.Abs(path)
	if err != nil {
		logger.Error("configuration error", "error", err)
		return 1
	}
	dataDir := strings.TrimSpace(dataDirFlag)
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv(EnvDataDir))
	}
	if dataDir != "" {
		if dataDir, err = filepath.Abs(dataDir); err != nil {
			logger.Error("configuration error", "error", err)
			return 1
		}
	}
	run, err := decideSetup(abs, dataDir, optInFlag || envTrue(EnvSetupExistingConfig))
	if err != nil {
		logger.Error("refusing to start", "error", err)
		return 1
	}
	if run == nil {
		return -1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done, err := serveSetup(ctx, logger, *run, stderr)
	if err != nil {
		logger.Error("first-run setup failed", "error", err)
		return 1
	}
	if !done {
		logger.Info("shutting down; first-run setup was not completed")
		return 0
	}
	logger.Info("first-run setup complete; switching to normal operation")
	return -1
}

// healthcheckSetupTarget returns the address and TLS certificate to probe while
// `serve` is in first-run setup mode: the config file does not exist yet, or
// it exists but the operator opted into setting up its missing auth store.
// ok is false for every other state, which keeps the normal config loading.
func healthcheckSetupTarget(cfgPath string) (addr, cert string, ok bool) {
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return "", "", false
	}
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		addr, cert, _, _ := setupRun{path: abs}.listener()
		return addr, cert, true
	}
	if envTrue(EnvSetupExistingConfig) {
		if plan, err := planAdopt(abs); err == nil && plan != nil {
			return plan.listenAddr, plan.tlsCert, true
		}
	}
	return "", "", false
}
