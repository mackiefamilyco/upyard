package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

func TestLogHandlerFormatsTimesAsUTCRFC3339(t *testing.T) {
	// Even when the host/container runs in a non-UTC zone, log records must
	// carry RFC 3339 UTC timestamps with a trailing Z, never a local offset.
	t.Setenv("TZ", "America/Phoenix")
	var buf bytes.Buffer
	logger := slog.New(newLogHandler(&buf, nil))
	loc := time.FixedZone("UTC+7", 7*60*60)
	logger.Info("test message",
		slog.Time("at", time.Date(2026, 12, 29, 19, 0, 0, 0, loc)),
		slog.Time("precise", time.Date(2026, 12, 29, 19, 0, 0, 123456789, loc)),
	)
	out := buf.String()
	timeAttr := regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z`).FindString(out)
	if timeAttr == "" {
		t.Errorf("log output missing RFC 3339 UTC record time: %s", out)
	}
	if !strings.Contains(out, "at=2026-12-29T12:00:00Z") {
		t.Errorf("log output missing converted attribute time: %s", out)
	}
	if !strings.Contains(out, "precise=2026-12-29T12:00:00.123456789Z") {
		t.Errorf("log output dropped sub-second precision: %s", out)
	}
	if strings.Contains(out, "+07:00") || strings.Contains(out, "-07:00") {
		t.Errorf("log output contains a local offset: %s", out)
	}
}

func TestLogHandlerWithLogTimezoneEmitsNumericOffset(t *testing.T) {
	// A configured log_timezone renders RFC 3339 with the explicit numeric
	// offset of that zone at the logged instant, including attribute times.
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("zone database unavailable: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(newLogHandler(&buf, loc))
	// 2026-01-15 is EST (UTC-5) in New York; 2026-07-15 is EDT (UTC-4).
	logger.Info("winter", slog.Time("at", time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)))
	winter := buf.String()
	if !strings.Contains(winter, "at=2026-01-15T07:00:00-05:00") {
		t.Errorf("winter log missing -05:00 offset: %s", winter)
	}
	// The record time is the logging instant (today), not the attribute's
	// instant: it must carry the zone's -05:00 numeric offset, whatever the
	// wall-clock date is.
	if !regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?-05:00`).MatchString(winter) {
		t.Errorf("winter record time missing -05:00 offset: %s", winter)
	}
	if strings.Contains(winter, "Z\"") || strings.Contains(winter, "=2026-01-15T12:00:00") {
		t.Errorf("winter log fell back to UTC rendering: %s", winter)
	}

	buf.Reset()
	logger.Info("summer", slog.Time("at", time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)))
	summer := buf.String()
	if !strings.Contains(summer, "at=2026-07-15T08:00:00-04:00") {
		t.Errorf("summer log missing -04:00 DST offset: %s", summer)
	}
}

func TestWithLogTimezoneKeepsUTCHandlerForDefaultConfig(t *testing.T) {
	cfg := &config.Config{}
	// Zero-value config: both locations nil → the original handler is kept.
	var buf bytes.Buffer
	original := slog.New(newLogHandler(&buf, nil))
	logger := withLogTimezone(&buf, cfg, original)
	if logger != original {
		t.Fatal("withLogTimezone replaced the handler for a config without log_timezone")
	}

	cfgUTC := &config.Config{LogTimezone: "UTC", LogTimezoneLocation: time.UTC}
	logger = withLogTimezone(&buf, cfgUTC, original)
	if logger != original {
		t.Fatal("withLogTimezone replaced the handler for log_timezone UTC")
	}

	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skipf("zone database unavailable: %v", err)
	}
	cfgBerlin := &config.Config{LogTimezone: "Europe/Berlin", LogTimezoneLocation: loc}
	logger = withLogTimezone(&buf, cfgBerlin, original)
	if logger == original {
		t.Fatal("withLogTimezone kept the UTC handler for log_timezone Europe/Berlin")
	}
	logger.Info("dst-check", slog.Time("at", time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)))
	if out := buf.String(); !strings.Contains(out, "at=2026-01-15T13:00:00+01:00") {
		t.Errorf("Berlin log missing +01:00 offset: %s", out)
	}
}

func TestHashPasswordSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"hash-password"}, strings.NewReader("my-secret-passphrase\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("hash-password exit=%d stderr=%q", code, stderr.String())
	}
	hash := strings.TrimSpace(stdout.String())
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash output: %q", hash)
	}
	ok, err := auth.VerifyPassword("my-secret-passphrase", hash)
	if err != nil || !ok {
		t.Fatalf("generated hash did not verify: ok=%v err=%v", ok, err)
	}
}

func TestHashPasswordRejectsPositionalArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"hash-password", "leaked-argv-password"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 when password passed on argv, got %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout on error, got %q", stdout.String())
	}
	if strings.Contains(stderr.String(), "leaked-argv-password") {
		t.Fatalf("stderr leaked positional arg")
	}
}

func TestHashPasswordRejectsEmptyInput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"hash-password"}, strings.NewReader("\n"), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 on empty stdin, got %d", code)
	}
}

func TestAuditFileMissingWarningOnlyForPasswordModeWithoutFile(t *testing.T) {
	passwordCfg := &config.Config{
		Auth: config.AuthConfig{Mode: config.AuthModePassword},
	}
	warn := auditFileMissingWarning(passwordCfg)
	if warn == "" {
		t.Fatal("password mode without audit.file must produce a startup warning")
	}
	for _, want := range []string{"audit.file", "90-day retention floor", "writable path"} {
		if !strings.Contains(warn, want) {
			t.Errorf("warning missing %q: %s", want, warn)
		}
	}

	withFile := &config.Config{
		Auth:  config.AuthConfig{Mode: config.AuthModePassword},
		Audit: config.AuditConfig{File: "/var/lib/upyard/audit/audit.log"},
	}
	if got := auditFileMissingWarning(withFile); got != "" {
		t.Errorf("password mode with audit.file must not warn, got %q", got)
	}
	for _, mode := range []config.AuthMode{config.AuthModeNone, config.AuthModeTrustedProxy} {
		cfg := &config.Config{Auth: config.AuthConfig{Mode: mode}}
		if got := auditFileMissingWarning(cfg); got != "" {
			t.Errorf("auth mode %q without audit.file must not warn, got %q", mode, got)
		}
	}
	if got := auditFileMissingWarning(nil); got != "" {
		t.Errorf("nil config must not warn, got %q", got)
	}
}

func TestUnknownSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"bogus"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 for unknown subcommand, got %d", code)
	}
}

func TestMCPStandaloneStdioSubcommand(t *testing.T) {
	var hits atomic.Int32
	kumaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		_, pass, ok := r.BasicAuth()
		if !ok || pass != "uk2_cli_test_secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte("monitor_status{monitor_id=\"1\",monitor_name=\"Main Site\",monitor_type=\"http\"} 1\n"))
	}))
	defer kumaSrv.Close()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "kuma.key")
	if err := os.WriteFile(keyPath, []byte("uk2_cli_test_secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"instances": [
			{
				"name": "local-kuma",
				"url": "` + kumaSrv.URL + `",
				"api_key_file": "kuma.key",
				"allow_http": true
			}
		]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Two consecutive tool calls should hit Kuma only once (60s cache) and emit only JSON-RPC to stdout.
	stdinData := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_monitors","arguments":{"instance":"local-kuma"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"summary","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := run([]string{"mcp", "-config", cfgPath}, strings.NewReader(stdinData), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("upyard mcp exit=%d stderr=%q", code, stderr.String())
	}

	if hits.Load() != 1 {
		t.Errorf("expected 1 cached poll to Kuma, got %d", hits.Load())
	}
	if strings.Contains(stdout.String(), "uk2_cli_test_secret") || strings.Contains(stderr.String(), "uk2_cli_test_secret") {
		t.Fatal("API key leaked to stdout or stderr")
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC response lines on stdout, got %d:\n%s", len(lines), stdout.String())
	}
	for i, line := range lines {
		var msg map[string]any
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("stdout line %d is not valid JSON (logs must go to stderr): %v (%q)", i, err, line)
		}
	}
	if !strings.Contains(lines[1], "Main Site") {
		t.Errorf("expected monitor name in list_monitors output: %s", lines[1])
	}
}

func TestForbiddenStringsScript(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "forbidden-strings.sh"))
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(filepath.Dir(scriptPath))

	// 1. Repository itself must pass cleanly.
	cmd := exec.Command("bash", scriptPath, repoRoot)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("forbidden-strings.sh failed on repo: %v\n%s", err, string(out))
	}

	// 2. Clean directory with allowed descriptive text and corporate email must pass.
	cleanDir := t.TempDir()
	cleanDoc := "A central dashboard for Uptime Kuma.\nContact: security@" + "steadyharden.com\n"
	if err := os.WriteFile(filepath.Join(cleanDir, "README.md"), []byte(cleanDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("bash", scriptPath, cleanDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("expected clean dir to pass: %v\n%s", err, string(out))
	}

	// 3. Synthetic forbidden fixtures must each fail.
	cases := []struct {
		name    string
		relPath string
		content string
	}{
		{
			name: "forbidden product branding", relPath: "README.md", content: "Upyard" + " Kuma",
		},
		{
			name:    "kuma in SVG brand asset",
			relPath: filepath.Join("assets", "brand", "logo.svg"),
			content: "<svg><title>Uptime " + "Kuma</title></svg>\n",
		},
		{
			name:    "kuma bear image filename",
			relPath: filepath.Join("web", "static", "kuma-bear.png"),
			content: "fake-png",
		},
		{
			name:    "personal email",
			relPath: "notes.txt",
			content: "Maintainer: person" + "@gmail.com\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			p := filepath.Join(d, tc.relPath)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			c := exec.Command("bash", scriptPath, d)
			if out, err := c.CombinedOutput(); err == nil {
				t.Fatalf("expected forbidden-strings.sh to fail for %s, but it passed:\n%s", tc.name, string(out))
			}
		})
	}

	// 4. FORBIDDEN_STRINGS_EXTRA catches private literal without echoing it.
	extraDir := t.TempDir()
	privateLiteral := "private-secret-host-999"
	if err := os.WriteFile(filepath.Join(extraDir, "doc.md"), []byte("host "+privateLiteral+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extraList := filepath.Join(t.TempDir(), "extra.txt")
	if err := os.WriteFile(extraList, []byte("  \n  "+privateLiteral+"\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extraCmd := exec.Command("bash", scriptPath, extraDir)
	extraCmd.Env = append(os.Environ(), "FORBIDDEN_STRINGS_EXTRA="+extraList)
	out, err := extraCmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected FORBIDDEN_STRINGS_EXTRA match to fail")
	}
	if strings.Contains(string(out), privateLiteral) {
		t.Fatalf("FORBIDDEN_STRINGS_EXTRA leaked private literal in output: %s", string(out))
	}

	// 5. Skip nested checkouts with either kind of Git marker.
	skipDir := t.TempDir()
	for _, name := range []string{"clone", "worktree"} {
		dir := filepath.Join(skipDir, "local", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, ".git")
		if name == "clone" {
			if err := os.Mkdir(marker, 0o755); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(marker, []byte("gitdir: elsewhere\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("https://upyard"+".com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(skipDir, "doc.md"), []byte("clean  text"), 0o600); err != nil {
		t.Fatal(err)
	}
	skipCmd := exec.Command("bash", scriptPath, skipDir)
	skipCmd.Env = extraCmd.Env
	if out, err := skipCmd.CombinedOutput(); err != nil {
		t.Fatalf("expected nested checkouts and whitespace-only rules to be skipped: %v\n%s", err, out)
	}

}

// TestForbiddenInternalName covers the internal-sibling-product check added to
// forbidden-strings. The name is assembled from fragments so this file never
// contains it, mirroring how the scanner defines its pattern.
func TestForbiddenInternalName(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "forbidden-strings.sh"))
	if err != nil {
		t.Fatal(err)
	}
	internal := "harde" + "nwatch"
	write := func(t *testing.T, dir, name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(t *testing.T, dir string) ([]byte, error) {
		t.Helper()
		return exec.Command("bash", scriptPath, dir).CombinedOutput()
	}

	// 1. Working-tree detection: the joined name and separated variants fail
	// without the diagnostics ever echoing the name.
	variants := []string{
		internal,
		"harde" + "n" + "-" + "watch",
		"harde" + "n" + "_" + "watch",
		"harde" + "n" + "." + "watch",
		"harde" + "n" + " " + "watch",
		"Harde" + "n" + "\t" + "Watch",
	}
	for i, variant := range variants {
		t.Run("variant-"+strconv.Itoa(i), func(t *testing.T) {
			d := t.TempDir()
			write(t, d, "notes.txt", "token "+variant+" here\n")
			out, err := scan(t, d)
			if err == nil {
				t.Fatalf("expected variant %d to fail, but the scan passed:\n%s", i, out)
			}
			if strings.Contains(string(out), internal) {
				t.Fatalf("diagnostics leaked the internal name for variant %d: %s", i, out)
			}
		})
	}

	// 2. Fragments on their own stay clean.
	d := t.TempDir()
	write(t, d, "notes.txt", "only harde and nwatch, far apart\n")
	if out, err := scan(t, d); err != nil {
		t.Fatalf("fragments alone must pass: %v\n%s", err, out)
	}

	// 3. The scanner's own files are not exempt from the internal-name check.
	selfDir := t.TempDir()
	write(t, selfDir, filepath.Join("scripts", "forbidden-strings.py"), "# mentions "+internal+"\n")
	if out, err := scan(t, selfDir); err == nil {
		t.Fatalf("expected the internal name inside the scanner's own path to fail:\n%s", out)
	}

	// 4. The scanner's own files keep their exemption for the older generic
	// patterns (the literal list names a public product word on purpose).
	genericDir := t.TempDir()
	write(t, genericDir, filepath.Join("scripts", "forbidden-strings.txt"), "Kuma"+"Watch\n")
	if out, err := scan(t, genericDir); err != nil {
		t.Fatalf("generic-pattern exemption for the scanner's own files must stay: %v\n%s", err, out)
	}
}

func TestHealthcheckSubcommand(t *testing.T) {
	// 1. Healthy HTTP server -> exit 0.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/healthz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer okSrv.Close()

	u, err := url.Parse(okSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "kuma.key")
	if err := os.WriteFile(keyPath, []byte("uk2_health_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"listen_addr": "` + u.Host + `",
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"healthcheck", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("healthcheck exit=%d stderr=%q, want 0", code, stderr.String())
	}

	// 2. Unhealthy HTTP 503 server -> exit 1.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()
	badU, _ := url.Parse(badSrv.URL)
	t.Setenv("UPYARD_LISTEN_ADDR", badU.Host)
	stderr.Reset()
	if code := run([]string{"healthcheck", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("healthcheck on 503 exit=%d, want 1", code)
	}

	// 3. TLS server with tls_cert_file -> exit 0.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tlsSrv.Close()
	tlsU, _ := url.Parse(tlsSrv.URL)
	certPath := filepath.Join(dir, "server.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	// Verify TLS config helper works directly against tlsSrv.
	tlsCfg, err := healthcheckTLSConfig(certPath)
	if err != nil {
		t.Fatalf("healthcheckTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatal("healthcheck must require TLS 1.3")
	}
	if tlsCfg.InsecureSkipVerify {
		t.Fatal("healthcheckTLSConfig must not set InsecureSkipVerify")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	resp, err := client.Get("https://" + tlsU.Host + "/healthz")
	if err != nil {
		t.Fatalf("TLS healthcheck request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("TLS healthcheck status = %d, want 200", resp.StatusCode)
	}

	// 4. Loopback address mapping cases.
	for _, tc := range []struct{ in, want string }{
		{"0.0.0.0:8080", "127.0.0.1:8080"},
		{":8080", "127.0.0.1:8080"},
		{"localhost:8080", "127.0.0.1:8080"},
		{"127.0.0.1:9090", "127.0.0.1:9090"},
		{"[::]:8080", "[::1]:8080"},
		{"[::1]:8080", "[::1]:8080"},
		{"192.168.1.5:8080", "127.0.0.1:8080"},
	} {
		got, err := healthcheckLoopbackAddr(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("healthcheckLoopbackAddr(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestAdminResetPasswordHashFileAndStoreFile(t *testing.T) {
	origHasher := adminHashPassword
	adminHashPassword = func(pw string) (string, error) {
		return auth.HashPasswordWithParams(pw, auth.Argon2Params{
			Memory:      1024,
			Iterations:  1,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		})
	}
	t.Cleanup(func() { adminHashPassword = origHasher })

	initialHash, err := adminHashPassword("old-password-1")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("reset password_hash_file creates backup and logs without secrets", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "kuma.key")
		hashPath := filepath.Join(dir, "password.hash")
		cfgPath := filepath.Join(dir, "config.json")
		if err := os.WriteFile(keyPath, []byte("uk2_admin_test_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hashPath, []byte(initialHash+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgJSON := `{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"password_hash_file": "password.hash"
			},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		newPass := "BrandNewSuperSecretPassphrase99!"
		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "admin", "-config", cfgPath}, strings.NewReader(newPass+"\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("reset-password exit=%d stderr=%q", code, stderr.String())
		}

		// Verify new hash written with mode 0600 and verifies newPass.
		info, err := os.Stat(hashPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("hash file mode = %04o, want 0600", info.Mode().Perm())
		}
		updatedRaw, err := os.ReadFile(hashPath)
		if err != nil {
			t.Fatal(err)
		}
		updatedHash := strings.TrimSpace(string(updatedRaw))
		if ok, err := auth.VerifyPassword(newPass, updatedHash); err != nil || !ok {
			t.Fatalf("updated hash did not verify new password: ok=%v err=%v", ok, err)
		}
		if ok, _ := auth.VerifyPassword("old-password-1", updatedHash); ok {
			t.Fatal("old password should no longer verify")
		}

		// Verify backup exists with mode 0600 and contains original hash.
		backups, err := filepath.Glob(hashPath + ".bak-*")
		if err != nil || len(backups) != 1 {
			t.Fatalf("expected 1 backup file, got %v (err=%v)", backups, err)
		}
		bakInfo, err := os.Stat(backups[0])
		if err != nil {
			t.Fatal(err)
		}
		if bakInfo.Mode().Perm() != 0o600 {
			t.Errorf("backup mode = %04o, want 0600", bakInfo.Mode().Perm())
		}
		bakRaw, err := os.ReadFile(backups[0])
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(bakRaw)) != initialHash {
			t.Errorf("backup content does not match original hash")
		}

		// Verify log contains timestamp, username, action, and NEVER password or hash.
		combined := stdout.String() + "\n" + stderr.String()
		for _, want := range []string{"time=", "action=reset-password", "username=admin"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr log missing %q: %q", want, stderr.String())
			}
		}
		for _, secretStr := range []string{newPass, updatedHash, initialHash, "$argon2id$"} {
			if strings.Contains(combined, secretStr) {
				t.Errorf("output leaked secret %q", secretStr)
			}
		}
	})

	t.Run("reset store_file preserves future fields and creates backup", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "kuma.key")
		storePath := filepath.Join(dir, "auth.json")
		cfgPath := filepath.Join(dir, "config.json")
		if err := os.WriteFile(keyPath, []byte("uk2_admin_test_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		initialStore := `{
			"version": 1,
			"future_top": "keep-me",
			"users": [
				{
					"username": "ops",
					"password": {"algo": "argon2id", "hash": "` + initialHash + `"},
					"passkeys": [{"id": "pk1"}],
					"totp": {"enabled": false},
					"recovery_codes": []
				}
			]
		}`
		if err := os.WriteFile(storePath, []byte(initialStore), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgJSON := `{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"username": "ops",
				"store_file": "auth.json"
			},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "ops", "-config", cfgPath}, strings.NewReader("new-ops-pass\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("reset-password store_file exit=%d stderr=%q", code, stderr.String())
		}

		doc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatalf("LoadFile after reset: %v", err)
		}
		if ok, err := doc.VerifyCredentials("ops", "new-ops-pass"); err != nil || !ok {
			t.Fatalf("new password failed to verify in store: ok=%v err=%v", ok, err)
		}
		if _, ok := doc.Extra["future_top"]; !ok {
			t.Errorf("future_top field was not preserved across reset")
		}
		if !strings.Contains(string(doc.Users[0].Passkeys), "pk1") {
			t.Errorf("passkeys were not preserved across reset: %s", string(doc.Users[0].Passkeys))
		}
	})

	t.Run("rejects unknown user and positional password arg", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "kuma.key")
		hashPath := filepath.Join(dir, "password.hash")
		cfgPath := filepath.Join(dir, "config.json")
		if err := os.WriteFile(keyPath, []byte("uk2_admin_test_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hashPath, []byte(initialHash+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgJSON := `{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"password_hash_file": "password.hash"
			},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "nobody", "-config", cfgPath}, strings.NewReader("new-pass\n"), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("unknown user exit=%d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "user not found") {
			t.Errorf("expected user not found log, got %q", stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = run([]string{"admin", "reset-password", "--user", "admin", "-config", cfgPath, "leaked-argv-pass"}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("positional arg exit=%d, want 2", code)
		}
		if strings.Contains(stderr.String(), "leaked-argv-pass") || strings.Contains(stdout.String(), "leaked-argv-pass") {
			t.Fatalf("positional arg leaked in output")
		}
	})

	t.Run("seeds store_file on first reset and rejects password_hash_env in-place reset", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "kuma.key")
		hashPath := filepath.Join(dir, "password.hash")
		storePath := filepath.Join(dir, "auth.json")
		cfgPath := filepath.Join(dir, "config.json")
		if err := os.WriteFile(keyPath, []byte("uk2_admin_test_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hashPath, []byte(initialHash+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgJSON := `{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"username": "admin",
				"store_file": "auth.json",
				"password_hash_file": "password.hash"
			},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "admin", "-config", cfgPath}, strings.NewReader("seeded-new-pass\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("seed store_file reset exit=%d stderr=%q", code, stderr.String())
		}
		doc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatalf("LoadFile(seeded store): %v", err)
		}
		if ok, err := doc.VerifyCredentials("admin", "seeded-new-pass"); err != nil || !ok {
			t.Fatalf("seeded store verify failed: ok=%v err=%v", ok, err)
		}

		// Env-only password config cannot be modified in place.
		envCfgPath := filepath.Join(dir, "config-env.json")
		envCfgJSON := `{
			"listen_addr": "0.0.0.0:8080",
			"auth": {
				"mode": "password",
				"password_hash_env": "TEST_ADMIN_PW_HASH"
			},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(envCfgPath, []byte(envCfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TEST_ADMIN_PW_HASH", initialHash)
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"admin", "reset-password", "--user", "admin", "-config", envCfgPath}, strings.NewReader("new-pass\n"), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("env-only reset exit=%d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "password_hash_env") {
			t.Errorf("expected password_hash_env guidance, got %q", stderr.String())
		}
	})
}

func TestAdminRemovePasskeysAndDisable2FA(t *testing.T) {
	origHasher := adminHashPassword
	adminHashPassword = func(pw string) (string, error) {
		return auth.HashPasswordWithParams(pw, auth.Argon2Params{
			Memory:      1024,
			Iterations:  1,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		})
	}
	t.Cleanup(func() { adminHashPassword = origHasher })

	t.Run("remove-passkeys removes all passkeys, creates backup, and logs without secrets", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "kuma.key")
		storePath := filepath.Join(dir, "auth.json")
		cfgPath := filepath.Join(dir, "config.json")
		pwHash, err := adminHashPassword("keep-this-password")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, []byte("uk2_admin_pk_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		initialStore := `{
			"version": 1,
			"future_top": "preserve-me",
			"users": [
				{
					"username": "admin",
					"password": {"algo": "argon2id", "hash": "` + pwHash + `"},
					"passkeys": [
						{"id": "Y3JlZC1h", "name": "YubiKey 5", "public_key": "cHVibGljLWtleS1zZWNyZXQtMQ", "sign_count": 4},
						{"id": "Y3JlZC1i", "name": "Laptop", "public_key": "cHVibGljLWtleS1zZWNyZXQtMg", "sign_count": 0}
					],
					"totp": {"enabled": false},
					"recovery_codes": []
				}
			]
		}`
		if err := os.WriteFile(storePath, []byte(initialStore), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgJSON := `{
			"listen_addr": "127.0.0.1:8080",
			"auth": {
				"mode": "password",
				"username": "admin",
				"store_file": "auth.json",
				"passkeys": {
					"enabled": true,
					"rp_id": "localhost",
					"rp_origins": ["http://localhost:8080"]
				}
			},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "remove-passkeys", "--user", "admin", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("remove-passkeys exit=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), `Removed 2 passkey(s) for user "admin"`) {
			t.Errorf("unexpected stdout: %q", stdout.String())
		}

		// Verify store updated with 0600, 0 passkeys, password and future fields preserved.
		info, err := os.Stat(storePath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("store mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
		doc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatalf("LoadFile after remove-passkeys: %v", err)
		}
		pks, err := doc.ListPasskeys("admin")
		if err != nil || len(pks) != 0 {
			t.Fatalf("expected 0 passkeys remaining, got %d (err=%v)", len(pks), err)
		}
		if ok, err := doc.VerifyCredentials("admin", "keep-this-password"); err != nil || !ok {
			t.Fatalf("password should still verify after remove-passkeys: ok=%v err=%v", ok, err)
		}
		if _, ok := doc.Extra["future_top"]; !ok {
			t.Errorf("future_top was not preserved")
		}

		// Verify 0600 backup created before rewrite.
		backups, err := filepath.Glob(storePath + ".bak-*")
		if err != nil || len(backups) != 1 {
			t.Fatalf("expected 1 backup file, got %v (err=%v)", backups, err)
		}
		bakInfo, err := os.Stat(backups[0])
		if err != nil || bakInfo.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %v (err=%v), want 0600", bakInfo.Mode().Perm(), err)
		}

		// Verify audit log contains timestamp, action, username, and NEVER secrets.
		for _, want := range []string{"time=", "action=remove-passkeys", "username=admin", "removed=2"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr log missing %q: %q", want, stderr.String())
			}
		}
		combined := stdout.String() + "\n" + stderr.String()
		for _, secretStr := range []string{pwHash, "$argon2id$", "cHVibGljLWtleS1zZWNyZXQtMQ", "Y3JlZC1h"} {
			if strings.Contains(combined, secretStr) {
				t.Errorf("output leaked secret %q", secretStr)
			}
		}

		// Running again with 0 passkeys is idempotent (exit 0, no new backup).
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"admin", "remove-passkeys", "--user", "admin", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 || !strings.Contains(stdout.String(), "No passkeys registered") {
			t.Fatalf("second remove-passkeys: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}

		// Unknown user fails with exit 1.
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"admin", "remove-passkeys", "--user", "ghost", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "user not found") {
			t.Fatalf("unknown user remove-passkeys: exit=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("disable-2fa disables TOTP and clears recovery codes with backup and secret-free logs", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "kuma.key")
		storePath := filepath.Join(dir, "auth.json")
		storeKeyPath := filepath.Join(dir, "store.key")
		cfgPath := filepath.Join(dir, "config.json")
		pwHash, err := adminHashPassword("keep-password-after-disable")
		if err != nil {
			t.Fatal(err)
		}
		rawStoreKey := bytes.Repeat([]byte{0x33}, 32)
		totpSecret, err := auth.GenerateTOTPSecret()
		if err != nil {
			t.Fatal(err)
		}
		encSecret, err := auth.EncryptTOTPSecret(rawStoreKey, "admin", totpSecret)
		if err != nil {
			t.Fatal(err)
		}
		_, recoveryHashes, err := auth.GenerateRecoveryCodes(10)
		if err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(keyPath, []byte("uk2_admin_2fa_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(storeKeyPath, []byte("3333333333333333333333333333333333333333333333333333333333333333\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		initialStore := `{
			"version": 1,
			"future_top": "preserve-2fa-test",
			"users": [
				{
					"username": "admin",
					"password": {"algo": "argon2id", "hash": "` + pwHash + `"},
					"passkeys": [
						{"id": "Y3JlZC1rZWVw", "name": "Keep Key", "public_key": "cHVibGljLWtleS1rZWVw", "sign_count": 2}
					],
					"totp": {
						"enabled": true,
						"algo": "SHA1",
						"digits": 6,
						"period": 30,
						"issuer": "Upyard",
						"secret_enc": "` + encSecret + `"
					},
					"recovery_codes": [
						{"hash": "` + recoveryHashes[0] + `"},
						{"hash": "` + recoveryHashes[1] + `"}
					]
				}
			]
		}`
		if err := os.WriteFile(storePath, []byte(initialStore), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgJSON := `{
			"listen_addr": "127.0.0.1:8080",
			"auth": {
				"mode": "password",
				"username": "admin",
				"store_file": "auth.json",
				"store_key_file": "store.key"
			},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		t.Run("quick-start recovery", func(t *testing.T) {
			volume := t.TempDir()
			if err := os.Chmod(volume, 0700); err != nil {
				t.Fatal(err)
			}
			v, err := config.LockVolume(volume)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := config.QuickStart(v, func() (string, error) { return "original-passphrase", nil })
			if closeErr := v.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			keyData, err := os.ReadFile(filepath.Join(volume, "store.key"))
			if err != nil {
				t.Fatal(err)
			}
			key, err := hex.DecodeString(strings.TrimSpace(string(keyData)))
			if err != nil {
				t.Fatal(err)
			}
			encrypted, err := auth.EncryptTOTPSecret(key, "admin", totpSecret)
			if err != nil {
				t.Fatal(err)
			}
			initialStore := strings.Replace(initialStore, encSecret, encrypted, 1)
			if err := os.WriteFile(cfg.Auth.StoreFile, []byte(initialStore), 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"--quick-start", "--user", "admin"}
			if runAdminRemovePasskeys(args, "", volume, io.Discard, io.Discard) != 0 {
				t.Fatal("remove-passkeys failed")
			}
			doc, err := authstore.LoadFile(cfg.Auth.StoreFile)
			if err != nil || len(doc.Users[0].Passkeys) > 4 || !doc.HasTOTPEnabled("admin") {
				t.Fatal("unexpected passkey recovery state")
			}
			if runAdminDisable2FA(args, "", volume, io.Discard, io.Discard) != 0 {
				t.Fatal("disable-2fa failed")
			}
			doc, err = authstore.LoadFile(cfg.Auth.StoreFile)
			if err != nil || doc.HasTOTPEnabled("admin") {
				t.Fatal("2FA still enabled")
			}
			if n, err := doc.RecoveryCodeCount("admin"); err != nil || n != 0 {
				t.Fatal("recovery codes remain")
			}
		})
		code := run([]string{"admin", "disable-2fa", "--user", "admin", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("disable-2fa exit=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), `Disabled two-factor authentication and cleared recovery codes for user "admin"`) {
			t.Errorf("unexpected stdout: %q", stdout.String())
		}

		// Verify store written with mode 0600, TOTP disabled, recovery codes cleared, password & passkeys & future fields preserved.
		info, err := os.Stat(storePath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("store mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
		doc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatalf("LoadFile after disable-2fa: %v", err)
		}
		if doc.HasTOTPEnabled("admin") {
			t.Fatal("TOTP should be disabled after disable-2fa")
		}
		if cnt, err := doc.RecoveryCodeCount("admin"); err != nil || cnt != 0 {
			t.Fatalf("expected 0 recovery codes remaining, got %d (err=%v)", cnt, err)
		}
		if pks, err := doc.ListPasskeys("admin"); err != nil || len(pks) != 1 {
			t.Fatalf("expected passkey to be preserved, got %d (err=%v)", len(pks), err)
		}
		if ok, err := doc.VerifyCredentials("admin", "keep-password-after-disable"); err != nil || !ok {
			t.Fatalf("password should still verify after disable-2fa: ok=%v err=%v", ok, err)
		}
		if _, ok := doc.Extra["future_top"]; !ok {
			t.Errorf("future_top was not preserved")
		}

		// Verify 0600 backup created before rewrite.
		backups, err := filepath.Glob(storePath + ".bak-*")
		if err != nil || len(backups) != 1 {
			t.Fatalf("expected 1 backup file, got %v (err=%v)", backups, err)
		}
		bakInfo, err := os.Stat(backups[0])
		if err != nil || bakInfo.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %v (err=%v), want 0600", bakInfo.Mode().Perm(), err)
		}

		// Verify audit log contains timestamp, action, username, and NEVER secrets.
		for _, want := range []string{"time=", "action=disable-2fa", "username=admin", "recovery_codes_cleared=2"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr log missing %q: %q", want, stderr.String())
			}
		}
		combined := stdout.String() + "\n" + stderr.String()
		for _, secretStr := range []string{pwHash, "$argon2id$", totpSecret, encSecret, recoveryHashes[0], "3333333333333333"} {
			if strings.Contains(combined, secretStr) {
				t.Errorf("output leaked secret %q", secretStr)
			}
		}

		// Running again is idempotent (exit 0, no new backup).
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"admin", "disable-2fa", "--user", "admin", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 || !strings.Contains(stdout.String(), "not enabled") {
			t.Fatalf("second disable-2fa: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}

		// Unknown user fails with exit 1.
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"admin", "disable-2fa", "--user", "ghost", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "user not found") {
			t.Fatalf("unknown user disable-2fa: exit=%d stderr=%q", code, stderr.String())
		}
	})
}

// TestAdminResetsAuditWhoAndForcePasswordChange covers the Release 0 hardening
// requirements for local CLI recovery: every admin mutation appends an
// append-only audit event recording WHO (OS user/uid, container detection) and
// WHEN, reset-password forces a password change at next login while preserving
// 2FA/passkeys, and no secrets ever appear in stdout/stderr or the audit log.
func TestAdminResetsAuditWhoAndForcePasswordChange(t *testing.T) {
	origHasher := adminHashPassword
	adminHashPassword = func(pw string) (string, error) {
		return auth.HashPasswordWithParams(pw, auth.Argon2Params{
			Memory:      1024,
			Iterations:  1,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		})
	}
	t.Cleanup(func() { adminHashPassword = origHasher })

	initialHash, err := adminHashPassword("old-password-1")
	if err != nil {
		t.Fatal(err)
	}

	setup := func(t *testing.T) (cfgPath, storePath, auditPath string) {
		t.Helper()
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "kuma.key")
		storeKeyPath := filepath.Join(dir, "store.key")
		storePath = filepath.Join(dir, "auth.json")
		auditPath = filepath.Join(dir, "audit.log")
		cfgPath = filepath.Join(dir, "config.json")
		if err := os.WriteFile(keyPath, []byte("uk2_admin_test_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		storeKey := make([]byte, auth.StoreKeyBytes)
		for i := range storeKey {
			storeKey[i] = byte(i + 1)
		}
		if err := os.WriteFile(storeKeyPath, []byte(hex.EncodeToString(storeKey)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		encSecret, err := auth.EncryptTOTPSecret(storeKey, "ops", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
		if err != nil {
			t.Fatal(err)
		}
		initialStore := `{
			"version": 1,
			"users": [
				{
					"username": "ops",
					"password": {"algo": "argon2id", "hash": "` + initialHash + `"},
					"passkeys": [{"id": "pk1", "public_key": "FAKE"}],
					"totp": {"enabled": true, "secret_enc": "` + encSecret + `", "digits": 6, "period": 30},
					"recovery_codes": ["aaaaaaaaaaaaaaaaaaaa"]
				}
			]
		}`
		if err := os.WriteFile(storePath, []byte(initialStore), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgJSON := `{
			"listen_addr": "127.0.0.1:8080",
			"auth": {"mode": "password", "username": "ops", "store_file": "auth.json", "store_key_file": "store.key"},
			"audit": {"file": "audit.log", "retention_days": 90},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		return cfgPath, storePath, auditPath
	}

	readAuditEvents := func(t *testing.T, auditPath string) []map[string]any {
		t.Helper()
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		var events []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line == "" {
				continue
			}
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("audit line is not JSON: %v", err)
			}
			events = append(events, ev)
		}
		return events
	}

	assertActor := func(t *testing.T, ev map[string]any) {
		t.Helper()
		actor, ok := ev["actor"].(map[string]any)
		if !ok {
			t.Fatalf("audit event missing actor: %v", ev)
		}
		if _, ok := actor["os_uid"].(float64); !ok {
			t.Errorf("audit actor missing os_uid: %v", actor)
		}
		if _, ok := actor["in_container"].(bool); !ok {
			t.Errorf("audit actor missing in_container: %v", actor)
		}
		if ts, ok := ev["timestamp"].(string); !ok || ts == "" {
			t.Errorf("audit event missing timestamp: %v", ev)
		}
	}

	t.Run("reset-password forces change, preserves 2FA and passkeys, audits actor", func(t *testing.T) {
		cfgPath, storePath, auditPath := setup(t)
		newPass := "CLI-reset-temp-pass-123!"
		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "ops", "-config", cfgPath}, strings.NewReader(newPass+"\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("reset-password exit=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "must set a new password at next login") {
			t.Errorf("stdout should announce forced password change: %q", stdout.String())
		}

		doc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if !doc.MustChangePassword("ops") {
			t.Error("reset-password must set must_change_password flag")
		}
		if ok, err := doc.VerifyCredentials("ops", newPass); err != nil || !ok {
			t.Fatalf("new password must verify: ok=%v err=%v", ok, err)
		}
		// 2FA, recovery codes, and passkeys must survive reset-password.
		if !strings.Contains(string(doc.Users[0].Passkeys), "pk1") {
			t.Errorf("reset-password removed passkeys: %s", doc.Users[0].Passkeys)
		}
		cred, err := doc.GetTOTP("ops")
		if err != nil || cred == nil || !cred.Enabled {
			t.Errorf("reset-password removed TOTP 2FA: cred=%v err=%v", cred, err)
		}
		if n, err := doc.RecoveryCodeCount("ops"); err != nil || n != 1 {
			t.Errorf("reset-password removed recovery codes: n=%d err=%v", n, err)
		}

		events := readAuditEvents(t, auditPath)
		var sawReset bool
		for _, ev := range events {
			if ev["event"] == "cli_reset_password" {
				sawReset = true
				assertActor(t, ev)
				if ev["outcome"] != "success" {
					t.Errorf("reset outcome = %v, want success", ev["outcome"])
				}
				details, _ := ev["details"].(map[string]any)
				if details["must_change_password"] != true {
					t.Errorf("audit details missing must_change_password=true: %v", details)
				}
			}
		}
		if !sawReset {
			t.Errorf("audit log missing cli_reset_password event: %v", events)
		}

		// No secrets anywhere in stdout/stderr/audit file.
		auditRaw, _ := os.ReadFile(auditPath)
		combined := stdout.String() + stderr.String() + string(auditRaw)
		for _, secretStr := range []string{newPass, "old-password-1", "uk2_admin_test_key", "FAKE", "$argon2id$", "aaaaaaaaaaaaaaaaaaaa"} {
			if strings.Contains(combined, secretStr) {
				t.Errorf("secret leaked in CLI output or audit log: %q", secretStr)
			}
		}

		info, err := os.Stat(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("audit file mode = %04o, want 0600", info.Mode().Perm())
		}
	})

	t.Run("remove-passkeys and disable-2fa audit actor and never print secrets", func(t *testing.T) {
		cfgPath, storePath, auditPath := setup(t)

		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "remove-passkeys", "--user", "ops", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("remove-passkeys exit=%d stderr=%q", code, stderr.String())
		}
		doc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if len(doc.Users[0].Passkeys) > 4 { // "null" or "[]" means removed
			t.Errorf("passkeys not removed: %s", doc.Users[0].Passkeys)
		}

		code = run([]string{"admin", "disable-2fa", "--user", "ops", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("disable-2fa exit=%d stderr=%q", code, stderr.String())
		}
		doc, err = authstore.LoadFile(storePath)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := doc.GetTOTP("ops")
		if err != nil || (cred != nil && cred.Enabled) {
			t.Errorf("TOTP not disabled: cred=%v err=%v", cred, err)
		}
		if n, err := doc.RecoveryCodeCount("ops"); err != nil || n != 0 {
			t.Errorf("recovery codes not cleared: n=%d err=%v", n, err)
		}

		events := readAuditEvents(t, auditPath)
		var sawRemove, sawDisable bool
		for _, ev := range events {
			switch ev["event"] {
			case "cli_remove_passkeys":
				sawRemove = true
				assertActor(t, ev)
			case "cli_disable_2fa":
				sawDisable = true
				assertActor(t, ev)
				details, _ := ev["details"].(map[string]any)
				if details["changed"] != true {
					t.Errorf("disable-2fa audit details missing changed=true: %v", details)
				}
			}
		}
		if !sawRemove {
			t.Errorf("audit log missing cli_remove_passkeys event: %v", events)
		}
		if !sawDisable {
			t.Errorf("audit log missing cli_disable_2fa event: %v", events)
		}

		auditRaw, _ := os.ReadFile(auditPath)
		combined := stdout.String() + stderr.String() + string(auditRaw)
		for _, secretStr := range []string{"uk2_admin_test_key", "FAKE", "$argon2id$", "aaaaaaaaaaaaaaaaaaaa"} {
			if strings.Contains(combined, secretStr) {
				t.Errorf("secret leaked in CLI output or audit log: %q", secretStr)
			}
		}
	})

	t.Run("unknown user reset failure is audited with actor", func(t *testing.T) {
		cfgPath, _, auditPath := setup(t)
		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "ghost", "-config", cfgPath}, strings.NewReader("some-pass\n"), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("unknown user exit=%d, want 1", code)
		}
		events := readAuditEvents(t, auditPath)
		var sawFailure bool
		for _, ev := range events {
			if ev["event"] == "cli_reset_password" && ev["outcome"] == "failure" {
				sawFailure = true
				assertActor(t, ev)
			}
		}
		if !sawFailure {
			t.Errorf("audit log missing failed cli_reset_password event: %v", events)
		}
	})
}

func TestForbiddenHistory(t *testing.T) {
	dir := t.TempDir()
	// Simulate a deleted file without modifying the repository.
	fakeGit := `#!/bin/sh
case "$1" in
rev-parse) echo "$SHALLOW";;
rev-list) echo abc123;;
ls-tree) printf '100644 blob def456\tdeleted.txt\000';;
cat-file) echo synthetic-history-marker;;
*) exit 2;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(fakeGit), 0700); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(dir, "list")
	if err := os.WriteFile(list, []byte("synthetic-history-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	for shallow, want := range map[string]string{"true": "complete clone", "false": "abc123 'deleted.txt'"} {
		cmd := exec.Command("bash", "../../scripts/forbidden-strings.sh", "--history", dir)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "SHALLOW="+shallow, "FORBIDDEN_STRINGS_EXTRA="+list)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), want) || strings.Contains(string(out), "synthetic-history-marker") {
			t.Fatal("history scan failed to enforce policy", shallow)
		}
	}
}

// TestForbiddenInternalNameHistory exercises --history against real
// repositories: HEAD must be checked even when another branch lists the same
// blob first, while old history containing the name with a clean HEAD passes.
func TestForbiddenInternalNameHistory(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "forbidden-strings.sh"))
	if err != nil {
		t.Fatal(err)
	}
	internal := "harde" + "nwatch"
	write := func(t *testing.T, dir, name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(t *testing.T, dir string, env []string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	commitAt := func(t *testing.T, dir, date, msg string) {
		t.Helper()
		env := []string{"GIT_AUTHOR_DATE=" + date, "GIT_COMMITTER_DATE=" + date}
		git(t, dir, env, "add", "-A")
		git(t, dir, env, "commit", "-m", msg)
	}
	initRepo := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		git(t, dir, nil, "init", "-b", "master")
		git(t, dir, nil, "config", "user.name", "Upyard Tests")
		git(t, dir, nil, "config", "user.email", "tests@steadyharden.com")
		return dir
	}
	historyScan := func(t *testing.T, dir string) ([]byte, error) {
		t.Helper()
		return exec.Command("bash", scriptPath, "--history", dir).CombinedOutput()
	}

	// 1. A newer commit on another branch carries the same blob as HEAD, so
	// history() deduplicates and never attributes it to HEAD; the dedicated
	// HEAD scan must still catch the name.
	repo := initRepo(t)
	write(t, repo, "notes.txt", "mentions "+internal+"\n")
	write(t, repo, "clean.txt", "clean\n")
	commitAt(t, repo, "2026-12-20T00:00:00", "add notes")
	git(t, repo, nil, "checkout", "-b", "other")
	write(t, repo, "other.txt", "other branch\n")
	commitAt(t, repo, "2026-12-21T00:00:00", "newer other-branch commit")
	git(t, repo, nil, "checkout", "master")
	out, err := historyScan(t, repo)
	if err == nil {
		t.Fatalf("--history passed although HEAD contains the internal name:\n%s", out)
	}
	if !strings.Contains(string(out), "HEAD") || strings.Contains(string(out), internal) {
		t.Fatalf("unexpected --history output: %s", out)
	}

	// 2. The name only exists in old history and HEAD is clean: --history
	// passes because pre-existing commits are never rewritten.
	repo = initRepo(t)
	write(t, repo, "legacy.txt", "old "+internal+" mention\n")
	commitAt(t, repo, "2026-12-20T00:00:00", "legacy name")
	git(t, repo, nil, "rm", "-q", "legacy.txt")
	write(t, repo, "clean.txt", "clean\n")
	commitAt(t, repo, "2026-12-21T00:00:00", "clean head")
	if out, err := historyScan(t, repo); err != nil {
		t.Fatalf("clean HEAD with the name only in old history must pass: %v\n%s", err, out)
	}
}

func TestQuickStartRejectsExplicitConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	invalid := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(invalid, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvConfigPath, missing)
	for _, args := range [][]string{{"--quick-start"}, {"--quick-start", "--config", invalid}} {
		var buf bytes.Buffer
		if runServe(args, nil, &buf) != 2 || !strings.Contains(buf.String(), "cannot be combined") {
			t.Fatal("explicit config did not fail closed")
		}
	}
	if data, err := os.ReadFile(invalid); err != nil || string(data) != "{}" {
		t.Fatal("modified explicit file")
	}
}

func TestQuickStartPasswordStaysOutOfLogs(t *testing.T) {
	t.Setenv("UPYARD_INSTANCES", "[]")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	volume, err := config.LockVolume(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = volume.Close() }()
	var logs bytes.Buffer
	pw := rand.Text()
	input := strings.NewReader(pw + "\n")
	read := func() (string, error) { return readPasswordFromStdin(input, &logs) }
	if _, err := config.QuickStart(volume, read); err != nil || logs.Len() != 0 {
		t.Fatal("initialization failed or produced unexpected output")
	}
	if _, err := config.QuickStart(volume, read); err != nil || strings.Contains(logs.String(), pw) {
		t.Fatal("restart failed or logged password")
	}
}

func TestQuickStartReset(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reset := func() int {
		var out, diagnostics bytes.Buffer
		return runAdminResetPassword([]string{"--quick-start", "--user", "admin"}, "", dir, strings.NewReader("replacement-passphrase\n"), &out, &diagnostics)
	}
	if reset() == 0 {
		t.Fatal("reset initialized empty volume")
	}
	v, err := config.LockVolume(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.QuickStart(v, func() (string, error) { return "original-passphrase", nil })
	if err != nil {
		t.Fatal(err)
	}
	key := func() string {
		b, e := os.ReadFile(filepath.Join(dir, "store.key"))
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	before := key()
	if reset() == 0 {
		t.Fatal("ignored volume lock")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if reset() != 0 || key() != before {
		t.Fatal("reset failed or changed key")
	}
	doc, err := authstore.LoadFile(cfg.Auth.StoreFile)
	if err != nil {
		t.Fatal(err)
	}
	u := doc.Users[0]
	if ok, e := auth.VerifyPassword("replacement-passphrase", u.Password.Hash.Value()); e != nil || !ok || !u.MustChangePassword {
		t.Fatal("invalid reset credentials")
	}
}

func TestCheckInvalidQuick(t *testing.T) {
	t.Setenv("UPYARD_INSTANCES", `[{"name":"Demo","api_key_env":"KEY","url":"https://user:hidden@example.org"}]`)
	var output bytes.Buffer
	if run([]string{"check", "--quick-start"}, nil, &output, &output) == 0 || strings.Contains(output.String(), "hidden") {
		t.Fatal("check must fail safely")
	}
}

func TestCheckWithHTTPTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, key, _ := r.BasicAuth()
		if key == "bad" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`monitor_status{monitor_id="1"} 0`))
	}))
	defer srv.Close()
	t.Setenv("GOOD", "test-value")
	t.Setenv("BAD", "bad")
	t.Setenv("UPYARD_INSTANCES", strings.ReplaceAll(`[{"name":"one","url":"ORIGIN","allow_http":true,"api_key_env":"GOOD"},{"name":"two","url":"ORIGIN","allow_http":true,"api_key_env":"BAD"}]`, "ORIGIN", srv.URL))
	var out bytes.Buffer
	if run([]string{"check", "--quick-start"}, nil, &out, &out) != 1 || out.String() != "one OK\ntwo Auth failed (wrong key)\n" {
		t.Fatal("unexpected check result")
	}
}

func TestCheckFailures(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("unrelated_metric 1")) })
	tls := httptest.NewTLSServer(h)
	defer tls.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()
	closed := httptest.NewServer(h)
	closed.Close()
	t.Setenv("TEST_KEY", "test-value")
	for url, want := range map[string]string{closed.URL: "Network connection failed", tls.URL: "TLS error", srv.URL: "Unsupported Kuma version or metrics format"} {
		t.Setenv("UPYARD_INSTANCES", `[{"name":"one","url":"`+url+`","allow_http":true,"api_key_env":"TEST_KEY"}]`)
		var out bytes.Buffer
		if run([]string{"check", "--quick-start"}, nil, &out, &out) != 1 || out.String() != "one "+want+"\n" {
			t.Errorf("missing %s diagnostic", want)
		}
	}
}

func TestCheckConfigDiagnostic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"instances":[{"name":"one","url":"https://hidden:hidden@example.org"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if run([]string{"check", "-config", path}, nil, &out, &out) != 1 || !strings.Contains(out.String(), "userinfo") || strings.Contains(out.String(), "hidden") {
		t.Fatal("missing or unsafe config diagnostic")
	}
}

func fastTestHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := auth.HashPasswordWithParams(pw, auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestLogTimezoneAppliesToAdminSubcommandLogs(t *testing.T) {
	origHasher := adminHashPassword
	adminHashPassword = func(pw string) (string, error) { return fastTestHash(t, pw), nil }
	t.Cleanup(func() { adminHashPassword = origHasher })

	dir := t.TempDir()
	for name, content := range map[string]string{
		"kuma.key":      "uk2_admin_tz_test_key\n",
		"password.hash": fastTestHash(t, "old-password-tz") + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"log_timezone": "Europe/Berlin",
		"auth": {"mode": "password", "password_hash_file": "password.hash"},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	newPass := "TzTestNewPassphrase123!"
	var stdout, stderr bytes.Buffer
	code := run([]string{"admin", "reset-password", "--user", "admin", "-config", cfgPath}, strings.NewReader(newPass+"\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("reset-password exit=%d stderr=%q", code, stderr.String())
	}
	// Europe/Berlin is UTC+1 (CET) on this date; every emitted timestamp must
	// carry the explicit numeric offset instead of Z.
	if !regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+01:00`).MatchString(stderr.String()) {
		t.Errorf("stderr log missing +01:00 record time: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "time=20") && strings.Contains(stderr.String(), "Z msg=") {
		t.Errorf("stderr log still contains UTC Z record times: %q", stderr.String())
	}
}

func TestInvalidLogTimezoneFailsConfigLoad(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_tz_invalid_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"log_timezone": "Local",
		"auth": {"mode": "password", "password_hash_file": "password.hash"},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	code := run([]string{"serve", "-config", cfgPath}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if code != 1 {
		t.Fatalf("serve exit=%d, want 1; stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "failed to load configuration") || !strings.Contains(stderr.String(), "log_timezone") {
		t.Errorf("serve stderr missing config rejection: %q", stderr.String())
	}

	// The same rejection applies to the admin subcommand, which loads the
	// config through the same recovery path.
	stderr.Reset()
	code = run([]string{"admin", "reset-password", "--user", "admin", "-config", cfgPath}, strings.NewReader("x\n"), &bytes.Buffer{}, &stderr)
	if code != 1 {
		t.Fatalf("admin exit=%d, want 1; stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "log_timezone") {
		t.Errorf("admin stderr missing config rejection: %q", stderr.String())
	}
}

func TestServeMigratesLegacyAuthStore(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_migrate_test_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "auth.json")
	legacy := []byte(`{
		"version": 1,
		"legacy_note": "written by v0.1.0",
		"users": [
			{
				"username": "admin",
				"password": {"algo": "argon2id", "hash": "` + fastTestHash(t, "legacy-serve-pass") + `"},
				"passkeys": [{"id": "cred-serve", "label": "Old Key"}]
			}
		]
	}`)
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}

	// Occupy a loopback port so serve fails to bind only AFTER the migration
	// step, letting the test observe migration side effects and shut down.
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Close() }()
	_, port, err := net.SplitHostPort(hold.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	// The instance points at a closed loopback port: the poller's immediate
	// first poll fails instantly without any external network access.
	cfgJSON := `{
		"listen_addr": "127.0.0.1:` + port + `",
		"auth": {"mode": "password", "store_file": "auth.json"},
		"instances": [{"name": "k1", "url": "http://127.0.0.1:1", "allow_http": true, "api_key_file": "kuma.key"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	code := run([]string{"serve", "-config", cfgPath}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if code == 0 {
		t.Fatalf("serve unexpectedly succeeded; stderr=%q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "migrated auth store to current schema") {
		t.Errorf("serve stderr missing migration log line: %q", stderr.String())
	}

	// A 0600 backup of the exact legacy bytes must exist next to the store.
	backups, err := filepath.Glob(storePath + ".bak-*")
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected 1 backup, got %v (err=%v)", backups, err)
	}
	bakInfo, err := os.Stat(backups[0])
	if err != nil {
		t.Fatal(err)
	}
	if bakInfo.Mode().Perm() != 0o600 {
		t.Errorf("backup mode = %04o, want 0600", bakInfo.Mode().Perm())
	}
	bakBytes, err := os.ReadFile(backups[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bakBytes, legacy) {
		t.Error("backup does not contain the exact pre-migration bytes")
	}

	// The store must still load and preserve the passkey and unknown fields.
	doc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile migrated store: %v", err)
	}
	if got := string(doc.Extra["legacy_note"]); got != `"written by v0.1.0"` {
		t.Errorf("document unknown field lost: %s", got)
	}
	adminIdx := doc.FindUser("admin")
	if adminIdx < 0 {
		t.Fatal("admin user missing after migration")
	}
	if got := string(doc.Users[adminIdx].Passkeys); !strings.Contains(got, "cred-serve") {
		t.Errorf("passkeys not preserved: %s", got)
	}
	ok, err := doc.VerifyCredentials("admin", "legacy-serve-pass")
	if err != nil || !ok {
		t.Fatalf("password no longer verifies after migration: ok=%v err=%v", ok, err)
	}
	info, err := os.Stat(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("migrated store mode = %04o, want 0600", info.Mode().Perm())
	}
}

// TestAdminResetPasswordMigratesUnmigratedStore covers the write-path
// guarantee that a CLI admin command cannot modify an unmigrated store without
// first taking the pre-migration backup: exactly one backup is created and it
// holds the exact pre-command bytes.
func TestAdminResetPasswordMigratesUnmigratedStore(t *testing.T) {
	origHasher := adminHashPassword
	adminHashPassword = func(pw string) (string, error) { return fastTestHash(t, pw), nil }
	t.Cleanup(func() { adminHashPassword = origHasher })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_admin_migrate_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "auth.json")
	legacy := []byte(`{
	"version": 1,
	"legacy_note": "written by v0.1.0",
	"users": [
		{
			"username": "ops",
			"password": {"algo": "argon2id", "hash": "` + fastTestHash(t, "old-ops-pass") + `"},
			"passkeys": [{"id": "pk1"}],
			"totp": null,
			"recovery_codes": []
		}
	]
}`)
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"listen_addr": "127.0.0.1:8080",
		"auth": {"mode": "password", "username": "ops", "store_file": "auth.json"},
		"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	newPass := "MigratedStoreNewPass123!"
	var stdout, stderr bytes.Buffer
	code := run([]string{"admin", "reset-password", "--user", "ops", "-config", cfgPath}, strings.NewReader(newPass+"\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("reset-password exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "migrated auth store to current schema") {
		t.Errorf("stderr missing migration log line: %q", stderr.String())
	}

	// Exactly one backup, holding the exact pre-migration bytes.
	backups, err := filepath.Glob(storePath + ".bak-*")
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected 1 backup, got %v (err=%v)", backups, err)
	}
	backupBytes, err := os.ReadFile(backups[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backupBytes, legacy) {
		t.Error("backup does not contain the exact pre-migration bytes")
	}

	// The store was migrated (explicit marker) and the mutation applied.
	doc, err := authstore.LoadFile(storePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if ok, err := doc.VerifyCredentials("ops", newPass); err != nil || !ok {
		t.Fatalf("new password does not verify: ok=%v err=%v", ok, err)
	}
	if ok, _ := doc.VerifyCredentials("ops", "old-ops-pass"); ok {
		t.Fatal("old password should no longer verify")
	}
	if !doc.MustChangePassword("ops") {
		t.Fatal("must_change_password not set")
	}
	raw, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"timezone": ""`)) {
		t.Errorf("migrated store missing explicit timezone marker:\n%s", raw)
	}
	if got := string(doc.Extra["legacy_note"]); got != `"written by v0.1.0"` {
		t.Errorf("legacy_note lost: %s", got)
	}
	if !strings.Contains(string(doc.Users[0].Passkeys), "pk1") {
		t.Errorf("passkeys not preserved: %s", doc.Users[0].Passkeys)
	}
}

// TestServeReadOnlyAuthStoreContinuesWithWarning covers the documented
// read-only case: a store that cannot be backed up (read-only data directory)
// must not stop startup; serve logs a warning, leaves the store bytes
// untouched, and creates no backup.
func TestServeReadOnlyAuthStoreContinuesWithWarning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_readonly_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "auth.json")
	legacy := []byte(`{
	"version": 1,
	"users": [
		{
			"username": "admin",
			"password": {"algo": "argon2id", "hash": "` + fastTestHash(t, "readonly-pass") + `"}
		}
	]
}`)
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}

	// Occupy the listen port so serve stops right after startup processing,
	// like TestServeMigratesLegacyAuthStore.
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Close() }()
	_, port, err := net.SplitHostPort(hold.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	listenCfgPath := filepath.Join(dir, "config-listen.json")
	listenCfgJSON := `{
		"listen_addr": "127.0.0.1:` + port + `",
		"auth": {"mode": "password", "store_file": "auth.json"},
		"instances": [{"name": "k1", "url": "http://127.0.0.1:1", "allow_http": true, "api_key_file": "kuma.key"}]
	}`
	if err := os.WriteFile(listenCfgPath, []byte(listenCfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Make the data directory read-only only after every fixture is in place.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	var stderr bytes.Buffer
	code := run([]string{"serve", "-config", listenCfgPath}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if code == 0 {
		t.Fatalf("serve unexpectedly succeeded; stderr=%q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "auth store is read-only; continuing without migration") {
		t.Errorf("stderr missing read-only warning: %q", stderr.String())
	}

	after, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, legacy) {
		t.Error("read-only store was modified")
	}
	backups, err := filepath.Glob(storePath + ".bak-*")
	if err != nil || len(backups) != 0 {
		t.Fatalf("expected no backups, got %v (err=%v)", backups, err)
	}
}

// TestServeStartupDefaultSlogReachesStderrWithLogTimezone verifies that after
// logger setup (including withLogTimezone), warnings emitted through the
// default slog logger during startup migration (such as an unsupported-flock
// warning from authstore) reach the user's stderr with the configured log
// time zone rather than being lost or misdirected.
func TestServeStartupDefaultSlogReachesStderrWithLogTimezone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_slog_default_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "auth.json")
	doc, err := authstore.NewSeedDocument("admin", secret.New(fastTestHash(t, "slog-pass")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(storePath, doc, time.Now()); err != nil {
		t.Fatal(err)
	}

	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Close() }()
	_, port, err := net.SplitHostPort(hold.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	// America/Phoenix is UTC-7 year-round (no DST), so the offset check is
	// deterministic on any date.
	cfgJSON := `{
		"listen_addr": "127.0.0.1:` + port + `",
		"log_timezone": "America/Phoenix",
		"auth": {"mode": "password", "store_file": "auth.json"},
		"instances": [{"name": "k1", "url": "http://127.0.0.1:1", "allow_http": true, "api_key_file": "kuma.key"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	origMigrate := migrateAuthStore
	t.Cleanup(func() { migrateAuthStore = origMigrate })
	migrateAuthStore = func(path string, now time.Time) (string, bool, error) {
		slog.Warn("simulated unsupported flock warning", slog.String("store_file", path))
		return origMigrate(path, now)
	}

	var stderr bytes.Buffer
	_ = run([]string{"serve", "-config", cfgPath}, strings.NewReader(""), &bytes.Buffer{}, &stderr)

	out := stderr.String()
	if !strings.Contains(out, "simulated unsupported flock warning") {
		t.Fatalf("default slog warning did not reach serve stderr: %q", out)
	}
	if !regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?-07:00 level=WARN msg="simulated unsupported flock warning"`).MatchString(out) {
		t.Errorf("default slog warning missing configured America/Phoenix (-07:00) timestamp: %q", out)
	}
}

// TestMigrateStoreFileRetriesOnErrStoreChanged verifies bounded retry behavior
// when another writer replaces the store concurrently: startup continues only
// when re-checking confirms the current store is safe, readable and migrated,
// and never hides invalid, insecure, symlinked or still-unmigrated stores.
func TestMigrateStoreFileRetriesOnErrStoreChanged(t *testing.T) {
	writeValidMigrated := func(t *testing.T, dir string) string {
		t.Helper()
		p := filepath.Join(dir, "auth.json")
		doc, err := authstore.NewSeedDocument("admin", secret.New(fastTestHash(t, "retry-pass")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authstore.SaveFile(p, doc, time.Now()); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("retries and succeeds when concurrent migration completes", func(t *testing.T) {
		dir := t.TempDir()
		storePath := writeValidMigrated(t, dir)

		calls := 0
		origMigrate := migrateAuthStore
		t.Cleanup(func() { migrateAuthStore = origMigrate })
		migrateAuthStore = func(path string, now time.Time) (string, bool, error) {
			calls++
			if calls < 3 {
				return "", false, authstore.ErrStoreChanged
			}
			return origMigrate(path, now)
		}

		var buf bytes.Buffer
		logger := slog.New(newLogHandler(&buf, nil))
		if !migrateStoreFile(logger, storePath) {
			t.Fatalf("migrateStoreFile returned false, want true; log=%q", buf.String())
		}
		if calls != 3 {
			t.Errorf("migrate attempts = %d, want 3", calls)
		}
	})

	t.Run("exhausted retries continue when current store is safe and migrated", func(t *testing.T) {
		dir := t.TempDir()
		storePath := writeValidMigrated(t, dir)

		calls := 0
		origMigrate := migrateAuthStore
		t.Cleanup(func() { migrateAuthStore = origMigrate })
		migrateAuthStore = func(_ string, _ time.Time) (string, bool, error) {
			calls++
			return "", false, authstore.ErrStoreChanged
		}

		var buf bytes.Buffer
		logger := slog.New(newLogHandler(&buf, nil))
		if !migrateStoreFile(logger, storePath) {
			t.Fatalf("migrateStoreFile returned false for safe migrated store; log=%q", buf.String())
		}
		if calls != maxMigrateRetries {
			t.Errorf("migrate attempts = %d, want %d", calls, maxMigrateRetries)
		}
		if !strings.Contains(buf.String(), "current store is already migrated") {
			t.Errorf("expected concurrent-migration warning in log, got %q", buf.String())
		}
	})

	t.Run("exhausted retries fail when store is still unmigrated", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "auth.json")
		legacy := []byte(`{"version":1,"users":[{"username":"admin","password":{"algo":"argon2id","hash":"` + fastTestHash(t, "legacy") + `"}}]}`)
		if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
			t.Fatal(err)
		}

		origMigrate := migrateAuthStore
		t.Cleanup(func() { migrateAuthStore = origMigrate })
		migrateAuthStore = func(_ string, _ time.Time) (string, bool, error) {
			return "", false, authstore.ErrStoreChanged
		}

		var buf bytes.Buffer
		logger := slog.New(newLogHandler(&buf, nil))
		if migrateStoreFile(logger, storePath) {
			t.Fatalf("migrateStoreFile returned true for unmigrated store; log=%q", buf.String())
		}
	})

	t.Run("exhausted retries never hide invalid store", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "auth.json")
		if err := os.WriteFile(storePath, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}

		origMigrate := migrateAuthStore
		t.Cleanup(func() { migrateAuthStore = origMigrate })
		migrateAuthStore = func(_ string, _ time.Time) (string, bool, error) {
			return "", false, authstore.ErrStoreChanged
		}

		var buf bytes.Buffer
		logger := slog.New(newLogHandler(&buf, nil))
		if migrateStoreFile(logger, storePath) {
			t.Fatalf("migrateStoreFile hid invalid store; log=%q", buf.String())
		}
	})

	t.Run("exhausted retries never hide insecure store permissions", func(t *testing.T) {
		dir := t.TempDir()
		storePath := writeValidMigrated(t, dir)
		if err := os.Chmod(storePath, 0o644); err != nil {
			t.Fatal(err)
		}

		origMigrate := migrateAuthStore
		t.Cleanup(func() { migrateAuthStore = origMigrate })
		migrateAuthStore = func(_ string, _ time.Time) (string, bool, error) {
			return "", false, authstore.ErrStoreChanged
		}

		var buf bytes.Buffer
		logger := slog.New(newLogHandler(&buf, nil))
		if migrateStoreFile(logger, storePath) {
			t.Fatalf("migrateStoreFile hid insecure 0644 store; log=%q", buf.String())
		}
		if !strings.Contains(buf.String(), "insecure permissions") {
			t.Errorf("expected insecure permissions error in log, got %q", buf.String())
		}
	})

	t.Run("exhausted retries never hide symlinked store", func(t *testing.T) {
		dir := t.TempDir()
		realPath := writeValidMigrated(t, dir)
		linkPath := filepath.Join(dir, "auth-link.json")
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatal(err)
		}

		origMigrate := migrateAuthStore
		t.Cleanup(func() { migrateAuthStore = origMigrate })
		migrateAuthStore = func(_ string, _ time.Time) (string, bool, error) {
			return "", false, authstore.ErrStoreChanged
		}

		var buf bytes.Buffer
		logger := slog.New(newLogHandler(&buf, nil))
		if migrateStoreFile(logger, linkPath) {
			t.Fatalf("migrateStoreFile hid symlinked store; log=%q", buf.String())
		}
		if !strings.Contains(buf.String(), "symlink") {
			t.Errorf("expected symlink refusal error in log, got %q", buf.String())
		}
	})
}

type onFirstReadReader struct {
	onRead func()
	r      io.Reader
	ran    bool
}

func (h *onFirstReadReader) Read(p []byte) (int, error) {
	if !h.ran {
		h.ran = true
		if h.onRead != nil {
			h.onRead()
		}
	}
	return h.r.Read(p)
}

// TestAdminResetPasswordRefusesConcurrentStoreChange verifies that admin
// commands refuse to overwrite store modifications or creations made after the
// command originally read the store (for example while reset-password waits on
// stdin).
func TestAdminResetPasswordRefusesConcurrentStoreChange(t *testing.T) {
	origHasher := adminHashPassword
	adminHashPassword = func(pw string) (string, error) { return fastTestHash(t, pw), nil }
	t.Cleanup(func() { adminHashPassword = origHasher })

	t.Run("refuses concurrent modification during stdin", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_admin_race_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		storePath := filepath.Join(dir, "auth.json")
		initialDoc, err := authstore.NewSeedDocument("ops", secret.New(fastTestHash(t, "old-ops-pass")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authstore.SaveFile(storePath, initialDoc, time.Now()); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "config.json")
		cfgJSON := `{
			"listen_addr": "127.0.0.1:8080",
			"auth": {"mode": "password", "username": "ops", "store_file": "auth.json"},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		// While reset-password is waiting for stdin, another writer updates ops's timezone.
		stdin := &onFirstReadReader{
			r: strings.NewReader("ConcurrentResetPass123!\n"),
			onRead: func() {
				otherDoc, err := authstore.LoadFile(storePath)
				if err != nil {
					t.Errorf("concurrent LoadFile: %v", err)
					return
				}
				if err := otherDoc.SetUserTimezone("ops", "Europe/Berlin"); err != nil {
					t.Errorf("concurrent SetUserTimezone: %v", err)
					return
				}
				if _, err := authstore.SaveFile(storePath, otherDoc, time.Now().Add(time.Second)); err != nil {
					t.Errorf("concurrent SaveFile: %v", err)
				}
			},
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "ops", "-config", cfgPath}, stdin, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("reset-password exit=%d, want 1; stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), authstore.ErrStoreChanged.Error()) {
			t.Errorf("stderr missing ErrStoreChanged message: %q", stderr.String())
		}

		// Concurrent timezone update and original password must both remain intact.
		diskDoc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatalf("LoadFile after refused reset: %v", err)
		}
		if got, _ := diskDoc.UserTimezone("ops"); got != "Europe/Berlin" {
			t.Errorf("concurrent timezone change overwritten: got %q, want Europe/Berlin", got)
		}
		if ok, err := diskDoc.VerifyCredentials("ops", "old-ops-pass"); err != nil || !ok {
			t.Errorf("original password unexpectedly overwritten: ok=%v err=%v", ok, err)
		}
		if ok, _ := diskDoc.VerifyCredentials("ops", "ConcurrentResetPass123!"); ok {
			t.Error("aborted reset password should not have been written")
		}
	})

	t.Run("refuses concurrent creation during stdin", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_admin_create_race_key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "password.hash"), []byte(fastTestHash(t, "seed-pass")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		storePath := filepath.Join(dir, "auth.json")
		cfgPath := filepath.Join(dir, "config.json")
		cfgJSON := `{
			"listen_addr": "127.0.0.1:8080",
			"auth": {"mode": "password", "username": "admin", "store_file": "auth.json", "password_hash_file": "password.hash"},
			"instances": [{"name": "k1", "url": "https://kuma.example.com", "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		// Store did not exist when reset-password started, then appears during stdin.
		stdin := &onFirstReadReader{
			r: strings.NewReader("AbortedSeedReset123!\n"),
			onRead: func() {
				createdDoc, err := authstore.NewSeedDocument("admin", secret.New(fastTestHash(t, "concurrent-seed-pass")))
				if err != nil {
					t.Errorf("NewSeedDocument: %v", err)
					return
				}
				if err := createdDoc.SetUserTimezone("admin", "Asia/Tokyo"); err != nil {
					t.Errorf("SetUserTimezone: %v", err)
					return
				}
				if _, err := authstore.SaveFile(storePath, createdDoc, time.Now()); err != nil {
					t.Errorf("SaveFile: %v", err)
				}
			},
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{"admin", "reset-password", "--user", "admin", "-config", cfgPath}, stdin, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("reset-password exit=%d, want 1; stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), authstore.ErrStoreChanged.Error()) {
			t.Errorf("stderr missing ErrStoreChanged message: %q", stderr.String())
		}
		diskDoc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatalf("LoadFile: %v", err)
		}
		if got, _ := diskDoc.UserTimezone("admin"); got != "Asia/Tokyo" {
			t.Errorf("concurrently created store overwritten: got %q, want Asia/Tokyo", got)
		}
	})
}

// TestInvalidStoredUserTimezoneIsSoftEndToEnd covers an auth store in which
// one user carries a time zone an earlier pre-release build accepted
// ("US/Eastern"). The store must stay usable for serve and the admin
// recovery commands, the bad user displays UTC, a warning is logged, the next
// write persists "UTC", and every other kind of invalid data or config is
// still rejected.
func TestInvalidStoredUserTimezoneIsSoftEndToEnd(t *testing.T) {
	origHasher := adminHashPassword
	adminHashPassword = func(pw string) (string, error) { return fastTestHash(t, pw), nil }
	t.Cleanup(func() { adminHashPassword = origHasher })

	dir := t.TempDir()
	storePath := filepath.Join(dir, "auth.json")
	cfgPath := filepath.Join(dir, "config.json")
	rawStoreKey := bytes.Repeat([]byte{0x33}, 32)
	if err := os.WriteFile(filepath.Join(dir, "kuma.key"), []byte("uk2_soft_tz_key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "store.key"), []byte("3333333333333333333333333333333333333333333333333333333333333333\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	totpSecret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encSecret, err := auth.EncryptTOTPSecret(rawStoreKey, "bob", totpSecret)
	if err != nil {
		t.Fatal(err)
	}
	_, recoveryHashes, err := auth.GenerateRecoveryCodes(2)
	if err != nil {
		t.Fatal(err)
	}
	aliceHash := fastTestHash(t, "alice-pass")
	bobHash := fastTestHash(t, "bob-pass")

	writeStore := func(t *testing.T, extraBobField string) []byte {
		t.Helper()
		raw := []byte(`{
			"version": 1,
			"users": [
				{
					"username": "alice",
					"password": {"algo": "argon2id", "hash": "` + aliceHash + `"},
					"passkeys": [],
					"totp": null,
					"recovery_codes": [],
					"timezone": "US/Eastern"
				},
				{
					"username": "bob",
					"password": {"algo": "argon2id", "hash": "` + bobHash + `"},
					"passkeys": [{"id": "Y3JlZC1i", "name": "Laptop", "public_key": "cHVibGljLWtleQ", "sign_count": 1}],
					"totp": {"enabled": true, "algo": "SHA1", "digits": 6, "period": 30, "issuer": "Upyard", "secret_enc": "` + encSecret + `"` + extraBobField + `},
					"recovery_codes": [{"hash": "` + recoveryHashes[0] + `"}],
					"timezone": "Asia/Tokyo"
				}
			]
		}`)
		if err := os.WriteFile(storePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	writeConfig := func(t *testing.T, listen, extra string) {
		t.Helper()
		cfgJSON := `{
			"listen_addr": "` + listen + `",
			` + extra + `
			"auth": {
				"mode": "password",
				"username": "alice",
				"store_file": "auth.json",
				"store_key_file": "store.key",
				"passkeys": {"enabled": true, "rp_id": "localhost", "rp_origins": ["http://localhost:8080"]}
			},
			"instances": [{"name": "k1", "url": "http://127.0.0.1:1", "allow_http": true, "api_key_file": "kuma.key"}]
		}`
		if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	zones := func(t *testing.T) (alice, bob string) {
		t.Helper()
		authstore.ResetTimezoneWarnings()
		doc, err := authstore.LoadFile(storePath)
		if err != nil {
			t.Fatalf("LoadFile: %v", err)
		}
		alice, _ = doc.UserTimezone("alice")
		bob, _ = doc.UserTimezone("bob")
		return alice, bob
	}
	const warnMsg = "unsupported time zone"

	t.Run("serve starts past the store, warns once, and does not rewrite at startup", func(t *testing.T) {
		authstore.ResetTimezoneWarnings()
		original := writeStore(t, "")
		hold, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Close() }()
		writeConfig(t, hold.Addr().String(), `"timezone": "Europe/Berlin",`)

		var stderr bytes.Buffer
		// serve fails to bind the held port only after loading the store.
		code := run([]string{"serve", "-config", cfgPath}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
		if code == 0 {
			t.Fatalf("serve unexpectedly succeeded: %q", stderr.String())
		}
		out := stderr.String()
		if strings.Contains(out, "failed to load configuration") || strings.Contains(out, "auth store migration failed") {
			t.Fatalf("serve rejected the store: %q", out)
		}
		if !strings.Contains(out, warnMsg) || !strings.Contains(out, "user_index=0") || !strings.Contains(out, `US/Eastern`) {
			t.Errorf("serve stderr missing timezone warning: %q", out)
		}
		if n := strings.Count(out, warnMsg); n != 1 {
			t.Errorf("warning logged %d times, want 1 (re-reads must not repeat it)", n)
		}
		if strings.Contains(out, "username=alice") {
			t.Errorf("warning must not name the user: %q", out)
		}
		after, err := os.ReadFile(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, original) {
			t.Error("serve startup rewrote the store; normalization must wait for a legitimate write")
		}
		if backups, _ := filepath.Glob(storePath + ".bak-*"); len(backups) != 0 {
			t.Errorf("unexpected backups at startup: %v", backups)
		}
		if a, b := zones(t); a != "UTC" || b != "Asia/Tokyo" {
			t.Errorf("zones = %q, %q; want UTC, Asia/Tokyo", a, b)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"remove-passkeys", []string{"admin", "remove-passkeys", "--user", "bob", "-config", cfgPath}, "Removed 1 passkey(s)"},
		{"disable-2fa", []string{"admin", "disable-2fa", "--user", "bob", "-config", cfgPath}, ""},
	} {
		t.Run("admin "+tc.name+" works for the unaffected user and normalizes", func(t *testing.T) {
			authstore.ResetTimezoneWarnings()
			original := writeStore(t, "")
			writeConfig(t, "127.0.0.1:8080", "")
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != 0 {
				t.Fatalf("%s exit=%d stderr=%q", tc.name, code, stderr.String())
			}
			if tc.want != "" && !strings.Contains(stdout.String(), tc.want) {
				t.Errorf("stdout = %q, want %q", stdout.String(), tc.want)
			}
			if !strings.Contains(stderr.String(), warnMsg) || !strings.Contains(stderr.String(), "user_index=0") {
				t.Errorf("stderr missing timezone warning: %q", stderr.String())
			}
			for _, secretStr := range []string{aliceHash, bobHash, encSecret} {
				if strings.Contains(stdout.String()+stderr.String(), secretStr) {
					t.Errorf("output leaked secret material")
				}
			}
			authstore.ResetTimezoneWarnings()
			raw, err := os.ReadFile(storePath)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte("US/Eastern")) {
				t.Errorf("invalid zone not normalized by the write:\n%s", raw)
			}
			if a, b := zones(t); a != "UTC" || b != "Asia/Tokyo" {
				t.Errorf("zones after write = %q, %q; want UTC, Asia/Tokyo", a, b)
			}
			backups, _ := filepath.Glob(storePath + ".bak-*")
			if len(backups) != 1 {
				t.Fatalf("backups = %v, want exactly 1", backups)
			}
			bak, err := os.ReadFile(backups[0])
			if err != nil || !bytes.Equal(bak, original) {
				t.Errorf("backup does not hold the exact original bytes (err=%v)", err)
			}
			if info, err := os.Stat(storePath); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("store mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
			}
			for _, b := range backups {
				_ = os.Remove(b)
			}
		})
	}

	t.Run("other invalid store data is still rejected", func(t *testing.T) {
		authstore.ResetTimezoneWarnings()
		writeStore(t, "")
		writeConfig(t, "127.0.0.1:8080", "")
		raw, err := os.ReadFile(storePath)
		if err != nil {
			t.Fatal(err)
		}
		for name, mutated := range map[string][]byte{
			"corrupt json":    []byte(`{"version": 1, "users": [`),
			"future version":  bytes.Replace(raw, []byte(`"version": 1`), []byte(`"version": 99`), 1),
			"bad credential":  bytes.Replace(raw, []byte(`"algo": "argon2id"`), []byte(`"algo": "md5"`), 1),
			"non-string zone": bytes.Replace(raw, []byte(`"US/Eastern"`), []byte(`5`), 1),
		} {
			if err := os.WriteFile(storePath, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{"admin", "remove-passkeys", "--user", "bob", "-config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
			if code == 0 {
				t.Errorf("%s: remove-passkeys unexpectedly succeeded", name)
			}
			if after, _ := os.ReadFile(storePath); !bytes.Equal(after, mutated) {
				t.Errorf("%s: store was modified despite the failure", name)
			}
		}
	})

	t.Run("invalid config timezones still fail startup", func(t *testing.T) {
		authstore.ResetTimezoneWarnings()
		writeStore(t, "")
		for _, field := range []string{`"timezone": "US/Eastern",`, `"log_timezone": "US/Eastern",`} {
			writeConfig(t, "127.0.0.1:8080", field)
			var stderr bytes.Buffer
			code := run([]string{"serve", "-config", cfgPath}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
			if code != 1 || !strings.Contains(stderr.String(), "failed to load configuration") {
				t.Errorf("%s: serve exit=%d stderr=%q, want config rejection", field, code, stderr.String())
			}
		}
	})
}
