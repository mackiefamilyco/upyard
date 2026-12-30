package config

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/audit"
	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/authstore"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

var runSecretsPathRE = regexp.MustCompile(`"(/run/secrets/[^"]+)"`)

// composeVolume captures one long-syntax volume entry from the Compose example.
type composeVolume struct {
	target   string
	readOnly bool
}

func parseComposeVolumes(t *testing.T, compose string) []composeVolume {
	t.Helper()
	var vols []composeVolume
	cur := -1
	for _, line := range strings.Split(compose, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- type:") {
			vols = append(vols, composeVolume{})
			cur = len(vols) - 1
			continue
		}
		if cur < 0 {
			// Service-level keys (e.g. the service-wide read_only: true) precede
			// the volumes list and must not be attributed to a volume entry.
			continue
		}
		if strings.HasPrefix(trimmed, "target:") {
			vols[cur].target = strings.TrimSpace(strings.TrimPrefix(trimmed, "target:"))
		}
		if trimmed == "read_only: true" {
			vols[cur].readOnly = true
		}
	}
	return vols
}

// TestExampleConfigConsistentWithComposeMounts proves the documented Docker
// quick start (config.example.json + deploy/compose.example.yml) is internally
// consistent: every path the example config references either lives on the
// writable /var/lib/upyard data volume or is mounted read-only from
// /run/secrets, and the referenced files can actually be created and loaded in
// a host layout matching the Compose volume mounts.
func TestExampleConfigConsistentWithComposeMounts(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	exampleJSON := filepath.Join(repoRoot, "config.example.json")
	composeYML := filepath.Join(repoRoot, "deploy", "compose.example.yml")

	rawCfg, err := os.ReadFile(exampleJSON)
	if err != nil {
		t.Fatalf("read %s: %v", exampleJSON, err)
	}
	rawCompose, err := os.ReadFile(composeYML)
	if err != nil {
		t.Fatalf("read %s: %v", composeYML, err)
	}

	// 1. Rebase the example config's absolute container paths onto a temporary
	//    host layout mirroring the Compose volume mounts, then load it for real.
	tmp := t.TempDir()
	tmpSecrets := filepath.Join(tmp, "run", "secrets")
	tmpData := filepath.Join(tmp, "var", "lib", "upyard")
	for _, dir := range []string{tmpSecrets, tmpData} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rebased := strings.ReplaceAll(string(rawCfg), "/run/secrets", tmpSecrets)
	rebased = strings.ReplaceAll(rebased, "/var/lib/upyard", tmpData)

	pwHash, err := auth.HashPasswordWithParams("example-quick-start", auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeSecret := func(name, content string) {
		t.Helper()
		p := filepath.Join(tmpSecrets, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSecret("upyard_store_key", strings.Repeat("a5", 32)+"\n")
	writeSecret("upyard_password_hash", pwHash+"\n")
	writeSecret("prod_kuma_api_key", "prod-example-key\n")
	writeSecret("eu_kuma_api_key", "eu-example-key\n")

	noEnv := func(string) (string, bool) { return "", false }
	writeSecret("store.key", strings.Repeat("a5", 32)+"\n")
	writeSecret("password.hash", pwHash+"\n")
	writeSecret("kuma.key", "demo-example-key\n")
	for _, marker := range []string{"  cat <<JSON\n", "write_private config.json <<JSON\n"} {
		const guide = "docs/install.md"
		raw, e := os.ReadFile(filepath.Join(repoRoot, guide))
		if e != nil {
			t.Fatal(e)
		}
		_, body, ok := strings.Cut(string(raw), marker)
		snippet, _, end := strings.Cut(body, "\nJSON\n")
		if !ok || !end {
			t.Fatalf("missing inline config in %s", guide)
		}
		snippet = strings.NewReplacer("$origin", "https://kuma.example.org", "/etc/upyard", tmpSecrets, "/run/secrets", tmpSecrets, "/var/lib/upyard", tmpData).Replace(snippet)
		if _, e := LoadBytes([]byte(snippet), "", noEnv); e != nil {
			t.Fatalf("%s inline config: %v", guide, e)
		}
	}
	cfg, err := LoadBytes([]byte(rebased), "", noEnv)
	if err != nil {
		t.Fatalf("example config failed to load in a compose-matching layout: %v", err)
	}

	// 2. The auth store and audit log must live on the writable data volume,
	//    never in read-only locations (/etc/upyard, /run/secrets).
	if !strings.HasPrefix(cfg.Auth.StoreFile, tmpData+string(os.PathSeparator)) {
		t.Errorf("auth.store_file %q is not on the writable data volume", cfg.Auth.StoreFile)
	}
	if !strings.HasPrefix(cfg.Audit.File, tmpData+string(os.PathSeparator)) {
		t.Errorf("audit.file %q is not on the writable data volume", cfg.Audit.File)
	}
	if strings.HasPrefix(cfg.Auth.StoreKeyFile, tmpData) {
		t.Errorf("auth.store_key_file %q must stay outside the data volume, read-only under /run/secrets", cfg.Auth.StoreKeyFile)
	}
	if !strings.HasPrefix(cfg.Auth.StoreKeyFile, tmpSecrets+string(os.PathSeparator)) {
		t.Errorf("auth.store_key_file %q is not mounted from /run/secrets", cfg.Auth.StoreKeyFile)
	}
	if _, err := auth.DecodeStoreKey(cfg.Auth.StoreKey.Value()); err != nil {
		t.Errorf("example store key does not decode: %v", err)
	}

	// 3. Prove the data-volume paths are writable in this layout: the audit log
	//    opens append-only 0600 (creating its 0700 parent directories) and the
	//    auth store can be seeded and reloaded.
	auditLog, err := audit.New(audit.Options{FilePath: cfg.Audit.File, Stderr: io.Discard})
	if err != nil {
		t.Fatalf("audit.file %q not writable in compose layout: %v", cfg.Audit.File, err)
	}
	if err := auditLog.Log(audit.Event{Event: audit.EventConfigLoaded, Outcome: "success"}); err != nil {
		t.Fatalf("append to audit.file failed: %v", err)
	}
	_ = auditLog.Close()

	seedDoc, err := authstore.NewSeedDocument("admin", secret.New(pwHash))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authstore.SaveFile(cfg.Auth.StoreFile, seedDoc, time.Now()); err != nil {
		t.Fatalf("auth.store_file %q not writable in compose layout: %v", cfg.Auth.StoreFile, err)
	}
	if _, err := authstore.LoadFile(cfg.Auth.StoreFile); err != nil {
		t.Fatalf("auth.store_file %q not reloadable: %v", cfg.Auth.StoreFile, err)
	}

	// 4. Cross-check the two example files: every /run/secrets path referenced by
	//    the config is mounted read-only in the Compose file, the data volume is
	//    mounted writable, and the config itself is mounted read-only.
	vols := parseComposeVolumes(t, string(rawCompose))
	byTarget := make(map[string]composeVolume, len(vols))
	for _, v := range vols {
		byTarget[v.target] = v
	}
	for _, m := range runSecretsPathRE.FindAllStringSubmatch(string(rawCfg), -1) {
		v, ok := byTarget[m[1]]
		if !ok {
			t.Errorf("config references %s but compose.example.yml does not mount it", m[1])
			continue
		}
		if !v.readOnly {
			t.Errorf("secret mount %s must be read_only: true in compose.example.yml", m[1])
		}
	}
	dataVol, ok := byTarget["/var/lib/upyard"]
	if !ok {
		t.Fatal("compose.example.yml must mount the writable data volume at /var/lib/upyard")
	}
	if dataVol.readOnly {
		t.Error("the /var/lib/upyard data volume must be writable (auth store and audit log)")
	}
	cfgVol, ok := byTarget["/etc/upyard/config.json"]
	if !ok || !cfgVol.readOnly {
		t.Error("compose.example.yml must mount /etc/upyard/config.json read-only")
	}
}
