package config

import (
	"encoding/json"
	"fmt"
	"github.com/mackiefamilyco/upyard/internal/audit"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	altTopic   = "FAKEtopicUNIQUE0002"
	altToken   = "tk_FAKEtokenUNIQUE0003"
	altHookTok = "FAKEhookTokUNIQUE0004"
	altURL     = "https://discord.com/api/webhooks/123456789012345678/" + altHookTok
)

func alertDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeSecretFile(t, dir, "k.key", "apikey\n", 0o600)
	writeSecretFile(t, dir, "hook", altURL+"\n", 0o600)
	writeSecretFile(t, dir, "topic", altTopic+"\n", 0o600)
	writeSecretFile(t, dir, "token", altToken, 0o600)
	return dir
}

func alertCfg(dir, alerts string) string {
	return fmt.Sprintf(`{"instances":[{"name":"a","url":"https://a.example.com","api_key_file":"k.key"}],"alerts":%s}`, alerts)
}

func load(t *testing.T, dir, alerts string) (*Config, error) {
	t.Helper()
	return LoadBytes([]byte(alertCfg(dir, alerts)), dir, func(string) (string, bool) { return "", false })
}

func TestAlertsOffByDefault(t *testing.T) {
	dir := alertDir(t)
	raw := `{"instances":[{"name":"a","url":"https://a.example.com","api_key_file":"k.key"}]}`
	cfg, err := LoadBytes([]byte(raw), dir, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Alerts.Enabled || len(cfg.Alerts.Destinations) != 0 {
		t.Fatalf("alerts on by default: %+v", cfg.Alerts)
	}
	for _, a := range []string{`{}`, `{"enabled":false}`, `{"enabled":false,"destinations":[{"label":"x","type":"discord","url_file":"missing"}]}`} {
		cfg, err := load(t, dir, a)
		if err != nil || cfg.Alerts.Enabled || len(cfg.Alerts.Destinations) != 0 {
			t.Fatalf("%s: %v %+v", a, err, cfg)
		}
	}
	if cfg.Alerts.QueueSize != DefaultAlertQueueSize {
		t.Fatal("defaults not set")
	}
}

func TestAlertsEnabledValid(t *testing.T) {
	dir := alertDir(t)
	cfg, err := load(t, dir, `{"enabled":true,"max_per_period":5,"period":"30m","destinations":[
	 {"label":"chat","type":"discord","url_file":"hook","include_monitor_names":false},
	 {"label":"phone","type":"ntfy","server":"https://ntfy.example.org","topic_file":"topic","token_file":"token"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Alerts
	if !a.Enabled || len(a.Destinations) != 2 || a.MaxPerPeriod != 5 || a.Period.Minutes() != 30 {
		t.Fatalf("%+v", a)
	}
	if a.Destinations[0].IncludeMonitorNames() || !a.Destinations[1].IncludeMonitorNames() || !a.Destinations[1].HasToken() {
		t.Fatal("per-destination options wrong")
	}
	out := fmt.Sprintf("%v %+v %#v", cfg.Alerts, cfg, cfg.Alerts)
	for _, s := range []string{altTopic, altToken, altHookTok, "123456789012345678"} {
		if strings.Contains(out, s) {
			t.Fatalf("config formatting leaks %q", s)
		}
	}
}

func TestAlertsRejections(t *testing.T) {
	dir := alertDir(t)
	cases := map[string]string{
		"unknown field":      `{"enabled":true,"bogus":1,"destinations":[]}`,
		"unknown dest field": `{"enabled":true,"destinations":[{"label":"c","type":"discord","url_file":"hook","url":"https://x"}]}`,
		"no destinations":    `{"enabled":true,"destinations":[]}`,
		"bad type":           `{"enabled":true,"destinations":[{"label":"c","type":"slack","url_file":"hook"}]}`,
		"bad label":          `{"enabled":true,"destinations":[{"label":"a b","type":"discord","url_file":"hook"}]}`,
		"dup label":          `{"enabled":true,"destinations":[{"label":"c","type":"discord","url_file":"hook"},{"label":"c","type":"discord","url_file":"hook"}]}`,
		"discord no file":    `{"enabled":true,"destinations":[{"label":"c","type":"discord"}]}`,
		"discord with topic": `{"enabled":true,"destinations":[{"label":"c","type":"discord","url_file":"hook","topic_file":"topic"}]}`,
		"discord allow_http": `{"enabled":true,"destinations":[{"label":"c","type":"discord","url_file":"hook","allow_http":true}]}`,
		"ntfy no topic":      `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","server":"https://ntfy.example.org"}]}`,
		"ntfy no server":     `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","topic_file":"topic"}]}`,
		"ntfy http":          `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","server":"http://ntfy.example.org","topic_file":"topic"}]}`,
		"ntfy path":          `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","server":"https://ntfy.example.org/x","topic_file":"topic"}]}`,
		"ntfy url_file":      `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","server":"https://ntfy.example.org","topic_file":"topic","url_file":"hook"}]}`,
		"ntfy loopback":      `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","server":"https://127.0.0.1","topic_file":"topic","allow_private_network":true}]}`,
		"missing secret":     `{"enabled":true,"destinations":[{"label":"c","type":"discord","url_file":"nope"}]}`,
		"bad queue":          `{"enabled":true,"queue_size":0,"destinations":[{"label":"c","type":"discord","url_file":"hook"}]}`,
		"bad period":         `{"enabled":true,"period":"1s","destinations":[{"label":"c","type":"discord","url_file":"hook"}]}`,
		"bad ca":             `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","server":"https://ntfy.example.org","topic_file":"topic","ca_file":"nope.pem"}]}`,
	}
	for name, a := range cases {
		_, err := load(t, dir, a)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, s := range []string{altTopic, altToken, altHookTok} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error leaks secret: %v", name, err)
			}
		}
	}
}

func TestAlertsSecretFileChecks(t *testing.T) {
	dir := alertDir(t)
	dest := func(f string) string {
		return `{"enabled":true,"destinations":[{"label":"c","type":"ntfy","server":"https://ntfy.example.org","topic_file":"` + f + `"}]}`
	}
	writeSecretFile(t, dir, "open", altTopic, 0o644)
	writeSecretFile(t, dir, "grp", altTopic, 0o640)
	writeSecretFile(t, dir, "strict", altTopic, 0o400)
	writeSecretFile(t, dir, "empty", "\n", 0o600)
	writeSecretFile(t, dir, "crlf", altTopic+"\r\n", 0o600)
	writeSecretFile(t, dir, "badtopic", "bad topic\n", 0o600)
	writeSecretFile(t, dir, "twoline", altTopic+"\n\n", 0o600)
	if err := os.Symlink(filepath.Join(dir, "topic"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	_ = fifo
	for _, f := range []string{"open", "grp", "link", "empty", "badtopic", "twoline", "adir", "missing"} {
		_, err := load(t, dir, dest(f))
		if err == nil {
			t.Errorf("%s accepted", f)
		} else if strings.Contains(err.Error(), altTopic) {
			t.Errorf("%s leaks: %v", f, err)
		}
	}
	for _, f := range []string{"strict", "crlf", "topic"} {
		cfg, err := load(t, dir, dest(f))
		if err != nil || len(cfg.Alerts.Destinations) != 1 {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestAlertsAuditSnapshotNeverHoldsSecrets(t *testing.T) {
	dir := alertDir(t)
	cfg, err := load(t, dir, `{"enabled":true,"destinations":[
	 {"label":"chat","type":"discord","url_file":"hook","include_monitor_names":false},
	 {"label":"phone","type":"ntfy","server":"https://ntfy.example.org","topic_file":"topic","token_file":"token"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	snap := cfg.AuditSnapshot()
	if snap.Alerts == nil || !snap.Alerts.Enabled || len(snap.Alerts.Destinations) != 2 {
		t.Fatalf("alerts snapshot = %+v", snap.Alerts)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b) + fmt.Sprintf("%+v %#v", snap, snap)
	for _, s := range []string{altTopic, altToken, altHookTok, "123456789012345678", "discord.com/api"} {
		if strings.Contains(out, s) {
			t.Fatalf("snapshot leaks %q: %s", s, b)
		}
	}
	p := snap.Alerts.Destinations[1]
	if p.ServerScheme != "https" || p.ServerHost != "ntfy.example.org" || p.TopicFile != filepath.Join(dir, "topic") || p.TokenFile != filepath.Join(dir, "token") {
		t.Fatalf("ntfy snapshot = %+v", p)
	}
	if snap.Alerts.Destinations[0].URLFile != filepath.Join(dir, "hook") || snap.Alerts.Destinations[0].IncludeMonitorNames {
		t.Fatalf("discord snapshot = %+v", snap.Alerts.Destinations[0])
	}
}

func TestAlertsAuditDiff(t *testing.T) {
	dir := alertDir(t)
	disabled, err := load(t, dir, `{"enabled":false}`)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.AuditSnapshot().Alerts != nil {
		t.Fatal("disabled alerts must not appear in snapshot")
	}
	a, err := load(t, dir, `{"enabled":true,"destinations":[{"label":"chat","type":"discord","url_file":"hook"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if d := audit.DiffConfig(disabled.AuditSnapshot(), a.AuditSnapshot()); d["alerts_enabled"] == nil {
		t.Fatalf("enable diff = %v", d)
	}
	b, err := load(t, dir, `{"enabled":true,"destinations":[{"label":"chat","type":"discord","url_file":"hook","include_monitor_names":false}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if d := audit.DiffConfig(a.AuditSnapshot(), b.AuditSnapshot()); d["alert_destinations_changed"] == nil {
		t.Fatalf("option diff = %v", d)
	}
	c, err := load(t, dir, `{"enabled":true,"destinations":[{"label":"renamed","type":"discord","url_file":"hook"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if d := audit.DiffConfig(a.AuditSnapshot(), c.AuditSnapshot()); d["alert_destinations_added"] == nil {
		t.Fatalf("label diff = %v", d)
	}
}
