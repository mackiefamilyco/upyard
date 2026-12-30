package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mackiefamilyco/upyard/internal/alerts"
	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

func TestSetupAlertsDisabledCreatesNothing(t *testing.T) {
	obs, disp, err := setupAlerts(config.AlertsConfig{}, slog.Default())
	if obs != nil || disp != nil || err != nil {
		t.Fatalf("disabled alerts must create nothing: %v %v %v", obs != nil, disp != nil, err)
	}
	// Status on the nil dispatcher is safe and empty.
	if disp.Status() != nil {
		t.Fatal("status")
	}
}

func TestSetupAlertsEnabledWarnsOnPlainHTTPWithoutSecrets(t *testing.T) {
	const topic, token = "FAKEwiringTOPIC0009", "tk_FAKEwiringTOKEN0010"
	d, err := alerts.NewDestination(alerts.Spec{Label: "home", Type: alerts.TypeNtfy, Server: "http://10.1.2.3:8080",
		Topic: secret.New(topic), Token: secret.New(token), AllowHTTP: true, AllowPrivateNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	obs, disp, err := setupAlerts(config.AlertsConfig{Enabled: true, QueueSize: 5, MaxPerPeriod: 5, Period: time.Hour,
		Destinations: []alerts.Destination{d}}, logger)
	if err != nil || obs == nil || disp == nil {
		t.Fatalf("%v %v %v", obs != nil, disp != nil, err)
	}
	out := buf.String()
	if !strings.Contains(out, "unencrypted") || !strings.Contains(out, "home") {
		t.Fatalf("missing plain-http warning: %s", out)
	}
	for _, s := range []string{topic, token, "10.1.2.3"} {
		if strings.Contains(out, s) {
			t.Fatalf("leaked %q: %s", s, out)
		}
	}
	// Events from the engine reach the dispatcher (queued, nothing running).
	at := time.Now()
	up := []metrics.Monitor{{ID: "1", Name: "Web", Type: "http", Status: metrics.StatusUp}}
	downM := []metrics.Monitor{{ID: "1", Name: "Web", Type: "http", Status: metrics.StatusDown}}
	obs("Demo", at, true, up)
	obs("Demo", at, true, downM)
	if st := disp.Status(); len(st) != 1 || st[0].Label != "home" || st[0].Dropped != 0 {
		t.Fatalf("%+v", st)
	}
}
