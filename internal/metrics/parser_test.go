package metrics

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %q: %v", name, err)
	}
	return data
}

func findMonitorByID(t *testing.T, monitors []Monitor, id string) Monitor {
	t.Helper()
	for _, m := range monitors {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("monitor with id %q not found in %+v", id, monitors)
	return Monitor{}
}

func tagMap(tags []Tag) map[string]string {
	out := make(map[string]string, len(tags))
	for _, tg := range tags {
		out[tg.Name] = tg.Value
	}
	return out
}

func TestParseBasicFixture(t *testing.T) {
	data := loadFixture(t, "kuma_v2_basic.prom")
	res := ParseWithStats(data)

	if res.SkippedLines != 0 {
		t.Errorf("SkippedLines = %d, want 0", res.SkippedLines)
	}
	if len(res.Monitors) != 5 {
		t.Fatalf("len(Monitors) = %d, want 5", len(res.Monitors))
	}

	// Monitor 1: HTTP up, cert info, uptime ratios, tags (including empty value tag), query/fragment stripped.
	m1 := findMonitorByID(t, res.Monitors, "1")
	if m1.Name != "Marketing Site" || m1.Type != "http" || m1.Status != StatusUp {
		t.Errorf("m1 basic fields unexpected: %+v", m1)
	}
	if m1.URL != "https://example.com/health" {
		t.Errorf("m1.URL = %q, want %q", m1.URL, "https://example.com/health")
	}
	if m1.Hostname != "" || m1.Port != "" {
		t.Errorf("m1 null hostname/port should be empty, got host=%q port=%q", m1.Hostname, m1.Port)
	}
	if m1.ResponseTimeMS == nil || *m1.ResponseTimeMS != 128 {
		t.Errorf("m1.ResponseTimeMS = %v, want 128", m1.ResponseTimeMS)
	}
	if m1.CertDaysRemaining == nil || *m1.CertDaysRemaining != 42 {
		t.Errorf("m1.CertDaysRemaining = %v, want 42", m1.CertDaysRemaining)
	}
	if m1.CertValid == nil || !*m1.CertValid {
		t.Errorf("m1.CertValid = %v, want true", m1.CertValid)
	}
	if m1.UptimeRatios["1d"] != 0.9995 || m1.UptimeRatios["30d"] != 0.998 {
		t.Errorf("m1.UptimeRatios = %+v", m1.UptimeRatios)
	}
	m1Tags := tagMap(m1.Tags)
	if len(m1Tags) != 3 || m1Tags["env"] != "production" || m1Tags["team"] != "web" || m1Tags["public"] != "" {
		t.Errorf("m1.Tags = %+v", m1.Tags)
	}
	if _, hasWindow := m1Tags["window"]; hasWindow {
		t.Errorf("window label must not appear as a tag")
	}

	// Monitor 2: port monitor, down, -1 response time omitted, "https://" cleared.
	m2 := findMonitorByID(t, res.Monitors, "2")
	if m2.Status != StatusDown || m2.Hostname != "db1.internal" || m2.Port != "5432" {
		t.Errorf("m2 unexpected: %+v", m2)
	}
	if m2.URL != "" {
		t.Errorf("m2.URL = %q, want empty", m2.URL)
	}
	if m2.ResponseTimeMS != nil {
		t.Errorf("m2.ResponseTimeMS = %v, want nil for -1", *m2.ResponseTimeMS)
	}

	// Monitor 3: push monitor with token URL redacted to /[redacted].
	m3 := findMonitorByID(t, res.Monitors, "3")
	if m3.Status != StatusUp || m3.URL != "https://kuma.example.com/[redacted]" {
		t.Errorf("m3 unexpected: %+v", m3)
	}
	if strings.Contains(m3.URL, "SuperSecretPushToken") {
		t.Errorf("m3.URL leaked push token: %q", m3.URL)
	}

	// Monitor 4: pending.
	m4 := findMonitorByID(t, res.Monitors, "4")
	if m4.Status != StatusPending {
		t.Errorf("m4.Status = %q, want pending", m4.Status)
	}

	// Monitor 5: maintenance, response time derived from monitor_response_time_seconds.
	m5 := findMonitorByID(t, res.Monitors, "5")
	if m5.Status != StatusMaintenance {
		t.Errorf("m5.Status = %q, want maintenance", m5.Status)
	}
	if m5.ResponseTimeMS == nil || *m5.ResponseTimeMS != 45.5 {
		t.Errorf("m5.ResponseTimeMS = %v, want 45.5", m5.ResponseTimeMS)
	}
}

func TestParseHostileFixture(t *testing.T) {
	data := loadFixture(t, "kuma_v2_hostile.prom")
	res := ParseWithStats(data)

	if res.SkippedLines != 7 {
		t.Errorf("SkippedLines = %d, want 7 malformed lines skipped", res.SkippedLines)
	}
	if len(res.Monitors) != 5 {
		t.Fatalf("len(Monitors) = %d, want 5", len(res.Monitors))
	}

	// Monitor 10: credentials stripped from URL & redacted from tags.
	m10 := findMonitorByID(t, res.Monitors, "10")
	if m10.URL != "https://auth.example.com:8443/v1/health" {
		t.Errorf("m10.URL = %q, want %q", m10.URL, "https://auth.example.com:8443/v1/health")
	}
	if strings.Contains(m10.URL, "s3cr3tP4ss") || strings.Contains(m10.URL, "leakme") {
		t.Errorf("m10.URL leaked credentials: %q", m10.URL)
	}
	m10Tags := tagMap(m10.Tags)
	if m10Tags["api_key"] != Redacted {
		t.Errorf("m10 api_key tag = %q, want %q", m10Tags["api_key"], Redacted)
	}
	if m10Tags["notes"] != Redacted {
		t.Errorf("m10 notes tag (Bearer JWT) = %q, want %q", m10Tags["notes"], Redacted)
	}
	if m10Tags["env"] != "prod" {
		t.Errorf("m10 env tag = %q, want prod", m10Tags["env"])
	}

	// Monitor 11: push monitor token path & secret_tag redacted.
	m11 := findMonitorByID(t, res.Monitors, "11")
	if m11.URL != "https://kuma.internal:3001/[redacted]" {
		t.Errorf("m11.URL = %q, want %q", m11.URL, "https://kuma.internal:3001/[redacted]")
	}
	m11Tags := tagMap(m11.Tags)
	if m11Tags["secret_tag"] != Redacted {
		t.Errorf("m11 secret_tag = %q, want %q", m11Tags["secret_tag"], Redacted)
	}

	// Monitor 12: hostile <script>, escaped quotes, control chars (\n, BEL), bidi U+202E, javascript: URL.
	m12 := findMonitorByID(t, res.Monitors, "12")
	if strings.ContainsAny(m12.Name, "\n\x07\u202e") {
		t.Errorf("m12.Name retained control/format chars: %q", m12.Name)
	}
	wantName := `<script>alert("xss")</script>line2evil`
	if m12.Name != wantName {
		t.Errorf("m12.Name = %q, want %q", m12.Name, wantName)
	}
	if m12.URL != "" {
		t.Errorf("m12.URL = %q, want empty for javascript: URL", m12.URL)
	}
	if m12.Hostname != "badhost.local" {
		t.Errorf("m12.Hostname = %q, want %q", m12.Hostname, "badhost.local")
	}

	// Monitors 20 & 21: duplicate monitor names preserved as separate monitors.
	m20 := findMonitorByID(t, res.Monitors, "20")
	m21 := findMonitorByID(t, res.Monitors, "21")
	if m20.Name != "Shared API" || m21.Name != "Shared API" {
		t.Errorf("duplicate names not preserved: m20=%q m21=%q", m20.Name, m21.Name)
	}
	if m20.Status != StatusUp || m21.Status != StatusDown {
		t.Errorf("duplicate monitors status mismatch: m20=%q m21=%q", m20.Status, m21.Status)
	}
	if m21.CertDaysRemaining == nil || *m21.CertDaysRemaining != -3 {
		t.Errorf("m21.CertDaysRemaining = %v, want -3", m21.CertDaysRemaining)
	}
	if m21.CertValid == nil || *m21.CertValid != false {
		t.Errorf("m21.CertValid = %v, want false", m21.CertValid)
	}
}

func TestParseNeverPanicsOnGarbage(t *testing.T) {
	inputs := [][]byte{
		nil,
		[]byte(""),
		[]byte("\xff\xfe\xfd\x00\x01\x02"),
		[]byte(`monitor_status{monitor_id="1",a="` + strings.Repeat("x", 100000) + `"} 1`),
		[]byte(`monitor_status{a="\"\""} 1`),
		[]byte(`monitor_status{`),
		[]byte(`monitor_status{} 1`),
		[]byte("monitor_status{monitor_id=\"1\",bad\nline\"} 1"),
	}
	for i, in := range inputs {
		_ = Parse(in)
		_ = i
	}
}

func TestParseLimits(t *testing.T) {
	for _, tc := range []struct {
		count, monitors, tags int
		sample                string
	}{
		{10000, 10000, 0, "monitor_status{monitor_id=\"%d\"} 1\n"},
		{64, 1, 64, "monitor_status{monitor_id=\"1\",tag%d=\"ok\"} 1\n"},
	} {
		var b strings.Builder
		for i := range tc.count {
			fmt.Fprintf(&b, tc.sample, i)
		}
		result := ParseWithStats([]byte(b.String()))
		if result.LimitExceeded || len(result.Monitors) != tc.monitors || len(result.Monitors[0].Tags) != tc.tags {
			t.Fatal("boundary rejected", tc.count)
		}
		fmt.Fprintf(&b, tc.sample, tc.count)
		if r := ParseWithStats([]byte(b.String())); !r.LimitExceeded || len(r.Monitors) != 0 {
			t.Fatal("expected complete rejection", tc.count)
		}
	}
}
