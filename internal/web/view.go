package web

import (
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/config"
	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/state"
)

const maxWebDisplayRunes = 200

// SummaryCounts aggregates monitor and instance health counts.
type SummaryCounts struct {
	Down                 int `json:"down"`
	Pending              int `json:"pending"`
	Unknown              int `json:"unknown"`
	Maintenance          int `json:"maintenance"`
	Up                   int `json:"up"`
	TotalMonitors        int `json:"total_monitors"`
	InstancesReachable   int `json:"instances_reachable"`
	InstancesUnreachable int `json:"instances_unreachable"`
	TotalInstances       int `json:"total_instances"`
}

// InstanceView is the sanitized view of one configured Uptime Kuma instance.
type InstanceView struct {
	LinkURL             string `json:"link_url"`
	TLSSkipVerify       bool   `json:"tls_skip_verify,omitempty"`
	PinnedExpiry        string `json:"pinned_expiry,omitempty"`
	PinnedExpiryDisplay string `json:"pinned_expiry_display,omitempty"`
	AllowHTTP           bool   `json:"allow_http"`
	Name                string `json:"name"`
	Status              string `json:"status"`
	StatusLabel         string `json:"status_label"`
	ToneClass           string `json:"-"`
	Stale               bool   `json:"stale"`
	Checked             string `json:"checked"`
	LastPoll            string `json:"last_poll,omitempty"`
	LastPollDisplay     string `json:"last_poll_display"`
	LastSuccess         string `json:"last_success,omitempty"`
	ErrorClass          string `json:"error_class,omitempty"`
	MonitorCount        int    `json:"monitor_count"`
}

// MonitorView is the sanitized view of a single monitor for HTML and JSON.
type MonitorView struct {
	InstanceURL         string   `json:"instance_url"`
	LinkURL             string   `json:"link_url,omitempty"`
	History             []string `json:"history,omitempty"`
	HistoryLabel        string   `json:"history_label,omitempty"`
	Instance            string   `json:"instance"`
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Type                string   `json:"type,omitempty"`
	Status              string   `json:"status"`
	StatusLabel         string   `json:"status_label"`
	ToneClass           string   `json:"-"`
	ResponseTimeMS      *float64 `json:"response_time_ms,omitempty"`
	ResponseTimeDisplay string   `json:"response_time_display"`
	CertDaysRemaining   *float64 `json:"cert_days_remaining,omitempty"`
	CertValid           *bool    `json:"cert_valid,omitempty"`
	CertExpiryDisplay   string   `json:"cert_expiry_display"`
	SafeURL             string   `json:"safe_url,omitempty"`
	DisplayURL          string   `json:"display_url,omitempty"`
	DisplayTarget       string   `json:"display_target,omitempty"`
	Tags                []string `json:"tags,omitempty"`
}

// Signal carries a fresh monitor state independently of display filters.
type Signal struct {
	Name     string `json:"name"`
	Instance string `json:"instance"`
	ID       string `json:"id"`
	Status   string `json:"status"`
}

// StatusPayload is returned by GET /api/status and used to render GET /.
type StatusPayload struct {
	InstanceLinks      map[string]string `json:"-"`
	CertExpiryDays     int               `json:"cert_expiry_days"`
	Certificates       []Certificate     `json:"certificates"`
	Signals            []Signal          `json:"signals,omitempty"`
	DownOnly           bool              `json:"down_only,omitempty"`
	GeneratedAt        string            `json:"generated_at"`
	GeneratedAtDisplay string            `json:"generated_at_display"`
	SelectedInstance   string            `json:"selected_instance,omitempty"`
	AllInstanceNames   []string          `json:"all_instance_names"`
	Summary            SummaryCounts     `json:"summary"`
	Instances          []InstanceView    `json:"instances"`
	Monitors           []MonitorView     `json:"monitors"`
}

// BuildStatusPayload transforms a state.Snapshot into a sanitized, down-first
// StatusPayload with display timestamps rendered in UTC. If instanceFilter is
// non-empty and does not match any configured instance name in snap, ok is
// false.
func BuildStatusPayload(snap state.Snapshot, instanceFilter string) (StatusPayload, bool) {
	return BuildStatusPayloadInLocation(snap, instanceFilter, time.UTC)
}

// BuildStatusPayloadInLocation transforms a state.Snapshot into a sanitized,
// down-first StatusPayload. Machine-readable timestamp fields (GeneratedAt,
// LastPoll, LastSuccess, PinnedExpiry) always remain in UTC RFC 3339, while
// human-readable display fields render in loc (defaulting to UTC when nil).
// If instanceFilter is non-empty and does not match any configured instance
// name in snap, ok is false.
func BuildStatusPayloadInLocation(snap state.Snapshot, instanceFilter string, loc *time.Location) (StatusPayload, bool) {
	if loc == nil {
		loc = time.UTC
	}
	links := make(map[string]string)
	allNames := make([]string, 0, len(snap.Instances))
	validFilter := instanceFilter == ""
	for _, inst := range snap.Instances {
		links[inst.Name] = inst.URL
		allNames = append(allNames, inst.Name)
		if inst.Name == instanceFilter {
			validFilter = true
		}
	}
	if !validFilter {
		return StatusPayload{}, false
	}

	generatedDisplay, generatedISO := formatDisplayTime(snap.GeneratedAt, loc, displayTimeWithSecondsLayout)
	payload := StatusPayload{
		GeneratedAt:        generatedISO,
		GeneratedAtDisplay: generatedDisplay,
		SelectedInstance:   instanceFilter,
		AllInstanceNames:   allNames,
		InstanceLinks:      links,
		Instances:          make([]InstanceView, 0, len(snap.Instances)),
		Monitors:           make([]MonitorView, 0),
	}

	for _, inst := range snap.Instances {
		if instanceFilter != "" && inst.Name != instanceFilter {
			continue
		}

		instView, healthy := buildInstanceView(inst, snap.GeneratedAt, loc)
		payload.Instances = append(payload.Instances, instView)
		payload.Summary.TotalInstances++
		if healthy {
			payload.Summary.InstancesReachable++
		} else {
			payload.Summary.InstancesUnreachable++
		}

		for _, m := range inst.Monitors {
			mv := buildMonitorView(inst.Name, m.Monitor, !healthy)
			mv.InstanceURL = inst.URL
			if _, err := strconv.ParseUint(m.ID, 10, 64); err == nil && inst.URL != "" {
				mv.LinkURL = inst.URL + "/dashboard/" + m.ID
			}
			if healthy && len(m.History) > 0 {
				up := 0
				for _, sample := range m.History[max(0, len(m.History)-60):] {
					status := normalizeMonitorStatus(sample.Status)
					if status == metrics.StatusUp {
						up++
					}
					mv.History = append(mv.History, string(status))
				}
				mv.HistoryLabel = fmt.Sprintf("%d of %d up", up, len(mv.History))
			}
			payload.Monitors = append(payload.Monitors, mv)
			payload.Summary.TotalMonitors++
			switch mv.Status {
			case string(metrics.StatusDown):
				payload.Summary.Down++
			case string(metrics.StatusPending):
				payload.Summary.Pending++
			case string(metrics.StatusMaintenance):
				payload.Summary.Maintenance++
			case string(metrics.StatusUp):
				payload.Summary.Up++
			default:
				payload.Summary.Unknown++
			}
		}
	}

	sortMonitorsDownFirst(payload.Monitors)
	return payload, true
}

func buildInstanceView(inst state.InstanceSnapshot, now time.Time, loc *time.Location) (InstanceView, bool) {
	if loc == nil {
		loc = time.UTC
	}
	healthy := inst.Status == state.InstanceStatusHealthy && !inst.Stale

	statusStr, tone := "unreachable", "tone-neutral"
	if healthy {
		statusStr, tone = "reachable", "tone-ok"
	} else if inst.LastErrorClass == state.MetricsLimitError {
		statusStr, tone = "unknown", "tone-warn"
	} else if inst.LastErrorClass == "tls_error" || strings.HasPrefix(inst.LastErrorClass, "auth_") {
		tone = "tone-crit"
	}
	lastPollISO := ""
	lastPollDisplay := "Never"
	if !inst.LastPoll.IsZero() {
		lastPollDisplay, lastPollISO = formatDisplayTime(inst.LastPoll, loc, displayTimeWithSecondsLayout)
	}
	checked := "Never checked"
	if !inst.LastPoll.IsZero() {
		age := max(time.Duration(0), now.Sub(inst.LastPoll))
		unit, suffix := time.Second, "s"
		if age >= time.Hour {
			unit, suffix = time.Hour, "h"
		} else if age >= time.Minute {
			unit, suffix = time.Minute, "m"
		}
		checked = fmt.Sprintf("Last checked %d%s ago (%s)", age/unit, suffix, lastPollDisplay)
	}

	lastSuccessISO := ""
	if !inst.LastSuccess.IsZero() {
		lastSuccessISO = inst.LastSuccess.UTC().Format(time.RFC3339)
	}

	var pinnedExpiryISO, pinnedExpiryDisplay string
	if !inst.PinnedExpiryAt.IsZero() {
		pinnedExpiryDisplay, pinnedExpiryISO = formatDisplayTime(inst.PinnedExpiryAt, loc, displayTimeMinuteLayout)
	} else if inst.PinnedExpiry != "" {
		if parsed, err := time.Parse("2006-01-02 15:04 UTC", inst.PinnedExpiry); err == nil {
			pinnedExpiryDisplay, pinnedExpiryISO = formatDisplayTime(parsed, loc, displayTimeMinuteLayout)
		} else {
			pinnedExpiryDisplay = inst.PinnedExpiry
		}
	}

	return InstanceView{
		LinkURL:             inst.URL,
		AllowHTTP:           inst.AllowHTTP,
		TLSSkipVerify:       inst.TLSSkipVerify,
		PinnedExpiry:        pinnedExpiryISO,
		PinnedExpiryDisplay: pinnedExpiryDisplay,
		Name:                metrics.SanitizeText(inst.Name, 64),
		Status:              statusStr,
		StatusLabel:         inst.ConnectionLabel(),
		Checked:             checked,
		ToneClass:           tone,
		Stale:               inst.Stale,
		LastPoll:            lastPollISO,
		LastPollDisplay:     lastPollDisplay,
		LastSuccess:         lastSuccessISO,
		ErrorClass:          metrics.SanitizeText(inst.LastErrorClass, 64),
		MonitorCount:        len(inst.Monitors),
	}, healthy
}

func buildMonitorView(instanceName string, m metrics.Monitor, forceUnknown bool) MonitorView {
	status := normalizeMonitorStatus(m.Status)
	if forceUnknown {
		status = metrics.StatusUnknown
	}

	name := metrics.SanitizeDisplayText(m.Name)
	if name == "" {
		name = "(unnamed)"
	}

	monType := metrics.SanitizeText(m.Type, 64)
	safeURL, displayURL := sanitizeSafeLink(m.URL, monType)
	displayTarget := ""
	if safeURL == "" {
		host := metrics.SanitizeHostname(m.Hostname)
		port := metrics.SanitizePort(m.Port)
		if host != "" && port != "" {
			displayTarget = host + ":" + port
		} else if host != "" {
			displayTarget = host
		}
	}

	var respPtr *float64
	respDisplay := "—"
	if !forceUnknown && m.ResponseTimeMS != nil && !math.IsNaN(*m.ResponseTimeMS) && !math.IsInf(*m.ResponseTimeMS, 0) && *m.ResponseTimeMS >= 0 {
		v := *m.ResponseTimeMS
		respPtr = &v
		respDisplay = formatMillis(v)
	}

	var certDaysPtr *float64
	var certValidPtr *bool
	certDisplay := "—"
	if !forceUnknown && m.CertDaysRemaining != nil && !math.IsNaN(*m.CertDaysRemaining) && !math.IsInf(*m.CertDaysRemaining, 0) {
		v := *m.CertDaysRemaining
		certDaysPtr = &v
		if m.CertValid != nil {
			cv := *m.CertValid
			certValidPtr = &cv
		}
		certDisplay = formatCertDays(v, certValidPtr)
	}

	tags := formatSanitizedTags(m.Tags)

	return MonitorView{
		Instance:            metrics.SanitizeText(instanceName, 64),
		ID:                  metrics.SanitizeText(m.ID, 64),
		Name:                name,
		Type:                monType,
		Status:              string(status),
		StatusLabel:         monitorStatusLabel(status),
		ToneClass:           monitorStatusTone(status),
		ResponseTimeMS:      respPtr,
		ResponseTimeDisplay: respDisplay,
		CertDaysRemaining:   certDaysPtr,
		CertValid:           certValidPtr,
		CertExpiryDisplay:   certDisplay,
		SafeURL:             safeURL,
		DisplayURL:          displayURL,
		DisplayTarget:       displayTarget,
		Tags:                tags,
	}
}

func normalizeMonitorStatus(s metrics.Status) metrics.Status {
	switch s {
	case metrics.StatusDown, metrics.StatusPending, metrics.StatusMaintenance, metrics.StatusUp, metrics.StatusUnknown:
		return s
	default:
		return metrics.StatusUnknown
	}
}

func monitorStatusRank(status string) int {
	switch metrics.Status(status) {
	case metrics.StatusDown:
		return 0
	case metrics.StatusPending:
		return 1
	case metrics.StatusUnknown:
		return 2
	case metrics.StatusMaintenance:
		return 3
	case metrics.StatusUp:
		return 4
	default:
		return 2
	}
}

func monitorStatusLabel(s metrics.Status) string {
	switch s {
	case metrics.StatusDown:
		return "Down"
	case metrics.StatusPending:
		return "Pending"
	case metrics.StatusMaintenance:
		return "Maintenance"
	case metrics.StatusUp:
		return "Up"
	default:
		return "Unknown"
	}
}

func monitorStatusTone(s metrics.Status) string {
	switch s {
	case metrics.StatusDown:
		return "tone-crit"
	case metrics.StatusPending:
		return "tone-warn"
	case metrics.StatusMaintenance:
		return "tone-note"
	case metrics.StatusUp:
		return "tone-ok"
	default:
		return "tone-neutral"
	}
}

func sortMonitorsDownFirst(monitors []MonitorView) {
	sort.Slice(monitors, func(i, j int) bool {
		ri := monitorStatusRank(monitors[i].Status)
		rj := monitorStatusRank(monitors[j].Status)
		if ri != rj {
			return ri < rj
		}
		ni := strings.ToLower(monitors[i].Name)
		nj := strings.ToLower(monitors[j].Name)
		if ni != nj {
			return ni < nj
		}
		if monitors[i].Name != monitors[j].Name {
			return monitors[i].Name < monitors[j].Name
		}
		if monitors[i].Instance != monitors[j].Instance {
			return monitors[i].Instance < monitors[j].Instance
		}
		return monitors[i].ID < monitors[j].ID
	})
}

// sanitizeSafeLink validates and redacts rawURL so links are only rendered
// for http:// or https:// URLs without credentials or control characters.
func sanitizeSafeLink(rawURL, monitorType string) (safeURL, displayURL string) {
	cleaned := metrics.SanitizeURL(rawURL, monitorType)
	if cleaned == "" {
		return "", ""
	}
	u, err := url.Parse(cleaned)
	if err != nil || u.User != nil || u.Host == "" || u.Hostname() == "" {
		return "", ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", ""
	}
	capped := metrics.SanitizeText(cleaned, maxWebDisplayRunes)
	return capped, capped
}

func formatSanitizedTags(tags []metrics.Tag) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		name := metrics.SanitizeTagName(t.Name)
		if name == "" {
			continue
		}
		val := metrics.SanitizeTagValue(name, t.Value)
		if val == "" {
			out = append(out, name)
		} else {
			out = append(out, metrics.SanitizeText(name+"="+val, maxWebDisplayRunes))
		}
	}
	sort.Strings(out)
	return out
}

func formatMillis(ms float64) string {
	rounded := math.Round(ms*10) / 10
	if rounded == math.Trunc(rounded) {
		return fmt.Sprintf("%d ms", int64(rounded))
	}
	return strconv.FormatFloat(rounded, 'f', 1, 64) + " ms"
}

func formatCertDays(days float64, valid *bool) string {
	d := int64(math.Round(days))
	if d < 0 || (valid != nil && !*valid) {
		return fmt.Sprintf("%d d (expired)", d)
	}
	return fmt.Sprintf("%d d", d)
}

// Keep summary counts and instance health independent of the monitor list.
func (p *StatusPayload) filterDown() {
	p.DownOnly = true
	rows := p.Monitors[:0]
	for _, m := range p.Monitors {
		if m.Status == string(metrics.StatusDown) {
			rows = append(rows, m)
		}
	}
	p.Monitors = rows
}

type Certificate struct {
	daysRemaining float64
	Instance      string `json:"instance"`
	Name          string `json:"name"`
	Expiry        string `json:"expiry"`
}

// Collect before filtering down so healthy endpoints still warn about expiry.
func (p *StatusPayload) selectCertificates(days int) {
	if days == 0 {
		days = config.DefaultCertExpiryDays
	}
	p.CertExpiryDays = days
	p.Certificates = []Certificate{}
	for _, m := range p.Monitors {
		if d := m.CertDaysRemaining; d != nil && *d <= float64(days) {
			p.Certificates = append(p.Certificates, Certificate{
				Instance: m.Instance, Name: m.Name, Expiry: m.CertExpiryDisplay, daysRemaining: *d,
			})
		}
	}
	sort.SliceStable(p.Certificates, func(i, j int) bool {
		return p.Certificates[i].daysRemaining < p.Certificates[j].daysRemaining
	})
}
