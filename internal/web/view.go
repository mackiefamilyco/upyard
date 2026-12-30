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

// maxMonitorSearchRunes and maxMonitorTagRunes bound the bookmarkable
// dashboard search and tag filter parameters.
const (
	maxMonitorSearchRunes = 100
	maxMonitorTagRunes    = 200
)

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
	Uptime24hDisplay    string   `json:"uptime_24h_display"`
	Uptime30dDisplay    string   `json:"uptime_30d_display"`
	Uptime365dDisplay   string   `json:"uptime_365d_display"`
	UptimeStale         bool     `json:"uptime_stale"`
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
	AllInstanceNames   []string          `json:"all_instance_names"`
	AllTags            []string          `json:"all_tags"`
	CertExpiryDays     int               `json:"cert_expiry_days"`
	Certificates       []Certificate     `json:"certificates"`
	Signals            []Signal          `json:"signals,omitempty"`
	DownOnly           bool              `json:"down_only,omitempty"`
	GeneratedAt        string            `json:"generated_at"`
	GeneratedAtDisplay string            `json:"generated_at_display"`
	SearchQuery        string            `json:"-"`
	SearchTag          string            `json:"-"`
	SelectedInstance   string            `json:"selected_instance,omitempty"`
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

	uptime24h, uptime30d, uptime365d, hasUptime := formatUptimeWindows(m.UptimeRatios)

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
		Uptime24hDisplay:    uptime24h,
		Uptime30dDisplay:    uptime30d,
		Uptime365dDisplay:   uptime365d,
		UptimeStale:         forceUnknown && hasUptime,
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

// formatUptimeWindows renders the 24h, 30d and 365d ratios for display. A
// missing or invalid window reports "unavailable" so absent data never looks
// like 0% or 100%. hasUptime reports whether any window carried a usable
// ratio, which callers use to decide whether the values are current or last
// known from a stale/unreachable instance.
func formatUptimeWindows(ratios map[string]float64) (h24, d30, d365 string, hasUptime bool) {
	pick := func(windows ...string) string {
		for _, w := range windows {
			if v, ok := ratios[w]; ok && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1 {
				hasUptime = true
				return formatUptimePercent(v)
			}
		}
		return "unavailable"
	}
	return pick("1d", "24h"), pick("30d"), pick("365d"), hasUptime
}

// formatUptimePercent renders a 0.0-1.0 ratio as a percentage, truncating
// (never rounding) at two decimals so a value below 100% can never display
// as 100%; 100% is shown only for an exact 1. A tiny nonzero ratio renders
// as "<0.01%" instead of a misleading 0%; an exact 0 renders "0%".
func formatUptimePercent(ratio float64) string {
	if ratio >= 1 {
		return "100%"
	}
	pct := math.Trunc(ratio*10000+1e-9) / 100
	if pct <= 0 {
		if ratio > 0 {
			return "<0.01%"
		}
		return "0%"
	}
	s := strconv.FormatFloat(pct, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s + "%"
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

// collectAllTags records the sorted, de-duplicated set of displayed tag
// strings across the current monitors so the dashboard can offer a tag
// filter. Call it before filterDown or filterMonitors so options reflect all
// visible monitors, not only the filtered remainder.
func (p *StatusPayload) collectAllTags() {
	seen := make(map[string]struct{})
	tags := make([]string, 0)
	for _, m := range p.Monitors {
		for _, t := range m.Tags {
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			tags = append(tags, t)
		}
	}
	sort.Strings(tags)
	p.AllTags = tags
}

// filterMonitors keeps only monitors whose name contains query
// (case-insensitive) and which carry the displayed tag string tag exactly.
// An empty query or tag disables that half of the filter; both active
// filters combine with AND, and with the instance and down-only filters.
func (p *StatusPayload) filterMonitors(query, tag string) {
	p.SearchQuery, p.SearchTag = query, tag
	if query == "" && tag == "" {
		return
	}
	query = strings.ToLower(query)
	rows := p.Monitors[:0]
	for _, m := range p.Monitors {
		if query != "" && !strings.Contains(strings.ToLower(m.Name), query) {
			continue
		}
		if tag != "" && !stringSliceContains(m.Tags, tag) {
			continue
		}
		rows = append(rows, m)
	}
	p.Monitors = rows
}

// TagOptions returns the tag filter choices: every displayed tag plus, when
// the requested tag matches no monitor, that tag too so the selection stays
// visible (with no matches) instead of being silently dropped.
func (p StatusPayload) TagOptions() []string {
	if p.SearchTag == "" || stringSliceContains(p.AllTags, p.SearchTag) {
		return p.AllTags
	}
	out := append(append(make([]string, 0, len(p.AllTags)+1), p.AllTags...), p.SearchTag)
	return out
}

// Uptime24hLastKnown, Uptime30dLastKnown and Uptime365dLastKnown report whether the 24h, 30d or 365d window of m shows a
// value from a stale or unreachable instance. A window that is "unavailable"
// has no known value and is never labelled last known.
func (m MonitorView) Uptime24hLastKnown() bool  { return m.lastKnown(m.Uptime24hDisplay) }
func (m MonitorView) Uptime30dLastKnown() bool  { return m.lastKnown(m.Uptime30dDisplay) }
func (m MonitorView) Uptime365dLastKnown() bool { return m.lastKnown(m.Uptime365dDisplay) }

func (m MonitorView) lastKnown(display string) bool {
	return m.UptimeStale && display != "" && display != "unavailable"
}

func stringSliceContains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// Href returns a bookmarkable dashboard path for the given instance
// selection and down-only state, preserving the active search and tag
// filters so filter pills and the filter bar keep the rest of the view.
func (p StatusPayload) Href(instance string, downOnly bool) string {
	return p.href(instance, downOnly, true)
}

// HrefClearFilters returns the dashboard path with the instance and down-only
// state preserved but the search and tag filters dropped, for clear-filter
// links.
func (p StatusPayload) HrefClearFilters(instance string, downOnly bool) string {
	return p.href(instance, downOnly, false)
}

func (p StatusPayload) href(instance string, downOnly, withFilters bool) string {
	v := make(url.Values)
	if instance != "" {
		v.Set("instance", instance)
	}
	if downOnly {
		v.Set("status", "down")
	}
	if withFilters {
		if p.SearchQuery != "" {
			v.Set("q", p.SearchQuery)
		}
		if p.SearchTag != "" {
			v.Set("tag", p.SearchTag)
		}
	}
	if q := v.Encode(); q != "" {
		return "/?" + q
	}
	return "/"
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
