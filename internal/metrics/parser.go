package metrics

import (
	"bytes"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	maxMonitors                      = 10000
	maxTags                          = 64
	metricMonitorStatus              = "monitor_status"
	metricMonitorResponseTime        = "monitor_response_time"
	metricMonitorResponseTimeSeconds = "monitor_response_time_seconds"
	metricMonitorCertDaysRemaining   = "monitor_cert_days_remaining"
	metricMonitorCertIsValid         = "monitor_cert_is_valid"
	metricMonitorUptimeRatio         = "monitor_uptime_ratio"
)

var knownNonTagLabels = map[string]struct{}{
	"monitor_id":       {},
	"monitor_name":     {},
	"monitor_type":     {},
	"monitor_url":      {},
	"monitor_hostname": {},
	"monitor_port":     {},
	"window":           {},
}

type monitorBuilder struct {
	monitor    Monitor
	hasExactMS bool
	hasStatus  bool
	tags       map[string]string
}

// Parse parses Uptime Kuma Prometheus text exposition data into sanitized
// monitors. Malformed lines are skipped and Parse never panics.
func Parse(data []byte) []Monitor {
	return ParseWithStats(data).Monitors
}

// ParseWithStats parses Uptime Kuma Prometheus text exposition data and also
// returns the count of skipped malformed lines. Exceeding either limit sets
// LimitExceeded and discards all monitors.
func ParseWithStats(data []byte) ParseResult {
	builders := make(map[string]*monitorBuilder)
	skipped := 0
	hasStatusMetric := false

	rest := data
	for len(rest) > 0 {
		var line []byte
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			line = rest[:idx]
			rest = rest[idx+1:]
		} else {
			line = rest
			rest = nil
		}

		trimmed := bytes.TrimSpace(line)
		if bytes.HasPrefix(trimmed, []byte("# HELP monitor_status ")) || bytes.HasPrefix(trimmed, []byte("# TYPE monitor_status ")) {
			hasStatusMetric = true
		}
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}

		name, labels, val, ok := parseSampleLine(string(trimmed))
		if !ok {
			skipped++
			continue
		}
		if !isSupportedMetric(name) {
			continue
		}

		if !applySample(builders, name, labels, val) {
			return ParseResult{LimitExceeded: true}
		}
	}

	monitors := make([]Monitor, 0, len(builders))
	for _, b := range builders {
		hasStatusMetric = hasStatusMetric || b.hasStatus
		if !b.hasStatus {
			b.monitor.Status = StatusUnknown
		}
		if len(b.tags) > 0 {
			tags := make([]Tag, 0, len(b.tags))
			for k, v := range b.tags {
				tags = append(tags, Tag{Name: k, Value: v})
			}
			sort.Slice(tags, func(i, j int) bool {
				return tags[i].Name < tags[j].Name
			})
			b.monitor.Tags = tags
		}
		monitors = append(monitors, b.monitor)
	}

	sort.Slice(monitors, func(i, j int) bool {
		return compareMonitors(monitors[i], monitors[j])
	})

	return ParseResult{
		HasStatusMetric: hasStatusMetric,
		Monitors:        monitors,
		SkippedLines:    skipped,
	}
}

func isSupportedMetric(name string) bool {
	switch name {
	case metricMonitorStatus,
		metricMonitorResponseTime,
		metricMonitorResponseTimeSeconds,
		metricMonitorCertDaysRemaining,
		metricMonitorCertIsValid,
		metricMonitorUptimeRatio:
		return true
	default:
		return false
	}
}

// applySample returns false if the entire scrape must be rejected.
func applySample(builders map[string]*monitorBuilder, metricName string, labels map[string]string, val float64) bool {
	rawID := labels["monitor_id"]
	rawName := labels["monitor_name"]
	rawType := labels["monitor_type"]
	rawURL := labels["monitor_url"]
	rawHost := labels["monitor_hostname"]
	rawPort := labels["monitor_port"]

	sanID := SanitizeText(rawID, MaxLabelRunes)
	sanName := SanitizeDisplayText(rawName)
	sanType := SanitizeText(rawType, MaxLabelRunes)
	sanURL := SanitizeURL(rawURL, rawType)
	sanHost := SanitizeHostname(rawHost)
	sanPort := SanitizePort(rawPort)

	key := monitorKey(sanID, sanName, sanType, sanURL, sanHost, sanPort)
	if key == "" {
		return true
	}

	b, ok := builders[key]
	if !ok {
		if len(builders) >= maxMonitors {
			return false
		}
		b = &monitorBuilder{
			monitor: Monitor{
				ID:       sanID,
				Name:     sanName,
				Type:     sanType,
				Status:   StatusUnknown,
				URL:      sanURL,
				Hostname: sanHost,
				Port:     sanPort,
			},
			tags: make(map[string]string),
		}
		builders[key] = b
	} else {
		if b.monitor.Name == "" && sanName != "" {
			b.monitor.Name = sanName
		}
		if b.monitor.Type == "" && sanType != "" {
			b.monitor.Type = sanType
		}
		if b.monitor.URL == "" && sanURL != "" {
			b.monitor.URL = sanURL
		}
		if b.monitor.Hostname == "" && sanHost != "" {
			b.monitor.Hostname = sanHost
		}
		if b.monitor.Port == "" && sanPort != "" {
			b.monitor.Port = sanPort
		}
	}

	// Any label outside the known monitor_* set and "window" is a Kuma tag.
	for k, v := range labels {
		if _, known := knownNonTagLabels[k]; known {
			continue
		}
		tagName := SanitizeTagName(k)
		if tagName == "" {
			continue
		}
		tagVal := SanitizeTagValue(tagName, v)
		b.tags[tagName] = tagVal
		if len(b.tags) > maxTags {
			return false
		}
	}

	switch metricName {
	case metricMonitorStatus:
		b.monitor.Status = statusFromValue(val)
		b.hasStatus = true

	case metricMonitorResponseTime:
		if val >= 0 {
			v := val
			b.monitor.ResponseTimeMS = &v
			b.hasExactMS = true
		}

	case metricMonitorResponseTimeSeconds:
		if val >= 0 && !b.hasExactMS {
			ms := val * 1000.0
			b.monitor.ResponseTimeMS = &ms
		}

	case metricMonitorCertDaysRemaining:
		v := val
		b.monitor.CertDaysRemaining = &v

	case metricMonitorCertIsValid:
		switch val {
		case 1:
			valid := true
			b.monitor.CertValid = &valid
		case 0:
			valid := false
			b.monitor.CertValid = &valid
		}

	case metricMonitorUptimeRatio:
		window := SanitizeText(labels["window"], MaxLabelRunes)
		if window != "" && val >= 0 && val <= 1 {
			if b.monitor.UptimeRatios == nil {
				b.monitor.UptimeRatios = make(map[string]float64)
			}
			b.monitor.UptimeRatios[window] = val
		}
	}
	return true
}

func monitorKey(id, name, mtype, u, host, port string) string {
	if id != "" {
		return "id:" + id
	}
	if name == "" && mtype == "" && u == "" && host == "" && port == "" {
		return ""
	}
	return "fallback:" + name + "\x00" + mtype + "\x00" + u + "\x00" + host + "\x00" + port
}

func statusFromValue(val float64) Status {
	switch val {
	case 1:
		return StatusUp
	case 0:
		return StatusDown
	case 2:
		return StatusPending
	case 3:
		return StatusMaintenance
	default:
		return StatusUnknown
	}
}

// parseSampleLine parses one Prometheus text exposition sample line:
//
//	metric_name{k="v",...} value [timestamp]
//	metric_name value [timestamp]
func parseSampleLine(line string) (metricName string, labels map[string]string, value float64, ok bool) {
	i := 0
	n := len(line)

	// Parse metric name: [a-zA-Z_:][a-zA-Z0-9_:]*
	if i >= n || !isMetricNameStart(line[i]) {
		return "", nil, 0, false
	}
	i++
	for i < n && isMetricNameChar(line[i]) {
		i++
	}
	metricName = line[:i]

	// Optional whitespace before '{' or value.
	wsBeforeLabels := i
	i = skipSpaces(line, i)
	if i >= n {
		return "", nil, 0, false
	}

	if line[i] == '{' {
		var parsedLabels map[string]string
		var next int
		parsedLabels, next, ok = parseLabels(line, i+1)
		if !ok {
			return "", nil, 0, false
		}
		labels = parsedLabels
		i = next
		// Must have at least one space/tab after '}' before the value.
		wsStart := i
		i = skipSpaces(line, i)
		if i == wsStart || i >= n {
			return "", nil, 0, false
		}
	} else if i == wsBeforeLabels {
		// No whitespace between metric name and value.
		return "", nil, 0, false
	}

	// Remaining tokens: value [optional integer timestamp]
	fields := strings.Fields(line[i:])
	if len(fields) < 1 || len(fields) > 2 {
		return "", nil, 0, false
	}

	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return "", nil, 0, false
	}

	if len(fields) == 2 {
		if _, err := strconv.ParseInt(fields[1], 10, 64); err != nil {
			return "", nil, 0, false
		}
	}

	return metricName, labels, v, true
}

func parseLabels(line string, i int) (map[string]string, int, bool) {
	n := len(line)
	labels := make(map[string]string)

	for {
		i = skipSpaces(line, i)
		if i >= n {
			return nil, 0, false
		}
		if line[i] == '}' {
			return labels, i + 1, true
		}

		// Parse label name: [a-zA-Z_][a-zA-Z0-9_]*
		if !isLabelNameStart(line[i]) {
			return nil, 0, false
		}
		nameStart := i
		i++
		for i < n && isLabelNameChar(line[i]) {
			i++
		}
		labelName := line[nameStart:i]

		i = skipSpaces(line, i)
		if i >= n || line[i] != '=' {
			return nil, 0, false
		}
		i++

		i = skipSpaces(line, i)
		if i >= n || line[i] != '"' {
			return nil, 0, false
		}
		i++

		var valBuilder strings.Builder
		closed := false
		for i < n {
			ch := line[i]
			if ch == '"' {
				i++
				closed = true
				break
			}
			if ch == '\n' || ch == '\r' {
				return nil, 0, false
			}
			if ch == '\\' {
				i++
				if i >= n {
					return nil, 0, false
				}
				switch line[i] {
				case '\\':
					valBuilder.WriteByte('\\')
				case '"':
					valBuilder.WriteByte('"')
				case 'n':
					valBuilder.WriteByte('\n')
				default:
					return nil, 0, false
				}
				i++
				continue
			}
			valBuilder.WriteByte(ch)
			i++
		}
		if !closed {
			return nil, 0, false
		}

		labels[labelName] = valBuilder.String()

		i = skipSpaces(line, i)
		if i >= n {
			return nil, 0, false
		}
		if line[i] == ',' {
			i++
			continue
		}
		if line[i] == '}' {
			return labels, i + 1, true
		}
		return nil, 0, false
	}
}

func skipSpaces(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func isMetricNameStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == ':'
}

func isMetricNameChar(b byte) bool {
	return isMetricNameStart(b) || (b >= '0' && b <= '9')
}

func isLabelNameStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isLabelNameChar(b byte) bool {
	return isLabelNameStart(b) || (b >= '0' && b <= '9')
}

func compareMonitors(a, b Monitor) bool {
	ai, aErr := strconv.Atoi(a.ID)
	bi, bErr := strconv.Atoi(b.ID)
	if aErr == nil && bErr == nil && ai != bi {
		return ai < bi
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	return a.Name < b.Name
}
