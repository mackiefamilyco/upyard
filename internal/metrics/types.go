// Package metrics parses and sanitizes Uptime Kuma Prometheus /metrics
// exposition output into structured monitor snapshots.
package metrics

// Status represents the operational state of a monitor.
type Status string

const (
	StatusUp          Status = "up"
	StatusDown        Status = "down"
	StatusPending     Status = "pending"
	StatusMaintenance Status = "maintenance"
	StatusUnknown     Status = "unknown"
)

// Tag is a sanitized key/value tag attached to an Uptime Kuma monitor.
type Tag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Monitor is a single sanitized monitor extracted from an Uptime Kuma
// Prometheus /metrics payload.
type Monitor struct {
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Type              string             `json:"type"`
	Status            Status             `json:"status"`
	ResponseTimeMS    *float64           `json:"response_time_ms,omitempty"`
	URL               string             `json:"url,omitempty"`
	Hostname          string             `json:"hostname,omitempty"`
	Port              string             `json:"port,omitempty"`
	CertDaysRemaining *float64           `json:"cert_days_remaining,omitempty"`
	CertValid         *bool              `json:"cert_valid,omitempty"`
	UptimeRatios      map[string]float64 `json:"uptime_ratios,omitempty"`
	Tags              []Tag              `json:"tags,omitempty"`
}

// Clone returns a deep copy of the Monitor so callers cannot mutate shared state.
func (m Monitor) Clone() Monitor {
	cp := m
	if m.ResponseTimeMS != nil {
		v := *m.ResponseTimeMS
		cp.ResponseTimeMS = &v
	}
	if m.CertDaysRemaining != nil {
		v := *m.CertDaysRemaining
		cp.CertDaysRemaining = &v
	}
	if m.CertValid != nil {
		v := *m.CertValid
		cp.CertValid = &v
	}
	if len(m.UptimeRatios) > 0 {
		cp.UptimeRatios = make(map[string]float64, len(m.UptimeRatios))
		for k, v := range m.UptimeRatios {
			cp.UptimeRatios[k] = v
		}
	} else {
		cp.UptimeRatios = nil
	}
	if len(m.Tags) > 0 {
		cp.Tags = make([]Tag, len(m.Tags))
		copy(cp.Tags, m.Tags)
	} else {
		cp.Tags = nil
	}
	return cp
}

// ParseResult holds parsed monitors and diagnostic counts.
type ParseResult struct {
	HasStatusMetric bool
	LimitExceeded   bool
	Monitors        []Monitor
	SkippedLines    int
}
