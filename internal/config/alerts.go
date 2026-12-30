package config

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/alerts"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

// Alert limit defaults and bounds.
const (
	DefaultAlertQueueSize    = 100
	MaxAlertQueueSize        = 1000
	DefaultAlertMaxPerPeriod = 20
	MaxAlertMaxPerPeriod     = 1000
	DefaultAlertPeriod       = time.Hour
	MinAlertPeriod           = time.Minute
	MaxAlertPeriod           = 24 * time.Hour
	MaxAlertDestinations     = 8
)

// AlertsConfig holds validated webhook alert settings. Alerts are off unless
// alerts.enabled is true; destinations exist only in the server config.
type AlertsConfig struct {
	Enabled      bool
	QueueSize    int           // bounded in-memory queue
	MaxPerPeriod int           // messages per destination per Period before grouping
	Period       time.Duration // rate-limit window
	Destinations []alerts.Destination
}

type rawAlertsConfig struct {
	Enabled      bool                  `json:"enabled"`
	QueueSize    *int                  `json:"queue_size"`
	MaxPerPeriod *int                  `json:"max_per_period"`
	Period       *Duration             `json:"period"`
	Destinations []rawAlertDestination `json:"destinations"`
}

type rawAlertDestination struct {
	Label               string `json:"label"`
	Type                string `json:"type"`
	URLFile             string `json:"url_file"`
	Server              string `json:"server"`
	TopicFile           string `json:"topic_file"`
	TokenFile           string `json:"token_file"`
	IncludeMonitorNames *bool  `json:"include_monitor_names"`
	AllowPrivateNetwork bool   `json:"allow_private_network"`
	AllowHTTP           bool   `json:"allow_http"`
	CAFile              string `json:"ca_file"`
}

// loadAlertSecret reads a private alert secret file: the same open checks as
// API key files (no symlink, regular file, owned by the effective user, mode
// 0600 or stricter), trimming exactly one trailing newline. Errors name the
// field and path, never contents.
func loadAlertSecret(field, path string) (secret.Secret, error) {
	f, err := secret.OpenPrivate(path)
	if err != nil {
		return secret.Secret{}, fmt.Errorf("%s: %w", field, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return secret.Secret{}, fmt.Errorf("%s: read %q failed", field, path)
	}
	if len(raw) > 4096 {
		return secret.Secret{}, fmt.Errorf("%s: file %q is larger than 4096 bytes", field, path)
	}
	s := strings.TrimSuffix(string(raw), "\n")
	s = strings.TrimSuffix(s, "\r")
	if s == "" {
		return secret.Secret{}, fmt.Errorf("%s: file %q is empty", field, path)
	}
	return secret.New(s), nil
}

func buildAlerts(raw *rawAlertsConfig, baseDir string) (AlertsConfig, error) {
	cfg := AlertsConfig{
		QueueSize:    DefaultAlertQueueSize,
		MaxPerPeriod: DefaultAlertMaxPerPeriod,
		Period:       DefaultAlertPeriod,
	}
	if raw == nil || !raw.Enabled {
		// Off: nothing is validated or loaded, so a stale or missing secret
		// file cannot stop an instance that has alerts switched off.
		return cfg, nil
	}
	cfg.Enabled = true
	if raw.QueueSize != nil {
		cfg.QueueSize = *raw.QueueSize
	}
	if raw.MaxPerPeriod != nil {
		cfg.MaxPerPeriod = *raw.MaxPerPeriod
	}
	if raw.Period != nil {
		cfg.Period = raw.Period.Duration
	}
	if cfg.QueueSize < 1 || cfg.QueueSize > MaxAlertQueueSize {
		return AlertsConfig{}, fmt.Errorf("alerts.queue_size must be between 1 and %d", MaxAlertQueueSize)
	}
	if cfg.MaxPerPeriod < 1 || cfg.MaxPerPeriod > MaxAlertMaxPerPeriod {
		return AlertsConfig{}, fmt.Errorf("alerts.max_per_period must be between 1 and %d", MaxAlertMaxPerPeriod)
	}
	if cfg.Period < MinAlertPeriod || cfg.Period > MaxAlertPeriod {
		return AlertsConfig{}, fmt.Errorf("alerts.period must be between %s and %s", MinAlertPeriod, MaxAlertPeriod)
	}
	if len(raw.Destinations) == 0 {
		return AlertsConfig{}, errors.New("alerts.enabled is true but alerts.destinations is empty")
	}
	if len(raw.Destinations) > MaxAlertDestinations {
		return AlertsConfig{}, fmt.Errorf("alerts.destinations: at most %d are supported", MaxAlertDestinations)
	}
	seen := map[string]struct{}{}
	for i, rd := range raw.Destinations {
		d, err := buildAlertDestination(i, rd, baseDir)
		if err != nil {
			return AlertsConfig{}, err
		}
		if _, dup := seen[d.Label()]; dup {
			return AlertsConfig{}, fmt.Errorf("alerts.destinations[%d]: duplicate label %q", i, d.Label())
		}
		seen[d.Label()] = struct{}{}
		cfg.Destinations = append(cfg.Destinations, d)
	}
	return cfg, nil
}

func buildAlertDestination(i int, rd rawAlertDestination, baseDir string) (alerts.Destination, error) {
	pfx := fmt.Sprintf("alerts.destinations[%d]", i)
	if err := alerts.ValidateLabel(rd.Label); err != nil {
		return alerts.Destination{}, fmt.Errorf("%s: %w", pfx, err)
	}
	pfx = fmt.Sprintf("alerts.destinations[%d] %q", i, rd.Label)
	spec := alerts.Spec{
		Label:               rd.Label,
		Type:                rd.Type,
		Server:              strings.TrimSpace(rd.Server),
		IncludeMonitorNames: rd.IncludeMonitorNames == nil || *rd.IncludeMonitorNames,
		AllowPrivateNetwork: rd.AllowPrivateNetwork,
		AllowHTTP:           rd.AllowHTTP,
	}
	if ca := strings.TrimSpace(rd.CAFile); ca != "" {
		spec.CAFile = resolveRelativePath(baseDir, ca)
	}
	load := func(field, p string) (secret.Secret, error) {
		p = strings.TrimSpace(p)
		if p == "" {
			return secret.Secret{}, fmt.Errorf("%s: %s is required for type %q", pfx, field, rd.Type)
		}
		resolved := resolveRelativePath(baseDir, p)
		switch field {
		case "url_file":
			spec.URLFile = resolved
		case "topic_file":
			spec.TopicFile = resolved
		case "token_file":
			spec.TokenFile = resolved
		}
		return loadAlertSecret(pfx+" "+field, resolved)
	}
	var err error
	switch rd.Type {
	case alerts.TypeDiscord:
		if rd.Server != "" || rd.TopicFile != "" || rd.TokenFile != "" {
			return alerts.Destination{}, fmt.Errorf("%s: server, topic_file and token_file are only valid for type ntfy", pfx)
		}
		if spec.URL, err = load("url_file", rd.URLFile); err != nil {
			return alerts.Destination{}, err
		}
	case alerts.TypeNtfy:
		if rd.URLFile != "" {
			return alerts.Destination{}, fmt.Errorf("%s: url_file is only valid for type discord", pfx)
		}
		if spec.Server == "" {
			return alerts.Destination{}, fmt.Errorf("%s: server is required for type ntfy", pfx)
		}
		if spec.Topic, err = load("topic_file", rd.TopicFile); err != nil {
			return alerts.Destination{}, err
		}
		if strings.TrimSpace(rd.TokenFile) != "" {
			if spec.Token, err = load("token_file", rd.TokenFile); err != nil {
				return alerts.Destination{}, err
			}
		}
	default:
		return alerts.Destination{}, fmt.Errorf(`%s: type must be "discord" or "ntfy"`, pfx)
	}
	d, err := alerts.NewDestination(spec)
	if err != nil {
		return alerts.Destination{}, fmt.Errorf("alerts.destinations[%d]: %w", i, err)
	}
	return d, nil
}
