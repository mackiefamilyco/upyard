// Package tz validates and loads Upyard time-zone names.
//
// Upyard accepts only "UTC" or canonical IANA time-zone names such as
// "Europe/Berlin" or "America/Phoenix". Abbreviations ("CET", "EST"), the
// magic name "Local", fixed offsets ("+02:00", "-0500") and unknown names are
// all rejected so a validated name always renders deterministically on any
// host, independent of the container's /etc/localtime and TZ.
package tz

import (
	"fmt"
	"strings"
	"time"
)

// UTC is the canonical name for the default time zone.
const UTC = "UTC"

// Validate checks that name is an acceptable Upyard time-zone name and
// returns it unchanged ("UTC" or a canonical IANA name). Empty input is
// rejected here; callers treat an absent setting as UTC themselves.
func Validate(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("time zone must not be empty (use %q or an IANA name such as %q)", UTC, "Europe/Berlin")
	}
	if trimmed == UTC {
		return UTC, nil
	}
	// "Local" would bind to the host/container clock, which defeats
	// deterministic rendering; abbreviations ("CET", "EST", "GMT") and fixed
	// offsets ("+02:00") carry no unambiguous geographic rule.
	if strings.EqualFold(trimmed, "local") {
		return "", fmt.Errorf("time zone %q is not allowed: use %q or an IANA name such as %q", name, UTC, "Europe/Berlin")
	}
	if err := validateIANAName(trimmed); err != nil {
		return "", err
	}
	// Only exact members of the curated list are accepted; shape-valid
	// names such as "Etc/GMT+1" are rejected before the zone database is
	// consulted.
	if !isSupportedName(trimmed) {
		return "", fmt.Errorf("time zone %q is not in the supported time-zone list: use %q or an IANA name such as %q", name, UTC, "Europe/Berlin")
	}
	if _, err := time.LoadLocation(trimmed); err != nil {
		return "", fmt.Errorf("time zone %q is not a valid IANA time-zone name: %w", name, err)
	}
	return trimmed, nil
}

var supportedNameSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(rawSupportedZones))
	for _, n := range rawSupportedZones {
		m[n] = struct{}{}
	}
	return m
}()

func isSupportedName(name string) bool {
	_, ok := supportedNameSet[name]
	return ok
}

// validateIANAName enforces the structural shape of a canonical IANA name:
// at least two path components, no empty or dot-dot components, no leading or
// trailing separators. This rejects abbreviations and numeric offsets before
// the (system or embedded) zone database is consulted.
func validateIANAName(name string) error {
	if strings.Contains(name, "\\") || strings.ContainsAny(name, " \t\r\n") {
		return fmt.Errorf("time zone %q is not a valid IANA time-zone name", name)
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 {
		return fmt.Errorf("time zone %q is not allowed: abbreviations and fixed offsets are rejected; use %q or an IANA name such as %q", name, UTC, "Europe/Berlin")
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("time zone %q is not a valid IANA time-zone name", name)
		}
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return fmt.Errorf("time zone %q is not a valid IANA time-zone name", name)
	}
	return nil
}

// Load validates name and returns its *time.Location. "UTC" (and the empty
// string, treated as unset) return time.UTC so callers can compare against
// time.UTC to detect "keep the default RFC 3339 Z formatting".
func Load(name string) (*time.Location, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return time.UTC, nil
	}
	validated, err := Validate(trimmed)
	if err != nil {
		return nil, err
	}
	loc, err := time.LoadLocation(validated)
	if err != nil {
		return nil, fmt.Errorf("load time zone %q: %w", validated, err)
	}
	return loc, nil
}
