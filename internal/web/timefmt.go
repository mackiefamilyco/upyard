package web

import (
	"fmt"
	"html"
	"html/template"
	"time"

	"github.com/mackiefamilyco/upyard/internal/tz"
)

const (
	displayTimeWithSecondsLayout = "2006-01-02 15:04:05"
	displayTimeMinuteLayout      = "2006-01-02 15:04"
)

// formatDisplayTime formats t in loc using layout plus a single unambiguous
// zone label (IANA abbreviation such as "UTC", "CET", "EST", or an explicit
// numeric offset such as "+08:00" when the zone database uses numeric labels).
// It also returns the exact UTC instant formatted as RFC 3339 (trailing "Z")
// for <time datetime="..." title="..."> attributes.
//
// Each instant is converted independently via In(loc), so DST transitions are
// honored for every displayed timestamp.
func formatDisplayTime(t time.Time, loc *time.Location, layout string) (display, utcRFC3339 string) {
	if t.IsZero() {
		return "", ""
	}
	if loc == nil {
		loc = time.UTC
	}
	utc := t.UTC()
	local := utc.In(loc)
	return local.Format(layout) + " " + zoneLabel(local), utc.Format(time.RFC3339)
}

// zoneLabel returns a concise zone label for local at its instant: the IANA
// abbreviation when non-numeric (e.g. "UTC", "CET", "CEST", "EST", "EDT"), or
// an explicit ISO-8601 numeric offset (e.g. "+08:00", "-03:00", "+05:45") when
// tzdata supplies a numeric label or empty name.
func zoneLabel(local time.Time) string {
	name, offset := local.Zone()
	if name != "" && name[0] != '+' && name[0] != '-' {
		return name
	}
	if name == "" && offset == 0 {
		return tz.UTC
	}
	return formatUTCOffset(offset)
}

func formatUTCOffset(offsetSeconds int) string {
	sign := "+"
	if offsetSeconds < 0 {
		sign = "-"
		offsetSeconds = -offsetSeconds
	}
	hours := offsetSeconds / 3600
	minutes := (offsetSeconds % 3600) / 60
	seconds := offsetSeconds % 60
	if seconds != 0 {
		return fmt.Sprintf("%s%02d:%02d:%02d", sign, hours, minutes, seconds)
	}
	return fmt.Sprintf("%s%02d:%02d", sign, hours, minutes)
}

// renderTimeTag renders an HTML-escaped <time> element carrying the exact UTC
// RFC 3339 instant in both datetime and title attributes and display as text
// content. When id is non-empty, id="..." is included. When utcRFC3339 is
// empty (e.g. "Never checked" or "—"), it returns only the escaped display
// text without an empty <time> wrapper.
func renderTimeTag(id, utcRFC3339, display string) template.HTML {
	escDisplay := html.EscapeString(display)
	if utcRFC3339 == "" {
		return template.HTML(escDisplay)
	}
	escUTC := html.EscapeString(utcRFC3339)
	if id != "" {
		return template.HTML(`<time id="` + html.EscapeString(id) + `" datetime="` + escUTC + `" title="` + escUTC + `">` + escDisplay + `</time>`)
	}
	return template.HTML(`<time datetime="` + escUTC + `" title="` + escUTC + `">` + escDisplay + `</time>`)
}
