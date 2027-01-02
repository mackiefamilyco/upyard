// Package version holds Upyard's build version, injectable at link time via
// -ldflags "-X github.com/mackiefamilyco/upyard/internal/version.Version=<ver>".
package version

import "strings"

// Version is the build version string reported in outbound HTTP User-Agent
// headers and MCP serverInfo. Override at build time using -ldflags "-X".
var Version = "0.1.1-dev"

// UserAgent returns the HTTP User-Agent header value used for outbound polling.
func UserAgent() string {
	v := strings.TrimSpace(Version)
	if v == "" {
		v = "dev"
	}
	return "upyard/" + v
}
