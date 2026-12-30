// Package notes exposes the release notes compiled into Upyard.
package notes

import (
	_ "embed"
	"strings"
)

//go:embed CHANGELOG.md
var changelog string

func For(tag string) string {
	for section := range strings.SplitSeq(changelog, "\n## ") {
		heading, body, _ := strings.Cut(section, "\n")
		if fields := strings.Fields(heading); len(fields) > 0 && fields[0] == tag {
			return strings.TrimSpace(body)
		}
	}
	return ""
}
