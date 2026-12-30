// Package web embeds Upyard's HTML templates and static assets into the binary.
package web

import "embed"

// Assets embeds all HTML templates (templates/*) and static files (static/*).
//
//go:embed templates/*.html static/*
var Assets embed.FS
