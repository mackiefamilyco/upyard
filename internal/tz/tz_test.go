package tz

import (
	"testing"
	"time"
)

func TestValidateAccepted(t *testing.T) {
	for _, name := range []string{
		"UTC",
		"Europe/Berlin",
		"America/New_York",
		"America/Phoenix",
		"Australia/Sydney",
		"Asia/Kathmandu",
		"Etc/GMT+5",
		"Pacific/Chatham",
	} {
		got, err := Validate(name)
		if err != nil {
			t.Errorf("Validate(%q) returned error: %v", name, err)
			continue
		}
		if got != name {
			t.Errorf("Validate(%q) = %q, want the name unchanged", name, got)
		}
	}
}

func TestValidateRejected(t *testing.T) {
	for _, name := range []string{
		"",               // empty
		"  ",             // whitespace only
		"Local",          // magic host-dependent name
		"local",          // case-insensitive Local
		"CET",            // abbreviation
		"EST",            // abbreviation
		"GMT",            // pseudo-abbreviation
		"+02:00",         // fixed offset
		"-0500",          // fixed offset
		"UTC+2",          // fixed offset style
		"Europe",         // single component
		"Europe/",        // trailing separator
		"/Berlin",        // leading separator
		"Europe//Berlin", // empty component
		"Europe/../etc",  // dot-dot component
		"Europe/Ber lin", // whitespace
		"Europe\\Berlin", // backslash
		"Nope/Nowhere",   // well-formed but unknown
	} {
		if _, err := Validate(name); err == nil {
			t.Errorf("Validate(%q) succeeded, want rejection", name)
		}
	}
}

func TestLoadDefaultsToUTC(t *testing.T) {
	loc, err := Load("")
	if err != nil {
		t.Fatalf("Load(empty): %v", err)
	}
	if loc != time.UTC {
		t.Errorf("Load(empty) = %v, want time.UTC", loc)
	}
	loc, err = Load("UTC")
	if err != nil {
		t.Fatalf("Load(UTC): %v", err)
	}
	if loc != time.UTC {
		t.Errorf("Load(UTC) = %v, want time.UTC", loc)
	}
}

func TestLoadIANA(t *testing.T) {
	loc, err := Load("Europe/Berlin")
	if err != nil {
		t.Fatalf("Load(Europe/Berlin): %v", err)
	}
	if loc == time.UTC {
		t.Error("Load(Europe/Berlin) returned time.UTC")
	}
	if _, offset := time.Date(2026, 1, 15, 12, 0, 0, 0, loc).Zone(); offset != 3600 {
		t.Errorf("Berlin winter offset = %d, want 3600 (CET)", offset)
	}
	if _, offset := time.Date(2026, 7, 15, 12, 0, 0, 0, loc).Zone(); offset != 7200 {
		t.Errorf("Berlin summer offset = %d, want 7200 (CEST)", offset)
	}
}

func TestLoadRejectsInvalid(t *testing.T) {
	if _, err := Load("Local"); err == nil {
		t.Error("Load(Local) succeeded, want rejection")
	}
	if _, err := Load("EST"); err == nil {
		t.Error("Load(EST) succeeded, want rejection")
	}
}
