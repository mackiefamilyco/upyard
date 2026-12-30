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
		"Etc/GMT+1",      // shape-valid but not in the supported list
		"Etc/GMT+5",      // shape-valid but not in the supported list
		"US/Eastern",     // legacy alias outside the list
		"europe/berlin",  // case must match exactly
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

func TestSupportedZones(t *testing.T) {
	zones := SupportedZones()
	if len(zones) < 300 {
		t.Fatalf("SupportedZones() returned %d zones, want a comprehensive IANA list", len(zones))
	}
	if zones[0] != UTC {
		t.Errorf("SupportedZones()[0] = %q, want %q", zones[0], UTC)
	}
	wantPresent := map[string]bool{
		"UTC":              false,
		"Europe/Berlin":    false,
		"America/New_York": false,
		"America/Phoenix":  false,
		"Asia/Tokyo":       false,
		"Pacific/Auckland": false,
	}
	for _, z := range zones {
		if _, err := Validate(z); err != nil {
			t.Errorf("SupportedZones() entry %q failed Validate: %v", z, err)
		}
		if _, ok := wantPresent[z]; ok {
			wantPresent[z] = true
		}
	}
	for z, found := range wantPresent {
		if !found {
			t.Errorf("SupportedZones() missing expected zone %q", z)
		}
	}

	// Mutating the returned slice must not affect subsequent calls.
	zones[0] = "Mutated/Zone"
	if again := SupportedZones(); again[0] != UTC {
		t.Errorf("SupportedZones()[0] after caller mutation = %q, want %q", again[0], UTC)
	}
}

func TestEverySupportedZoneLoads(t *testing.T) {
	for _, name := range rawSupportedZones {
		if _, err := time.LoadLocation(name); err != nil {
			t.Errorf("rawSupportedZones entry %q does not load: %v", name, err)
		}
		if _, err := Validate(name); err != nil {
			t.Errorf("Validate(%q) rejected a listed zone: %v", name, err)
		}
	}
	if got := len(SupportedZones()); got != len(rawSupportedZones) {
		t.Errorf("SupportedZones() has %d entries, want %d", got, len(rawSupportedZones))
	}
}
