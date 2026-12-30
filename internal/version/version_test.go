package version

import "testing"

func TestUserAgentReflectsVersion(t *testing.T) {
	orig := Version
	t.Cleanup(func() { Version = orig })

	Version = "1.2.3"
	if got := UserAgent(); got != "upyard/1.2.3" {
		t.Fatalf("UserAgent() = %q, want upyard/1.2.3", got)
	}

	Version = "  "
	if got := UserAgent(); got != "upyard/dev" {
		t.Fatalf("UserAgent() with blank version = %q, want upyard/dev", got)
	}
}
