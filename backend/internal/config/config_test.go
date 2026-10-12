package config

import "testing"

func TestGetEnvHours(t *testing.T) {
	t.Run("primary integer hours", func(t *testing.T) {
		t.Setenv("TEST_PRIMARY_HOURS", "12")
		t.Setenv("TEST_LEGACY_DURATION", "48h")
		if got := getEnvHours("TEST_PRIMARY_HOURS", "TEST_LEGACY_DURATION", 1); got != 12 {
			t.Fatalf("getEnvHours() = %d, want 12", got)
		}
	})

	t.Run("legacy duration", func(t *testing.T) {
		t.Setenv("TEST_PRIMARY_HOURS", "")
		t.Setenv("TEST_LEGACY_DURATION", "168h")
		if got := getEnvHours("TEST_PRIMARY_HOURS", "TEST_LEGACY_DURATION", 1); got != 168 {
			t.Fatalf("getEnvHours() = %d, want 168", got)
		}
	})

	t.Run("invalid uses fallback", func(t *testing.T) {
		t.Setenv("TEST_PRIMARY_HOURS", "invalid")
		if got := getEnvHours("TEST_PRIMARY_HOURS", "TEST_LEGACY_DURATION", 24); got != 24 {
			t.Fatalf("getEnvHours() = %d, want 24", got)
		}
	})
}

func TestDefaultCORSOriginsAreSafeInProduction(t *testing.T) {
	if got := defaultCORSOrigins("production"); len(got) != 0 {
		t.Fatalf("production default must not allow cross-origin requests: %#v", got)
	}
	got := defaultCORSOrigins("development")
	if len(got) != 1 || got[0] != "*" {
		t.Fatalf("development default changed unexpectedly: %#v", got)
	}
}
