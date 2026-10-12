package scan

import (
	"testing"

	"github.com/aicr/platform/internal/config"
)

func TestNormalizeScanConcurrencyUsesDeploymentSafetyLimit(t *testing.T) {
	previous := config.Config
	config.Config = &config.AppConfig{ScanConcurrency: 9, ScanConcurrencyLimit: 3}
	defer func() { config.Config = previous }()

	if got := normalizeScanConcurrency(9); got != 3 {
		t.Fatalf("normalized concurrency=%d, want safe limit 3", got)
	}
	if got := scanWorkerCount(); got != 3 {
		t.Fatalf("worker count=%d, want safe limit 3", got)
	}
	if got := normalizeScanConcurrency(2); got != 2 {
		t.Fatalf("concurrency below the limit changed to %d", got)
	}
}

func TestScanConcurrencyLimitHasSafeDefaultAndAbsoluteCeiling(t *testing.T) {
	previous := config.Config
	defer func() { config.Config = previous }()

	config.Config = &config.AppConfig{}
	if got := ScanConcurrencyLimit(); got != 3 {
		t.Fatalf("default concurrency limit=%d, want 3", got)
	}

	config.Config.ScanConcurrencyLimit = 100
	if got := ScanConcurrencyLimit(); got != 32 {
		t.Fatalf("absolute concurrency limit=%d, want 32", got)
	}
}
