package sandbox

// Regression cases recorded on 2026-09-16 (formerly scan_19h_regression_test.go).

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestSemgrepParallelismUsesContainerCPUQuota(t *testing.T) {
	for _, tc := range []struct {
		cpu  float64
		jobs string
	}{{0, "2"}, {.5, "1"}, {2, "2"}, {64, "4"}} {
		args := strings.Join(semgrepResourceArgs(tc.cpu), " ")
		if !strings.Contains(args, "--jobs "+tc.jobs+" ") || !strings.Contains(args, "--timeout-threshold 0") {
			t.Fatalf("unexpected resource args for quota %v: %s", tc.cpu, args)
		}
	}
}

func TestOfflineSecretScanKeepsHiddenSourceAndExcludesOnlyVCSMetadata(t *testing.T) {
	t.Setenv("AICR_TRUFFLEHOG_SCAN_HISTORY", "false")
	cmd := truffleHogCommand(".")
	if !strings.Contains(cmd, "--no-verification") || strings.Contains(cmd, "--only-verified") || strings.Contains(cmd, "trufflehog git") {
		t.Fatalf("unexpected offline scan scope: %s", cmd)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docker", "sandbox", "rules", "trufflehog-exclude.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{".env", "config/application.yml", "src/credential.txt", "modules/.env.production", "src/vendor.js"} {
		for _, line := range strings.Fields(string(raw)) {
			if regexp.MustCompile(line).MatchString(p) {
				t.Fatalf("current secret source was excluded: %s", p)
			}
		}
	}
	found := false
	for _, line := range strings.Fields(string(raw)) {
		found = found || regexp.MustCompile(line).MatchString("/workspace/.git/objects/pack/data.pack")
	}
	if !found {
		t.Fatal("filesystem scan includes the Git object store")
	}
}
