package scan

import (
	"slices"
	"testing"
)

func TestChangeRiskProfileTagsSensitiveIncrementalChanges(t *testing.T) {
	profile := buildChangeRiskProfileFromPaths("git_refs", []string{
		"backend/auth/session.go",
		"backend/migrations/20260713_users.sql",
		"package-lock.json",
	}, "/workspace", []string{"/workspace/backend/auth/session.go"})
	for _, tag := range []string{"auth", "database", "migration", "dependency", "config", "no_test_changes"} {
		if !slices.Contains(profile.Tags, tag) {
			t.Fatalf("missing tag %s: %#v", tag, profile)
		}
	}
	if profile.TestFilesChanged || !profile.ProductionChanged {
		t.Fatalf("unexpected test/production flags: %#v", profile)
	}
}

func TestChangeRiskProfileRecognizesTestsWithoutAssigningSeverity(t *testing.T) {
	profile := buildChangeRiskProfileFromPaths("explicit_paths", []string{
		"frontend/src/Login.tsx",
		"frontend/src/Login.test.tsx",
	}, "/workspace", nil)
	if !profile.TestFilesChanged || !profile.ProductionChanged {
		t.Fatalf("expected production and tests: %#v", profile)
	}
	if slices.Contains(profile.Tags, "no_test_changes") {
		t.Fatalf("test change was ignored: %#v", profile)
	}
	if profileJSON := changeRiskProfileJSON(profile); profileJSON == "" {
		t.Fatal("profile did not serialize")
	}
}

func TestChangeRiskProfileRecognizesTopLevelTestsDirectory(t *testing.T) {
	profile := buildChangeRiskProfileFromPaths("git_refs", []string{"tests/integration/login.go"}, "/workspace", nil)
	if !profile.TestFilesChanged || profile.ProductionChanged {
		t.Fatalf("top-level tests directory was misclassified: %#v", profile)
	}
}
