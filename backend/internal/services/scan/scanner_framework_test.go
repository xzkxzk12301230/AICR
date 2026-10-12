package scan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDetectFrameworkProfileFindsModernWebFrameworks(t *testing.T) {
	root := t.TempDir()
	packageJSON := filepath.Join(root, "package.json")
	requirements := filepath.Join(root, "requirements.txt")
	if err := os.WriteFile(packageJSON, []byte(`{"dependencies":{"next":"15.0.0","react":"19.0.0","@nestjs/core":"11.0.0"},"devDependencies":{"typescript":"5.8.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(requirements, []byte("fastapi==0.116.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := detectFrameworkProfile(root, []string{packageJSON, requirements})
	for _, framework := range []string{"react", "nextjs", "nestjs", "fastapi"} {
		if !slices.Contains(profile.Frameworks, framework) {
			t.Fatalf("missing framework %s: %#v", framework, profile)
		}
		if profile.Security[framework] == "" {
			t.Fatalf("missing security defaults for %s: %#v", framework, profile)
		}
	}
	for _, language := range []string{"javascript", "typescript", "python"} {
		if !slices.Contains(profile.Languages, language) {
			t.Fatalf("missing language %s: %#v", language, profile)
		}
	}
}
