package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectFilesExcludesMiniProgramDependencies(t *testing.T) {
	root := t.TempDir()
	appFile := filepath.Join(root, "pages", "index.js")
	dependencyFile := filepath.Join(root, "miniprogram_npm", "@vant", "weapp", "skeleton", "index.json")
	for _, file := range []string{appFile, dependencyFile} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	files, err := collectFiles(root, "javascript")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || filepath.Clean(files[0]) != filepath.Clean(appFile) {
		t.Fatalf("miniprogram_npm dependency should be excluded: %#v", files)
	}
}

func TestCollectExplicitComposerSources(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"app/public/install/index.php", "app/vendor/topthink/think-orm/src/Query.php",
		"app/vendor/topthink/think-orm/src/Excluded.php", "app/vendor/topthink/think-orm/vendor/other/Inner.php",
		"app/vendor/topthink/other/Other.php", "app/vendor/topthink/think-orm-extra/Other.php",
		"app/vendor/topthink/think-orm/src/generated/Generated.php", "app/vendor/topthink/think-orm/coverage/index.php",
	} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := collectFiles(root, "", `{"composer_source_packages":["topthink/think-orm"],"exclude_patterns":["**/Excluded.php"]}`)
	if err != nil || len(files) != 2 {
		t.Fatalf("unexpected selected files %v, error %v", files, err)
	}
	if filepath.Base(files[0]) != "index.php" || filepath.Base(files[1]) != "Query.php" {
		t.Fatalf("wrong dependency scope %v", files)
	}
	files, err = collectFiles(root, "")
	if err != nil || len(files) != 1 {
		t.Fatalf("unexpected default selection %v, %v", files, err)
	}
}

func TestScanSelectionIncludesConfigAndCrossLanguageFiles(t *testing.T) {
	extensions := getFileExtensions("go")
	for _, name := range []string{"app.go", "web.tsx", "server.mjs", "server.cjs", "server.vue", "page.svelte", "mapper.xml", "routes.php", "views/input.jsp", "views/result.jspx", "templates/page.ftl", ".env.production", "Dockerfile", "terraform.tf", "package-lock.json"} {
		if !isScannableProjectFile(name, extensions) {
			t.Errorf("expected %s to be scannable", name)
		}
	}
}
func TestFilterSelectedFilesUsesTargetsAndExcludes(t *testing.T) {
	root := t.TempDir()
	files := []string{filepath.Join(root, "src", "app.go"), filepath.Join(root, "src", "app_test.go"), filepath.Join(root, "docs", "readme.md")}
	got := filterSelectedFiles(root, files, `{"target_files":["src/**"],"exclude_patterns":["**/*_test.go"]}`)
	if len(got) != 1 || filepath.Base(got[0]) != "app.go" {
		t.Fatalf("unexpected selection: %#v", got)
	}
}
func TestScanDimensionsDefaultAndOverride(t *testing.T) {
	if got := parseScanSelection(`{}`).Dimensions; len(got) != 5 {
		t.Fatalf("expected five defaults: %#v", got)
	}
	got := parseScanSelection(`{"dimensions":["security","bug"]}`).Dimensions
	if len(got) != 2 || got[1] != "bug" {
		t.Fatalf("override lost: %#v", got)
	}
}

func TestNormalizeScanDimensionsRejectsUnsupportedValues(t *testing.T) {
	got := parseScanSelection(`{"dimensions":["security","invalid","SECURITY","bug"]}`).Dimensions
	if len(got) != 2 || got[0] != "security" || got[1] != "bug" {
		t.Fatalf("unexpected normalized dimensions: %#v", got)
	}
}

func TestAIDeepReviewBudgetMessageOnlyReportsLimitedDimensions(t *testing.T) {
	got := aiDeepReviewBudgetMessage(240, 660, 240, 363, 120, 120)
	if got == "" {
		t.Fatal("expected a budget message")
	}
	if strings.Contains(got, "findings=") {
		t.Fatalf("uncapped findings must not be reported as limited: %q", got)
	}
	for _, want := range []string{"source_files=240/660", "file_inputs=240/363", "资源预算"} {
		if !strings.Contains(got, want) {
			t.Fatalf("message %q does not contain %q", got, want)
		}
	}

	if got := aiDeepReviewBudgetMessage(660, 660, 998, 998, 120, 120); got != "" {
		t.Fatalf("unexpected message without truncation: %q", got)
	}
}
