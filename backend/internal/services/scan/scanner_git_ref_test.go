package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateGitRefRejectsOptionLikeAndControlValues(t *testing.T) {
	for _, ref := range []string{"", "main", "refs/heads/feature/x", "HEAD~1", "a1b2c3d", "origin/release-1.0"} {
		if err := ValidateGitRef(ref); err != nil {
			t.Fatalf("ValidateGitRef(%q) unexpected error: %v", ref, err)
		}
	}
	for _, ref := range []string{"--output=/tmp/pwned", "-p", " --no-index", "main foo", "main\tfoo", "main\nfoo", "ma\x00in"} {
		if err := ValidateGitRef(ref); err == nil {
			t.Fatalf("ValidateGitRef(%q) expected error", ref)
		}
	}
}

func TestParseIncrementalConfigRejectsOptionInjectionRefs(t *testing.T) {
	if _, _, _, _, err := parseIncrementalConfig(`{"base_ref":"--output=/tmp/x","head_ref":"main"}`); err == nil {
		t.Fatal("expected option-like base_ref to be rejected")
	}
	if _, _, _, _, err := parseIncrementalConfig(`{"base_ref":"main","head_sha":"-p"}`); err == nil {
		t.Fatal("expected option-like head_sha to be rejected")
	}
	_, _, base, head, err := parseIncrementalConfig(`{"base_ref":"main","head_ref":"feature/x"}`)
	if err != nil || base != "main" || head != "feature/x" {
		t.Fatalf("valid refs should pass: base=%q head=%q err=%v", base, head, err)
	}
}

func TestGitDiffHelpersNeverRunOptionLikeRefs(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "pwned.txt")
	if _, err := gitDiffChangedFiles(dir, "--output="+out, "HEAD"); err == nil || !strings.Contains(err.Error(), "invalid git ref") {
		t.Fatalf("expected invalid git ref error, got %v", err)
	}
	if _, err := runGitChangedPaths(dir, "HEAD", "--output="+out); err == nil {
		t.Fatal("expected runGitChangedPaths to reject option-like ref")
	}
	if got := gitChangedLineMap(dir, "--output="+out, ""); got != nil {
		t.Fatalf("expected nil line map for invalid ref, got %v", got)
	}
	if got := incrementalBaselineFile(dir, "--output="+out, "a.go"); got != "" {
		t.Fatalf("expected empty baseline for invalid ref, got %q", got)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("git wrote the injected --output file")
	}
}
