package sandbox

import (
	"context"
	"sort"
	"strings"
	"testing"
)

// A resumed execution must be able to skip every persisted tool without any
// sandbox container being started, and must observe the (tool, target) pair
// each skipped job would have used.
func TestRunAllObservedFilteredSkipsPersistedTools(t *testing.T) {
	root := t.TempDir()
	// Every planned tool is skipped, so a zero manager is enough: no job ever
	// reaches execution and no sandbox container is started.
	tools := &ExternalTools{manager: &Manager{}}
	var seen []string
	resume := func(tool, target string) bool {
		seen = append(seen, tool+"@"+target)
		return true
	}
	results := tools.RunAllObservedFiltered(context.Background(), root, ".", "python", 0, nil, resume)
	if len(results) != 0 {
		t.Fatalf("skipped tools must produce no result entries, got %d", len(results))
	}
	if len(seen) == 0 {
		t.Fatal("the resume callback must be consulted for every planned tool")
	}
	expected := map[string]bool{
		"semgrep@.": true, "gitleaks@.": true, "trufflehog@.": true,
		"trivy@.": true, "bandit@.": true, "osv-scanner@.": true,
	}
	for _, key := range seen {
		if !expected[key] {
			t.Fatalf("unexpected resume key %q (seen=%v)", key, seen)
		}
		delete(expected, key)
	}
	if len(expected) > 0 {
		t.Fatalf("missing resume keys %v (seen=%v)", expected, seen)
	}

	// Without a resume callback the plan is unchanged, so the observable pair
	// set of the two calls must agree.
	var plain []string
	tools.RunAllObservedFiltered(context.Background(), root, ".", "python", 0, nil, func(tool, target string) bool {
		plain = append(plain, tool+"@"+target)
		return true
	})
	sort.Strings(seen)
	sort.Strings(plain)
	if strings.Join(seen, ",") != strings.Join(plain, ",") {
		t.Fatalf("resume keys must mirror the unfiltered plan: %v vs %v", seen, plain)
	}
}
