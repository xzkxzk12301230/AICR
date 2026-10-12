package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func semgrepRetryFixture(t *testing.T, files []string, errors string, results string) ToolScanResult {
	t.Helper()
	paths, _ := json.Marshal(files)
	return parseSemgrepResult(ExecutionResult{Success: true, Stdout: `{"paths":{"scanned":` + string(paths) + `},"errors":` + errors + `,"results":` + results + `}`})
}

func TestSemgrepTargetedRetryRetainsFindingsAndResolvesOnlyCoveredTimeouts(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"slow.js", "other.js"} {
		if err := os.WriteFile(filepath.Join(root, p), []byte("let x = 1;"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	findings := `[{"check_id":"rule","path":"slow.js","start":{"line":1,"col":1},"extra":{"message":"risk","severity":"WARNING"}}]`
	original := semgrepRetryFixture(t, []string{"slow.js", "other.js"}, `[{"type":"Timeout","path":"slow.js","rule_id":"rule"},{"type":"PartialParsing","path":"other.js"}]`, findings)
	calls := 0
	got := retrySemgrepTimeoutFiles(context.Background(), original, root, []string{"rules.yml"}, func(ctx context.Context, args []string) ExecutionResult {
		calls++
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "--jobs 1 --timeout 30") || !strings.HasSuffix(joined, "-- ./slow.js") || strings.Contains(joined, "other.js") {
			t.Fatal(joined)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("retry has no deadline")
		}
		r := semgrepRetryFixture(t, []string{"slow.js"}, `[]`, strings.ReplaceAll(findings, `"slow.js"`, `"./slow.js"`))
		return ExecutionResult{Success: true, Stdout: r.RawOutput}
	})
	if calls != 1 || got.Success || len(got.Findings) != 1 || strings.Contains(got.Error, "Timeout") || !strings.Contains(got.Error, "PartialParsing") {
		t.Fatalf("bad retry merge: %+v calls=%d", got, calls)
	}
}

func TestSemgrepRetryCannotHideFailureOrSkippedFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "slow.js"), []byte("let x = 1;"), 0600); err != nil {
		t.Fatal(err)
	}
	original := semgrepRetryFixture(t, []string{"slow.js"}, `[{"type":"Timeout","path":"slow.js","rule_id":"rule"}]`, `[]`)
	for _, reply := range []ExecutionResult{
		{Success: false, ExitCode: -1, Stderr: "execution timeout"},
		{Success: true, Stdout: `{"paths":{"scanned":[]},"errors":[],"results":[]}`},
		{Success: true, Stdout: `{"paths":{"scanned":["slow.js"]},"errors":[{"type":"Timeout","path":"slow.js","rule_id":"rule"}],"results":[]}`},
		{Success: true, Stdout: `{"paths":{"scanned":["slow.js"]},"errors":[{"type":"FatalError"}],"results":[]}`},
	} {
		got := retrySemgrepTimeoutFiles(context.Background(), original, root, []string{"rules.yml"}, func(context.Context, []string) ExecutionResult { return reply })
		if got.Success || !strings.Contains(got.Error, "Timeout") {
			t.Fatalf("retry hid incomplete coverage: %+v", got)
		}
	}
	got := retrySemgrepTimeoutFiles(context.Background(), original, root, []string{"rules.yml"}, func(context.Context, []string) ExecutionResult {
		return ExecutionResult{Success: true, Stdout: `{"paths":{"scanned":["slow.js"]},"errors":[],"results":[]}`}
	})
	if !got.Success || got.Error != "" {
		t.Fatalf("successful rescan not recognized: %+v", got)
	}
}

func TestSemgrepRetryRejectsUnsafePathsAndCancelledWork(t *testing.T) {
	for _, p := range []string{"../escape.js", "..", "/etc/file.js", "C:/secret.js", "", "."} {
		if normalizedSemgrepRetryPath(p) != "" {
			t.Fatalf("unsafe retry path: %q", p)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	original := semgrepRetryFixture(t, []string{"slow.js"}, `[{"type":"Timeout","path":"slow.js"}]`, `[]`)
	retrySemgrepTimeoutFiles(ctx, original, t.TempDir(), nil, func(context.Context, []string) ExecutionResult {
		t.Fatal("cancelled retry executed")
		return ExecutionResult{}
	})
}
