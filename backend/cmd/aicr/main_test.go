package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeAICR struct {
	mu       sync.Mutex
	polls    int
	trigger  triggerRequest
	gateURL  string
	blocking []gateFinding
}

func (f *fakeAICR) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-AICR-Token") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/cicd/scan":
			_ = json.NewDecoder(r.Body).Decode(&f.trigger)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"scan_id":"scan-123456789","status":"pending"}`))
		case r.URL.Path == "/api/v1/cicd/scan/scan-123456789":
			f.polls++
			status := "running"
			if f.polls > 1 {
				status = "completed"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"scan_id": "scan-123456789", "status": status, "findings": 3})
		case r.URL.Path == "/api/v1/cicd/scan/scan-123456789/gate":
			f.gateURL = r.URL.RawQuery
			gate := gateResult{Passed: len(f.blocking) == 0, Blocking: f.blocking, Reason: "test", Counts: map[string]int{}}
			gate.Policy.FailOn = r.URL.Query().Get("fail_on")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"gate": gate})
		case r.URL.Path == "/api/v1/cicd/scan/scan-123456789/sarif":
			_, _ = w.Write([]byte(`{"version":"2.1.0","runs":[]}`))
		default:
			t.Errorf("unexpected AICR request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func TestScanCommandAppliesGateAndWritesReports(t *testing.T) {
	fake := &fakeAICR{blocking: []gateFinding{{ID: "f1", Title: "SQL 注入", Severity: "critical", Tier: "confirmed", File: "src/Dao.java", Line: 12, Baseline: "new"}}}
	server := httptest.NewServer(fake.handler(t))
	defer server.Close()
	dir := t.TempDir()
	sarif, gateJSON := filepath.Join(dir, "aicr.sarif"), filepath.Join(dir, "gate.json")
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"scan", "--server", server.URL, "--token", "secret", "--project", "p1", "--poll", "1ms",
		"--fail-on", "critical", "--baseline", "latest", "--new-only", "--sarif-out", sarif, "--json-out", gateJSON, "--github-annotations"}, &stdout, &stderr)
	if code != exitFailed {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if fake.trigger.ProjectID != "p1" || fake.trigger.ScanType != "full" {
		t.Fatalf("trigger=%+v", fake.trigger)
	}
	if !strings.Contains(fake.gateURL, "fail_on=critical") || !strings.Contains(fake.gateURL, "new_only=true") || !strings.Contains(fake.gateURL, "baseline=latest") {
		t.Fatalf("gate query=%s", fake.gateURL)
	}
	if raw, _ := os.ReadFile(sarif); !strings.Contains(string(raw), "2.1.0") {
		t.Fatalf("sarif=%s", raw)
	}
	if raw, _ := os.ReadFile(gateJSON); !strings.Contains(string(raw), "src/Dao.java") {
		t.Fatalf("gate json=%s", raw)
	}
	if !strings.Contains(stdout.String(), "::error file=src/Dao.java,line=12") || !strings.Contains(stdout.String(), "quality gate failed") {
		t.Fatalf("stdout=%s", stdout.String())
	}

	fake.blocking, fake.polls = nil, 0
	stdout.Reset()
	if code := run(context.Background(), []string{"scan", "--server", server.URL, "--token", "secret", "--project", "p1", "--poll", "1ms"}, &stdout, &stderr); code != exitPassed {
		t.Fatalf("passing gate must exit 0, got %d: %s", code, stderr.String())
	}
	if code := run(context.Background(), []string{"scan", "--server", server.URL, "--token", "wrong", "--project", "p1", "--poll", "1ms"}, io.Discard, io.Discard); code != exitError {
		t.Fatalf("an authentication failure is an error, not a gate result: %d", code)
	}
}

func TestGitDiffListsChangedFilesSinceMergeBase(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		command := exec.Command("git", append([]string{"-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...)
		command.Dir = dir
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	write := func(name, content string) {
		path := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q", "-b", "main")
	write("a.go", "package a\n")
	write("b.go", "package a\n")
	git("add", ".")
	git("commit", "-q", "-m", "base")
	git("checkout", "-q", "-b", "feature")
	write("a.go", "package a\n\nfunc A() {}\n")
	write("src/new.js", "module.exports = 1\n")
	git("rm", "-q", "b.go")
	git("add", ".")
	git("commit", "-q", "-m", "change")
	diff, err := gitDiff(dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(diff.files, ",") != "a.go,src/new.js" || len(diff.base) != 40 || diff.base == diff.head {
		t.Fatalf("diff=%+v", diff)
	}
}

func TestGitHubReviewUpsertsSummaryAndCommentsChangedLinesOnce(t *testing.T) {
	var mu sync.Mutex
	var patched, review map[string]interface{}
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer gh-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/issues/7/comments":
			_, _ = w.Write([]byte(`[{"id":11,"body":"old ` + summaryMarker + `"}]`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/o/r/issues/comments/11":
			_ = json.NewDecoder(r.Body).Decode(&patched)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/pulls/7/comments":
			already := renderInline(gateFinding{Title: "XSS", File: "web/old.js", CWE: "CWE-79"})
			raw, _ := json.Marshal([]map[string]string{{"body": already}})
			_, _ = w.Write(raw)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/pulls/7/reviews":
			_ = json.NewDecoder(r.Body).Decode(&review)
		default:
			t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL)
		}
	}))
	defer github.Close()
	t.Setenv("GITHUB_API_URL", github.URL)
	t.Setenv("GITHUB_REPOSITORY", "o/r")
	t.Setenv("GITHUB_TOKEN", "gh-token")
	t.Setenv("AICR_GITHUB_TOKEN", "")
	t.Setenv("GITHUB_REF", "refs/pull/7/merge")
	t.Setenv("GITHUB_SHA", "abc")
	t.Setenv("GITHUB_EVENT_PATH", "")
	context, err := githubFromEnvironment(0)
	if err != nil || context.pullNumber != 7 {
		t.Fatalf("context=%+v err=%v", context, err)
	}
	gate := gateResult{Blocking: []gateFinding{
		{Title: "SQL 注入", Severity: "high", File: "src/Dao.java", Line: 12, CWE: "CWE-89"},
		{Title: "XSS", Severity: "high", File: "web/old.js", Line: 3, CWE: "CWE-79"},
		{Title: "Path", Severity: "high", File: "untouched/File.java", Line: 9, CWE: "CWE-22"},
	}}
	changed := map[string]bool{"src/Dao.java": true, "web/old.js": true}
	if err := postGitHubReview(t.Context(), context, "summary "+summaryMarker, gate, changed, io.Discard); err != nil {
		t.Fatal(err)
	}
	if patched["body"] != "summary "+summaryMarker {
		t.Fatalf("summary comment must be updated in place: %v", patched)
	}
	comments, _ := review["comments"].([]interface{})
	if len(comments) != 1 || comments[0].(map[string]interface{})["path"] != "src/Dao.java" || review["commit_id"] != "abc" {
		t.Fatalf("only new findings on changed files get inline comments: %v", review)
	}
}

func TestGitLabReviewPostsNoteAndDiscussion(t *testing.T) {
	var mu sync.Mutex
	var note map[string]interface{}
	var discussions []map[string]interface{}
	gitlab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("PRIVATE-TOKEN") != "gl-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/5/notes"):
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/merge_requests/5/notes"):
			_ = json.NewDecoder(r.Body).Decode(&note)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/5"):
			_, _ = w.Write([]byte(`{"diff_refs":{"base_sha":"b","head_sha":"h","start_sha":"s"}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/merge_requests/5/discussions"):
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			discussions = append(discussions, body)
		default:
			t.Errorf("unexpected GitLab request %s %s", r.Method, r.URL)
		}
	}))
	defer gitlab.Close()
	t.Setenv("CI_API_V4_URL", gitlab.URL+"/api/v4")
	t.Setenv("CI_PROJECT_ID", "42")
	t.Setenv("AICR_GITLAB_TOKEN", "gl-token")
	t.Setenv("CI_MERGE_REQUEST_IID", "5")
	context, err := gitlabFromEnvironment(0)
	if err != nil {
		t.Fatal(err)
	}
	gate := gateResult{Blocking: []gateFinding{{Title: "SQL 注入", Severity: "critical", File: "app/db.py", Line: 8, CWE: "CWE-89"}}}
	if err := postGitLabReview(t.Context(), context, "summary "+summaryMarker, gate, map[string]bool{"app/db.py": true}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if note["body"] != "summary "+summaryMarker || len(discussions) != 1 {
		t.Fatalf("note=%v discussions=%v", note, discussions)
	}
	position := discussions[0]["position"].(map[string]interface{})
	if position["new_path"] != "app/db.py" || position["new_line"] != float64(8) || position["head_sha"] != "h" {
		t.Fatalf("position=%v", position)
	}
}
