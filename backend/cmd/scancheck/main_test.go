package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// An export task directory in the bundle's format: JSON columns are objects.
func writeExport(t *testing.T, findingPath string, line int, requests string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"task_summary.json": `{"id": "task-1", "project_id": "p", "scan_type": "agent", "status": "completed", "config": {"exclude_patterns": []}}`,
		"findings.json": `[{"id": "f1", "file_path": "` + findingPath + `", "line_number": ` + itoa(line) + `, "cwe": "CWE-22", "title": "路径遍历",
			"status": "open", "verification_status": "needs_review", "tags": ["ai_llm"], "missing_evidence": ["evidence_closure_incomplete:round_limit"],
			"finding_metadata": {"evidence_recovery": {"stop_reason": "round_limit", "blocked": true, "steps": [{"round": 1, "requests": ` + requests + `}]}}}]`,
		"agent_checkpoints.json": `[]`,
		"agent_events.json":      `[{"agent_name": "Analyzer Agent", "created_at": "2026-10-15T09:52:00+08:00"}, {"agent_name": "Analyzer Agent", "created_at": "2026-10-15T10:52:00+08:00"}]`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReplayReadsLegacyCheckpointColumnsAndRejectsTrailingData(t *testing.T) {
	dir := writeExport(t, "src/app.js", 1, "[]")
	checkpoint := filepath.Join(dir, "agent_checkpoints.json")
	raw, err := json.Marshal(map[string]string{
		"agent_name": "Independent Business Chain Audit",
		"state_json": `{"result":{"job_id":"job","entry_identity":{"file_path":"src/app.js","line":1},"source_lookup_reviews":[{"requests":[{"kind":"source","file_path":"src/app.js","line":1,"end_line":1}]}]}}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "src", "app.js"), []byte("export const value = 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body string
		want int
	}{
		{"\n" + string(raw), 0},
		{"[" + string(raw) + "," + string(raw) + "]", 0},
		{string(raw) + " true", 2},
		{"[" + string(raw), 2},
	} {
		if err := os.WriteFile(checkpoint, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := run([]string{"replay", "-export", dir, "-source", source}, &out, &errOut)
		if code != tc.want || code == 0 && !strings.Contains(out.String(), "回放检索 1 次，违例 0 个") {
			t.Fatalf("replay exit %d, want %d: %s%s", code, tc.want, &out, &errOut)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestHealthReadsAnExportBundle(t *testing.T) {
	export := writeExport(t, "backend/src/helpers.js", 24, `[{"kind": "source", "symbol": "image", "file_path": "backend/src/pdf/Quote.pug", "line": 10}]`)
	var out, errOut bytes.Buffer
	if code := run([]string{"health", "-export", export}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{"# 扫描自检报告", "自动补证未完成 1 个", "backend/src/helpers.js:24", "| Analyzer Agent | 60.0 |"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, out.String())
		}
	}
	if code := run([]string{"health", "-export", export, "-fail-on-alerts", "medium"}, &out, &errOut); code != 1 {
		t.Fatalf("-fail-on-alerts medium did not fail on a medium alert: %d", code)
	}
}

func TestReplayAnswersRecordedLookupsAgainstSource(t *testing.T) {
	source, err := filepath.Abs("../../internal/services/scan/testdata/lookupreplay/pug-helper-call-sites/source")
	if err != nil {
		t.Fatal(err)
	}
	export := writeExport(t, "backend/src/helpers.js", 24, `[{"kind": "source", "symbol": "image", "file_path": "backend/src/pdf/Quote.pug", "line": 102}]`)
	var out, errOut bytes.Buffer
	if code := run([]string{"replay", "-export", export, "-source", source}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "回放检索 1 次，违例 0 个") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	if code := run([]string{"replay", "-export", export}, &out, &errOut); code != 2 {
		t.Fatalf("missing -source must be an input error: %d", code)
	}
	if code := run([]string{"nope"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown subcommand must be an input error: %d", code)
	}
}
