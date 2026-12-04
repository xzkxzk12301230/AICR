package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEvalGateEndToEnd(t *testing.T) {
	dir := t.TempDir()
	labels := writeFile(t, dir, "expected.csv", "# test name, category, real vulnerability, cwe\nBenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,true,89\nBenchmarkTest00003,sqli,false,89\n")
	prefix := "src/main/java/org/owasp/benchmark/testcode/"
	good := []map[string]interface{}{
		{"file_path": prefix + "BenchmarkTest00001.java", "line_number": 40, "cwe": "CWE-89", "title": "SQL 注入", "verification_status": "confirmed"},
		{"file_path": prefix + "BenchmarkTest00002.java", "line_number": 41, "cwe": "CWE-89", "title": "SQL 注入", "verification_status": "confirmed"},
	}
	raw, _ := json.Marshal(good)
	goodPath := writeFile(t, dir, "good.json", string(raw))
	baseline := filepath.Join(dir, "baseline.json")
	var out, errOut bytes.Buffer
	if code := run([]string{"-labels", labels, "-findings", goodPath, "-out", baseline}, &out, &errOut); code != 0 {
		t.Fatalf("baseline run exit=%d stderr=%s", code, errOut.String())
	}
	bad := []map[string]interface{}{good[0], {"file_path": prefix + "BenchmarkTest00003.java", "line_number": 9, "cwe": "CWE-89", "title": "SQL 注入", "verification_status": "confirmed"}}
	raw, _ = json.Marshal(map[string]interface{}{"task": "x", "findings": bad})
	badPath := writeFile(t, dir, "bad.json", string(raw))
	out.Reset()
	if code := run([]string{"-labels", labels, "-findings", badPath, "-baseline", baseline}, &out, &errOut); code != 1 {
		t.Fatalf("regression must exit 1, got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "REGRESSION") {
		t.Fatalf("violations must be printed: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"-labels", labels, "-findings", goodPath, "-baseline", baseline}, &out, &errOut); code != 0 {
		t.Fatalf("unchanged run must pass, got %d: %s", code, out.String())
	}
	if code := run([]string{"-labels", labels}, &out, &errOut); code != 2 {
		t.Fatal("missing input must exit 2")
	}
}

func TestEvalGateStabilityAcrossRepeatedRuns(t *testing.T) {
	dir := t.TempDir()
	labels := writeFile(t, dir, "expected.csv", "# test name, category, real vulnerability, cwe\nBenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,true,89\n")
	prefix := "src/main/java/org/owasp/benchmark/testcode/"
	first := []map[string]interface{}{
		{"file_path": prefix + "BenchmarkTest00001.java", "line_number": 40, "cwe": "CWE-89", "title": "SQL 注入", "verification_status": "confirmed"},
		{"file_path": prefix + "BenchmarkTest00002.java", "line_number": 41, "cwe": "CWE-89", "title": "SQL 注入", "verification_status": "confirmed"},
	}
	// Second run: same first finding two lines away, second finding missing.
	second := []map[string]interface{}{
		{"file_path": prefix + "BenchmarkTest00001.java", "line_number": 42, "cwe": "CWE-89", "title": "SQL 注入", "verification_status": "confirmed"},
	}
	rawFirst, _ := json.Marshal(first)
	rawSecond, _ := json.Marshal(second)
	firstPath := writeFile(t, dir, "first.json", string(rawFirst))
	secondPath := writeFile(t, dir, "second.json", string(rawSecond))
	metricsPath := filepath.Join(dir, "metrics.json")
	var out, errOut bytes.Buffer
	if code := run([]string{"-labels", labels, "-findings", firstPath, "-repeat-findings", secondPath, "-out", metricsPath}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut.String())
	}
	raw, _ := os.ReadFile(metricsPath)
	var metrics map[string]interface{}
	_ = json.Unmarshal(raw, &metrics)
	stability, _ := metrics["stability"].(map[string]interface{})
	if stability["confirmed_jaccard"] != 0.5 || stability["case_agreement"] != 0.5 {
		t.Fatalf("stability=%v", stability)
	}
	if !strings.Contains(out.String(), "stability: confirmed_jaccard=0.5") {
		t.Fatalf("summary must print stability: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"-labels", labels, "-findings", firstPath, "-repeat-findings", secondPath, "-baseline", metricsPath, "-min-stability-jaccard", "0.9"}, &out, &errOut); code != 1 {
		t.Fatalf("overlap below the floor must fail, got %d: %s", code, out.String())
	}
}

func TestEvalGateOperationalHealthCLIFlags(t *testing.T) {
	dir := t.TempDir()
	labels := writeFile(t, dir, "expected.csv", "# test name, category, real vulnerability, cwe\nBenchmarkTest00001,sqli,true,89\n")
	prefix := "src/main/java/org/owasp/benchmark/testcode/"
	findingsRaw, _ := json.Marshal([]map[string]interface{}{
		{"file_path": prefix + "BenchmarkTest00001.java", "line_number": 40, "cwe": "CWE-89", "title": "SQL 注入", "verification_status": "confirmed"},
	})
	findingsPath := writeFile(t, dir, "findings.json", string(findingsRaw))

	writeTaskSummary := func(name string, closure float64, execFailed, recoveryIncomplete int) string {
		qm, _ := json.Marshal(map[string]interface{}{
			"scan_health": map[string]interface{}{
				"business_chains": map[string]interface{}{
					"total":            40,
					"closure_rate":     closure,
					"execution_failed": execFailed,
				},
				"recovery_stops": []map[string]interface{}{
					{"key": "round_limit（未完成）", "count": recoveryIncomplete},
				},
			},
		})
		taskDoc, _ := json.Marshal(map[string]interface{}{
			"id":                   name,
			"quality_metrics_json": string(qm),
		})
		return writeFile(t, dir, name+".json", string(taskDoc))
	}

	healthyTask := writeTaskSummary("task-healthy", 0.9888, 0, 0)
	baselinePath := filepath.Join(dir, "baseline.json")
	var out, errOut bytes.Buffer
	if code := run([]string{"-labels", labels, "-findings", findingsPath, "-task", healthyTask, "-out", baselinePath}, &out, &errOut); code != 0 {
		t.Fatalf("baseline exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "operational_health: chain_closure_rate=98.88%") {
		t.Fatalf("expected operational_health summary output, got: %s", out.String())
	}

	degradedTask := writeTaskSummary("task-degraded", 0.8295, 1, 2)
	out.Reset()
	errOut.Reset()
	if code := run([]string{"-labels", labels, "-findings", findingsPath, "-task", degradedTask, "-baseline", baselinePath}, &out, &errOut); code != 1 {
		t.Fatalf("degraded operational health must fail gate (exit 1), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "闭合率") || !strings.Contains(out.String(), "执行异常数") || !strings.Contains(out.String(), "自动补证未完成数") {
		t.Fatalf("expected all 3 operational health violations in output, got: %s", out.String())
	}

	// Relaxing the CLI flags explicitly allows the degraded telemetry through.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"-labels", labels, "-findings", findingsPath, "-task", degradedTask, "-baseline", baselinePath,
		"-min-chain-closure-rate", "0.80",
		"-max-chain-execution-failed", "2",
		"-max-unfinished-recovery", "3",
	}, &out, &errOut); code != 0 {
		t.Fatalf("relaxed operational flags must pass, got exit=%d out=%s stderr=%s", code, out.String(), errOut.String())
	}
}
