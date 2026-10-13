package scan

// Regression cases recorded on 2026-10-13 (formerly benchmark_eval_1013_test.go).

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

const owaspSample = `# test name, category, real vulnerability, cwe, Benchmark version: 1.2, 2016-06-1
BenchmarkTest00001,pathtraver,true,22
BenchmarkTest00002,sqli,false,89
BenchmarkTest00003,xss,true,79
BenchmarkTest00004,unknowncat,true,1
`

func TestParseOWASPBenchmarkCSVBuildsWholeFileLabels(t *testing.T) {
	result, err := ParseBenchmarkImport("auto", []byte(owaspSample), BenchmarkImportOptions{ProjectID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != BenchmarkImportOWASPCSV || len(result.Cases) != 3 {
		t.Fatalf("format=%s cases=%d warnings=%v", result.Format, len(result.Cases), result.Warnings)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "unknowncat") {
		t.Fatalf("unknown category must be reported, got %v", result.Warnings)
	}
	first := result.Cases[0]
	if first.FilePath != defaultOWASPBenchmarkPathPrefix+"BenchmarkTest00001.java" || first.Taxonomy != "path_traversal" || first.LineNumber != 0 {
		t.Fatalf("unexpected case: %+v", first)
	}
	if benchmarkEvaluationExpectation(first) != "report" || benchmarkEvaluationExpectation(result.Cases[1]) != "not_report" {
		t.Fatal("labels must follow the real-vulnerability column")
	}
	if !benchmarkCaseEvaluationOnly(first) || !benchmarkWholeFileCase(first) {
		t.Fatal("imported corpus labels must be evaluation-only whole-file cases")
	}
}

func TestParseFixPairsYieldsPositiveAndNegative(t *testing.T) {
	vulnerable := strings.Repeat("a", 40)
	fixed := strings.Repeat("b", 40)
	doc := `{"dataset":"cvefixes","pairs":[{"id":"CVE-1","cwe":"CWE-89","title":"拼接 SQL","vulnerable":{"revision":"` + vulnerable + `","file_path":"src/Dao.java","line":12},"fixed":{"revision":"` + fixed + `","file_path":"src/Dao.java","line":14}},{"id":"bad","vulnerable":{"revision":"xyz","file_path":"a.java","line":1}}]}`
	result, err := ParseBenchmarkImport("", []byte(doc), BenchmarkImportOptions{ProjectID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != BenchmarkImportFixPairs || len(result.Cases) != 2 {
		t.Fatalf("format=%s cases=%d warnings=%v", result.Format, len(result.Cases), result.Warnings)
	}
	if result.Cases[0].SourceRevision != vulnerable || benchmarkEvaluationExpectation(result.Cases[0]) != "report" {
		t.Fatalf("vulnerable side wrong: %+v", result.Cases[0])
	}
	if result.Cases[1].SourceRevision != fixed || benchmarkEvaluationExpectation(result.Cases[1]) != "not_report" {
		t.Fatalf("fixed side wrong: %+v", result.Cases[1])
	}
	if result.Cases[0].ClusterID == result.Cases[1].ClusterID {
		t.Fatal("the two sides must not share a cluster (would be an annotation conflict)")
	}
	if result.Cases[0].Taxonomy != "sql_injection" {
		t.Fatalf("CWE must map to the scanner taxonomy, got %s", result.Cases[0].Taxonomy)
	}
	if len(result.Warnings) == 0 {
		t.Fatal("invalid revision / missing fixed side must warn")
	}
}

func TestParseAuditLabelsCSVAndJSON(t *testing.T) {
	csvDoc := "file_path,line,cwe,expectation,title\nsrc/a.php,10,CWE-79,TP,反射型 XSS\nsrc/b.php,0,CWE-89,FP,无行号\nsrc/c.php,3,CWE-22,maybe,x\n"
	result, err := ParseBenchmarkImport(BenchmarkImportAuditLabels, []byte(csvDoc), BenchmarkImportOptions{ProjectID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Cases) != 1 || len(result.Warnings) != 2 {
		t.Fatalf("cases=%d warnings=%v", len(result.Cases), result.Warnings)
	}
	jsonDoc := `[{"file_path":"src/a.php","line":10,"cwe":"CWE-79","expectation":"report"}]`
	result, err = ParseBenchmarkImport("auto", []byte(jsonDoc), BenchmarkImportOptions{ProjectID: "p1"})
	if err != nil || len(result.Cases) != 1 || result.Cases[0].Taxonomy != "xss" {
		t.Fatalf("json import failed: %v %+v", err, result)
	}
}

func TestFilterNewBenchmarkCasesSkipsDuplicates(t *testing.T) {
	result, _ := ParseBenchmarkImport("auto", []byte(owaspSample), BenchmarkImportOptions{ProjectID: "p1"})
	fresh, skipped := FilterNewBenchmarkCases(result.Cases[:1], result.Cases)
	if len(fresh) != 2 || skipped != 1 {
		t.Fatalf("fresh=%d skipped=%d", len(fresh), skipped)
	}
}

func funnelCase(id, file string, line int, taxonomy, expectation string) models.BenchmarkCase {
	item := models.BenchmarkCase{Base: models.Base{ID: id}, ClusterID: id, FilePath: file, LineNumber: line, Taxonomy: taxonomy, Title: id}
	item.Expected = benchmarkImportExpected(expectation, map[string]interface{}{"dataset": "test"})
	return item
}

func TestBenchmarkFunnelAttributesEachLostPositive(t *testing.T) {
	cases := []models.BenchmarkCase{
		funnelCase("missed", "src/A.java", 10, "sql_injection", "report"),
		funnelCase("analyzer", "src/B.java", 20, "sql_injection", "report"),
		funnelCase("confirmer", "src/C.java", 30, "sql_injection", "report"),
		funnelCase("pending", "src/D.java", 40, "sql_injection", "report"),
		funnelCase("deferred", "src/E.java", 50, "sql_injection", "report"),
		funnelCase("found", "src/F.java", 60, "sql_injection", "report"),
		funnelCase("negative", "src/G.java", 70, "sql_injection", "not_report"),
	}
	sql := func(id, file string, line int) models.Finding {
		return models.Finding{Base: models.Base{ID: id}, FilePath: file, LineNumber: line, CWE: "CWE-89", Title: "SQL 注入", Scanner: "semgrep"}
	}
	analyzer := sql("f-b", "src/B.java", 20)
	analyzer.VerificationStatus, analyzer.Status = "rejected", "false_positive"
	confirmer := sql("f-c", "src/C.java", 30)
	confirmer.VerificationStatus, confirmer.VerificationMethod = "rejected", "independent_blind_review"
	pending := sql("f-d", "src/D.java", 40)
	pending.VerificationStatus = "needs_review"
	deferred := sql("f-e", "src/E.java", 50)
	deferred.VerificationStatus, deferred.MissingEvidence = "needs_review", `["analyzer_budget_deferred"]`
	found := sql("f-f", "src/F.java", 60)
	found.VerificationStatus, found.Scanner = "confirmed", "ai_llm"
	negative := sql("f-g", "src/G.java", 70)
	negative.VerificationStatus = "confirmed"
	findings := []models.Finding{analyzer, confirmer, pending, deferred, found, negative}

	metrics := EvaluateBenchmarkOffline(&models.ScanTask{}, cases, findings)
	funnel, _ := metrics["funnel"].(map[string]interface{})
	stages, _ := funnel["positive_stages"].(map[string]interface{})
	want := map[string]float64{funnelNotGenerated: 1, funnelAnalyzerRejected: 1, funnelConfirmerRejected: 1, funnelPendingReview: 1, funnelBudgetDeferred: 1, funnelLikely: 1}
	for stage, count := range want {
		if stages[stage] != count {
			t.Fatalf("stage %s = %v, want %v (all=%v)", stage, stages[stage], count, stages)
		}
	}
	negativeStages, _ := funnel["negative_stages"].(map[string]interface{})
	if negativeStages[funnelLikely] != 1.0 {
		t.Fatalf("negative must be attributed to the formal stage it reached: %v", negativeStages)
	}
	if funnel["generation_recall"].(float64) != 5.0/6.0 {
		t.Fatalf("generation recall = %v", funnel["generation_recall"])
	}
	hits, _ := funnel["generator_hits"].(map[string]interface{})
	if hits["semgrep"] != 4.0 || hits["ai_llm"] != 1.0 {
		t.Fatalf("generator attribution wrong: %v", hits)
	}
}

func TestBenchmarkGateDetectsRegressionAndDatasetChange(t *testing.T) {
	cases := []models.BenchmarkCase{
		funnelCase("a", "src/A.java", 10, "sql_injection", "report"),
		funnelCase("b", "src/B.java", 10, "sql_injection", "report"),
		funnelCase("n", "src/N.java", 10, "sql_injection", "not_report"),
	}
	hit := func(file string) models.Finding {
		return models.Finding{FilePath: file, LineNumber: 10, CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed"}
	}
	baseline := EvaluateBenchmarkOffline(&models.ScanTask{}, cases, []models.Finding{hit("src/A.java"), hit("src/B.java")})
	same := EvaluateBenchmarkOffline(&models.ScanTask{}, cases, []models.Finding{hit("src/A.java"), hit("src/B.java")})
	if gate := EvaluateBenchmarkGate(same, baseline, DefaultBenchmarkGateThresholds()); !gate.Passed {
		t.Fatalf("identical run must pass: %v", gate.Violations)
	}
	worse := EvaluateBenchmarkOffline(&models.ScanTask{}, cases, []models.Finding{hit("src/A.java"), hit("src/N.java")})
	gate := EvaluateBenchmarkGate(worse, baseline, DefaultBenchmarkGateThresholds())
	if gate.Passed || len(gate.Violations) < 2 {
		t.Fatalf("recall drop and new confirmed negative must fail: %+v", gate)
	}
	other := EvaluateBenchmarkOffline(&models.ScanTask{}, cases[:2], []models.Finding{hit("src/A.java"), hit("src/B.java")})
	if gate := EvaluateBenchmarkGate(other, baseline, DefaultBenchmarkGateThresholds()); gate.Passed || gate.Comparable {
		t.Fatal("a different labeled dataset is not comparable")
	}
}

func TestBenchmarkIndexMatchesWholeFileOWASPCase(t *testing.T) {
	result, _ := ParseBenchmarkImport("auto", []byte(owaspSample), BenchmarkImportOptions{})
	finding := models.Finding{FilePath: "benchmark/" + defaultOWASPBenchmarkPathPrefix + "BenchmarkTest00001.java", LineNumber: 57, CWE: "CWE-22", Title: "路径穿越", VerificationStatus: "confirmed"}
	metrics := EvaluateBenchmarkOffline(&models.ScanTask{}, result.Cases, []models.Finding{finding})
	if metrics["confirmed_matched_cases"] != 1.0 {
		t.Fatalf("whole-file case must match any line in that file: %v", metrics["confirmed_matched_cases"])
	}
}
