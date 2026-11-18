package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func qualityTask(id string) *models.ScanTask {
	start := time.Date(2026, 10, 6, 1, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	return &models.ScanTask{Base: models.Base{ID: id}, ProjectID: "project", Status: "completed", ScanType: "agent", StartedAt: &start, CompletedAt: &end, SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("a", 64) + `"},"llm":{"model":"fixture-model"},"task_config":{},"limits":{},"prompt_version":"fixture-prompts","custom_prompts":"","app_version":"fixture-build"}`, LLMUsage: &models.LLMUsageSummary{InputTokens: 1000000, OutputTokens: 250000, EstimatedOutputTokens: 50000, Requests: 7}}
}
func qualityCases() []models.BenchmarkCase {
	return []models.BenchmarkCase{
		{Base: models.Base{ID: "positive"}, FilePath: "bad.java", LineNumber: 10, Taxonomy: "sql_injection", Expected: `{"expectation":"report"}`},
		{Base: models.Base{ID: "negative"}, FilePath: "safe.java", LineNumber: 10, Taxonomy: "sql_injection", Expected: `{"expectation":"not_report"}`},
	}
}
func qualityFinding(id, path, status string) models.Finding {
	return models.Finding{Base: models.Base{ID: id}, Title: "SQL 注入", FilePath: path, LineNumber: 10, CWE: "CWE-89", Scanner: "ai_llm", VerificationStatus: status, CodeSnippet: "query(input);"}
}

func TestQualityMetricsKeepUnlabeledSeparateAndCountEachCaseOnce(t *testing.T) {
	f := []models.Finding{qualityFinding("tp", "bad.java", "confirmed"), qualityFinding("duplicate", "bad.java", "confirmed"), qualityFinding("fp", "safe.java", "confirmed"), qualityFinding("novel", "new.java", "confirmed")}
	_, m := evaluateBenchmarkCases(qualityTask("one"), qualityCases(), f)
	if m["labeled_precision"] != 0.5 || m["confirmed_recall"] != 1.0 || m["unlabeled_confirmed_findings"] != 1 || m["confirmed_negative_regressions"] != 1 {
		t.Fatalf("wrong denominators: %#v", m)
	}
	if m["metric_version"] != benchmarkMetricVersion || m["precision_scope"] != "matched_labeled_cases_only_not_project_wide" {
		t.Fatal("missing scope")
	}
	if m["elapsed_seconds"] != 3600.0 || m["provisional"] != false {
		t.Fatal("timing changed")
	}
	cost := m["cost"].(map[string]interface{})
	if cost["input_tokens"] != int64(1000000) || cost["output_tokens"] != int64(250000) || cost["estimated_output_tokens"] != int64(50000) {
		t.Fatalf("bad usage: %#v", cost)
	}
	if !strings.Contains(BenchmarkQualityReport(mustQualityJSON(t, m)), "1.00 M token") {
		t.Fatal("report lost M-token units")
	}
}

func TestQualityUnavailableMetricsAreNotZeroOrPerfect(t *testing.T) {
	task := qualityTask("one")
	task.LLMUsage = nil
	_, m := evaluateBenchmarkCases(task, nil, []models.Finding{qualityFinding("novel", "new.java", "confirmed")})
	if m["enabled"] != false || m["labeled_precision_available"] != false || m["labeled_precision"] != nil || m["recall_available"] != false {
		t.Fatalf("empty labels invented accuracy: %#v", m)
	}
	if m["cost"].(map[string]interface{})["available"] != false {
		t.Fatal("missing metering became zero cost")
	}
	cases := []models.BenchmarkCase{{FilePath: "bad.java", Title: "可能误报", Description: "安全", Expected: "使用参数化查询修复"}}
	_, m = evaluateBenchmarkCases(task, cases, nil)
	if m["unlabeled_cases"] != 1 || m["reportable_cases"] != 0 {
		t.Fatal("prose inferred ground-truth label")
	}
}

func TestQualityFormalCountsUseTheSameBoundaryAsFindingLists(t *testing.T) {
	confirmed := qualityFinding("confirmed", "bad.java", "confirmed")
	staleStatus := qualityFinding("stale-status", "safe.java", "needs_review")
	staleStatus.Status = "confirmed"
	deterministic := models.Finding{Base: models.Base{ID: "deterministic"}, Scanner: "trivy", FilePath: "Dockerfile", LineNumber: 10, CodeSnippet: "MAINTAINER macro", VerificationStatus: "not_required", EvidenceJSON: `{"tool":"trivy","finding_type":"misconfiguration","rule_id":"DS-0022"}`}
	findings := []models.Finding{confirmed, staleStatus, deterministic}
	formal := scanBenchmarkConfirmedFindings(findings)
	if len(formal) != 2 || formal[0].ID != "confirmed" || formal[1].ID != "deterministic" {
		t.Fatalf("benchmark formal boundary diverged from lists: %#v", formal)
	}
	workload := benchmarkWorkload(findings)["counts"].(map[string]int)
	if workload["formal"] != len(formal) {
		t.Fatalf("quality workload and formal recall disagree: %#v", workload)
	}
}

func TestQualityConflictingLabelsAndDuplicateCases(t *testing.T) {
	cases := qualityCases()
	duplicate := cases[0]
	duplicate.ID = "copy"
	duplicate.Title = "different display title"
	cases = append(cases, duplicate)
	_, m := evaluateBenchmarkCases(qualityTask("a"), cases, []models.Finding{qualityFinding("tp", "bad.java", "confirmed")})
	if m["duplicate_cases"] != 1 || m["reportable_cases"] != 1 {
		t.Fatalf("duplicate counted twice: %#v", m)
	}
	conflict := cases[0]
	conflict.ID = "conflicting-negative"
	conflict.Expected = `{"expectation":"not_report"}`
	cases = append(cases, conflict)
	_, m = evaluateBenchmarkCases(qualityTask("a"), cases, []models.Finding{qualityFinding("tp", "bad.java", "confirmed")})
	if m["annotation_conflicts"] != 2 || m["confirmed_negative_regressions"] != 0 || m["reportable_cases"] != 0 {
		t.Fatalf("conflict became TP/FP: %#v", m)
	}
}

func TestQualityMatchingRequiresExactLocationAndBothSourceAnchors(t *testing.T) {
	c := models.BenchmarkCase{FilePath: "Query.java", LineNumber: 10, Taxonomy: "sql_injection", EntryAnchor: "entry", EffectAnchor: "query", Expected: `{"expectation":"not_report"}`}
	f := qualityFinding("f", "Query.java", "confirmed")
	f.FunctionCode = "void entry() { query(input); }"
	if scanBenchmarkCaseMatched(c, []models.Finding{f}) == nil {
		t.Fatal("fixture did not match")
	}
	for _, mutate := range []func(*models.Finding){
		func(f *models.Finding) { f.LineNumber = 0 }, func(f *models.Finding) { f.LineNumber = 11 },
		func(f *models.Finding) { f.FunctionCode = "void other() { query(input); }" },
		func(f *models.Finding) {
			f.FunctionCode = "void entry() { save(input); }"
			f.CodeSnippet = "save(input);"
		},
		func(f *models.Finding) {
			f.FunctionCode = ""
			f.CodeSnippet = ""
			f.Description = "entry calls query"
			f.DataFlow = "entry -> query"
		},
	} {
		copy := f
		mutate(&copy)
		if scanBenchmarkCaseMatched(c, []models.Finding{copy}) != nil {
			t.Fatalf("wrong source matched: %#v", copy)
		}
	}
}

func TestQualityWorkloadSeparatesHumanAndMachineBacklog(t *testing.T) {
	human := qualityFinding("human", "a.java", "needs_review")
	human.MissingEvidence = `["external_service: https://service.invalid"]`
	machine := qualityFinding("machine", "b.java", "needs_review")
	machine.MissingEvidence = `["evidence_closure_incomplete:request_failed"]`
	unresolved := qualityFinding("unknown", "c.java", "needs_review")
	rejected := qualityFinding("reject", "d.java", "rejected")
	ignored := qualityFinding("ignore", "e.java", "rejected")
	ignored.Status = "ignored"
	f := []models.Finding{human, machine, unresolved, rejected, ignored, qualityFinding("formal", "f.java", "confirmed")}
	work := benchmarkWorkload(f)
	counts := work["counts"].(map[string]int)
	for _, key := range []string{"formal", "human_review", "automatic_followup", "unresolved", "rejected", "ignored"} {
		if counts[key] != 1 {
			t.Fatalf("wrong %s: %#v", key, counts)
		}
	}
	if work["human_review_clusters"] != 1 || counts["total"] != 6 {
		t.Fatal("queue grouping lost")
	}
}

func TestQualityComparisonRejectsUncontrolledSourcesAndMissingTruth(t *testing.T) {
	fa := []models.Finding{qualityFinding("tp", "bad.java", "confirmed")}
	a, _ := evaluateBenchmarkCases(qualityTask("current"), qualityCases(), fa)
	a.ID = "a"
	b, _ := evaluateBenchmarkCases(qualityTask("baseline"), qualityCases(), fa)
	b.ID = "b"
	if got := CompareBenchmarkRuns(*a, *b); got["comparable"] != true || got["quality_gate"] != "no_known_regression" || got["controlled_conditions"] != true {
		t.Fatalf("valid comparison lost: %#v", got)
	}
	for _, tc := range []struct {
		key   string
		value interface{}
	}{{"source_fingerprint", ""}, {"source_fingerprint", strings.Repeat("b", 64)}, {"dataset_fingerprint", "changed"}, {"provisional", true}, {"metric_version", "benchmark-v2"}} {
		copy := *a
		var m map[string]interface{}
		_ = json.Unmarshal([]byte(copy.MetricsJSON), &m)
		m[tc.key] = tc.value
		copy.MetricsJSON = mustQualityJSON(t, m)
		if got := CompareBenchmarkRuns(copy, *b); got["comparable"] != false {
			t.Fatalf("incompatible %s accepted", tc.key)
		}
	}
	copy := *a
	copy.ScanTaskID = b.ScanTaskID
	if CompareBenchmarkRuns(copy, *b)["comparable"] != false {
		t.Fatal("same scan reevaluation measured as new scan")
	}
	copy = *a
	copy.ProjectID = "other"
	if CompareBenchmarkRuns(copy, *b)["comparable"] != false {
		t.Fatal("cross project comparison accepted")
	}
}

func TestQualityComparisonDoesNotTradeRecallOrBacklogForLowerCost(t *testing.T) {
	base, _ := evaluateBenchmarkCases(qualityTask("base"), qualityCases(), []models.Finding{qualityFinding("tp", "bad.java", "confirmed")})
	current, _ := evaluateBenchmarkCases(qualityTask("current"), qualityCases(), []models.Finding{qualityFinding("fp", "safe.java", "confirmed")})
	got := CompareBenchmarkRuns(*current, *base)
	if got["quality_gate"] != "regression" || len(got["regressions"].([]string)) < 2 {
		t.Fatalf("recall/FP regression hidden: %#v", got)
	}
	var a, b map[string]interface{}
	_ = json.Unmarshal([]byte(base.MetricsJSON), &b)
	_ = json.Unmarshal([]byte(base.MetricsJSON), &a)
	a["task_id"] = "current"
	a["workload"] = map[string]interface{}{"counts": map[string]interface{}{"human_review": 0, "automatic_followup": 8}}
	b["workload"] = map[string]interface{}{"counts": map[string]interface{}{"human_review": 8, "automatic_followup": 0}}
	base.MetricsJSON = mustQualityJSON(t, b)
	current.MetricsJSON = mustQualityJSON(t, a)
	if CompareBenchmarkRuns(*current, *base)["quality_gate"] != "regression" {
		t.Fatal("shift to machine queue looked like improvement")
	}
}

func TestEvaluationSamplesAreExplicitPinnedAndHeldOut(t *testing.T) {
	f := qualityFinding("finding", "Query.java", "confirmed")
	f.ProjectID = "project"
	f.Suggestion = "LLM suggested fix, not a ground truth label"
	item, err := EvaluationBenchmarkFromFinding(f, qualityTask("task"), "not_report", "")
	if err != nil {
		t.Fatal(err)
	}
	if benchmarkEvaluationExpectation(item) != "not_report" || !benchmarkCaseEvaluationOnly(item) || !benchmarkCaseAppliesToSnapshot(qualityTask("task"), item) {
		t.Fatalf("invalid held-out sample: %#v", item)
	}
	if strings.Contains(item.Expected, f.Suggestion) {
		t.Fatal("model suggestion became expected answer")
	}
	if _, err := EvaluationBenchmarkFromFinding(f, qualityTask("task"), "", ""); err == nil {
		t.Fatal("implicit model verdict accepted")
	}
	if _, err := EvaluationBenchmarkFromFinding(f, &models.ScanTask{}, "report", ""); err == nil {
		t.Fatal("unpinned source accepted")
	}
	for _, expected := range []string{"", `{"expectation":"confirmed"}`, "please fix SQL injection"} {
		x := models.BenchmarkCase{Title: "test", FilePath: "a.java", Expected: expected}
		if PrepareEvaluationBenchmark(&x) == nil {
			t.Fatalf("ambiguous label %q accepted", expected)
		}
	}
}

func TestQualityTokenMeterQueryIsTaskScopedAndDoesNotEraseErrors(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	task := qualityTask("task")
	mock.ExpectQuery(`(?s)SELECT .*FROM "llm_usage_events" WHERE task_id = \$1`).WithArgs("task").WillReturnRows(sqlmock.NewRows([]string{"input_tokens", "output_tokens", "estimated_input_tokens", "estimated_output_tokens", "requests"}).AddRow(100, 20, 0, 20, 2))
	mock.ExpectQuery(`(?s)SELECT stage, .*FROM "llm_usage_events" WHERE task_id = \$1.*GROUP BY "stage"`).WithArgs("task").WillReturnRows(sqlmock.NewRows([]string{"stage", "input_tokens", "output_tokens", "estimated_input_tokens", "estimated_output_tokens", "cached_input_tokens", "requests"}).AddRow("scanner", 100, 20, 0, 20, 0, 2))
	if err := loadBenchmarkTokenUsage(db, task); err != nil {
		t.Fatal(err)
	}
	if task.LLMUsage.OutputTokens != 20 || task.LLMUsage.EstimatedOutputTokens != 20 {
		t.Fatal("metered and estimated usage conflated")
	}
	mock.ExpectQuery(`(?s)SELECT .*FROM "llm_usage_events"`).WillReturnError(errors.New("meter unavailable"))
	if loadBenchmarkTokenUsage(db, task) == nil {
		t.Fatal("meter failure was hidden")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestP2FixedQualityRegressionCorpus(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "quality_regression", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Version int
		Scope   string
		Cases   []struct {
			ID, Stage, File, CWE, Source, Sink string
			Expected                           bool
		}
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Version != 1 || corpus.Scope != "component_regression_not_llm_end_to_end_accuracy" || len(corpus.Cases) < 14 {
		t.Fatal("invalid regression corpus")
	}
	seen := map[string]bool{}
	for _, c := range corpus.Cases {
		if seen[c.ID] {
			t.Fatal("duplicate corpus ID")
		}
		seen[c.ID] = true
		t.Run(c.ID, func(t *testing.T) {
			got := false
			switch c.Stage {
			case "sql_guard":
				got = exactPreparedSQLDefense(c.Source, c.Sink)
			case "candidate":
				root := t.TempDir()
				file := filepath.Join(root, c.File)
				if err := os.WriteFile(file, []byte(c.Source), 0600); err != nil {
					t.Fatal(err)
				}
				findings, report := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{file})
				if !report.Coverage.complete() {
					t.Fatal("incomplete fixture coverage")
				}
				for _, f := range findings {
					got = got || f.CWE == c.CWE
				}
			default:
				t.Fatal("unknown corpus stage")
			}
			if got != c.Expected {
				t.Fatalf("stage=%s actual=%v expected=%v", c.Stage, got, c.Expected)
			}
		})
	}
}

func mustQualityJSON(t *testing.T, value interface{}) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestBenchmarkCompletionSealsPersistedTimingAtomically(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "rollback"}[fail], func(t *testing.T) {
			sqlDB, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer sqlDB.Close()
			db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
			if err != nil {
				t.Fatal(err)
			}
			task := qualityTask("task")
			mock.ExpectQuery(`(?s)SELECT .*FROM "benchmark_runs" WHERE \(scan_task_id = \$1 AND project_id = \$2\)`).WithArgs("task", "project", 1).WillReturnRows(sqlmock.NewRows([]string{"id", "metrics_json"}).AddRow("run", `{"metric_version":"benchmark-v3-quality","provisional":true}`))
			mock.ExpectBegin()
			mock.ExpectExec(`UPDATE "benchmark_runs" SET`).WillReturnResult(sqlmock.NewResult(0, 1))
			if fail {
				mock.ExpectExec(`UPDATE "scan_tasks" SET`).WillReturnError(errors.New("write failed"))
				mock.ExpectRollback()
			} else {
				mock.ExpectExec(`UPDATE "scan_tasks" SET`).WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectCommit()
			}
			err = sealBenchmarkCompletion(db, task)
			if (err != nil) != fail {
				t.Fatalf("unexpected seal result: %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
