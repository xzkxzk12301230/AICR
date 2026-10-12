package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestSQLSinkDiscoverySeparatesCallsAndArguments(t *testing.T) {
	tests := []struct {
		name, ext, code string
		want            int
		observation     string
	}{
		{"php_execute_declaration", ".php", `public function execute(array $data): void { $this->validateRules($data); }`, 0, "function_declaration_not_call"},
		{"php_reference_declaration", ".php", `function &execute($data) { return $data; }`, 0, "function_declaration_not_call"},
		{"php_declaration_with_real_sink", ".php", "function execute($data) {\n $pdo->query($data);\n}", 1, "function_declaration_not_call"},
		{"jdbc_parameter_flow", ".java", `List<Customer> rows = jdbcTemplate.queryForList(query);`, 1, ""},
		{"jdbc_binding", ".java", `jdbcTemplate.queryForList("SELECT * FROM users WHERE id = ?", userInput);`, 0, "literal_sql_or_bound_values"},
		{"jdbc_concat", ".java", `jdbcTemplate.queryForList("SELECT * FROM users WHERE id = " + userInput);`, 1, ""},
		{"jdbc_multiline", ".java", "jdbcTemplate.queryForList(\n  \"SELECT * FROM users WHERE id = \" + userInput\n);", 1, ""},
		{"parameterized_sql_with_variable_identifier", ".java", `jdbcTemplate.queryForList("SELECT " + column + " FROM users WHERE id = ?", value);`, 1, ""},
		{"app_service", ".php", `return app(CreateAccount::class)->execute(['name' => $input['name']]);`, 0, "business_service_execute"},
		{"new_service", ".php", `$file = (new UploadFile)->execute($data);`, 0, "business_service_execute"},
		{"new_database", ".php", `(new PDO($dsn))->execute($sql);`, 1, ""},
		{"unknown_execute_receiver", ".php", `$custom->execute($sql);`, 1, ""},
		{"app_sql_wrapper", ".php", `app(CustomRunner::class)->execute($sql);`, 1, ""},
		{"new_dynamic_sql_wrapper", ".php", `(new CustomRunner)->execute('SELECT * FROM users WHERE id=' . $input);`, 1, ""},
		{"truncated_app_call", ".php", `app(CreateAccount::class)->execute(`, 1, ""},
		{"eloquent_builder", ".php", `$user = User::query()->where('email', $email)->first();`, 0, "query_builder_creation"},
		{"laravel_raw_variable", ".php", `$q->whereRaw($filter);`, 1, ""},
		{"laravel_raw_binding", ".php", `$q->whereRaw('name = ?', [$name]);`, 0, "literal_sql_or_bound_values"},
		{"laravel_interpolation", ".php", `$q->whereRaw("name = '$name'");`, 1, ""},
		{"pdo_prepare_concat", ".php", `$pdo->prepare('SELECT * FROM users WHERE id=' . $id);`, 1, ""},
		{"mysqli_sql_is_second_argument", ".php", `mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id);`, 1, ""},
		{"php_noninterpolating_literal", ".php", `$q->whereRaw('price > 10');`, 0, "literal_sql_or_bound_values"},
		{"sql_call_in_literal", ".java", `String example = "executeQuery(userInput)";`, 0, ""},
		{"block_comment", ".java", "/* example\nexecuteQuery(userInput)\n*/", 0, ""},
		{"mixed_safe_and_unsafe", ".java", `jdbcTemplate.queryForList("SELECT 1"); jdbcTemplate.queryForList(sql);`, 1, ""},
		{"server_tsx", ".tsx", `export async function action() { return db.query(sql); }`, 1, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "example"+test.ext)
			if err := os.WriteFile(path, []byte(test.code), 0600); err != nil {
				t.Fatal(err)
			}
			findings, report := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{path})
			count := 0
			for _, finding := range findings {
				if finding.CWE == "CWE-89" {
					count++
				}
			}
			if count != test.want {
				t.Fatalf("SQL candidates=%d want=%d; findings=%#v report=%#v", count, test.want, findings, report)
			}
			if test.observation != "" && report.Observations[test.observation] != 1 {
				t.Fatalf("missing classification diagnostic: %#v", report)
			}
			if !report.Coverage.complete() {
				t.Fatalf("semantic observation incorrectly reduced source coverage: %#v", report)
			}
		})
	}
}

func TestSourceConsumersCoverLargeFileAndOriginalTailLines(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "LargeController.java")
	// More than the old 200 KiB limit and multiple processing shards.
	prefix := strings.Repeat("// padding without security keywords for a large source file\n", 5000)
	code := prefix + "class LargeController {\n  void handle(String input) {\n    jdbcTemplate.queryForList(input);\n  }\n}\n"
	if err := os.WriteFile(path, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	inventory, err := collectFiles(root, "java")
	if err != nil || len(inventory) != 1 {
		t.Fatalf("upstream inventory hid the large file: %#v, %v", inventory, err)
	}
	findings, report := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{path})
	if !report.Coverage.complete() || report.Coverage.ProcessedShards < 2 {
		t.Fatalf("large source was omitted: %#v", report)
	}
	if len(findings) != 1 || findings[0].LineNumber != 5003 || !strings.Contains(findings[0].FunctionCode, "queryForList(input)") {
		t.Fatalf("tail sink or function evidence missing: %#v", findings)
	}
	graph, err := buildCodeSagGraphContext(context.Background(), root, 1, 4, nil, nil)
	if err != nil || !graph.Coverage.complete() {
		t.Fatalf("graph coverage=%#v err=%v", graph.Coverage, err)
	}
	found := false
	for _, event := range graph.Events {
		if event.Kind == "call" && event.LineStart == 5003 && strings.Contains(event.Code, "queryForList(input)") {
			found = true
		}
	}
	if !found {
		t.Fatal("graph shard changed or omitted the tail call's original line")
	}
	inputs, build := buildAgentFileInputsWithReport(root, []string{path}, 1200)
	if !aiAgentAuditableInputCoverageReport(root, []string{path}, inputs, inputs, build).Complete {
		t.Fatal("LLM source coverage diverged from auxiliary coverage")
	}
}

func TestSourceCoverageReportsUnreadableAndEmptyFiles(t *testing.T) {
	root := t.TempDir()
	empty, missing := filepath.Join(root, "empty.php"), filepath.Join(root, "missing.php")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, report := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{empty, missing})
	if report.Coverage.ProcessedFiles != 1 || report.Coverage.SkipReasons["stat_error"] != 1 || report.Coverage.complete() {
		t.Fatalf("incorrect coverage: %#v", report)
	}
}

func TestCodeSagContinuesBeyondFileWindow(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.java", "b.java", "c.java"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("class Demo {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := buildCodeSagGraphContext(context.Background(), root, 1, 4, nil, nil)
	if err != nil || !graph.Coverage.complete() || graph.ProcessedFiles != 3 {
		t.Fatalf("file window dropped coverage: %#v, %v", graph.Coverage, err)
	}
}

func TestBenchmarkNovelFindingsAreUnlabeledAndNegativesAreCounted(t *testing.T) {
	task := &models.ScanTask{}
	cases := []models.BenchmarkCase{
		{Base: models.Base{ID: "positive"}, FilePath: "bad.java", Taxonomy: "sql_injection", Expected: `{"expectation":"report"}`},
		{Base: models.Base{ID: "negative"}, FilePath: "safe.java", Taxonomy: "sql_injection", Expected: `{"expectation":"not_report"}`},
	}
	findings := []models.Finding{
		{Base: models.Base{ID: "known"}, FilePath: "bad.java", CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed"},
		{Base: models.Base{ID: "duplicate"}, FilePath: "bad.java", CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed"},
		{Base: models.Base{ID: "false"}, FilePath: "safe.java", CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "confirmed"},
		{Base: models.Base{ID: "novel"}, FilePath: "other.java", CWE: "CWE-79", Title: "跨站脚本", VerificationStatus: "confirmed"},
	}
	run, metrics := evaluateBenchmarkCases(task, cases, findings)
	if run.FalsePositives != 1 || metrics["unlabeled_confirmed_findings"] != 1 || run.ConfirmedRecall != 1.0 {
		t.Fatalf("wrong evaluation: %#v", metrics)
	}
	group := metrics["by_taxonomy"].(map[string]map[string]interface{})["sql_injection"]
	if group["confirmed_recall"] != 1.0 || group["confirmed_negative_regressions"] != 1 {
		t.Fatalf("taxonomy metrics wrong: %#v", group)
	}
	if benchmarkPathMatches("a/Config.java", "b/Config.java") {
		t.Fatal("different modules were conflated by basename")
	}
}

func TestBenchmarkSourcePinsAndEvaluationIsolation(t *testing.T) {
	item := reviewedSourceBenchmarks["local/javasecurity-main"][0]
	root := t.TempDir()
	path := filepath.Join(root, filepath.FromSlash(item.Case.FilePath))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(item.Source), 0600); err != nil {
		t.Fatal(err)
	}
	matches := collectBenchmarkSourceMatches(root, []string{path})
	data, _ := json.Marshal(map[string]interface{}{"benchmark_source_matches": matches})
	task := &models.ScanTask{SnapshotJSON: string(data)}
	benchmark := models.BenchmarkCase{ClusterID: item.Case.ClusterID, SourceRevision: benchmarkExcerptRevision(item), Expected: `{"expectation":"report","evaluation_only":true}`}
	if !benchmarkCaseAppliesToSnapshot(task, benchmark) || !benchmarkCaseEvaluationOnly(benchmark) {
		t.Fatal("source match or evaluation isolation missing")
	}
	// A repaired query must invalidate the positive case even if its path and
	// method name are unchanged; no finding-generated text is used as a pin.
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(item.Source, "queryForList(query)", `queryForList("SELECT * FROM customers WHERE name = ?", name)`)), 0600); err != nil {
		t.Fatal(err)
	}
	if len(collectBenchmarkSourceMatches(root, []string{path})) != 0 {
		t.Fatal("fixed function inherited the vulnerable snapshot's expectation")
	}
	run, metrics := evaluateBenchmarkCases(&models.ScanTask{}, []models.BenchmarkCase{benchmark}, nil)
	if run.MissedCases != 0 || metrics["inapplicable_cases"] != 1 || metrics["recall_available"] != false {
		t.Fatalf("unverified source counted as a miss: %#v", metrics)
	}
	legacy := models.BenchmarkCase{Expected: `{"expectation":"not_report","catalog":"oss-mall-20260812"}`}
	if !benchmarkCaseEvaluationOnly(legacy) {
		t.Fatal("legacy built-in baseline leaked into verdict learning")
	}
	if benchmarkCaseEvaluationOnly(models.BenchmarkCase{Expected: `{"expectation":"not_report"}`}) {
		t.Fatal("user review samples were incorrectly disabled")
	}
}

func TestPinnedBenchmarksRequireSourceAnchorsInTheirOwnScope(t *testing.T) {
	negative := models.BenchmarkCase{
		FilePath: "DeleteUser.php", Taxonomy: "sql_injection",
		EntryAnchor: "DestroyUser", EffectAnchor: "execute",
		Expected: `{"expectation":"not_report","scanner":"sink_discovery","evidence_scope":"direct_sink"}`,
	}
	finding := models.Finding{
		FilePath: "DeleteUser.php", CWE: "CWE-89", Scanner: "sink_discovery",
		CodeSnippet:  `$pdo->execute($sql);`,
		FunctionCode: `app(DestroyUser::class)->execute($data); $pdo->execute($sql);`,
	}
	if scanBenchmarkCaseMatched(negative, []models.Finding{finding}) != nil {
		t.Fatal("a different SQL sink in the same file was labeled a known negative")
	}
	finding.CodeSnippet = `app(DestroyUser::class)->execute($data);`
	if scanBenchmarkCaseMatched(negative, []models.Finding{finding}) == nil {
		t.Fatal("direct business-call misclassification was not matched")
	}
	finding.Scanner = "ai_llm"
	if scanBenchmarkCaseMatched(negative, []models.Finding{finding}) != nil {
		t.Fatal("a scoped sink baseline incorrectly judged an LLM flow finding")
	}
	positive := models.BenchmarkCase{FilePath: "Query.java", Taxonomy: "sql_injection", EntryAnchor: "simpleQuery", EffectAnchor: "queryForList", Expected: `{"expectation":"report","evidence_scope":"source_function"}`}
	finding = models.Finding{FilePath: "Query.java", CWE: "CWE-89", Description: "simpleQuery uses queryForList", FunctionCode: "void unrelated() {}"}
	if scanBenchmarkCaseMatched(positive, []models.Finding{finding}) != nil {
		t.Fatal("model-generated prose counted as source-backed recall")
	}
}

func TestLocalBenchmarkRepositoryAliases(t *testing.T) {
	for url, key := range map[string]string{
		"https://github.com/dominikschadow/JavaSecurity.git": "local/javasecurity-main",
		"git@github.com:monicahq/monica.git":                 "local/monica-main",
		"https://github.com/macrozheng/mall.git":             "macrozheng/mall",
	} {
		if got := curatedBenchmarkRepositoryKey(url); got != key {
			t.Errorf("repository=%s got=%s want=%s", url, got, key)
		}
	}
}

func TestJavaSecuritySQLExcerptAndRepairVariants(t *testing.T) {
	// Real exported source plus a repaired and renamed variant. Expected
	// benchmark labels are never fed into the detector being tested.
	source := reviewedSourceBenchmarks["local/javasecurity-main"][0].Source
	variants := []struct {
		name, source string
		want         int
	}{
		{"exported_simple_query", source, 1},
		{"bound_parameter_repair", strings.ReplaceAll(source, "queryForList(query)", `queryForList("SELECT * FROM customers WHERE name = ? ORDER BY id", name)`), 0},
		{"renamed_sql_variable", strings.NewReplacer("String query =", "String sqlText =", "queryForList(query)", "queryForList(sqlText)").Replace(source), 1},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "CustomerService.java")
			if err := os.WriteFile(path, []byte(variant.source), 0600); err != nil {
				t.Fatal(err)
			}
			findings, _ := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, []string{path})
			count := 0
			for _, finding := range findings {
				if finding.CWE == "CWE-89" {
					count++
				}
			}
			if count != variant.want {
				t.Fatalf("SQL candidates=%d want=%d", count, variant.want)
			}
		})
	}
}
