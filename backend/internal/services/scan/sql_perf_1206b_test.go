package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/database"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestSQLPerf1206bLivePartialIndexesAndHiddenBaselinePreservation(t *testing.T) {
	nonConcurrent := database.LivePartialIndexStatements(false)
	concurrent := database.LivePartialIndexStatements(true)
	if len(nonConcurrent) != 6 || len(concurrent) != 6 {
		t.Fatalf("expected 6 partial index statements, got nonConcurrent=%d concurrent=%d", len(nonConcurrent), len(concurrent))
	}

	joined := strings.Join(nonConcurrent, "\n")
	for _, want := range []string{
		"CREATE INDEX IF NOT EXISTS idx_findings_live_scan_task_id ON findings(scan_task_id) WHERE deleted_at IS NULL",
		"CREATE INDEX IF NOT EXISTS idx_finding_chain_nodes_live_scan_task_id ON finding_chain_nodes(scan_task_id) WHERE deleted_at IS NULL",
		"CREATE INDEX IF NOT EXISTS idx_finding_chain_edges_live_scan_task_id ON finding_chain_edges(scan_task_id) WHERE deleted_at IS NULL",
		"CREATE INDEX IF NOT EXISTS idx_finding_review_knowledge_live_project_source ON finding_review_knowledge(project_id, source) WHERE deleted_at IS NULL",
		"CREATE INDEX IF NOT EXISTS idx_agent_events_live_task_id ON agent_events(task_id) WHERE deleted_at IS NULL",
		"CREATE INDEX IF NOT EXISTS idx_agent_checkpoints_live_task_id ON agent_checkpoints(task_id) WHERE deleted_at IS NULL",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing partial index statement %q in:\n%s", want, joined)
		}
	}
	for _, stmt := range concurrent {
		if !strings.HasPrefix(stmt, "CREATE INDEX CONCURRENTLY IF NOT EXISTS ") || !strings.HasSuffix(stmt, " WHERE deleted_at IS NULL") {
			t.Fatalf("unexpected concurrent partial index DDL: %s", stmt)
		}
	}

	db, mock := deletedTaskTestDB(t)
	for _, stmt := range nonConcurrent {
		mock.ExpectExec("^" + strings.ReplaceAll(strings.ReplaceAll(stmt, "(", `\(`), ")", `\)`) + "$").
			WillReturnResult(sqlmock.NewResult(0, 0))
	}
	if err := database.EnsureLivePartialIndexes(db); err != nil {
		t.Fatalf("EnsureLivePartialIndexes failed: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("EnsureLivePartialIndexes sqlmock expectations: %v", err)
	}

	agents := HealthCheckpointAgentNames()
	if len(agents) != 3 || agents[0] != "Independent Business Chain Audit" || agents[1] != lookupAuditAgent || agents[2] != lookupAuditTotalAgent {
		t.Fatalf("unexpected HealthCheckpointAgentNames: %v", agents)
	}
	agents[0] = "mutated"
	if HealthCheckpointAgentNames()[0] != "Independent Business Chain Audit" {
		t.Fatal("HealthCheckpointAgentNames must return a defensive copy")
	}

	// Simulate post-clear state: bulky analysis/scanner/recovery checkpoints were
	// physically deleted, while hidden scan_tasks, findings, agent_events, and the
	// 3 tiny health summary checkpoint types remain soft-deleted at `cleared`.
	created := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	started := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	finished := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	cleared := time.Date(2026, 12, 6, 17, 55, 0, 0, time.UTC)

	curTask := &models.ScanTask{
		Base:         models.Base{ID: "cur-after-clear", CreatedAt: created},
		ProjectID:    "proj-clear",
		ScanType:     "agent",
		SnapshotJSON: `{"llm":{"model":"deepseek-v3.2"}}`,
	}
	prevSnap := `{"llm":{"model":"deepseek-v3.2"}}`
	prevMetrics := `{"scan_health":{"business_chains":{"total":2,"completed":2,"incomplete":0,"local_incomplete":0,"execution_failed":0,"closure_rate":1.0}}}`
	chainState := `{"result":{"job_id":"chain-1","status":"completed","calls":4}}`

	db2, mock2 := deletedTaskTestDB(t)
	mock2.ExpectQuery(`^SELECT "id","project_id","scan_type","status","phase","error_msg","created_at","updated_at","started_at","completed_at","deleted_at","quality_metrics_json" FROM "scan_tasks" WHERE [^"]*ORDER BY created_at DESC LIMIT \$7$`).
		WithArgs("proj-clear", "agent", "cur-after-clear", created, "completed", "completed_with_warnings", 10).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "project_id", "scan_type", "status", "phase", "error_msg",
			"created_at", "updated_at", "started_at", "completed_at", "deleted_at",
			"quality_metrics_json",
		}).AddRow(
			"prev-hidden", "proj-clear", "agent", "completed", "completed", "",
			started, finished, started, finished, cleared,
			prevMetrics,
		))

	mock2.ExpectQuery(`^SELECT "id","project_id","scan_task_id","file_path","line_number","end_line","function_start_line","severity","dimension","scanner","cwe","category","title","vulnerability_type","description","status","verification_status","verification_reason","confidence_tier","missing_evidence","finding_metadata" FROM "findings" WHERE \(deleted_at IS NULL OR deleted_at >= \$1\) AND \(?project_id = \$2 AND scan_task_id = \$3\)?$`).
		WithArgs(finished, "proj-clear", "prev-hidden").
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_task_id", "file_path", "line_number", "cwe", "status", "verification_status"}).
			AddRow("f-prev-1", "proj-clear", "prev-hidden", "backend/src/controllers/paymentController/create.js", 11, "CWE-840", "confirmed", "confirmed"))

	mock2.ExpectQuery(`^SELECT \* FROM "agent_checkpoints" WHERE \(deleted_at IS NULL OR deleted_at >= \$1\) AND \(?task_id = \$2 AND agent_name IN \(\$3,\$4,\$5\)\)? ORDER BY created_at ASC$`).
		WithArgs(finished, "prev-hidden", "Independent Business Chain Audit", lookupAuditAgent, lookupAuditTotalAgent).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "agent_name", "state_json"}).
			AddRow("cp-health-1", "prev-hidden", "Independent Business Chain Audit", chainState))

	mock2.ExpectQuery(`^SELECT "agent_name","event_type","status","metadata_json","created_at" FROM "agent_events" WHERE \(deleted_at IS NULL OR deleted_at >= \$1\) AND \(?task_id = \$2\)?$`).
		WithArgs(finished, "prev-hidden").
		WillReturnRows(sqlmock.NewRows([]string{"agent_name", "event_type", "status", "metadata_json", "created_at"}).
			AddRow("Analyzer Agent", "agent_start", "running", "{}", started).
			AddRow("Analyzer Agent", "agent_complete", "completed", "{}", started.Add(12*time.Minute)))

	mock2.ExpectQuery(`^SELECT "snapshot_json" FROM "scan_tasks" WHERE id = \$1 LIMIT \$2$`).
		WithArgs("prev-hidden", 1).
		WillReturnRows(sqlmock.NewRows([]string{"snapshot_json"}).AddRow(prevSnap))

	previous := previousScanHealthInput(db2, curTask)
	if err := mock2.ExpectationsWereMet(); err != nil {
		t.Fatalf("hidden baseline sqlmock expectations failed: %v", err)
	}
	if previous == nil || previous.Task.ID != "prev-hidden" || !previous.Task.DeletedAt.Valid {
		t.Fatalf("expected hidden baseline prev-hidden, got %+v", previous)
	}
	curInput := ScanHealthInput{
		Task: *curTask,
		Findings: []models.Finding{
			healthFinding("backend/src/controllers/paymentController/create.js", 11, "CWE-840", "confirmed", "confirmed", nil, nil),
		},
		Checkpoints: []models.AgentCheckpoint{
			healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: "chain-1", Status: "completed", Calls: 3},
			}),
		},
	}
	report := BuildScanHealthReport(curInput, previous)
	if !report.PreviousHidden || report.PreviousModel != "deepseek-v3.2" || report.Chains.PreviousCompleted != 1 || report.Chains.PreviousCalls != 4 {
		t.Fatalf("expected hidden baseline model and chain summary preserved, got hidden=%v prevModel=%q chains=%+v",
			report.PreviousHidden, report.PreviousModel, report.Chains)
	}
}

func TestSQLPerf1206bChainGraphSkipsPureDependencyAndBatchesAt40Nodes80Edges(t *testing.T) {
	trivyDep := models.Finding{
		Base:               models.Base{ID: "dep-trivy-1"},
		ScanTaskID:         "task-1206b",
		ProjectID:          "proj-idurar",
		Scanner:            "trivy",
		FilePath:           "frontend/package-lock.json",
		LineNumber:         120,
		CVE:                "CVE-2024-29041",
		Status:             "open",
		VerificationStatus: "not_required",
		EvidenceJSON:       `{"tool":"trivy","finding_type":"dependency","package_name":"express","installed_version":"4.18.2"}`,
	}
	if shouldPersistFindingChainGraph(trivyDep) {
		t.Fatal("pure Trivy dependency finding without source call-chain must skip chain graph persistence")
	}

	osvSingleManifestNode := trivyDep
	osvSingleManifestNode.ID = "dep-osv-manifest"
	osvSingleManifestNode.Scanner = "osv-scanner"
	osvSingleManifestNode.ChainNodes = `[{"role":"sink","name":"express@4.18.2","file_path":"backend/package.json","line":18,"evidence":"\"express\": \"^4.18.2\""}]`
	if shouldPersistFindingChainGraph(osvSingleManifestNode) {
		t.Fatal("dependency finding with only manifest pseudo-node must skip chain graph persistence")
	}

	depWithSourceReachabilityChain := trivyDep
	depWithSourceReachabilityChain.ID = "dep-source-chain"
	depWithSourceReachabilityChain.ChainNodes = `[{"role":"source","name":"req.query.redirect","file_path":"backend/src/app.js","line":14,"evidence":"res.redirect(req.query.redirect)"},{"role":"sink","name":"res.redirect","file_path":"backend/src/app.js","line":14,"evidence":"res.redirect(req.query.redirect)"}]`
	if !shouldPersistFindingChainGraph(depWithSourceReachabilityChain) {
		t.Fatal("dependency finding carrying a genuine multi-node source call-chain should still persist chain graph")
	}

	// Build 114 pure dependency findings + 30 confirmed source findings (3 nodes, 2 edges each -> 90 nodes, 60 edges).
	findings := make([]models.Finding, 0, 144)
	for i := 0; i < 114; i++ {
		dep := trivyDep
		dep.ID = fmt.Sprintf("dep-%03d", i)
		findings = append(findings, dep)
	}
	for i := 0; i < 30; i++ {
		findings = append(findings, models.Finding{
			Base:               models.Base{ID: fmt.Sprintf("src-%03d", i)},
			ScanTaskID:         "task-1206b",
			ProjectID:          "proj-idurar",
			Scanner:            "ai_llm",
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			FilePath:           fmt.Sprintf("backend/src/controllers/c%d.js", i),
			LineNumber:         25,
			ChainNodes: fmt.Sprintf(`[
				{"role":"source","name":"req.body","file_path":"backend/src/controllers/c%d.js","line":10,"evidence":"const payload = req.body;"},
				{"role":"propagation","name":"payload","file_path":"backend/src/controllers/c%d.js","line":18,"evidence":"const query = payload.filter;"},
				{"role":"sink","name":"Model.find","file_path":"backend/src/controllers/c%d.js","line":25,"evidence":"await Model.find(query);"}
			]`, i, i, i),
		})
	}

	db, mock := deletedTaskTestDB(t)
	// 90 nodes and 60 edges batched by chainGraphNodeInsertBatchSize / chainGraphEdgeInsertBatchSize (never 204 rows from the 114 skipped dependency findings).
	for rem := 90; rem > 0; rem -= chainGraphNodeInsertBatchSize {
		chunk := min(rem, chainGraphNodeInsertBatchSize)
		mock.ExpectExec(`INSERT INTO "finding_chain_nodes"`).WillReturnResult(sqlmock.NewResult(0, int64(chunk)))
	}
	for rem := 60; rem > 0; rem -= chainGraphEdgeInsertBatchSize {
		chunk := min(rem, chainGraphEdgeInsertBatchSize)
		mock.ExpectExec(`INSERT INTO "finding_chain_edges"`).WillReturnResult(sqlmock.NewResult(0, int64(chunk)))
	}

	persistFindingChainGraphsBatch(context.Background(), db, "task-1206b", findings)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("persistFindingChainGraphsBatch batch expectations failed: %v", err)
	}
}

func TestSQLPerf1206bAuditInfoBatchInsertsIn40RowChunks(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{
		Base:         models.Base{ID: "task-audit-batch"},
		ProjectID:    "proj-audit",
		UserID:       "user-1",
		SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("a", 64) + `"},"llm":{"model":"deepseek-v3.2"},"prompt_version":"v1"}`,
	}

	// Create 55 distinct confirmed findings so >50 unique AuditInfo knowledge rows are queued.
	findings := make([]models.Finding, 0, 55)
	for i := 0; i < 55; i++ {
		findings = append(findings, models.Finding{
			Base:               models.Base{ID: fmt.Sprintf("f-audit-%03d", i)},
			ProjectID:          "proj-audit",
			ScanTaskID:         "task-audit-batch",
			Scanner:            "ai_llm",
			Title:              fmt.Sprintf("SQL Injection %d", i),
			Category:           "SQL 注入",
			CWE:                "CWE-89",
			FilePath:           fmt.Sprintf("backend/src/dao/repo_%03d.go", i),
			LineNumber:         30 + i,
			FunctionName:       fmt.Sprintf("QueryOrder%03d", i),
			CodeSnippet:        fmt.Sprintf("db.Raw(query%03d)", i),
			Status:             "confirmed",
			VerificationStatus: "confirmed",
			VerificationReason: "用户输入直接拼接进 SQL 语句。",
		})
	}

	mock.ExpectQuery(`SELECT "id","verdict","signature","source_fingerprint","candidate_fingerprint","rule_version" FROM "finding_review_knowledge"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "verdict", "signature", "source_fingerprint", "candidate_fingerprint", "rule_version"}))

	// At least 55 rows (> 50) -> must split into 40-row batches (never a single 100-row TOAST insert).
	var totalInserted int
	// Compute exact expected unique signature count via findingReviewSignatures.
	seen := map[string]bool{}
	for _, f := range findings {
		for _, sig := range findingReviewSignatures(f) {
			sig = strings.TrimSpace(sig)
			if sig != "" {
				seen[sig] = true
			}
		}
	}
	expectedRows := len(seen)
	if expectedRows <= 50 {
		t.Fatalf("expected >50 unique AuditInfo records, got %d", expectedRows)
	}
	for remaining := expectedRows; remaining > 0; remaining -= auditInfoInsertBatchSize {
		chunk := min(remaining, auditInfoInsertBatchSize)
		totalInserted += chunk
		mock.ExpectExec(`INSERT INTO "finding_review_knowledge"`).WillReturnResult(sqlmock.NewResult(0, int64(chunk)))
	}

	persistFindingsAuditInfoBatch(context.Background(), db, task, findings)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("persistFindingsAuditInfoBatch expectations (expectedRows=%d) failed: %v", expectedRows, err)
	}
}

func TestSQLPerf1206bPreviousScanHealthInputAvoidsSelectStarAndPreservesCrossModelIdentity(t *testing.T) {
	var capturedQueries []string
	sqlDB, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(expected, actual string) error {
		capturedQueries = append(capturedQueries, actual)
		return sqlmock.QueryMatcherRegexp.Match(expected, actual)
	})))
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{
		SkipDefaultTransaction: true,
		Logger:                 logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	created := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	started1 := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	finished1 := time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC)
	started2 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	finished2 := time.Date(2026, 12, 6, 13, 30, 0, 0, time.UTC)

	curTask := &models.ScanTask{
		Base:         models.Base{ID: "cur-v4", CreatedAt: created},
		ProjectID:    "proj-model",
		ScanType:     "agent",
		SnapshotJSON: `{"llm":{"model":"deepseek-v4.1-flash"}}`,
	}

	degradedMetrics := `{"scan_health":{"business_chains":{"total":83,"completed":20,"incomplete":63,"local_incomplete":63,"execution_failed":63,"closure_rate":0.241}}}`
	healthyMetrics := `{"scan_health":{"business_chains":{"total":83,"completed":83,"incomplete":0,"local_incomplete":0,"execution_failed":0,"closure_rate":1.0}}}`

	rows := sqlmock.NewRows([]string{
		"id", "project_id", "scan_type", "status", "phase", "error_msg",
		"created_at", "updated_at", "started_at", "completed_at", "deleted_at",
		"quality_metrics_json",
	}).
		AddRow("prior-crashed", "proj-model", "agent", "completed_with_warnings", "warning", "LLM request failed", started1, finished1, started1, finished1, nil, degradedMetrics).
		AddRow("prior-healthy", "proj-model", "agent", "completed", "completed", "", started2, finished2, started2, finished2, nil, healthyMetrics)

	mock.ExpectQuery(`^SELECT "id","project_id","scan_type","status","phase","error_msg","created_at","updated_at","started_at","completed_at","deleted_at","quality_metrics_json" FROM "scan_tasks" WHERE [^"]*ORDER BY created_at DESC LIMIT \$7$`).
		WithArgs("proj-model", "agent", "cur-v4", created, "completed", "completed_with_warnings", 10).
		WillReturnRows(rows)

	mock.ExpectQuery(`^SELECT "id","project_id","scan_task_id","file_path","line_number","end_line","function_start_line","severity","dimension","scanner","cwe","category","title","vulnerability_type","description","status","verification_status","verification_reason","confidence_tier","missing_evidence","finding_metadata" FROM "findings"`).
		WithArgs("proj-model", "prior-healthy").
		WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id", "file_path", "line_number", "cwe", "status", "verification_status"}))
	mock.ExpectQuery(`^SELECT \* FROM "agent_checkpoints"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectQuery(`^SELECT "agent_name","event_type","status","metadata_json","created_at" FROM "agent_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"agent_name", "event_type", "status", "metadata_json", "created_at"}))
	mock.ExpectQuery(`^SELECT "snapshot_json" FROM "scan_tasks" WHERE id = \$1 LIMIT \$2$`).
		WithArgs("prior-healthy", 1).
		WillReturnRows(sqlmock.NewRows([]string{"snapshot_json"}).AddRow(`{"llm":{"model":"deepseek-v3.2","analyzer_model":"deepseek-v3.2"}}`))

	previous := previousScanHealthInput(db, curTask)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations failed: %v", err)
	}
	if previous == nil || previous.Task.ID != "prior-healthy" {
		t.Fatalf("expected prior-healthy baseline, got %+v", previous)
	}

	for _, q := range capturedQueries {
		if strings.Contains(q, `FROM "scan_tasks"`) {
			if strings.Contains(q, "SELECT *") || strings.Contains(q, "benchmark_metrics_json") || strings.Contains(q, `"config"`) {
				t.Fatalf("scan_tasks query must omit SELECT *, benchmark_metrics_json, and config: %s", q)
			}
		}
	}

	report := BuildScanHealthReport(ScanHealthInput{Task: *curTask}, previous)
	if report.PreviousModel != "deepseek-v3.2" || report.CurrentModel != "deepseek-v4.1-flash" {
		t.Fatalf("expected PreviousModel=deepseek-v3.2 and CurrentModel=deepseek-v4.1-flash, got prev=%q curr=%q",
			report.PreviousModel, report.CurrentModel)
	}
}
