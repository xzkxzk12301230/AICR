package scan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
	"gorm.io/gorm"
)

func TestHardening1206FailScanPreservesUploadedSource(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	tempWorkDir := t.TempDir()
	if err := os.Chdir(tempWorkDir); err != nil {
		t.Fatalf("os.Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	projectID := "proj-upload-1206"
	uploadDir := filepath.Join(".", "uploads", projectID)
	sourceFile := filepath.Join(uploadDir, "src", "index.js")
	if err := os.MkdirAll(filepath.Dir(sourceFile), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(sourceFile, []byte("module.exports = { ok: true };\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for _, tc := range []struct {
		name   string
		taskID string
		errMsg string
	}{
		{name: "401 bad api key", taskID: "fail-401", errMsg: "LLM authentication failed: status 401"},
		{name: "429 rate limit", taskID: "fail-429", errMsg: "LLM rate limited: status 429"},
		{name: "gateway outage", taskID: "fail-502", errMsg: "upstream gateway unavailable: 502"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := deletedTaskTestDB(t)
			task := &models.ScanTask{
				Base:      models.Base{ID: tc.taskID},
				ProjectID: projectID,
				ScanType:  "agent",
				Status:    "running",
				Phase:     "analysis",
			}

			// isScanCancelled checks scan_tasks.status once; failScan must NOT query projects or delete ./uploads/<projectID>.
			mock.ExpectQuery(`SELECT "status" FROM "scan_tasks"`).
				WithArgs(tc.taskID, 1).
				WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow("running"))
			mock.ExpectExec(`UPDATE "scan_tasks" SET .*WHERE \(id = \$6 AND status NOT IN \(\$7,\$8\)\)`).
				WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
				WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(2))
			mock.ExpectExec(`INSERT INTO "agent_events"`).
				WillReturnResult(sqlmock.NewResult(1, 1))
			mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).
				WillReturnResult(sqlmock.NewResult(0, 1))

			failScan(db, task, tc.errMsg)
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unexpected DB query during failScan: %v", err)
			}
			if task.Status != "failed" || task.ErrorMsg != tc.errMsg {
				t.Fatalf("unexpected failed task state: %+v", task)
			}
			if _, statErr := os.Stat(sourceFile); statErr != nil {
				t.Fatalf("expected uploaded source file %s to remain intact after failScan, got %v", sourceFile, statErr)
			}
		})
	}
}

func TestHardening1206ResumeFailedScanPreservesStageCheckpointsAndQueuesSameTask(t *testing.T) {
	t.Run("returns ErrScanSourceCleanedUp when failed upload project source is missing", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		missingUploadDir := filepath.Join(t.TempDir(), "missing-upload")

		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "phase", "scan_type", "error_msg"}).
				AddRow("failed-cleaned", "proj-up", "failed", "provider_rate_limited", "agent", "429 rate limited"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "repo_type", "repo_url"}).
				AddRow("proj-up", "upload", missingUploadDir))

		if err := Resume(db, "failed-cleaned"); !errors.Is(err, ErrScanSourceCleanedUp) {
			t.Fatalf("got err=%v, want ErrScanSourceCleanedUp", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	for _, tc := range []struct {
		name     string
		taskID   string
		phase    string
		errMsg   string
		attempts int
		maxAtt   int
	}{
		{
			name:     "provider_rate_limited failed scan",
			taskID:   "failed-429-task",
			phase:    "provider_rate_limited",
			errMsg:   "模型服务商连续触发 429 限流熔断",
			attempts: 2,
			maxAtt:   2,
		},
		{
			name:     "auth-fixed failed scan",
			taskID:   "failed-auth-task",
			phase:    "failed",
			errMsg:   "LLM authentication failed: invalid API key (401)",
			attempts: 1,
			maxAtt:   2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := deletedTaskTestDB(t)
			s := maintenanceScheduler(t)
			uploadDir := t.TempDir()
			createdAt := time.Now().Add(-2 * time.Hour)

			var capturedUpdates map[string]interface{}
			_ = db.Callback().Update().Before("gorm:update").Register("test:capture_failed_resume_"+tc.taskID, func(tx *gorm.DB) {
				if tx.Statement != nil && tx.Statement.Table == "scan_tasks" {
					if values, ok := tx.Statement.Dest.(map[string]interface{}); ok {
						if _, hasStatus := values["status"]; hasStatus {
							capturedUpdates = values
						}
					}
				}
			})

			mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "phase", "scan_type", "priority", "attempts", "max_attempts", "error_msg", "created_at"}).
					AddRow(tc.taskID, "proj-upload", "failed", tc.phase, "agent", 5, tc.attempts, tc.maxAtt, tc.errMsg, createdAt))
			mock.ExpectQuery(`SELECT \* FROM "projects"`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "repo_type", "repo_url"}).
					AddRow("proj-upload", "upload", uploadDir))
			mock.ExpectBegin()
			mock.ExpectExec(`UPDATE "scan_tasks" SET .*WHERE \(id = \$\d+ AND status = \$\d+\)`).
				WillReturnResult(sqlmock.NewResult(0, 1))
			// Only verification_complete is deleted; stage/sandbox/verdict checkpoints are NOT touched!
			mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE task_id = \$1 AND phase = \$2`).
				WithArgs(tc.taskID, "verification_complete").
				WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectExec(`UPDATE "findings" SET "deleted_at"=\$1 WHERE scan_task_id = \$2`).
				WithArgs(sqlmock.AnyArg(), tc.taskID).
				WillReturnResult(sqlmock.NewResult(0, 3))
			mock.ExpectCommit()
			mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
				WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(12))
			mock.ExpectExec(`INSERT INTO "agent_events"`).
				WillReturnResult(sqlmock.NewResult(1, 1))
			mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).
				WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectQuery(`SELECT \* FROM "system_settings"`).
				WillReturnRows(sqlmock.NewRows([]string{"key", "value"}))

			if err := Resume(db, tc.taskID); err != nil {
				t.Fatalf("Resume(%q) failed: %v", tc.taskID, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("sqlmock expectations failed: %v", err)
			}
			if capturedUpdates["status"] != "pending" || capturedUpdates["phase"] != "resume_queued" {
				t.Fatalf("expected status=pending & phase=resume_queued, got %+v", capturedUpdates)
			}
			if capturedUpdates["error_msg"] != "" || capturedUpdates["started_at"] != nil || capturedUpdates["completed_at"] != nil {
				t.Fatalf("expected error_msg/started_at/completed_at reset, got %+v", capturedUpdates)
			}
			wantAttempts := tc.attempts + 1
			wantMaxAttempts := wantAttempts + 1
			if capturedUpdates["attempts"] != wantAttempts || capturedUpdates["max_attempts"] != wantMaxAttempts {
				t.Fatalf("expected attempts=%d max_attempts=%d, got %+v", wantAttempts, wantMaxAttempts, capturedUpdates)
			}
			if !s.queued[tc.taskID] || s.queue.Len() != 1 || s.queue[0].taskID != tc.taskID || s.queue[0].priority != 5 {
				t.Fatalf("expected same task_id %q queued with priority=5, got queued=%v", tc.taskID, s.queued)
			}
		})
	}
}

func TestHardening1206HealthyBaselineRejectsPartialStageAndSuppressesComparisonSpam(t *testing.T) {
	highClosureChains := ScanHealthChains{
		Total:           83,
		Completed:       80,
		Incomplete:      3,
		LocalIncomplete: 3,
		Inconclusive:    3,
		ExecutionFailed: 0,
		ClosureRate:     80.0 / 83.0, // 96.4%
	}

	partialAnalyzerTask := models.ScanTask{
		Base:     models.Base{ID: "degraded-analyzer-96pct"},
		Status:   "completed_with_warnings",
		Phase:    "warning",
		ErrorMsg: "AI 分析阶段仅部分完成（1388 个审计单元的结论或证据尚未闭合）\nAnalyzer 请求失败：429 Too Many Requests",
	}
	if isHealthyBaselineTask(partialAnalyzerTask, highClosureChains) {
		t.Fatal("expected isHealthyBaselineTask=false when Analyzer failed 1388 times despite 96.4% chain closure")
	}
	for _, degradedPhase := range []string{"provider_rate_limited", "provider_gateway_degraded"} {
		phaseTask := models.ScanTask{Base: models.Base{ID: "phase-" + degradedPhase}, Status: "completed", Phase: degradedPhase}
		if isHealthyBaselineTask(phaseTask, highClosureChains) {
			t.Fatalf("expected isHealthyBaselineTask=false for phase %q", degradedPhase)
		}
	}
	cleanTask := models.ScanTask{Base: models.Base{ID: "clean-83"}, Status: "completed", Phase: "completed"}
	if !isHealthyBaselineTask(cleanTask, highClosureChains) {
		t.Fatal("expected clean completed task with 96.4% chain closure and 0 execution_failed to be healthy")
	}

	t.Run("previousScanHealthInput skips 96.4%-closure partial-Analyzer task and selects older clean scan", func(t *testing.T) {
		created := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		partialFinished := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)
		cleanFinished := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
		curTask := &models.ScanTask{
			Base:      models.Base{ID: "cur-1206", CreatedAt: created},
			ProjectID: "proj-idurar",
			ScanType:  "agent",
		}

		partialMetrics := `{"scan_health":{"business_chains":{"total":83,"completed":80,"incomplete":3,"local_incomplete":3,"inconclusive":3,"execution_failed":0,"closure_rate":0.9639}}}`
		cleanMetrics := `{"scan_health":{"business_chains":{"total":83,"completed":83,"incomplete":0,"local_incomplete":0,"execution_failed":0,"closure_rate":1.0}}}`

		db, mock := deletedTaskTestDB(t)
		mock.ExpectQuery(`^SELECT "id","project_id","scan_type","status","phase","error_msg","created_at","updated_at","started_at","completed_at","deleted_at","quality_metrics_json" FROM "scan_tasks" WHERE [^"]*ORDER BY created_at DESC LIMIT \$7$`).
			WithArgs("proj-idurar", "agent", "cur-1206", created, "completed", "completed_with_warnings", 10).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "scan_type", "status", "phase", "error_msg", "quality_metrics_json", "created_at", "completed_at", "deleted_at"}).
				AddRow("degraded-analyzer-96pct", "proj-idurar", "agent", "completed_with_warnings", "warning", partialAnalyzerTask.ErrorMsg, partialMetrics, partialFinished.Add(-2*time.Hour), partialFinished, nil).
				AddRow("clean-baseline-1205", "proj-idurar", "agent", "completed", "completed", "", cleanMetrics, cleanFinished.Add(-3*time.Hour), cleanFinished, nil))

		mock.ExpectQuery(`^SELECT "id","project_id","scan_task_id","file_path","line_number","end_line","function_start_line","severity","dimension","scanner","cwe","category","title","vulnerability_type","description","status","verification_status","verification_reason","confidence_tier","missing_evidence","finding_metadata" FROM "findings" WHERE \(?project_id = \$1 AND scan_task_id = \$2\)? AND "findings"\."deleted_at" IS NULL$`).
			WithArgs("proj-idurar", "clean-baseline-1205").
			WillReturnRows(sqlmock.NewRows([]string{"id", "scan_task_id", "file_path", "line_number", "cwe", "status", "verification_status"}).
				AddRow("f-clean-1", "clean-baseline-1205", "backend/src/controllers/paymentController/update.js", 10, "CWE-840", "confirmed", "confirmed"))
		mock.ExpectQuery(`^SELECT \* FROM "agent_checkpoints" WHERE \(?task_id = \$1 AND agent_name IN \(\$2,\$3,\$4\)\)? AND "agent_checkpoints"\."deleted_at" IS NULL ORDER BY created_at ASC$`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}))
		mock.ExpectQuery(`^SELECT "agent_name","event_type","status","metadata_json","created_at" FROM "agent_events" WHERE \(?task_id = \$1\)? AND "agent_events"\."deleted_at" IS NULL$`).
			WillReturnRows(sqlmock.NewRows([]string{"agent_name", "event_type", "status", "metadata_json", "created_at"}))
		mock.ExpectQuery(`^SELECT "snapshot_json" FROM "scan_tasks" WHERE id = \$1 LIMIT \$2$`).
			WithArgs("clean-baseline-1205", 1).
			WillReturnRows(sqlmock.NewRows([]string{"snapshot_json"}).AddRow("{}"))

		previous := previousScanHealthInput(db, curTask)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("sqlmock expectations failed: %v", err)
		}
		if previous == nil || previous.Task.ID != "clean-baseline-1205" {
			t.Fatalf("expected clean-baseline-1205 to be selected over 96.4%% partial-Analyzer scan, got %+v", previous)
		}
	})

	t.Run("when all priors are unhealthy emits pure baseline_not_comparable with zero drift or surge spam while keeping medium recovery_incomplete", func(t *testing.T) {
		start := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
		previous := ScanHealthInput{
			Task: partialAnalyzerTask,
		}
		// 80/83 completed, 3 bounded inconclusive (96.4% closure), but Analyzer failed 1,388 requests!
		for i := 0; i < 80; i++ {
			previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("p-ok-%d", i), Status: "completed", Calls: 2},
			}))
		}
		for i := 80; i < 83; i++ {
			previous.Checkpoints = append(previous.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{
					JobID:  fmt.Sprintf("p-inc-%d", i),
					Status: "incomplete",
					Calls:  4,
					Gaps:   []string{"no_new_chain_source"},
					Checks: []ai.BusinessChainCheck{{Dimension: "idempotency", Status: "unknown"}},
				},
			}))
		}
		// Previous had 10 rejected findings + 1 cross-family CWE anchor + fast 40m Analyzer stage.
		for i := 0; i < 10; i++ {
			previous.Findings = append(previous.Findings, healthFinding(fmt.Sprintf("src/ctrl%d.js", i), 12, "CWE-639", "false_positive", "rejected", nil, nil))
		}
		previous.Findings = append(previous.Findings, healthFinding("src/shared.js", 42, "CWE-639", "confirmed", "confirmed", nil, nil))
		previous.Events = healthEvents("Analyzer Agent", start.Add(-6*time.Hour), 40)

		current := ScanHealthInput{
			Task: models.ScanTask{Base: models.Base{ID: "cur-recovered"}, Status: "completed"},
		}
		for i := 0; i < 83; i++ {
			current.Checkpoints = append(current.Checkpoints, healthCheckpoint("Independent Business Chain Audit", map[string]interface{}{
				"result": ai.BusinessChainResult{JobID: fmt.Sprintf("c-ok-%d", i), Status: "completed", Calls: 3},
			}))
		}
		repeatedMeta := map[string]interface{}{
			"evidence_recovery": ai.EvidenceRecoveryTrace{
				StopReason: "external_evidence_required",
				Steps: []ai.EvidenceRecoveryStep{
					{Round: 1, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/helper.js", Symbol: "verify"}}},
					{Round: 2, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/helper.js", Symbol: "verify"}}},
				},
			},
		}
		// Current scan has massive apparent verdict drift (8 confirmed vs 0), open_gap_surge (6 business_rule vs 0),
		// repeated_lookup (8 vs 0), slower_stage (120m vs 40m), and cross-family CWE change (CWE-639 -> CWE-89).
		for i := 0; i < 8; i++ {
			current.Findings = append(current.Findings, healthFinding(fmt.Sprintf("src/ctrl%d.js", i), 12, "CWE-639", "confirmed", "confirmed", nil, nil))
		}
		for i := 0; i < 8; i++ {
			f := healthFinding(fmt.Sprintf("src/gap%d.js", i), 20, "CWE-639", "open", "needs_review",
				[]string{"business_rule: 管理员是否共享同部门订单"}, repeatedMeta)
			f.FunctionStartLine = 10
			current.Findings = append(current.Findings, f)
		}
		current.Findings = append(current.Findings,
			healthFinding("src/shared.js", 42, "CWE-89", "confirmed", "confirmed", nil, nil),
			healthFinding("src/unfinished.js", 33, "CWE-840", "open", "needs_review",
				[]string{"evidence_closure_incomplete:round_limit"},
				map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: "round_limit", Blocked: true}}),
		)
		current.Events = healthEvents("Analyzer Agent", start, 120)

		report := BuildScanHealthReport(current, &previous)
		byKind := map[string]ScanHealthAlert{}
		for _, alert := range report.Alerts {
			byKind[alert.Kind] = alert
			switch alert.Kind {
			case "verdict_drift", "verdict_drift_small_sample", "open_gap_surge", "repeated_lookup", "slower_stage", "cwe_label_change":
				t.Fatalf("expected zero %s spam against execution-degraded baseline, got %+v", alert.Kind, alert)
			}
		}
		baseAlert, ok := byKind["baseline_not_comparable"]
		if !ok || baseAlert.Level != "info" {
			t.Fatalf("expected info baseline_not_comparable alert, got %+v", report.Alerts)
		}
		recAlert, ok := byKind["recovery_incomplete"]
		if !ok || recAlert.Level != "medium" || recAlert.Title != "自动补证未完成 1 个" {
			t.Fatalf("expected medium recovery_incomplete preserved, got %+v (all=%+v)", recAlert, report.Alerts)
		}
	})
}

func TestHardening1206SandboxSilentFailureRecordsScanWarning(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{
		Base:     models.Base{ID: "sandbox-silent-fail"},
		ScanType: "agent",
		Status:   "running",
		Phase:    "sandbox",
	}

	// 1. recordSandboxToolRunEvent marks Success=false, Error="" as failed (and never saves a reusable checkpoint).
	var recordedEventStatus, recordedEventMsg string
	_ = db.Callback().Create().Before("gorm:create").Register("test:capture_sandbox_event", func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "agent_events" {
			if ev, ok := tx.Statement.Dest.(*models.AgentEvent); ok {
				recordedEventStatus = ev.Status
				recordedEventMsg = ev.Message
			}
		}
	})

	mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(1))
	mock.ExpectExec(`INSERT INTO "agent_events"`).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).
		WillReturnResult(sqlmock.NewResult(0, 1))

	silentResult := sandbox.ToolScanResult{Tool: "semgrep", Success: false, Error: ""}
	recordSandboxToolRunEvent(db, task, t.TempDir(), "scope-1206", sandbox.ToolRunEvent{
		Tool:     "semgrep",
		Target:   ".",
		Status:   "completed",
		Duration: 1500 * time.Millisecond,
		Result:   silentResult,
	})
	if recordedEventStatus != "failed" || !strings.Contains(recordedEventMsg, "进程未成功完成（无详细错误输出）") {
		t.Fatalf("expected failed sandbox event with fallback error text, got status=%q msg=%q", recordedEventStatus, recordedEventMsg)
	}

	// 2. collectSandboxToolFindings records a durable scan warning for Success=false, Error="".
	mock.ExpectQuery(`SELECT "status" FROM "scan_tasks"`).
		WithArgs("sandbox-silent-fail", 1).
		WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow("running"))
	mock.ExpectQuery(`SELECT "error_msg" FROM "scan_tasks"`).
		WithArgs("sandbox-silent-fail", 1).
		WillReturnRows(sqlmock.NewRows([]string{"error_msg"}).AddRow(""))
	mock.ExpectExec(`UPDATE "scan_tasks" SET "error_msg"=\$1,"updated_at"=\$2 WHERE \(id = \$3 AND status NOT IN \(\$4,\$5\)\)`).
		WithArgs("沙箱工具 semgrep 未成功完成：进程未成功完成（无详细错误输出）", sqlmock.AnyArg(), "sandbox-silent-fail", "cancelled", "paused").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(2))
	mock.ExpectExec(`INSERT INTO "agent_events"`).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).
		WillReturnResult(sqlmock.NewResult(0, 1))

	gotFindings := collectSandboxToolFindings(db, task, t.TempDir(), []sandbox.ToolScanResult{silentResult})
	if len(gotFindings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(gotFindings))
	}
	if !strings.Contains(task.ErrorMsg, "沙箱工具 semgrep 未成功完成：进程未成功完成（无详细错误输出）") {
		t.Fatalf("expected silent semgrep failure warning in task.ErrorMsg, got %q", task.ErrorMsg)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations failed: %v", err)
	}
}
