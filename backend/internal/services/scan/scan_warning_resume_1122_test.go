package scan

import (
	"encoding/json"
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
	"gorm.io/gorm"
)

func TestTaskHasRetryableExecutionWarning(t *testing.T) {
	for _, marker := range []string{
		"请求失败",
		"LLM request failed: 502",
		"连接重置",
		"read tcp: connection reset by peer",
		"gateway_content_reset",
		"AI 扫描阶段仅部分完成（2 个审计单元的结论或证据尚未闭合）",
		"AI 分析阶段仅部分完成（1 个审计单元的结论或证据尚未闭合）",
		"AI 确认阶段仅部分完成（1 个审计单元的结论或证据尚未闭合）",
		"补证模型调用超时（请求已发送）",
	} {
		task := models.ScanTask{Status: "completed_with_warnings", ErrorMsg: marker}
		if !taskHasRetryableExecutionWarning(task) {
			t.Fatalf("expected retryable warning for marker %q", marker)
		}
	}

	for _, nonRetryable := range []struct {
		name string
		task models.ScanTask
	}{
		{name: "empty error", task: models.ScanTask{Status: "completed_with_warnings", ErrorMsg: ""}},
		{name: "source gap only", task: models.ScanTask{Status: "completed_with_warnings", ErrorMsg: "独立业务链清点存在 2 个源码缺口"}},
		{name: "non-retryable evidence miss", task: models.ScanTask{Status: "completed_with_warnings", ErrorMsg: "1 个候选的自动补证尚未完成：重复请求已确认未命中"}},
		{name: "completed status", task: models.ScanTask{Status: "completed", ErrorMsg: "请求失败"}},
		{name: "failed status", task: models.ScanTask{Status: "failed", ErrorMsg: "LLM request failed"}},
	} {
		t.Run(nonRetryable.name, func(t *testing.T) {
			if taskHasRetryableExecutionWarning(nonRetryable.task) {
				t.Fatalf("did not expect retryable warning for %+v", nonRetryable.task)
			}
		})
	}
}

func TestResumeCompletedWithWarningsValidationAndReset(t *testing.T) {
	t.Run("rejects completed_with_warnings without retryable marker", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "scan_type", "error_msg"}).
				AddRow("warn-non-retry", "proj-1", "completed_with_warnings", "agent", "独立业务链清点存在 1 个源码缺口"))
		if err := Resume(db, "warn-non-retry"); !errors.Is(err, ErrScanNotPaused) {
			t.Fatalf("got err=%v, want ErrScanNotPaused", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("returns ErrScanSourceCleanedUp when upload source dir is gone", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		missingDir := filepath.Join(t.TempDir(), "removed-upload")
		mock.ExpectQuery(`SELECT \* FROM "scan_tasks"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "status", "scan_type", "error_msg"}).
				AddRow("warn-cleaned", "proj-upload", "completed_with_warnings", "agent", "AI 扫描阶段仅部分完成（2 个审计单元的结论或证据尚未闭合）"))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "repo_type", "repo_url"}).
				AddRow("proj-upload", "upload", missingDir))

		if err := Resume(db, "warn-cleaned"); !errors.Is(err, ErrScanSourceCleanedUp) {
			t.Fatalf("got err=%v, want ErrScanSourceCleanedUp", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("resets warning task, clears verification_complete and findings, and queues execution", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		s := maintenanceScheduler(t)
		uploadDir := t.TempDir()
		createdAt := time.Now().Add(-time.Hour)

		var capturedUpdates map[string]interface{}
		_ = db.Callback().Update().Before("gorm:update").Register("test:capture_resume_updates", func(tx *gorm.DB) {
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
				AddRow("warn-resume", "proj-upload", "completed_with_warnings", "warning", "agent", 5, 1, 2, "AI 扫描阶段仅部分完成：gateway_content_reset", createdAt))
		mock.ExpectQuery(`SELECT \* FROM "projects"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "repo_type", "repo_url"}).
				AddRow("proj-upload", "upload", uploadDir))
		mock.ExpectBegin()
		mock.ExpectExec(`UPDATE "scan_tasks" SET .*WHERE \(id = \$\d+ AND status = \$\d+\)`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE task_id = \$1 AND phase = \$2`).
			WithArgs("warn-resume", "verification_complete").
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE "findings" SET "deleted_at"=\$1 WHERE scan_task_id = \$2`).
			WithArgs(sqlmock.AnyArg(), "warn-resume").
			WillReturnResult(sqlmock.NewResult(0, 4))
		mock.ExpectCommit()
		mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
			WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(9))
		mock.ExpectExec(`INSERT INTO "agent_events"`).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`SELECT \* FROM "system_settings"`).
			WillReturnRows(sqlmock.NewRows([]string{"key", "value"}))

		if err := Resume(db, "warn-resume"); err != nil {
			t.Fatalf("Resume failed: %v", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if capturedUpdates["status"] != "pending" || capturedUpdates["phase"] != "resume_queued" {
			t.Fatalf("unexpected status/phase updates: %+v", capturedUpdates)
		}
		if capturedUpdates["error_msg"] != "" || capturedUpdates["started_at"] != nil || capturedUpdates["completed_at"] != nil {
			t.Fatalf("expected cleared error_msg and timestamps, got %+v", capturedUpdates)
		}
		if capturedUpdates["attempts"] != 2 || capturedUpdates["max_attempts"] != 3 {
			t.Fatalf("expected attempts=2 and max_attempts=3 to preserve scheduler retry budget, got %+v", capturedUpdates)
		}
		if !s.queued["warn-resume"] || s.queue.Len() != 1 || s.queue[0].priority != 5 {
			t.Fatalf("resumed warning task was not queued properly: queued=%v len=%d", s.queued, s.queue.Len())
		}
	})
}

func TestCleanupUploadedSourceAfterCompletionPreservesRetryableWarningSource(t *testing.T) {
	t.Run("skips cleanup on retryable completed_with_warnings", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		task := &models.ScanTask{Base: models.Base{ID: "keep-upload"}, ErrorMsg: "LLM 扫描阶段仅部分完成：请求失败"}
		project := &models.Project{Base: models.Base{ID: "proj-upload"}, RepoType: "upload"}
		cleanupUploadedSourceAfterCompletion(db, task, project, "completed_with_warnings")
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("runs cleanup check on non-retryable completed_with_warnings", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		task := &models.ScanTask{Base: models.Base{ID: "clean-upload"}, ErrorMsg: "独立业务链清点存在 1 个源码缺口"}
		project := &models.Project{Base: models.Base{ID: "proj-upload"}, RepoType: "upload"}
		mock.ExpectQuery(`SELECT \* FROM "system_settings"`).
			WillReturnRows(sqlmock.NewRows([]string{"key", "value"}))
		cleanupUploadedSourceAfterCompletion(db, task, project, "completed_with_warnings")
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestResolveResumedAgentStageRollsBackIncompleteScannerAndAnalyzer(t *testing.T) {
	chunkA := "File: a.go\nLine 1 | func a() {}"
	chunkB := "File: b.go\nLine 1 | func b() {}"
	fpA := ai.ScannerInputFingerprint(chunkA)
	fpB := ai.ScannerInputFingerprint(chunkB)

	plan := &ai.ScannerPerspectivePlan{
		Samples:     2,
		MaxRequests: 200,
		Inputs: []ai.ScannerPerspectiveInput{
			{Fingerprint: fpA, Categories: []string{"sql_injection"}},
		},
	}
	perspSample0 := ai.ScannerInputFingerprint(fmt.Sprintf("perspective-v1|%s|%s|%d", fpA, "query_injection", 0))
	perspSample1 := ai.ScannerInputFingerprint(fmt.Sprintf("perspective-v1|%s|%s|%d", fpA, "query_injection", 1))

	decided := ai.FindingInput{
		FilePath:           "a.go",
		LineNumber:         10,
		Title:              "SQL 注入",
		Category:           "SQL 注入",
		CWE:                "CWE-89",
		Scanner:            "ai_llm",
		VerificationStatus: "confirmed",
	}
	decidedID := computedAgentFindingCandidateID(decided)
	undecided := ai.FindingInput{
		FilePath:           "b.go",
		LineNumber:         20,
		Title:              "命令注入",
		Category:           "命令注入",
		CWE:                "CWE-78",
		Scanner:            "ai_llm",
		VerificationStatus: "needs_review",
		MissingEvidence:    []string{"analyzer_request_failed"},
	}

	t.Run("missing perspective unit rolls confirmer back to scanner", func(t *testing.T) {
		completed := map[string]bool{fpA: true, fpB: true, perspSample0: true}
		got := resolveResumedAgentStage(string(ai.AgentConfirmer), []string{chunkA, chunkB}, plan, completed, false, ai.AgentInput{
			Findings:                    []ai.FindingInput{decided},
			AnalyzerCompletedCandidates: map[string]ai.FindingInput{decidedID: decided},
		})
		if got != string(ai.AgentScanner) {
			t.Fatalf("got %q, want %q", got, ai.AgentScanner)
		}
	})

	t.Run("missing primary chunk rolls reporter back to scanner", func(t *testing.T) {
		completed := map[string]bool{fpA: true, perspSample0: true, perspSample1: true}
		got := resolveResumedAgentStage(string(ai.AgentReporter), []string{chunkA, chunkB}, plan, completed, false, ai.AgentInput{})
		if got != string(ai.AgentScanner) {
			t.Fatalf("got %q, want %q", got, ai.AgentScanner)
		}
	})

	t.Run("complete scanner but analyzer_request_failed or missing Analyzer verdict rolls confirmer back to analyzer", func(t *testing.T) {
		completed := map[string]bool{fpA: true, fpB: true, perspSample0: true, perspSample1: true}
		got := resolveResumedAgentStage(string(ai.AgentConfirmer), []string{chunkA, chunkB}, plan, completed, false, ai.AgentInput{
			Findings:                    []ai.FindingInput{decided, undecided},
			AnalyzerCompletedCandidates: map[string]ai.FindingInput{decidedID: decided},
		})
		if got != string(ai.AgentAnalyzer) {
			t.Fatalf("got %q, want %q", got, ai.AgentAnalyzer)
		}

		// Even if MissingEvidence is empty, a snapshot candidate missing from AnalyzerCompletedCandidates rolls back.
		withoutMarker := decided
		withoutMarker.FilePath = "c.go"
		got = resolveResumedAgentStage(string(ai.AgentConfirmer), []string{chunkA, chunkB}, plan, completed, false, ai.AgentInput{
			Findings:                    []ai.FindingInput{decided, withoutMarker},
			AnalyzerCompletedCandidates: map[string]ai.FindingInput{decidedID: decided},
		})
		if got != string(ai.AgentAnalyzer) {
			t.Fatalf("expected rollback to analyzer for candidate absent from AnalyzerCompletedCandidates, got %q", got)
		}
	})

	t.Run("complete scanner and decisive analyzer verdicts keep confirmer even alongside bypassed dependency and external gap", func(t *testing.T) {
		completed := map[string]bool{fpA: true, fpB: true, perspSample0: true, perspSample1: true}
		dep := ai.FindingInput{
			FilePath: "pom.xml", LineNumber: 5, Title: "CVE-2026-0001", Scanner: "trivy",
			ToolFindingType: "dependency", VerificationStatus: "not_required",
		}
		externalGap := ai.FindingInput{
			FilePath: "OrderController.java", LineNumber: 15, Title: "业务状态校验", CWE: "CWE-841",
			Scanner: "ai_llm", VerificationStatus: "needs_review",
			EvidenceRecovery: &ai.EvidenceRecoveryTrace{Blocked: false, StopReason: "external_or_business_rule_gap"},
		}
		got := resolveResumedAgentStage(string(ai.AgentConfirmer), []string{chunkA, chunkB}, plan, completed, false, ai.AgentInput{
			Findings:                    []ai.FindingInput{decided, dep, externalGap},
			AnalyzerCompletedCandidates: map[string]ai.FindingInput{decidedID: decided},
		})
		if got != string(ai.AgentConfirmer) {
			t.Fatalf("got %q, want %q", got, ai.AgentConfirmer)
		}
	})

	t.Run("reporter with confirmer_request_failed rolls back to confirmer and restores analyzer verdict", func(t *testing.T) {
		completed := map[string]bool{fpA: true, fpB: true, perspSample0: true, perspSample1: true}
		failedConfirmer := decided
		failedConfirmer.VerificationStatus = "needs_review"
		failedConfirmer.MissingEvidence = []string{"confirmer_request_failed"}
		got := resolveResumedAgentStage(string(ai.AgentReporter), []string{chunkA, chunkB}, plan, completed, false, ai.AgentInput{
			Findings:                    []ai.FindingInput{failedConfirmer},
			AnalyzerCompletedCandidates: map[string]ai.FindingInput{decidedID: decided},
		})
		if got != string(ai.AgentConfirmer) {
			t.Fatalf("got %q, want %q", got, ai.AgentConfirmer)
		}
		restored := restoreAnalyzerVerdictsForFailedConfirmer([]ai.FindingInput{failedConfirmer}, map[string]ai.FindingInput{decidedID: decided})
		if len(restored) != 1 || restored[0].VerificationStatus != "confirmed" {
			t.Fatalf("expected analyzer verdict to be restored for failed confirmer candidate, got %+v", restored)
		}
	})
}

func TestRestoreAgentCheckpointPreservesMissingEvidenceAndRecoveryTrace(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	rawState, err := json.Marshal(map[string]interface{}{
		"next_agent": "confirmer",
		"snapshot": []ai.FindingInput{{
			FilePath:           "src/Service.java",
			LineNumber:         42,
			Severity:           "high",
			Category:           "SQL 注入",
			Title:              "SQL 注入",
			Scanner:            "ai_llm",
			VerificationStatus: "needs_review",
			MissingEvidence:    []string{"analyzer_request_failed"},
			EvidenceRecovery: &ai.EvidenceRecoveryTrace{
				Blocked:    true,
				StopReason: "request_failed",
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("ckpt-1", "task-meta", "agent_stage_resume", string(rawState)))
	mock.ExpectQuery(`SELECT "id","project_id" FROM "scan_tasks"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow("task-meta", "proj-1"))

	nextAgent, findings, err := restoreAgentCheckpoint(db, "task-meta")
	if err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if nextAgent != "confirmer" || len(findings) != 1 {
		t.Fatalf("unexpected restore result: nextAgent=%q len=%d", nextAgent, len(findings))
	}
	if !strings.Contains(findings[0].MissingEvidence, "analyzer_request_failed") {
		t.Fatalf("MissingEvidence was lost during checkpoint restore: %q", findings[0].MissingEvidence)
	}
	trace := recoveryTraceFromMetadata(findings[0].FindingMetadata)
	if trace == nil || !trace.Blocked || trace.StopReason != "request_failed" {
		t.Fatalf("EvidenceRecovery trace was lost during checkpoint restore: %+v", trace)
	}
}

func TestPartialAIStageWarningPreservesLongDetailUpTo1500Runes(t *testing.T) {
	longURL := "http://gateway.internal.example/apigateway/SEDTAIGC/sec-llm-api/v1/chat/completions?" + strings.Repeat("param=value&", 65)
	tailMarker := "BUSINESS_CHAIN_SUMMARY_PRESERVED"
	detail := longURL + " " + tailMarker
	if len([]rune(detail)) <= 600 || len([]rune(detail)) >= 1450 {
		t.Fatalf("test fixture length out of expected range: %d", len([]rune(detail)))
	}
	warning := partialAIStageWarning(ai.Event{
		Agent:   string(ai.AgentScanner),
		Partial: true,
		Failed:  2,
		Metadata: map[string]interface{}{
			"partial_reasons": []string{detail},
		},
	}, "")
	if !strings.Contains(warning, tailMarker) {
		t.Fatalf("warning truncated detail prematurely before 1500 runes: %q", warning)
	}

	overLimit := strings.Repeat("测", 1600)
	truncatedWarning := partialAIStageWarning(ai.Event{
		Agent:   string(ai.AgentAnalyzer),
		Partial: true,
		Failed:  1,
		Metadata: map[string]interface{}{
			"partial_reasons": []string{overLimit},
		},
	}, "")
	if !strings.HasSuffix(truncatedWarning, "...") || strings.Contains(truncatedWarning, strings.Repeat("测", 1550)) {
		t.Fatalf("expected >1500 rune detail to truncate at 1500 runes with ellipsis")
	}
}

func TestRecordUnfinishedEvidenceWarningSplitsExternalBoundaryNoticeFromBlockedWarning(t *testing.T) {
	unmountedFinding := models.Finding{
		VerificationStatus: "needs_review",
		MissingEvidence:    `["runtime_configuration:unmounted_entrypoint","verified source-to-sink flow"]`,
		FindingMetadata: recoveryTraceMetadata("{}", &ai.EvidenceRecoveryTrace{
			Blocked:       false,
			StopReason:    "unmounted_dead_code",
			RemainingGaps: []string{"runtime_configuration:unmounted_entrypoint"},
		}),
	}
	businessRuleFinding := models.Finding{
		VerificationStatus: "needs_review",
		MissingEvidence:    `["business_rule:已取消订单不允许重新发货","business entry/object-or-state/sensitive-effect chain"]`,
		FindingMetadata: recoveryTraceMetadata("{}", &ai.EvidenceRecoveryTrace{
			Blocked:       false,
			StopReason:    "external_or_business_rule_gap",
			RemainingGaps: []string{"business_rule:已取消订单不允许重新发货"},
		}),
	}
	blockedFinding := models.Finding{
		VerificationStatus: "needs_review",
		MissingEvidence:    `["evidence_closure_incomplete:round_limit"]`,
		FindingMetadata: recoveryTraceMetadata("{}", &ai.EvidenceRecoveryTrace{
			Blocked:    true,
			StopReason: "round_limit",
		}),
	}

	t.Run("pure external or unmounted candidates emit notice only and no yellow warning", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		var captured []models.AgentEvent
		_ = db.Callback().Create().Before("gorm:create").Register("test:capture_notice_only", func(tx *gorm.DB) {
			if ev, ok := tx.Statement.Dest.(*models.AgentEvent); ok {
				captured = append(captured, *ev)
			}
		})
		mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(0))
		mock.ExpectExec(`INSERT INTO "agent_events"`).WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).WillReturnResult(sqlmock.NewResult(0, 1))

		task := &models.ScanTask{Base: models.Base{ID: "task-external-only"}, Phase: "verification"}
		recordUnfinishedEvidenceWarning(db, task, []models.Finding{unmountedFinding, businessRuleFinding})
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if task.ErrorMsg != "" {
			t.Fatalf("expected no warning in task.ErrorMsg, got %q", task.ErrorMsg)
		}
		if len(captured) != 1 || captured[0].EventType != "notice" {
			t.Fatalf("expected 1 notice event, got %+v", captured)
		}
		wantNotice := "2 个待复核候选的本地代码链路已核查完毕，剩余待确认项为业务规则或部署/外部依赖边界"
		if captured[0].Message != wantNotice {
			t.Fatalf("notice message = %q, want %q", captured[0].Message, wantNotice)
		}
	})

	t.Run("mixed blocked and external candidates report separate warning and notice counts", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		var captured []models.AgentEvent
		_ = db.Callback().Create().Before("gorm:create").Register("test:capture_mixed_events", func(tx *gorm.DB) {
			if ev, ok := tx.Statement.Dest.(*models.AgentEvent); ok {
				captured = append(captured, *ev)
			}
		})
		// Warning queries:
		mock.ExpectQuery(`SELECT "error_msg" FROM "scan_tasks"`).WillReturnRows(sqlmock.NewRows([]string{"error_msg"}).AddRow(""))
		mock.ExpectExec(`UPDATE "scan_tasks" SET "error_msg"=`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(0))
		mock.ExpectExec(`INSERT INTO "agent_events"`).WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).WillReturnResult(sqlmock.NewResult(0, 1))
		// Notice queries:
		mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(1))
		mock.ExpectExec(`INSERT INTO "agent_events"`).WillReturnResult(sqlmock.NewResult(2, 1))
		mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).WillReturnResult(sqlmock.NewResult(0, 1))

		task := &models.ScanTask{Base: models.Base{ID: "task-mixed"}, Phase: "verification"}
		recordUnfinishedEvidenceWarning(db, task, []models.Finding{blockedFinding, unmountedFinding})
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(task.ErrorMsg, "1 个候选的自动补证尚未完成") {
			t.Fatalf("expected warning for only 1 blocked candidate, got %q", task.ErrorMsg)
		}
		if len(captured) != 2 || captured[0].EventType != "warning" || captured[1].EventType != "notice" {
			t.Fatalf("expected warning + notice events, got %+v", captured)
		}
		if !strings.Contains(captured[1].Message, "1 个待复核候选的本地代码链路已核查完毕") {
			t.Fatalf("unexpected notice message: %q", captured[1].Message)
		}
	})

	t.Run("unblocked trace with confirmer_request_failed stays in warning", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)
		failedConfirmer := businessRuleFinding
		failedConfirmer.MissingEvidence = `["business_rule:审批规则","confirmer_request_failed"]`
		mock.ExpectQuery(`SELECT "error_msg" FROM "scan_tasks"`).WillReturnRows(sqlmock.NewRows([]string{"error_msg"}).AddRow(""))
		mock.ExpectExec(`UPDATE "scan_tasks" SET "error_msg"=`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(0))
		mock.ExpectExec(`INSERT INTO "agent_events"`).WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).WillReturnResult(sqlmock.NewResult(0, 1))

		task := &models.ScanTask{Base: models.Base{ID: "task-confirmer-fail"}, Phase: "verification"}
		recordUnfinishedEvidenceWarning(db, task, []models.Finding{failedConfirmer})
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(task.ErrorMsg, "1 个候选的自动补证尚未完成") {
			t.Fatalf("expected confirmer_request_failed candidate to stay in warning, got %q", task.ErrorMsg)
		}
	})
}

func TestTemporaryDirSanityForResume(t *testing.T) {
	dir := t.TempDir()
	if !uploadedProjectSourceExists(models.Project{Base: models.Base{ID: "p1"}, RepoType: "upload", RepoURL: dir}) {
		t.Fatalf("expected existing temp dir %q to be recognized", dir)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if uploadedProjectSourceExists(models.Project{Base: models.Base{ID: "p1"}, RepoType: "upload", RepoURL: dir}) {
		t.Fatalf("expected removed dir %q not to exist", dir)
	}
}
