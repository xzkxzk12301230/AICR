package scan

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestLegacyCheckpointQueryErrorIsNotAnEmptyCheckpoint(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	failure := errors.New("database unavailable")
	mock.ExpectQuery(`SELECT .* FROM "agent_checkpoints"`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectQuery(`jsonb_exists\(state_json, 'next_agent'\) AND jsonb_exists\(state_json, 'snapshot'\)`).WillReturnError(failure)
	if _, _, err := restoreAgentCheckpoint(db, "task"); !errors.Is(err, failure) {
		t.Fatalf("lost database error: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// TestTelemetryCheckpointsDoNotDeleteAgentStageResume verifies that
// telemetry checkpoints (scanner_response_reuse, perspective_plan, entry_coverage)
// use phase "analysis_telemetry" and do NOT delete or overwrite "agent_stage_resume" checkpoints.
func TestTelemetryCheckpointsDoNotDeleteAgentStageResume(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	taskID := "task-resume-test"

	// 1. Stage resume checkpoint should delete previous agent_stage_resume checkpoints and insert
	stageState := map[string]interface{}{
		"next_agent": "confirmer",
		"snapshot": []ai.FindingInput{
			{FilePath: "OrderService.java", LineNumber: 42, Title: "IDOR", Severity: "high"},
		},
	}

	mock.ExpectBegin()
	mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE task_id = \$1 AND phase = \$2`).
		WithArgs(taskID, "agent_stage_resume").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	recordAgentCheckpoint(db, taskID, "orchestrator", "Agent Orchestrator", "agent_stage_resume", 1, stageState)

	// 2. Telemetry checkpoint (e.g. scanner_response_reuse) must NOT delete stage resume checkpoints!
	// It should only do a simple insert with phase "analysis_telemetry".
	telemetryState := map[string]interface{}{
		"enabled":    true,
		"cache_hits": 5,
	}

	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WillReturnResult(sqlmock.NewResult(2, 1))

	recordAgentCheckpoint(db, taskID, "scanner_response_reuse", "Scanner Exact Response Reuse", "analysis_telemetry", 5, telemetryState)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations failed: %v", err)
	}
}

// TestRestoreAgentCheckpointRecoversNextAgentAndSnapshot verifies that
// restoreAgentCheckpoint queries "agent_stage_resume" first and correctly
// recovers NextAgent and Snapshot, with fallback to legacy "analysis".
func TestRestoreAgentCheckpointRecoversNextAgentAndSnapshot(t *testing.T) {
	taskID := "task-agent-resume"
	projectID := "proj-1"

	snapshot := []ai.FindingInput{
		{
			FilePath:   "src/controllers/OrderController.java",
			LineNumber: 25,
			EndLine:    30,
			Severity:   "high",
			Dimension:  "object_ownership",
			Category:   "对象级授权缺失（IDOR/BOLA）",
			Title:      "对象级授权缺失（IDOR/BOLA）",
			Scanner:    "ai_llm",
		},
	}
	rawState, err := json.Marshal(map[string]interface{}{
		"next_agent": "confirmer",
		"snapshot":   snapshot,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("dedicated agent_stage_resume phase", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)

		checkpointRows := sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("ckpt-1", taskID, "agent_stage_resume", string(rawState))

		mock.ExpectQuery(`SELECT .* FROM "agent_checkpoints"`).
			WillReturnRows(checkpointRows)

		taskRows := sqlmock.NewRows([]string{"id", "project_id"}).
			AddRow(taskID, projectID)

		mock.ExpectQuery(`SELECT .* FROM "scan_tasks"`).
			WillReturnRows(taskRows)

		nextAgent, findings, err := restoreAgentCheckpoint(db, taskID)
		if err != nil {
			t.Fatal(err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expectations failed: %v", err)
		}
		if nextAgent != "confirmer" {
			t.Fatalf("expected nextAgent confirmer, got %q", nextAgent)
		}
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(findings))
		}
		if findings[0].Title != "对象级授权缺失（IDOR/BOLA）" || findings[0].FilePath != "src/controllers/OrderController.java" {
			t.Fatalf("unexpected restored finding: %#v", findings[0])
		}
	})

	t.Run("legacy analysis phase fallback", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)

		// First query for agent_stage_resume returns no rows
		mock.ExpectQuery(`SELECT .* FROM "agent_checkpoints"`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}))

		// Fallback query for legacy analysis phase
		legacyRows := sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("ckpt-legacy", taskID, "analysis", string(rawState))

		mock.ExpectQuery(`jsonb_exists\(state_json, 'next_agent'\) AND jsonb_exists\(state_json, 'snapshot'\)`).
			WillReturnRows(legacyRows)

		taskRows := sqlmock.NewRows([]string{"id", "project_id"}).
			AddRow(taskID, projectID)

		mock.ExpectQuery(`SELECT .* FROM "scan_tasks"`).
			WillReturnRows(taskRows)

		nextAgent, findings, err := restoreAgentCheckpoint(db, taskID)
		if err != nil {
			t.Fatal(err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expectations failed: %v", err)
		}
		if nextAgent != "confirmer" {
			t.Fatalf("expected nextAgent confirmer from legacy fallback, got %q", nextAgent)
		}
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding from legacy fallback, got %d", len(findings))
		}
	})
}

// TestPreAnalysisPreparedSeedsResumeBypassesCodeSAG verifies:
// 1. pre_analysis_prepared_seeds checkpoint saves and restores bound to seedScope.
// 2. Restoring pre-analysis prepared seeds returns the findings and indicates restored=true.
// 3. Different scope rejects restoration.
func TestPreAnalysisPreparedSeedsResumeBypassesCodeSAG(t *testing.T) {
	task := &models.ScanTask{
		Base:         models.Base{ID: "task-code-sag-test"},
		ProjectID:    "proj-1",
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: seedTestSnapshot("backend", "repo/backend", "tree-fp-codesag"),
	}
	rootPath := "/workspace/repo"

	scope := preAnalysisSeedScope(task, rootPath)
	if scope == "" {
		t.Fatal("preAnalysisSeedScope returned empty scope")
	}

	seeds := []models.Finding{
		{
			ScanTaskID: task.ID,
			ProjectID:  task.ProjectID,
			FilePath:   "src/Service.java",
			LineNumber: 10,
			Title:      "SQL 注入",
			Category:   "SQL 注入",
			Severity:   "high",
			Scanner:    "semgrep",
			ChainNodes: `[{"line":10,"expression":"db.query"}]`,
		},
	}

	stateJSON, err := json.Marshal(map[string]interface{}{
		"version":  deterministicSeedCheckpointVersion,
		"scope":    scope,
		"findings": seeds,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("matching scope restores prepared seeds", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)

		rows := sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"}).
			AddRow("ckpt-seeds", task.ID, "pre_analysis_prepared_seeds", preAnalysisPreparedSeedsPhase, string(stateJSON))

		mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
			WithArgs(task.ID, preAnalysisPreparedSeedsPhase).
			WillReturnRows(rows)

		restored, ok := restorePreAnalysisPreparedSeedsCheckpoint(db, task, scope)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expectations failed: %v", err)
		}
		if !ok || len(restored) != 1 {
			t.Fatalf("expected 1 restored finding, got ok=%v len=%d", ok, len(restored))
		}
		if restored[0].Title != "SQL 注入" || restored[0].ChainNodes == "" {
			t.Fatalf("restored finding missing enriched evidence: %#v", restored[0])
		}
	})

	t.Run("different scope rejects restoration", func(t *testing.T) {
		db, mock := deletedTaskTestDB(t)

		rows := sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"}).
			AddRow("ckpt-seeds", task.ID, "pre_analysis_prepared_seeds", preAnalysisPreparedSeedsPhase, string(stateJSON))

		mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
			WithArgs(task.ID, preAnalysisPreparedSeedsPhase).
			WillReturnRows(rows)

		restored, ok := restorePreAnalysisPreparedSeedsCheckpoint(db, task, "different-scope")
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expectations failed: %v", err)
		}
		if ok || len(restored) != 0 {
			t.Fatalf("expected restoration to fail on scope mismatch, got ok=%v len=%d", ok, len(restored))
		}
	})

	t.Run("preAnalysisSeedScope changes when task config or root path changes", func(t *testing.T) {
		otherConfig := *task
		otherConfig.Config = `{"dimensions":["security","bug"]}`
		if preAnalysisSeedScope(&otherConfig, rootPath) == scope {
			t.Fatal("scope must change when task config changes")
		}

		if preAnalysisSeedScope(task, "/other/path") == scope {
			t.Fatal("scope must change when rootPath changes")
		}
	})
}
