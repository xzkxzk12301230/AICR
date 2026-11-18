package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/database"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func newAuditFixMockDB(t *testing.T, skipDefaultTx bool) (*gorm.DB, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{
		Conn:                 sqlDB,
		PreferSimpleProtocol: true,
	}), &gorm.Config{SkipDefaultTransaction: skipDefaultTx})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	return db, mock
}

func TestMultiRepoSandboxToolCheckpointIsolation(t *testing.T) {
	fingerprint := strings.Repeat("a", 64)
	task := &models.ScanTask{
		Base:         models.Base{ID: "multi-sandbox-task"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: `{"source":{"fingerprint":"` + fingerprint + `"}}`,
	}

	unscoped := sandboxToolCheckpointScope(task, "Go")
	explicitEmpty := sandboxToolCheckpointScope(task, "Go", "")
	if unscoped == "" || unscoped != explicitEmpty {
		t.Fatalf("expected non-empty identical default scope, got unscoped=%q explicitEmpty=%q", unscoped, explicitEmpty)
	}

	scopeRepo0 := sandboxToolCheckpointScope(task, "Go", "repo-0:source_verification:backend")
	scopeRepo1 := sandboxToolCheckpointScope(task, "Go", "repo-1:source_verification:frontend")
	if scopeRepo0 == "" || scopeRepo1 == "" || scopeRepo0 == scopeRepo1 || scopeRepo0 == unscoped {
		t.Fatalf("expected distinct repository scopes: unscoped=%q repo0=%q repo1=%q", unscoped, scopeRepo0, scopeRepo1)
	}

	// Clone preserves original SnapshotJSON and flows source scope to 2-arg callers.
	clonedTask := taskWithCheckpointSourceScope(task, "repo-1:source_verification:frontend")
	if strings.Contains(task.SnapshotJSON, "checkpoint_source_scope") {
		t.Fatalf("expected original task SnapshotJSON to stay untouched, got %s", task.SnapshotJSON)
	}
	if got := sandboxToolCheckpointScope(clonedTask, "Go"); got != scopeRepo1 {
		t.Fatalf("expected cloned task 2-arg scope %q to match explicit repo1 scope %q", got, scopeRepo1)
	}

	// Verify Repo 2 does not restore Repo 1's persisted sandbox tool result.
	db, mock := newAuditFixMockDB(t, true)
	payload := sandboxToolCheckpointPayload(".", sandbox.ToolScanResult{
		Tool:          "semgrep",
		Success:       true,
		ExcludedPaths: []string{"vendor"},
	}, 12)
	payload["scope"] = scopeRepo0
	payload["target"] = sandboxToolRootTarget
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, sandboxToolCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"}).
			AddRow("cp-1", task.ID, "semgrep", sandboxToolCheckpointPhase, string(raw)))
	if got := restoreSandboxToolResults(db, task.ID, scopeRepo1); len(got) != 0 {
		t.Fatalf("expected repo1 not to restore repo0 sandbox result, got %#v", got)
	}

	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, sandboxToolCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"}).
			AddRow("cp-1", task.ID, "semgrep", sandboxToolCheckpointPhase, string(raw)))
	if got := restoreSandboxToolResults(db, task.ID, scopeRepo0); len(got) != 1 {
		t.Fatalf("expected repo0 to restore its own sandbox result, got %d", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestMultiRepoAgentVerdictCheckpointIsolation(t *testing.T) {
	fingerprint := strings.Repeat("b", 64)
	task := &models.ScanTask{
		Base:         models.Base{ID: "multi-verdict-task"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: `{"source":{"fingerprint":"` + fingerprint + `"}}`,
	}

	defaultScope := agentVerdictCheckpointScope(task)
	src0 := "repo-0:source_verification:backend"
	src1 := "repo-1:source_verification:frontend"
	scope0 := agentVerdictCheckpointScope(task, src0)
	scope1 := agentVerdictCheckpointScope(task, src1)
	if defaultScope == "" || scope0 == "" || scope1 == "" || scope0 == scope1 || scope0 == defaultScope {
		t.Fatalf("expected distinct verdict scopes: default=%q scope0=%q scope1=%q", defaultScope, scope0, scope1)
	}

	db, mock := newAuditFixMockDB(t, true)
	expectedLegacyID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+analyzerVerdictCheckpointPhase+":cand-1")).String()
	expectedRepo0ID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+src0+":"+analyzerVerdictCheckpointPhase+":cand-1")).String()
	expectedRepo1ID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+src1+":"+analyzerVerdictCheckpointPhase+":cand-1")).String()
	if expectedRepo0ID == expectedRepo1ID || expectedRepo0ID == expectedLegacyID {
		t.Fatalf("expected distinct deterministic row IDs: legacy=%s repo0=%s repo1=%s", expectedLegacyID, expectedRepo0ID, expectedRepo1ID)
	}

	finding := ai.FindingInput{CandidateID: "Cand-1", FilePath: "app.go", LineNumber: 10, VerificationStatus: "confirmed"}

	// Single-repo save preserves legacy ID.
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(expectedLegacyID, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, "cand-1", "Agent Verdict Resume", analyzerVerdictCheckpointPhase, 1, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	saveAgentVerdictCheckpoint(db, task, analyzerVerdictCheckpointPhase, defaultScope, finding)

	// Repo 0 save uses Repo 0 ID and records source_scope in StateJSON.
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(expectedRepo0ID, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, "cand-1", "Agent Verdict Resume", analyzerVerdictCheckpointPhase, 1, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	saveAgentVerdictCheckpoint(db, task, analyzerVerdictCheckpointPhase, scope0, finding, src0)

	// wireAgentVerdictResume for Repo 1 ignores Repo 0 row and wires SaveAnalyzerVerdict with Repo 1 ID.
	repo0State, _ := json.Marshal(map[string]interface{}{
		"version":      agentVerdictCheckpointVersion,
		"scope":        scope0,
		"source_scope": src0,
		"candidate_id": "cand-1",
		"finding":      finding,
	})
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, analyzerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow(expectedRepo0ID, task.ID, analyzerVerdictCheckpointPhase, string(repo0State)))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, confirmerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}))

	var input ai.AgentInput
	wireAgentVerdictResume(db, task, &input, src1)
	if len(input.AnalyzerCompletedCandidates) != 0 {
		t.Fatalf("expected repo1 not to restore repo0 verdict, got %#v", input.AnalyzerCompletedCandidates)
	}
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(expectedRepo1ID, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, "cand-1", "Agent Verdict Resume", analyzerVerdictCheckpointPhase, 1, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	input.SaveAnalyzerVerdict(finding)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestMultiRepoAgentRunCheckpointsIsolation(t *testing.T) {
	fingerprint := strings.Repeat("c", 64)
	task := &models.ScanTask{
		Base:         models.Base{ID: "multi-agent-task"},
		ProjectID:    "proj-1",
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: `{"source":{"fingerprint":"` + fingerprint + `"}}`,
	}
	src0 := "repo-0:source_verification:backend"
	src1 := "repo-1:source_verification:frontend"

	// 1. Pre-analysis prepared seed scope & storage isolation.
	baseSeedScope := preAnalysisSeedScopeWithSource(task, "/tmp/same", "")
	seedScope0 := preAnalysisSeedScopeWithSource(task, "/tmp/same", src0)
	seedScope1 := preAnalysisSeedScopeWithSource(task, "/tmp/same", src1)
	if baseSeedScope != preAnalysisSeedScope(task, "/tmp/same") {
		t.Fatalf("expected empty sourceScope to match preAnalysisSeedScope")
	}
	if seedScope0 == seedScope1 || seedScope0 == baseSeedScope {
		t.Fatalf("expected distinct prepared seed scopes: base=%q s0=%q s1=%q", baseSeedScope, seedScope0, seedScope1)
	}

	db, mock := newAuditFixMockDB(t, true)
	repo0RowID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+src0+":"+preAnalysisPreparedSeedsPhase)).String()
	repo1RowID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+src1+":"+preAnalysisPreparedSeedsPhase)).String()
	if repo0RowID == repo1RowID {
		t.Fatalf("expected distinct prepared seed row IDs")
	}
	seeds := []models.Finding{{FilePath: "main.go", LineNumber: 5, Severity: "high", Title: "SQLi"}}
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(repo0RowID, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, scopedPreparedSeedsAgentID(src0), "Pre-Analysis Prepared Seeds", preAnalysisPreparedSeedsPhase, 1, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	saveScopedPreAnalysisPreparedSeedsCheckpoint(db, task, seedScope0, src0, seeds)

	repo0SeedRaw, _ := json.Marshal(map[string]interface{}{
		"version":      deterministicSeedCheckpointVersion,
		"scope":        seedScope0,
		"source_scope": src0,
		"findings":     seeds,
	})
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, preAnalysisPreparedSeedsPhase, scopedPreparedSeedsAgentID(src1)).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"}).
			AddRow(repo0RowID, task.ID, scopedPreparedSeedsAgentID(src0), preAnalysisPreparedSeedsPhase, string(repo0SeedRaw)))
	if restored, ok := restoreScopedPreAnalysisPreparedSeedsCheckpoint(db, task, seedScope1, src1); ok || len(restored) != 0 {
		t.Fatalf("expected repo1 not to restore repo0 prepared seeds, got ok=%v len=%d", ok, len(restored))
	}

	// 2. agent_stage_resume isolation.
	snapFinding := ai.FindingInput{FilePath: "repo0/handler.go", LineNumber: 22, Severity: "high", Title: "XSS"}
	stageRepo0Raw, _ := json.Marshal(map[string]interface{}{
		"source_scope": src0,
		"next_agent":   "analyzer",
		"snapshot":     []ai.FindingInput{snapFinding},
	})
	stageRepo1Raw, _ := json.Marshal(map[string]interface{}{
		"source_scope": src1,
		"next_agent":   "confirmer",
		"snapshot":     []ai.FindingInput{{FilePath: "repo1/app.go", LineNumber: 8, Severity: "medium", Title: "SSRF"}},
	})
	// When only Repo 0 has a stage resume checkpoint, Repo 1 must get empty resumeAgent/findings.
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, "agent_stage_resume").
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("stage-0", task.ID, "agent_stage_resume", string(stageRepo0Raw)))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, "analysis").
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}))
	if agent, findings, err := restoreAgentCheckpoint(db, task.ID, src1); err != nil || agent != "" || len(findings) != 0 {
		t.Fatalf("expected repo1 not to resume repo0 stage checkpoint, got agent=%q findings=%d", agent, len(findings))
	}

	// When both Repo 0 and Repo 1 rows exist, Repo 1 restores only its own stage checkpoint.
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, "agent_stage_resume").
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("stage-0", task.ID, "agent_stage_resume", string(stageRepo0Raw)).
			AddRow("stage-1", task.ID, "agent_stage_resume", string(stageRepo1Raw)))
	mock.ExpectQuery(`SELECT "id","project_id" FROM "scan_tasks"`).
		WithArgs(task.ID, 1).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id"}).AddRow(task.ID, task.ProjectID))
	agent1, findings1, err := restoreAgentCheckpoint(db, task.ID, src1)
	if err != nil {
		t.Fatal(err)
	}
	if agent1 != "confirmer" || len(findings1) != 1 || findings1[0].FilePath != "repo1/app.go" {
		t.Fatalf("expected repo1 to restore confirmer/repo1 finding, got agent=%q findings=%#v", agent1, findings1)
	}

	// 3. scanner_batch isolation & recordAgentWorkProgress embedding.
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
		WithArgs(task.ID).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(0))
	mock.ExpectExec(`INSERT INTO "agent_events"`).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	recordAgentWorkProgress(db, task, ai.AgentProgress{
		Agent:             ai.AgentScanner,
		Status:            "completed",
		UnitID:            "unit-0",
		InputFingerprints: []string{"fp-repo0"},
		Findings:          []ai.FindingInput{snapFinding},
	}, src0)

	batchRepo0Raw, _ := json.Marshal(map[string]interface{}{
		"source_scope":     src0,
		"completed_inputs": []string{"fp-repo0"},
		"findings":         []ai.FindingInput{snapFinding},
	})
	batchRepo1Raw, _ := json.Marshal(map[string]interface{}{
		"source_scope":     src1,
		"completed_inputs": []string{"fp-repo1"},
		"findings":         []ai.FindingInput{{FilePath: "repo1/view.go", LineNumber: 3, Title: "OpenRedirect"}},
	})
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, "scanner_batch").
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("b0", task.ID, "scanner_batch", string(batchRepo0Raw)).
			AddRow("b1", task.ID, "scanner_batch", string(batchRepo1Raw)))
	completed1, batchFindings1 := restoreScannerBatchCheckpoints(db, task.ID, src1)
	if completed1["fp-repo0"] || !completed1["fp-repo1"] || len(batchFindings1) != 1 || batchFindings1[0].FilePath != "repo1/view.go" {
		t.Fatalf("expected repo1 scanner_batch isolation, got completed=%#v findings=%#v", completed1, batchFindings1)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestMultiRepoBusinessChainCheckpointIsolation(t *testing.T) {
	src0 := "repo-0:source_verification:backend"
	src1 := "repo-1:source_verification:frontend"
	task := &models.ScanTask{Base: models.Base{ID: "chain-multi-task"}}

	// 1. persistBusinessChainIndex scopes DELETE & AgentID when sourceScope is non-empty.
	db, mock := newAuditFixMockDB(t, false)
	idx := &businessChainIndex{
		fingerprint: "fp-repo1",
		ordered:     []string{"fn1"},
		summaries: map[string]ai.FunctionSecuritySummary{
			"fn1": {},
		},
		jobs: []ai.BusinessChainJob{{ID: "chain-1"}},
	}
	expectedAgentID1 := businessSummariesAgentID(src1)
	if len(expectedAgentID1) > 120 || expectedAgentID1 == "business_summaries" {
		t.Fatalf("unexpected scoped business summaries agent id: %q", expectedAgentID1)
	}
	mock.ExpectBegin()
	mock.ExpectExec(`DELETE FROM "agent_checkpoints" WHERE task_id = \$1 AND agent_id = \$2 AND phase IN \(\$3,\$4,\$5,\$6\)`).
		WithArgs(task.ID, expectedAgentID1, "business_function_summaries", "business_chain_plan", businessSummaryPartsPhase, businessSummaryManifestPhase).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(
			sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
			task.ID, expectedAgentID1, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
			sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
			task.ID, expectedAgentID1, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
		).
		WillReturnResult(sqlmock.NewResult(0, 2))
	mock.ExpectCommit()
	if err := persistBusinessChainIndex(db, task, idx, src1); err != nil {
		t.Fatalf("persistBusinessChainIndex(src1): %v", err)
	}

	// 2. restoreBusinessChainResults isolates business_chain_audit checkpoints by source_scope.
	result0Raw, _ := json.Marshal(map[string]interface{}{
		"policy":       ai.BusinessChainPolicy,
		"source_scope": src0,
		"result":       ai.BusinessChainResult{JobID: "shared-job-id", Status: "completed"},
	})
	result1Raw, _ := json.Marshal(map[string]interface{}{
		"policy":       ai.BusinessChainPolicy,
		"source_scope": src1,
		"result":       ai.BusinessChainResult{JobID: "repo1-job-id", Status: "completed"},
	})
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, "business_chain_audit").
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("audit-0", task.ID, "business_chain_audit", string(result0Raw)).
			AddRow("audit-1", task.ID, "business_chain_audit", string(result1Raw)))
	restoredResults := restoreBusinessChainResults(db, task.ID, src1)
	if _, leaked := restoredResults["shared-job-id"]; leaked {
		t.Fatalf("expected repo0 business_chain_audit result not to leak into repo1")
	}
	if _, ok := restoredResults["repo1-job-id"]; !ok {
		t.Fatalf("expected repo1 business_chain_audit result to be restored")
	}

	// 3. persistBusinessChainState / restoreBusinessChainStates isolate per source and cap AgentID <= 120.
	longJobID := strings.Repeat("chain-", 30)
	scopedAgent := scopedBusinessChainStateAgentID(src1, longJobID)
	if len(scopedAgent) > 120 {
		t.Fatalf("expected scoped business_chain_state AgentID <= 120 chars, got %d", len(scopedAgent))
	}
	state1 := ai.BusinessChainState{
		Policy: ai.BusinessChainPolicy,
		Round:  2,
		Result: ai.BusinessChainResult{JobID: "shared-job-id", Status: "in_progress"},
	}
	expectedStateID0 := uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+src0+":"+businessChainStatePhase+":shared-job-id")).String()
	expectedStateID1 := uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+src1+":"+businessChainStatePhase+":shared-job-id")).String()
	if expectedStateID0 == expectedStateID1 {
		t.Fatalf("expected distinct business_chain_state row IDs across repos")
	}
	mock.ExpectBegin()
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(expectedStateID1, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, scopedBusinessChainStateAgentID(src1, "shared-job-id"), "Business Chain Resume", businessChainStatePhase, 2, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()
	if err := persistBusinessChainState(db, task.ID, state1, src1); err != nil {
		t.Fatalf("persistBusinessChainState: %v", err)
	}

	state0Raw, _ := json.Marshal(ai.BusinessChainState{
		Policy: ai.BusinessChainPolicy,
		Round:  9,
		Result: ai.BusinessChainResult{JobID: "shared-job-id", Status: "in_progress"},
	})
	state1Raw, _ := json.Marshal(state1)
	mock.ExpectQuery(`SELECT .* FROM "agent_checkpoints"`).
		WithArgs(task.ID, businessChainStatePhase, shortCheckpointScopeTag(src1)+":%").
		WillReturnRows(sqlmock.NewRows([]string{"agent_id", "state_json"}).
			AddRow(scopedBusinessChainStateAgentID(src0, "shared-job-id"), string(state0Raw)).
			AddRow(scopedBusinessChainStateAgentID(src1, "shared-job-id"), string(state1Raw)))
	restoredStates, err := restoreBusinessChainStates(db, task.ID, src1)
	if err != nil {
		t.Fatalf("restoreBusinessChainStates: %v", err)
	}
	if got := restoredStates["shared-job-id"]; got.Round != 2 {
		t.Fatalf("expected repo1 state round=2 (not repo0 round=9), got %#v", got)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestMultiRepoSinkNodeIDUniqueness(t *testing.T) {
	if single := agentSinkNodeID("task-1", 0, "", 3); single != "sink_task-1_3" {
		t.Fatalf("expected single-repo sink node id backward compat, got %q", single)
	}
	n0 := agentSinkNodeID("task-1", 0, "repo-0:source_verification:backend", 0)
	n1 := agentSinkNodeID("task-1", 1, "repo-1:source_verification:frontend", 0)
	if n0 == n1 {
		t.Fatalf("expected unique Neo4j SinkNode.NodeID across repos when sink index resets to 0, got %q == %q", n0, n1)
	}
}

func TestScheduledScansOptimisticLockConflictRollback(t *testing.T) {
	db, mock := newAuditFixMockDB(t, false)
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	prevNextRun := now.Add(-time.Minute)

	mock.ExpectQuery(`SELECT \* FROM "scan_schedules"`).
		WithArgs(true, sqlmock.AnyArg(), 100).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "creator_id", "cron", "scan_type", "priority", "config", "enabled", "next_run_at"}).
			AddRow("sched-1", "proj-1", "user-1", "* * * * *", "full", 1, `{}`, true, prevNextRun))

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT \* FROM "scan_schedules"`).
		WithArgs("sched-1", 1).
		WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "creator_id", "cron", "scan_type", "priority", "config", "enabled", "next_run_at"}).
			AddRow("sched-1", "proj-1", "user-1", "* * * * *", "full", 1, `{}`, true, prevNextRun))
	// GORM returns INSERT INTO "scan_tasks" (either Query or Exec depending on default tags; handle Exec/Query cleanly below via MatchExpectations).
	mock.ExpectExec(`INSERT INTO "scan_tasks"`).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_schedules" SET .* WHERE next_run_at = \$5 AND "scan_schedules"\."deleted_at" IS NULL AND "id" = \$6`).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectRollback()

	enqueueCalls := 0
	triggerDueSchedulesWithDeps(
		db,
		now,
		func(ctx context.Context) (context.Context, func(), error) { return ctx, func() {}, nil },
		func(db *gorm.DB, task *models.ScanTask, ctx context.Context) error {
			enqueueCalls++
			return nil
		},
	)

	if enqueueCalls != 0 {
		t.Fatalf("expected enqueue not to be called when optimistic lock fails (RowsAffected=0), got %d calls", enqueueCalls)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestScheduledScansEnqueueErrorHandledAndReverted(t *testing.T) {
	testCases := []struct {
		name             string
		enqueueErr       error
		expectRevertNext bool
	}{
		{
			name:             "transient enqueue error marks task failed and reverts next_run_at",
			enqueueErr:       ErrScanAdmissionPaused,
			expectRevertNext: true,
		},
		{
			name:             "missing project error marks task failed without spinning next_run_at",
			enqueueErr:       gorm.ErrRecordNotFound,
			expectRevertNext: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := newAuditFixMockDB(t, false)
			now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
			prevNextRun := now.Add(-time.Minute)

			mock.ExpectQuery(`SELECT \* FROM "scan_schedules"`).
				WithArgs(true, sqlmock.AnyArg(), 100).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "creator_id", "cron", "scan_type", "priority", "config", "enabled", "next_run_at"}).
					AddRow("sched-1", "proj-1", "user-1", "* * * * *", "full", 1, `{}`, true, prevNextRun))

			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT \* FROM "scan_schedules"`).
				WithArgs("sched-1", 1).
				WillReturnRows(sqlmock.NewRows([]string{"id", "project_id", "creator_id", "cron", "scan_type", "priority", "config", "enabled", "next_run_at"}).
					AddRow("sched-1", "proj-1", "user-1", "* * * * *", "full", 1, `{}`, true, prevNextRun))
			mock.ExpectExec(`INSERT INTO "scan_tasks"`).
				WillReturnResult(sqlmock.NewResult(1, 1))
			mock.ExpectExec(`UPDATE "scan_schedules" SET`).
				WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectCommit()

			// Outside tx, failing enqueue updates pending task to failed/enqueue_failed.
			mock.ExpectBegin()
			mock.ExpectExec(`UPDATE "scan_tasks" SET`).
				WithArgs(sqlmock.AnyArg(), tc.enqueueErr.Error(), "enqueue_failed", "failed", sqlmock.AnyArg(), sqlmock.AnyArg(), "pending").
				WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectCommit()

			if tc.expectRevertNext {
				mock.ExpectBegin()
				mock.ExpectExec(`UPDATE "scan_schedules" SET "next_run_at"=.*,"updated_at"=.* WHERE \(id = \$3 AND last_task_id = \$4\)`).
					WithArgs(prevNextRun, sqlmock.AnyArg(), "sched-1", sqlmock.AnyArg()).
					WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectCommit()
			}

			var capturedTaskID string
			triggerDueSchedulesWithDeps(
				db,
				now,
				func(ctx context.Context) (context.Context, func(), error) { return ctx, func() {}, nil },
				func(db *gorm.DB, task *models.ScanTask, ctx context.Context) error {
					capturedTaskID = task.ID
					return tc.enqueueErr
				},
			)
			if capturedTaskID == "" {
				t.Fatalf("expected task ID to be generated before enqueue")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("sqlmock expectations: %v", err)
			}
		})
	}
}

func TestUpdateScanStatsSeverityNormalization(t *testing.T) {
	db, mock := newAuditFixMockDB(t, true)
	task := &models.ScanTask{Base: models.Base{ID: "stats-task"}, Status: "running", Phase: "finalizing"}

	mock.ExpectExec(`UPDATE "scan_tasks" SET`).
		WithArgs(1, 5, 1, 2, 0, 1, sqlmock.AnyArg(), "stats-task").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT "status" FROM "scan_tasks"`).
		WithArgs("stats-task", 1).
		WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow("running"))

	findings := []models.Finding{
		{Severity: "CRITICAL", VerificationStatus: "confirmed"},
		{Severity: "  High ", VerificationStatus: "confirmed"},
		{Severity: "  Medium ", VerificationStatus: "confirmed"},
		{Severity: "", VerificationStatus: "confirmed"},
		{Severity: "urgent", VerificationStatus: "confirmed"},
		// Informational confidence tier & rejected & contradictory AI verdicts must be excluded.
		{Severity: "critical", VerificationStatus: "confirmed", ConfidenceTier: ConfidenceTierInformational},
		{Severity: "high", VerificationStatus: "rejected"},
		{Severity: "high", Scanner: "ai_agent", VerificationStatus: "confirmed", VerificationReason: "该接口未发现授权缺失"},
	}

	updateScanStats(db, task, findings)

	if task.Findings != 5 {
		t.Fatalf("expected 5 reportable findings, got %d", task.Findings)
	}
	if task.Critical != 1 || task.High != 1 || task.Medium != 1 || task.Low != 0 || task.Info != 2 {
		t.Fatalf("unexpected severity distribution: critical=%d high=%d medium=%d low=%d info=%d",
			task.Critical, task.High, task.Medium, task.Low, task.Info)
	}
	if sum := task.Critical + task.High + task.Medium + task.Low + task.Info; sum != task.Findings {
		t.Fatalf("expected severity sum (%d) == task.Findings (%d)", sum, task.Findings)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

func TestDatabaseBackfillSQLMatchesQueryScope(t *testing.T) {
	predicate := database.FormalFindingSQLPredicate("f")
	syncSQL := database.FindingBackfillCountSyncSQL()

	requiredFragments := []string{
		"LOWER(COALESCE(f.confidence_tier, '')) <> 'informational'",
		"LOWER(COALESCE(f.status, 'open')) NOT IN ('false_positive', 'ignored')",
		"LOWER(COALESCE(f.evidence_json->>'finding_type', '')) = 'license'",
		"LOWER(COALESCE(f.evidence_json->>'finding_type', '')) = 'secret'",
		"LOWER(COALESCE(f.scanner, '')) IN ('trivy', 'gitleaks', 'trufflehog')",
		"LOWER(COALESCE(f.evidence_json->>'secret_proof', 'false')) = 'true'",
		"未发现对象级授权缺失",
		"not vulnerable",
		"no authorization bypass",
		"LOWER(COALESCE(f.scanner, '')) LIKE 'aicr%'",
	}
	for _, fragment := range requiredFragments {
		if !strings.Contains(predicate, fragment) {
			t.Fatalf("expected FormalFindingSQLPredicate to contain %q, got:\n%s", fragment, predicate)
		}
	}

	syncFragments := []string{
		"LOWER(BTRIM(COALESCE(f.severity, ''))) AS severity",
		"COUNT(finding_id) FILTER (WHERE formal AND severity NOT IN ('critical', 'high', 'medium', 'low')) AS info",
	}
	for _, fragment := range syncFragments {
		if !strings.Contains(syncSQL, fragment) {
			t.Fatalf("expected FindingBackfillCountSyncSQL to contain %q, got:\n%s", fragment, syncSQL)
		}
	}
}
