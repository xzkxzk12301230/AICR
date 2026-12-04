package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

func TestWireAgentVerdictResumeRestoresEvidenceRecoveryForPendingAndFailedConfirmer(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{
		Base:         models.Base{ID: "resume-recovery-task"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: verdictTestSnapshot("prompts-v1", "custom-v1", "model-a", "model-b"),
	}
	scope := agentVerdictCheckpointScope(task)

	refA := ai.RepositorySourceReference{
		Kind: "recovered_source_context", FilePath: "src/AuthMiddleware.js", Line: 10, EndLine: 25, FocusLine: 12,
		Code: "function requireAdmin(req, res, next) {\n  if (!req.user) return res.status(401).end();\n}",
	}
	refB := ai.RepositorySourceReference{
		Kind: "recovered_source_context", FilePath: "src/InvoicePolicy.js", Line: 30, EndLine: 45, FocusLine: 35,
		Code: "function canEditInvoice(user, invoice) {\n  return invoice.ownerId === user.id;\n}",
	}

	candFailed := ai.FindingInput{
		FilePath:           "src/InvoiceController.js",
		LineNumber:         42,
		Title:              "对象级越权",
		Category:           "访问控制",
		CWE:                "CWE-639",
		Scanner:            "ai_llm",
		VerificationStatus: "needs_review",
		MissingEvidence:    []string{"evidence_closure_incomplete:request_failed"},
		// Already has refA to verify deduplication when restoring [refA, refB].
		RepositoryEvidence: &ai.RepositoryEvidence{
			Version:    "analyzer-v1",
			References: []ai.RepositorySourceReference{refA},
		},
	}
	candFailedID := computedAgentFindingCandidateID(candFailed)

	candDone := ai.FindingInput{
		FilePath:           "src/OrderController.js",
		LineNumber:         18,
		Title:              "SQL 注入",
		Category:           "SQL 注入",
		CWE:                "CWE-89",
		Scanner:            "ai_llm",
		VerificationStatus: "confirmed",
	}
	candDoneID := computedAgentFindingCandidateID(candDone)

	analyzerVerdictFailed := candFailed
	analyzerVerdictFailed.CandidateID = candFailedID
	analyzerVerdictFailed.VerificationStatus = "confirmed"
	analyzerVerdictFailed.Status = "confirmed"
	analyzerVerdictFailed.MissingEvidence = nil
	analyzerVerdictFailed.RepositoryEvidence = &ai.RepositoryEvidence{
		Version:    "analyzer-v1",
		References: []ai.RepositorySourceReference{refA},
	}

	confirmerVerdictDone := candDone
	confirmerVerdictDone.CandidateID = candDoneID
	confirmerVerdictDone.VerificationStatus = "confirmed"
	confirmerVerdictDone.Status = "confirmed"

	analyzerStateFailed, _ := json.Marshal(map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": scope, "candidate_id": candFailedID, "finding": analyzerVerdictFailed,
	})
	analyzerStateDone, _ := json.Marshal(map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": scope, "candidate_id": candDoneID, "finding": confirmerVerdictDone,
	})
	confirmerStateDone, _ := json.Marshal(map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": scope, "candidate_id": candDoneID, "finding": confirmerVerdictDone,
	})

	recoveryStateFailed, _ := json.Marshal(evidenceRecoveryCheckpointState{
		Version:   evidenceRecoveryCheckpointVersion,
		Scope:     scope,
		FindingID: candFailedID,
		FilePath:  candFailed.FilePath,
		Stage:     string(ai.AgentConfirmer),
		Trace: ai.EvidenceRecoveryTrace{
			Version:    ai.EvidenceRecoveryPolicy,
			Stage:      string(ai.AgentConfirmer),
			Mode:       "missing_evidence",
			StopReason: "request_failed",
			Blocked:    true,
			Steps: []ai.EvidenceRecoveryStep{
				{Round: 1, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/AuthMiddleware.js", Line: 10, EndLine: 25}}, AddedReferences: 1, Outcome: "needs_review"},
				{Round: 2, Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "src/InvoicePolicy.js", Line: 30, EndLine: 45}}, AddedReferences: 1, Outcome: "request_failed", RequestFailure: "timeout"},
			},
		},
		References: []ai.RepositorySourceReference{refA, refB},
	})
	recoveryStateDone, _ := json.Marshal(evidenceRecoveryCheckpointState{
		Version:    evidenceRecoveryCheckpointVersion,
		Scope:      scope,
		FindingID:  candDoneID,
		FilePath:   candDone.FilePath,
		Stage:      string(ai.AgentConfirmer),
		Trace:      ai.EvidenceRecoveryTrace{Stage: string(ai.AgentConfirmer), StopReason: "decision_reached", Blocked: false},
		References: []ai.RepositorySourceReference{refB},
	})
	recoveryStateWrongScope, _ := json.Marshal(evidenceRecoveryCheckpointState{
		Version:    evidenceRecoveryCheckpointVersion,
		Scope:      "different-scope",
		FindingID:  candFailedID,
		FilePath:   candFailed.FilePath,
		Stage:      string(ai.AgentConfirmer),
		Trace:      ai.EvidenceRecoveryTrace{Stage: string(ai.AgentConfirmer), StopReason: "round_limit", Blocked: true},
		References: []ai.RepositorySourceReference{{FilePath: "src/Wrong.js", Line: 1, EndLine: 2, Code: "wrong()"}},
	})

	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, analyzerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("cp-a1", task.ID, analyzerVerdictCheckpointPhase, string(analyzerStateFailed)).
			AddRow("cp-a2", task.ID, analyzerVerdictCheckpointPhase, string(analyzerStateDone)))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, confirmerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("cp-c2", task.ID, confirmerVerdictCheckpointPhase, string(confirmerStateDone)))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, evidenceRecoveryCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("cp-r1", task.ID, evidenceRecoveryCheckpointPhase, string(recoveryStateFailed)).
			AddRow("cp-r2", task.ID, evidenceRecoveryCheckpointPhase, string(recoveryStateDone)).
			AddRow("cp-r3", task.ID, evidenceRecoveryCheckpointPhase, string(recoveryStateWrongScope)))
	// Expect recordScanNotice event sequence + insert + task phase update.
	mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(0))
	mock.ExpectExec(`INSERT INTO "agent_events"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).WillReturnResult(sqlmock.NewResult(0, 1))

	input := ai.AgentInput{
		Findings:               []ai.FindingInput{candFailed, candDone},
		EvidenceRecoveryBudget: ai.NewCandidateEvidenceRecoveryBudget(10),
	}
	wireAgentVerdictResume(db, task, &input)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}

	// Candidate 0 (failed Confirmer candidate) must have both refA and refB without duplicating refA.
	gotFailed := input.Findings[0]
	if gotFailed.RepositoryEvidence == nil || len(gotFailed.RepositoryEvidence.References) != 2 {
		t.Fatalf("expected 2 deduplicated references restored, got %+v", gotFailed.RepositoryEvidence)
	}
	if gotFailed.EvidenceRecovery == nil || gotFailed.EvidenceRecovery.StopReason != "request_failed" || len(gotFailed.EvidenceRecovery.Steps) != 2 {
		t.Fatalf("expected restored confirmer recovery trace with 2 steps, got %+v", gotFailed.EvidenceRecovery)
	}
	if len(gotFailed.EvidenceRecovery.Seen) < 2 {
		t.Fatalf("expected restored trace Seen fingerprints to cover restored refs, got %+v", gotFailed.EvidenceRecovery.Seen)
	}

	// Candidate 1 (already decisively decided in Confirmer) must not have recovery refs injected.
	if input.Findings[1].RepositoryEvidence != nil || input.Findings[1].EvidenceRecovery != nil {
		t.Fatalf("expected already-decided confirmer candidate to stay untouched, got ev=%+v trace=%+v",
			input.Findings[1].RepositoryEvidence, input.Findings[1].EvidenceRecovery)
	}

	// Resuming from Reporter must roll back to Confirmer for the request_failed recovery candidate.
	chunk := "File: src/InvoiceController.js\nLine 1 | function edit() {}"
	completedChunks := map[string]bool{ai.ScannerInputFingerprint(chunk): true}
	stage := resolveResumedAgentStage(string(ai.AgentReporter), []string{chunk}, nil, completedChunks, false, input)
	if stage != string(ai.AgentConfirmer) {
		t.Fatalf("expected Reporter with confirmer evidence_recovery request_failed to roll back to confirmer, got %q", stage)
	}

	// Restoring Analyzer's decisive verdict for failed Confirmer retry must preserve merged recovered refs and trace.
	restored := restoreAnalyzerVerdictsForFailedConfirmer(input.Findings, input.AnalyzerCompletedCandidates)
	if restored[0].VerificationStatus != "confirmed" {
		t.Fatalf("expected restored Analyzer verdict status=confirmed, got %q", restored[0].VerificationStatus)
	}
	if restored[0].RepositoryEvidence == nil || len(restored[0].RepositoryEvidence.References) != 2 {
		t.Fatalf("expected restoreAnalyzerVerdictsForFailedConfirmer to preserve 2 merged references, got %+v", restored[0].RepositoryEvidence)
	}
	if restored[0].EvidenceRecovery == nil || restored[0].EvidenceRecovery.Stage != string(ai.AgentConfirmer) {
		t.Fatalf("expected confirmer recovery trace preserved after Analyzer verdict restore, got %+v", restored[0].EvidenceRecovery)
	}
}

func TestEvidenceRecoveryTrackerSavesFetchedRefsAndPreservesSeededRefs(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "track-task"}}
	refA := ai.RepositorySourceReference{
		Kind: "recovered_source_context", FilePath: "src/A.js", Line: 1, EndLine: 5, Code: "function a() { return 1; }",
	}
	refB := ai.RepositorySourceReference{
		Kind: "source", FilePath: "src/B.js", Line: 10, EndLine: 20, Code: "function b() { return 2; }",
	}

	tracker := newEvidenceRecoveryCheckpointTracker(db, task, "scope-1", "")
	tracker.Seed(map[string]restoredEvidenceRecovery{
		"aicr-cand1": {
			CandidateID: "aicr-cand1",
			FilePath:    "src/Target.js",
			Trace:       ai.EvidenceRecoveryTrace{Stage: string(ai.AgentConfirmer)},
			References:  []ai.RepositorySourceReference{refA},
		},
	})

	var savedPayloads []string
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, "aicr-cand1", "Evidence Recovery", evidenceRecoveryCheckpointPhase, 1, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, "aicr-cand1", "Evidence Recovery", evidenceRecoveryCheckpointPhase, 2, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	_ = db.Callback().Create().Before("gorm:create").Register("test:capture_recovery_cp", func(tx *gorm.DB) {
		if cp, ok := tx.Statement.Dest.(*models.AgentCheckpoint); ok && cp.Phase == evidenceRecoveryCheckpointPhase {
			savedPayloads = append(savedPayloads, cp.StateJSON)
		}
	})

	wrapped := tracker.WrapResolver(func(_ context.Context, _ ai.FindingInput, _ []ai.EvidenceRequest) ai.EvidenceLookupResult {
		return ai.EvidenceLookupResult{
			References: []ai.RepositorySourceReference{refB, refA}, // refA duplicate should be deduplicated
		}
	})
	_ = wrapped(context.Background(), ai.FindingInput{
		CandidateID: "aicr-cand1",
		FilePath:    "src/Target.js",
		EvidenceRecovery: &ai.EvidenceRecoveryTrace{
			Stage: string(ai.AgentConfirmer),
			Steps: []ai.EvidenceRecoveryStep{{Round: 1}},
		},
	}, []ai.EvidenceRequest{{Kind: "source", FilePath: "src/B.js", Line: 10, EndLine: 20}})

	// Even when RecordProgress fires after a subsequent LLM failure without another lookup,
	// both refA (seeded) and refB (fetched) must remain tracked and persisted.
	tracker.RecordProgress(ai.EvidenceRecoveryEvent{
		CandidateID: "aicr-cand1",
		FilePath:    "src/Target.js",
		Trace: ai.EvidenceRecoveryTrace{
			Stage:      string(ai.AgentConfirmer),
			StopReason: "request_failed",
			Blocked:    true,
			Steps:      []ai.EvidenceRecoveryStep{{Round: 1}, {Round: 2, Outcome: "request_failed"}},
		},
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
	if len(savedPayloads) != 2 {
		t.Fatalf("expected 2 persisted recovery checkpoints, got %d", len(savedPayloads))
	}
	for idx, raw := range savedPayloads {
		var decoded evidenceRecoveryCheckpointState
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("payload %d unmarshal failed: %v", idx, err)
		}
		if decoded.Version != evidenceRecoveryCheckpointVersion || decoded.Scope != "scope-1" || len(decoded.References) != 2 {
			t.Fatalf("payload %d missing expected version/scope/2 refs: %+v", idx, decoded)
		}
	}
	refs := tracker.recordRefs(string(ai.AgentConfirmer), "aicr-cand1")
	if len(refs) != 2 {
		t.Fatalf("expected 2 unique tracked refs [refA, refB], got %d: %+v", len(refs), refs)
	}
}

func TestRehydrateLegacyTraceOnlyEvidenceRecoveryCheckpoint(t *testing.T) {
	root := t.TempDir()
	authPath := filepath.Join(root, "src", "AuthMiddleware.js")
	if err := os.MkdirAll(filepath.Dir(authPath), 0o755); err != nil {
		t.Fatal(err)
	}
	content := strings.Join([]string{
		"// auth guard",
		"function requireAdmin(req, res, next) {",
		"  if (!req.user || req.user.role !== 'admin') return res.status(403).end();",
		"  return next();",
		"}",
	}, "\n")
	if err := os.WriteFile(authPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []string{authPath}
	index := buildRepositorySemanticIndex(context.Background(), root, files)
	resolver := newRepositoryEvidenceResolver(root, files, index)

	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{
		Base:         models.Base{ID: "legacy-recovery-task"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: verdictTestSnapshot("prompts-v1", "", "model-a", "model-b"),
	}
	cand := ai.FindingInput{
		FilePath:   "src/AuthMiddleware.js",
		LineNumber: 2,
		Title:      "缺少权限校验",
		Category:   "访问控制",
		CWE:        "CWE-862",
		Scanner:    "ai_llm",
	}
	candID := computedAgentFindingCandidateID(cand)

	// Legacy checkpoint written before references field existed: only finding_id, file_path, trace.
	legacyState, _ := json.Marshal(map[string]interface{}{
		"finding_id": candID,
		"file_path":  cand.FilePath,
		"trace": ai.EvidenceRecoveryTrace{
			Stage:      string(ai.AgentConfirmer),
			StopReason: "request_failed",
			Blocked:    true,
			Steps: []ai.EvidenceRecoveryStep{{
				Round: 1,
				RequestStatuses: []ai.EvidenceRequestStatus{{
					Status: "supplied",
					Targets: []ai.EvidenceRequest{{
						Kind: "source", FilePath: "src/AuthMiddleware.js", Symbol: "requireAdmin", Line: 2, EndLine: 4,
					}},
				}},
			}},
		},
	})

	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, analyzerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, confirmerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, evidenceRecoveryCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("cp-legacy", task.ID, evidenceRecoveryCheckpointPhase, string(legacyState)))
	mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(0))
	mock.ExpectExec(`INSERT INTO "agent_events"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).WillReturnResult(sqlmock.NewResult(0, 1))

	input := ai.AgentInput{Findings: []ai.FindingInput{cand}}
	wireAgentVerdictResumeWithResolver(db, task, &input, resolver)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
	if input.Findings[0].RepositoryEvidence == nil || len(input.Findings[0].RepositoryEvidence.References) != 1 {
		t.Fatalf("expected legacy trace target to rehydrate 1 source ref, got %+v", input.Findings[0].RepositoryEvidence)
	}
	ref := input.Findings[0].RepositoryEvidence.References[0]
	if ref.Line != 2 || ref.EndLine != 4 || !strings.Contains(ref.Code, "req.user.role !== 'admin'") {
		t.Fatalf("unexpected rehydrated ref: %+v", ref)
	}
	// Must survive semanticIndex.refreshedFindingEvidence revalidation.
	refreshed := index.refreshedFindingEvidence(context.Background(), input.Findings[0])
	if refreshed == nil || len(refreshed.References) == 0 {
		t.Fatalf("rehydrated reference failed refreshedFindingEvidence revalidation: %+v", refreshed)
	}
}

func TestSaveFinalFindingsUsesTunedBatchSize(t *testing.T) {
	if finalFindingsInsertBatchSize <= 0 || finalFindingsInsertBatchSize > 25 {
		t.Fatalf("finalFindingsInsertBatchSize = %d, expected tuned small batch (1..25)", finalFindingsInsertBatchSize)
	}
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "batch-task"}, ProjectID: "proj-1"}
	total := finalFindingsInsertBatchSize + 5
	findings := make([]models.Finding, 0, total)
	for i := 0; i < total; i++ {
		findings = append(findings, models.Finding{
			FilePath:           "src/App.java",
			LineNumber:         i + 1,
			Severity:           "high",
			Category:           "SQL 注入",
			Title:              "SQL 注入",
			CWE:                "CWE-89",
			Scanner:            "semgrep",
			Status:             "open",
			VerificationStatus: "needs_review",
			CodeSnippet:        "stmt.execute(sql);",
		})
	}

	mock.ExpectBegin()
	// Two batched inserts inside one atomic transaction: 20 + 5 rows.
	mock.ExpectExec(`INSERT INTO "findings"`).WillReturnResult(sqlmock.NewResult(0, int64(finalFindingsInsertBatchSize)))
	mock.ExpectExec(`INSERT INTO "findings"`).WillReturnResult(sqlmock.NewResult(0, 5))
	mock.ExpectCommit()
	mock.ExpectExec(`INSERT INTO "finding_chain_nodes"`).WillReturnResult(sqlmock.NewResult(0, int64(total)))

	saved, err := saveFinalFindings(db, task, findings)
	if err != nil {
		t.Fatalf("saveFinalFindings failed: %v", err)
	}
	if len(saved) != total {
		t.Fatalf("saved %d findings, want %d", len(saved), total)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
}

type stubConfirmerResumeLLM struct {
	prompts []string
}

func (s *stubConfirmerResumeLLM) Chat(_ context.Context, messages []ai.Message) (string, error) {
	if len(messages) > 0 {
		s.prompts = append(s.prompts, messages[len(messages)-1].Content)
	}
	return `{"verification_status":"rejected","verification_reason":"InvoiceController.js 第2行调用 InvoicePolicy.js 第2行校验 invoice.ownerId === user.id，非所有者返回 403。","missing_evidence":[],"evidence_requests":[],"external_controllability":"proven","variable_connectivity":"proven","dangerous_call":"disproven","defense_effectiveness":"effective","chain_nodes":[{"role":"entry","name":"editInvoice","file_path":"src/InvoiceController.js","line":1,"evidence":"function editInvoice(req, res) {"},{"role":"guard","name":"canEditInvoice","file_path":"src/InvoicePolicy.js","line":2,"evidence":"return invoice.ownerId === user.id;"}]}`, nil
}

func (s *stubConfirmerResumeLLM) ChatStream(ctx context.Context, messages []ai.Message, onChunk func(string)) error {
	resp, err := s.Chat(ctx, messages)
	if err != nil {
		return err
	}
	if onChunk != nil {
		onChunk(resp)
	}
	return nil
}

func (s *stubConfirmerResumeLLM) Name() string { return "stub" }
func (s *stubConfirmerResumeLLM) PromptBudget() ai.PromptBudget {
	return ai.NewPromptBudget(32000, 4096)
}

func TestResumedConfirmerReceivesRestoredEvidenceWithoutRefetching(t *testing.T) {
	root := t.TempDir()
	controllerPath := filepath.Join(root, "src", "InvoiceController.js")
	policyPath := filepath.Join(root, "src", "InvoicePolicy.js")
	if err := os.MkdirAll(filepath.Dir(controllerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	controllerCode := "function editInvoice(req, res) {\n  if (!canEditInvoice(req.user, req.invoice)) return res.status(403).end();\n  return db.save(req.invoice);\n}\n"
	policyCode := "function canEditInvoice(user, invoice) {\n  return invoice.ownerId === user.id;\n}\n"
	if err := os.WriteFile(controllerPath, []byte(controllerCode), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, []byte(policyCode), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []string{controllerPath, policyPath}
	index := buildRepositorySemanticIndex(context.Background(), root, files)
	resolver := newRepositoryEvidenceResolver(root, files, index)

	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{
		Base:         models.Base{ID: "confirmer-e2e-resume"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: verdictTestSnapshot("prompts-v1", "", "model-a", "model-b"),
	}
	scope := agentVerdictCheckpointScope(task)
	cand := ai.FindingInput{
		FilePath:           "src/InvoiceController.js",
		LineNumber:         3,
		Severity:           "high",
		Category:           "访问控制",
		Title:              "对象级越权",
		CWE:                "CWE-639",
		Scanner:            "ai_llm",
		CodeSnippet:        "return db.save(req.invoice);",
		FunctionCode:       controllerCode,
		VerificationStatus: "needs_review",
		MissingEvidence:    []string{"evidence_closure_incomplete:request_failed"},
	}
	candID := computedAgentFindingCandidateID(cand)
	analyzerVerdict := cand
	analyzerVerdict.CandidateID = candID
	analyzerVerdict.VerificationStatus = "confirmed"
	analyzerVerdict.Status = "confirmed"
	analyzerVerdict.MissingEvidence = nil
	analyzerVerdict.ChainNodes = []ai.FindingChainNode{
		{Role: "entry", Name: "editInvoice", FilePath: "src/InvoiceController.js", Line: 1, Evidence: "function editInvoice(req, res) {"},
		{Role: "effect", Name: "db.save", FilePath: "src/InvoiceController.js", Line: 3, Evidence: "return db.save(req.invoice);"},
	}
	analyzerState, _ := json.Marshal(map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": scope, "candidate_id": candID, "finding": analyzerVerdict,
	})
	refPolicy := ai.RepositorySourceReference{
		Kind: "recovered_source_context", FilePath: "src/InvoicePolicy.js", Line: 1, EndLine: 3, FocusLine: 2,
		Code: strings.TrimSuffix(policyCode, "\n"),
	}
	recoveryState, _ := json.Marshal(evidenceRecoveryCheckpointState{
		Version:   evidenceRecoveryCheckpointVersion,
		Scope:     scope,
		FindingID: candID,
		FilePath:  cand.FilePath,
		Stage:     string(ai.AgentConfirmer),
		Trace: ai.EvidenceRecoveryTrace{
			Stage:      string(ai.AgentConfirmer),
			StopReason: "request_failed",
			Blocked:    true,
			Steps:      []ai.EvidenceRecoveryStep{{Round: 1, Outcome: "request_failed"}},
		},
		References: []ai.RepositorySourceReference{refPolicy},
	})

	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, analyzerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("cp-a1", task.ID, analyzerVerdictCheckpointPhase, string(analyzerState)))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, confirmerVerdictCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}))
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs(task.ID, evidenceRecoveryCheckpointPhase).
		WillReturnRows(sqlmock.NewRows([]string{"id", "task_id", "phase", "state_json"}).
			AddRow("cp-r1", task.ID, evidenceRecoveryCheckpointPhase, string(recoveryState)))
	mock.ExpectQuery(`SELECT COALESCE\(MAX\(sequence\), 0\) FROM "agent_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(0))
	mock.ExpectExec(`INSERT INTO "agent_events"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`UPDATE "scan_tasks" SET "phase"=`).WillReturnResult(sqlmock.NewResult(0, 1))
	// Expect SaveConfirmerVerdict once Confirmer reaches rejected verdict.
	mock.ExpectExec(`INSERT INTO "agent_checkpoints"`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), task.ID, candID, "Agent Verdict Resume", confirmerVerdictCheckpointPhase, 1, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	lookupCalls := 0
	input := ai.AgentInput{
		Context:  map[string]string{"resume_agent": string(ai.AgentConfirmer)},
		Files:    []string{"File: src/InvoiceController.js\n1 | function editInvoice(req, res) {\n2 |   if (!canEditInvoice(req.user, req.invoice)) return res.status(403).end();\n3 |   return db.save(req.invoice);\n4 | }"},
		Findings: []ai.FindingInput{cand},
		PrepareFindingEvidence: composeFindingEvidencePreparers(
			index.prepareFindingsObserved(nil, nil),
		),
		ResolveFindingEvidence: func(ctx context.Context, f ai.FindingInput, requests []ai.EvidenceRequest) ai.EvidenceLookupResult {
			lookupCalls++
			return resolver.resolve(ctx, f, requests)
		},
		EvidenceRecoveryBudget: ai.NewCandidateEvidenceRecoveryBudget(10),
	}
	wireAgentVerdictResumeWithResolver(db, task, &input, resolver)
	input.Findings = restoreAnalyzerVerdictsForFailedConfirmer(input.Findings, input.AnalyzerCompletedCandidates)

	llm := &stubConfirmerResumeLLM{}
	orch := ai.NewOrchestratorWithStageAdapters(llm, llm, llm, llm, 0)
	outputs, err := orch.Run(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("orchestrator run failed: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
	if lookupCalls != 0 {
		t.Fatalf("expected 0 extra lookup calls because InvoicePolicy.js was restored from evidence_recovery checkpoint, got %d", lookupCalls)
	}
	if len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "invoice.ownerId === user.id") {
		t.Fatalf("expected 1 initial resumed Confirmer prompt containing restored InvoicePolicy.js source, got %d prompts=%v", len(llm.prompts), llm.prompts)
	}
	if len(outputs) != 1 || outputs[0].VerificationStatus != "rejected" {
		t.Fatalf("expected resumed Confirmer to reach rejected verdict, got %+v", outputs)
	}
}

func TestLoadScanLearningSignalsSelectsExplicitColumns(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "learn-task"}, ProjectID: "proj-learn"}

	mock.ExpectQuery(`SELECT "id","signature","verdict","title","category","cwe","source","file_path","line_number","content" FROM "finding_review_knowledge"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "signature", "verdict", "title", "category", "cwe", "source", "file_path", "line_number", "content"}).
			AddRow("k1", "sig-fp", "false_positive", "误报项", "访问控制缺陷", "CWE-639", "manual_review", "src/A.java", 12, "confirmed safe"))
	mock.ExpectQuery(`SELECT "id","file_path","line_number","severity","category","title","description","expected" FROM "benchmark_cases"`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "file_path", "line_number", "severity", "category", "title", "description", "expected"}).
			AddRow("b1", "src/B.java", 20, "high", "SQL 注入", "SQL 注入", "desc", "report"))

	fp, ignored, review, confirmed, err := loadScanLearningSignals(db, task)
	if err != nil {
		t.Fatalf("loadScanLearningSignals failed: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sqlmock expectations: %v", err)
	}
	if len(fp) != 1 || fp["sig-fp"].Content != "confirmed safe" || len(ignored) != 0 || len(review) != 0 || len(confirmed) == 0 {
		t.Fatalf("unexpected learning signals: fp=%+v ignored=%+v review=%+v confirmed=%+v", fp, ignored, review, confirmed)
	}
}
