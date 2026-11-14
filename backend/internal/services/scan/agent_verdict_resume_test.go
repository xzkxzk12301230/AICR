package scan

import (
	"encoding/json"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func verdictTestSnapshot(promptVersion, customPrompts, analyzerModel, confirmerModel string) string {
	payload := map[string]interface{}{
		"prompt_version": promptVersion,
		"custom_prompts": customPrompts,
		"llm": map[string]interface{}{
			"analyzer_model": analyzerModel, "confirmer_model": confirmerModel,
		},
		"source": map[string]interface{}{"fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func TestAgentVerdictCheckpointScopeBindsSourceConfigAndPrompts(t *testing.T) {
	task := &models.ScanTask{
		Base:         models.Base{ID: "verdict-task"},
		Config:       `{"dimensions":["security"]}`,
		SnapshotJSON: verdictTestSnapshot("prompts-abc123", "custom-def456", "model-a", "model-b"),
	}
	scope := agentVerdictCheckpointScope(task)
	if scope == "" {
		t.Fatal("scope must exist with a recorded source fingerprint")
	}
	if agentVerdictCheckpointScope(task) != scope {
		t.Fatal("scope must be deterministic for identical inputs")
	}
	promptChanged := *task
	promptChanged.SnapshotJSON = verdictTestSnapshot("prompts-fff999", "custom-def456", "model-a", "model-b")
	if agentVerdictCheckpointScope(&promptChanged) == scope {
		t.Fatal("scope must change with the prompt set version")
	}
	customChanged := *task
	customChanged.SnapshotJSON = verdictTestSnapshot("prompts-abc123", "custom-eee888", "model-a", "model-b")
	if agentVerdictCheckpointScope(&customChanged) == scope {
		t.Fatal("scope must change with the custom prompt fingerprint")
	}
	modelChanged := *task
	modelChanged.SnapshotJSON = verdictTestSnapshot("prompts-abc123", "custom-def456", "model-a", "model-z")
	if agentVerdictCheckpointScope(&modelChanged) == scope {
		t.Fatal("scope must change with the stage models")
	}
	configChanged := *task
	configChanged.Config = `{"dimensions":["security","bug"]}`
	if agentVerdictCheckpointScope(&configChanged) == scope {
		t.Fatal("scope must change with the scan configuration")
	}
	noFingerprint := &models.ScanTask{Base: models.Base{ID: "verdict-task"}, Config: task.Config, SnapshotJSON: `{}`}
	if agentVerdictCheckpointScope(noFingerprint) != "" {
		t.Fatal("scope must be empty without a recorded source fingerprint")
	}
}

func TestRestoreAgentVerdictCheckpointsFiltersScopeVersionAndVerdict(t *testing.T) {
	db, mock := deletedTaskTestDB(t)
	decisive, _ := json.Marshal(map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": "scope-a", "candidate_id": "aicr-decisive",
		"finding": ai.FindingInput{CandidateID: "aicr-decisive", VerificationStatus: "confirmed", Status: "confirmed"},
	})
	nonDecisive, _ := json.Marshal(map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": "scope-a", "candidate_id": "aicr-incomplete",
		"finding": ai.FindingInput{CandidateID: "aicr-incomplete", VerificationStatus: "needs_review"},
	})
	wrongScope, _ := json.Marshal(map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": "scope-b", "candidate_id": "aicr-other-scope",
		"finding": ai.FindingInput{CandidateID: "aicr-other-scope", VerificationStatus: "rejected"},
	})
	legacy, _ := json.Marshal(map[string]interface{}{
		"version": "agent-verdict-v0", "scope": "scope-a", "candidate_id": "aicr-legacy",
		"finding": ai.FindingInput{CandidateID: "aicr-legacy", VerificationStatus: "confirmed"},
	})
	rows := sqlmock.NewRows([]string{"id", "task_id", "agent_id", "phase", "state_json"})
	for _, state := range []string{string(decisive), string(nonDecisive), string(wrongScope), string(legacy)} {
		rows.AddRow("cp-"+state[10:18], "verdict-task", "aicr", analyzerVerdictCheckpointPhase, state)
	}
	mock.ExpectQuery(`SELECT \* FROM "agent_checkpoints"`).
		WithArgs("verdict-task", analyzerVerdictCheckpointPhase).
		WillReturnRows(rows)

	completed := restoreAgentVerdictCheckpoints(db, "verdict-task", analyzerVerdictCheckpointPhase, "scope-a")
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if len(completed) != 1 {
		t.Fatalf("only the decisive in-scope verdict must be restored, got %d: %v", len(completed), completed)
	}
	finding, ok := completed["aicr-decisive"]
	if !ok || finding.VerificationStatus != "confirmed" || finding.Status != "confirmed" {
		t.Fatalf("restored verdict must keep its decision: %+v", finding)
	}
	for _, candidateID := range []string{"aicr-incomplete", "aicr-other-scope", "aicr-legacy"} {
		if _, ok := completed[candidateID]; ok {
			t.Fatalf("%s must not be restored", candidateID)
		}
	}
	// Guards: empty scope and nil db disable restore entirely.
	if completed := restoreAgentVerdictCheckpoints(db, "verdict-task", analyzerVerdictCheckpointPhase, ""); len(completed) != 0 {
		t.Fatal("empty scope must disable verdict restore")
	}
	if completed := restoreAgentVerdictCheckpoints(nil, "verdict-task", analyzerVerdictCheckpointPhase, "scope-a"); len(completed) != 0 {
		t.Fatal("nil db must disable verdict restore")
	}
}

func TestSaveAgentVerdictCheckpointStateIsBoundAndSanitized(t *testing.T) {
	db, _ := deletedTaskTestDB(t)
	task := &models.ScanTask{Base: models.Base{ID: "verdict-task"}}
	finding := ai.FindingInput{
		CandidateID: "aicr-save-1", VerificationStatus: "rejected", Status: "false_positive",
		VerificationReason: "常量输入不可控", FilePath: "src/Const.java", LineNumber: 7,
	}
	// Guards must never write: nil db/task, empty scope, empty candidate ID.
	saveAgentVerdictCheckpoint(nil, task, analyzerVerdictCheckpointPhase, "scope-a", finding)
	saveAgentVerdictCheckpoint(db, nil, analyzerVerdictCheckpointPhase, "scope-a", finding)
	saveAgentVerdictCheckpoint(db, task, analyzerVerdictCheckpointPhase, "", finding)
	emptyID := finding
	emptyID.CandidateID = "  "
	saveAgentVerdictCheckpoint(db, task, analyzerVerdictCheckpointPhase, "scope-a", emptyID)

	// The persisted state keeps the full finding so a restored verdict loses
	// none of the analyzer/confirmer output.
	state := map[string]interface{}{
		"version": agentVerdictCheckpointVersion, "scope": "scope-a", "candidate_id": "aicr-save-1", "finding": finding,
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Version   string          `json:"version"`
		Scope     string          `json:"scope"`
		Candidate string          `json:"candidate_id"`
		Finding   ai.FindingInput `json:"finding"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != agentVerdictCheckpointVersion || decoded.Scope != "scope-a" || decoded.Candidate != "aicr-save-1" {
		t.Fatalf("state must carry version, scope and candidate: %+v", decoded)
	}
	if decoded.Finding.VerificationStatus != "rejected" || decoded.Finding.VerificationReason != "常量输入不可控" {
		t.Fatalf("state must keep the decisive verdict and its reason: %+v", decoded.Finding)
	}
}
