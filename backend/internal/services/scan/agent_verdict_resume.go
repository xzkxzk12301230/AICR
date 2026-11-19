package scan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// analyzer_verdict / confirmer_verdict checkpoints persist every decisive
// (confirmed/rejected) candidate verdict of the LLM verification stages. A
// resumed execution restores them instead of re-spending model calls, so
// pausing mid-verification no longer repeats the Analyzer/Confirmer work.
const (
	agentVerdictCheckpointVersion   = "agent-verdict-v1"
	analyzerVerdictCheckpointPhase  = "analyzer_verdict"
	confirmerVerdictCheckpointPhase = "confirmer_verdict"
)

// agentVerdictCheckpointScope binds a persisted verdict to the source tree,
// scan configuration, prompt set, custom prompts and stage models it was
// produced with. An empty source fingerprint disables verdict reuse entirely.
func agentVerdictCheckpointScope(task *models.ScanTask, sourceScopes ...string) string {
	fingerprint := scanTaskSourceFingerprint(task)
	if fingerprint == "" {
		return ""
	}
	var payload struct {
		PromptVersion string `json:"prompt_version"`
		CustomPrompts string `json:"custom_prompts"`
		LLM           struct {
			AnalyzerModel  string `json:"analyzer_model"`
			ConfirmerModel string `json:"confirmer_model"`
		} `json:"llm"`
	}
	_ = json.Unmarshal([]byte(task.SnapshotJSON), &payload)
	parts := []string{
		agentVerdictCheckpointVersion,
		automatedVerdictContractVersion,
		fingerprint,
		strings.TrimSpace(task.Config),
		strings.TrimSpace(payload.PromptVersion),
		strings.TrimSpace(payload.CustomPrompts),
		strings.TrimSpace(payload.LLM.AnalyzerModel),
		strings.TrimSpace(payload.LLM.ConfirmerModel),
	}
	if srcScope := resolveCheckpointSourceScope(task, sourceScopes...); srcScope != "" {
		parts = append(parts, srcScope)
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", digest)
}

// saveAgentVerdictCheckpoint upserts one decisive verdict per candidate. The
// deterministic row ID keeps exactly one row per (task, [source], stage, candidate).
func saveAgentVerdictCheckpoint(db *gorm.DB, task *models.ScanTask, phase, scope string, finding ai.FindingInput, sourceScopes ...string) {
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return
	}
	candidateID := strings.ToLower(strings.TrimSpace(finding.CandidateID))
	if candidateID == "" {
		return
	}
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	state := map[string]interface{}{
		"version":      agentVerdictCheckpointVersion,
		"scope":        scope,
		"candidate_id": candidateID,
		"finding":      finding,
	}
	if srcScope != "" {
		state["source_scope"] = srcScope
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	rowIDKey := task.ID + ":" + phase + ":" + candidateID
	if srcScope != "" {
		rowIDKey = task.ID + ":" + srcScope + ":" + phase + ":" + candidateID
	}
	row := models.AgentCheckpoint{
		Base:      models.Base{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(rowIDKey)).String()},
		TaskID:    task.ID,
		AgentID:   candidateID,
		AgentName: "Agent Verdict Resume",
		Phase:     phase,
		Iteration: 1,
		StateJSON: string(raw),
	}
	_ = db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"state_json", "iteration", "updated_at"})}).Create(&row).Error
}

// restoreAgentVerdictCheckpoints returns the decisive verdicts of this scope,
// keyed by candidate ID. Entries of other scopes, versions, or non-decisive
// verdicts are ignored.
func restoreAgentVerdictCheckpoints(db *gorm.DB, taskID, phase, scope string) map[string]ai.FindingInput {
	completed := map[string]ai.FindingInput{}
	if db == nil || scope == "" || strings.TrimSpace(taskID) == "" {
		return completed
	}
	var checkpoints []models.AgentCheckpoint
	if err := db.Where("task_id = ? AND phase = ?", taskID, phase).Find(&checkpoints).Error; err != nil {
		return completed
	}
	for _, checkpoint := range checkpoints {
		var state struct {
			Version   string          `json:"version"`
			Scope     string          `json:"scope"`
			Candidate string          `json:"candidate_id"`
			Finding   ai.FindingInput `json:"finding"`
		}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
			continue
		}
		if state.Version != agentVerdictCheckpointVersion || state.Scope != scope || strings.TrimSpace(state.Candidate) == "" {
			continue
		}
		if !ai.AgentVerdictIsDecisive(state.Finding.VerificationStatus) {
			continue
		}
		candidateID := strings.ToLower(strings.TrimSpace(state.Candidate))
		if _, exists := completed[candidateID]; !exists {
			completed[candidateID] = state.Finding
		}
	}
	return completed
}

// wireAgentVerdictResume attaches the Analyzer/Confirmer verdict resume maps
// and save callbacks to the agent input of this task.
func wireAgentVerdictResume(db *gorm.DB, task *models.ScanTask, input *ai.AgentInput, sourceScopes ...string) {
	if db == nil || task == nil || input == nil {
		return
	}
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	scope := agentVerdictCheckpointScope(task, srcScope)
	if scope == "" {
		return
	}
	var saveMu sync.Mutex
	input.AnalyzerCompletedCandidates = restoreAgentVerdictCheckpoints(db, task.ID, analyzerVerdictCheckpointPhase, scope)
	input.SaveAnalyzerVerdict = func(finding ai.FindingInput) {
		saveMu.Lock()
		defer saveMu.Unlock()
		saveAgentVerdictCheckpoint(db, task, analyzerVerdictCheckpointPhase, scope, finding, srcScope)
	}
	input.ConfirmerCompletedCandidates = restoreAgentVerdictCheckpoints(db, task.ID, confirmerVerdictCheckpointPhase, scope)
	input.SaveConfirmerVerdict = func(finding ai.FindingInput) {
		saveMu.Lock()
		defer saveMu.Unlock()
		saveAgentVerdictCheckpoint(db, task, confirmerVerdictCheckpointPhase, scope, finding, srcScope)
	}
	if len(input.AnalyzerCompletedCandidates) > 0 || len(input.ConfirmerCompletedCandidates) > 0 {
		recordScanNotice(db, task, fmt.Sprintf("已从检查点恢复 Analyzer 判定 %d 个、Confirmer 判定 %d 个候选，无需重复调用模型",
			len(input.AnalyzerCompletedCandidates), len(input.ConfirmerCompletedCandidates)))
	}
}
