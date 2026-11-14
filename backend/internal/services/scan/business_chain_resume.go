package scan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const businessChainStatePhase = "business_chain_state"

func scopedBusinessChainStateAgentID(sourceScope, jobID string) string {
	tag := shortCheckpointScopeTag(sourceScope)
	if tag == "" {
		return jobID
	}
	prefix := tag + ":"
	if len(prefix)+len(jobID) <= 120 {
		return prefix + jobID
	}
	return prefix + shortCheckpointScopeTag(jobID)
}

func persistBusinessChainState(db *gorm.DB, taskID string, state ai.BusinessChainState, sourceScopes ...string) error {
	if db == nil {
		return nil
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	srcScope := resolveCheckpointSourceScope(nil, sourceScopes...)
	// Primary-key upsert bounds storage to one source window per job, including
	// repeated restarts, and atomically replaces its budget and decision together.
	idKey := taskID + ":" + businessChainStatePhase + ":" + state.Result.JobID
	if srcScope != "" {
		idKey = taskID + ":" + srcScope + ":" + businessChainStatePhase + ":" + state.Result.JobID
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(idKey)).String()
	row := models.AgentCheckpoint{Base: models.Base{ID: id}, TaskID: taskID, AgentID: scopedBusinessChainStateAgentID(srcScope, state.Result.JobID), AgentName: "Business Chain Resume", Phase: businessChainStatePhase, Iteration: state.Round, StateJSON: string(raw)}
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"state_json", "iteration", "updated_at"})}).Create(&row).Error
}

func restoreBusinessChainStates(db *gorm.DB, taskID string, sourceScopes ...string) (map[string]ai.BusinessChainState, error) {
	states := map[string]ai.BusinessChainState{}
	if db == nil {
		return states, nil
	}
	srcScope := resolveCheckpointSourceScope(nil, sourceScopes...)
	tagPrefix := ""
	query := db.Model(&models.AgentCheckpoint{}).Where("task_id = ? AND phase = ?", taskID, businessChainStatePhase)
	if srcScope != "" {
		tagPrefix = shortCheckpointScopeTag(srcScope) + ":"
		query = db.Model(&models.AgentCheckpoint{}).Where("task_id = ? AND phase = ? AND agent_id LIKE ?", taskID, businessChainStatePhase, tagPrefix+"%")
	}
	rows, err := query.Rows()
	if err != nil {
		return nil, fmt.Errorf("read business-chain resume budget: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row models.AgentCheckpoint
		if err := db.ScanRows(rows, &row); err != nil {
			return nil, err
		}
		if tagPrefix != "" && !strings.HasPrefix(row.AgentID, tagPrefix) {
			continue
		}
		var state ai.BusinessChainState
		if err := json.Unmarshal([]byte(row.StateJSON), &state); err != nil {
			return nil, fmt.Errorf("invalid business-chain resume checkpoint: %w", err)
		}
		if state.Policy == ai.BusinessChainPolicy {
			if state.Result.JobID == "" || state.Round < 0 || state.Result.Calls < 0 || state.Result.ProviderCalls < 0 || state.Result.ReservedTokens < 0 {
				return nil, fmt.Errorf("invalid business-chain resume identity or budget")
			}
			states[state.Result.JobID] = state
		}
	}
	return states, rows.Err()
}
