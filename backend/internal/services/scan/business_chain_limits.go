package scan

import (
	"encoding/json"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func businessChainLimitsForTask(task *models.ScanTask) (ai.BusinessChainLimits, []string) {
	if task == nil {
		return ai.ConfiguredBusinessChainLimits("")
	}
	var snapshot struct {
		Limits struct {
			BusinessChain *ai.BusinessChainLimits `json:"business_chain"`
		} `json:"limits"`
	}
	if json.Unmarshal([]byte(task.SnapshotJSON), &snapshot) == nil && snapshot.Limits.BusinessChain != nil {
		return ai.NormalizeBusinessChainLimits(*snapshot.Limits.BusinessChain)
	}
	return ai.ConfiguredBusinessChainLimits(task.Config)
}

func taskHasExplicitBusinessChainBudget(config string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(config), &object) == nil && object["business_chain_limits"] != nil {
		var overrides map[string]json.RawMessage
		if json.Unmarshal(object["business_chain_limits"], &overrides) == nil {
			_, ok := overrides["max_reserved_tokens"]
			return ok
		}
	}
	return false
}
