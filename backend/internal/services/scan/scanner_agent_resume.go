package scan

import (
	"encoding/json"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

type agentSourceCheckpointState struct {
	FindingIDs []string `json:"finding_ids"`
}

func agentSourceCheckpointID(source scanSource) string {
	identity := strings.ToLower(normalizeRelativePath(firstNonEmpty(source.Prefix, source.Name, "primary")))
	identity = strings.Trim(identity, "/")
	if identity == "" {
		identity = "primary"
	}
	identity = truncateUTF8Text(identity, 90, "")
	return "source_verification:" + identity
}

func loadCompletedAgentSources(db *gorm.DB, taskID string) map[string][]string {
	completed := map[string][]string{}
	if db == nil || strings.TrimSpace(taskID) == "" {
		return completed
	}
	var checkpoints []models.AgentCheckpoint
	if err := db.Where("task_id = ? AND phase = ?", taskID, "verification_complete").Order("created_at DESC").Find(&checkpoints).Error; err != nil {
		return completed
	}
	for _, checkpoint := range checkpoints {
		if _, exists := completed[checkpoint.AgentID]; exists {
			continue
		}
		state := agentSourceCheckpointState{}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
			continue
		}
		completed[checkpoint.AgentID] = state.FindingIDs
	}
	return completed
}

func loadCheckpointFindings(db *gorm.DB, taskID string, ids []string) []models.Finding {
	if db == nil || len(ids) == 0 {
		return nil
	}
	var stored []models.Finding
	if err := db.Where("scan_task_id = ? AND id IN ?", taskID, ids).Find(&stored).Error; err != nil {
		return nil
	}
	byID := make(map[string]models.Finding, len(stored))
	for _, finding := range stored {
		byID[finding.ID] = finding
	}
	ordered := make([]models.Finding, 0, len(stored))
	for _, id := range ids {
		if finding, ok := byID[id]; ok {
			ordered = append(ordered, finding)
		}
	}
	return ordered
}

func findingIDs(findings []models.Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		if strings.TrimSpace(finding.ID) != "" {
			ids = append(ids, finding.ID)
		}
	}
	return ids
}
