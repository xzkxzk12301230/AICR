package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/events"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// deterministic_seed checkpoints persist the merged, normalized seed
// candidates of one repository after every deterministic pre-stage (rule scan,
// sandbox tools, sink discovery, normalization and merge) completed. A resumed
// execution restores the checkpoint and skips straight to AI verification, so
// pausing mid-analysis no longer repeats the deterministic half of the scan.
const (
	deterministicSeedCheckpointVersion = "deterministic-seed-v1"
	deterministicSeedCheckpointPhase   = "deterministic_seed"
)

// scanSourceTreeFingerprint reads the per-repository tree fingerprint recorded
// by recordScanSourceSnapshot. An empty fingerprint (snapshot missing, still
// recording, or fingerprint error) disables seed checkpoint reuse entirely.
func scanSourceTreeFingerprint(task *models.ScanTask, source scanSource) string {
	if task == nil {
		return ""
	}
	var payload struct {
		Source struct {
			Repositories []struct {
				Name            string `json:"name"`
				Prefix          string `json:"prefix"`
				TreeFingerprint string `json:"tree_fingerprint"`
			} `json:"repositories"`
		} `json:"source"`
	}
	if json.Unmarshal([]byte(task.SnapshotJSON), &payload) != nil {
		return ""
	}
	for _, repository := range payload.Source.Repositories {
		if repository.Name == source.Name && repository.Prefix == source.Prefix {
			return strings.TrimSpace(repository.TreeFingerprint)
		}
	}
	return ""
}

// deterministicSeedScope binds a persisted seed set to the exact source tree,
// language, scan configuration and active rule selection it was produced with.
// Any change invalidates the stored seeds.
func deterministicSeedScope(task *models.ScanTask, source scanSource, language string, rules []models.AuditRule) string {
	fingerprint := scanSourceTreeFingerprint(task, source)
	if fingerprint == "" {
		return ""
	}
	ruleIDs := make([]string, 0, len(rules))
	for _, rule := range rules {
		if strings.TrimSpace(rule.ID) != "" {
			ruleIDs = append(ruleIDs, strings.TrimSpace(rule.ID))
		}
	}
	sort.Strings(ruleIDs)
	digest := sha256.Sum256([]byte(strings.Join([]string{
		deterministicSeedCheckpointVersion,
		fingerprint,
		strings.ToLower(strings.TrimSpace(language)),
		strings.TrimSpace(task.Config),
		strings.Join(ruleIDs, ","),
	}, "\x00")))
	return fmt.Sprintf("%x", digest)
}

// deterministicSeedCheckpointRowID derives one stable row per (task, source)
// pair so repeated saves replace the previous seed set instead of piling up.
func deterministicSeedCheckpointRowID(taskID, sourceCheckpointID string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(taskID+":"+deterministicSeedCheckpointPhase+":"+sourceCheckpointID)).String()
}

// saveDeterministicSeedCheckpoint persists the merged seed candidates of one
// repository. The state carries the complete findings: their evidence is
// already sanitized (dedicated secret scanners never embed their raw output),
// so no credential can leak through the checkpoint.
func saveDeterministicSeedCheckpoint(db *gorm.DB, task *models.ScanTask, source scanSource, scope string, seeds []models.Finding) {
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return
	}
	state := map[string]interface{}{
		"version":     deterministicSeedCheckpointVersion,
		"scope":       scope,
		"source_name": source.Name,
		"prefix":      source.Prefix,
		"file_count":  len(source.Files),
		"findings":    seeds,
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	row := models.AgentCheckpoint{
		Base:      models.Base{ID: deterministicSeedCheckpointRowID(task.ID, agentSourceCheckpointID(source))},
		TaskID:    task.ID,
		AgentID:   agentSourceCheckpointID(source),
		AgentName: "Deterministic Seed Resume",
		Phase:     deterministicSeedCheckpointPhase,
		Iteration: 1,
		StateJSON: string(raw),
	}
	_ = db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"state_json", "iteration", "updated_at"})}).Create(&row).Error
}

// restoreDeterministicSeedCheckpoint returns the persisted seed candidates of
// this source when a checkpoint of the current scope exists, so the resumed
// execution can skip every deterministic pre-stage of this repository.
func restoreDeterministicSeedCheckpoint(db *gorm.DB, task *models.ScanTask, source scanSource, scope string) ([]models.Finding, bool) {
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return nil, false
	}
	// The upsert keeps exactly one row per (task, source), so Find cannot
	// return a stale duplicate.
	var checkpoints []models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ? AND agent_id = ?", task.ID, deterministicSeedCheckpointPhase, agentSourceCheckpointID(source)).
		Find(&checkpoints).Error != nil || len(checkpoints) == 0 {
		return nil, false
	}
	checkpoint := checkpoints[0]
	var state struct {
		Version  string           `json:"version"`
		Scope    string           `json:"scope"`
		Findings []models.Finding `json:"findings"`
	}
	if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
		return nil, false
	}
	if state.Version != deterministicSeedCheckpointVersion || state.Scope != scope || len(state.Findings) == 0 {
		return nil, false
	}
	// Restored seeds must belong to this task and carry its sanitized evidence.
	restored := make([]models.Finding, 0, len(state.Findings))
	for _, finding := range state.Findings {
		finding.ScanTaskID = task.ID
		finding.ProjectID = task.ProjectID
		restored = append(restored, finding)
	}
	return restored, true
}

// recordDeterministicSeedRestored reports a skipped pre-stage set so the task
// timeline explains why rule scan and sandbox tools did not run again.
func recordDeterministicSeedRestored(db *gorm.DB, task *models.ScanTask, source scanSource, seeds int) {
	if db == nil || task == nil {
		return
	}
	message := fmt.Sprintf("已从确定性检查点恢复 %s 的种子候选（%d 个），跳过规则扫描、沙箱工具与候选合并", source.Name, seeds)
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "seed_restored", "analysis", "Analysis Agent", "analysis", "deterministic_seed", "resumed", message, map[string]interface{}{
			"source": source.Name, "findings": seeds, "resumed": true,
		})
	} else {
		events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
			"event": "seed_restored", "phase": "verification", "status": "resumed",
			"message": message, "metadata": map[string]interface{}{"source": source.Name, "findings": seeds, "resumed": true},
		})
	}
}

// resetScanScannedFiles restores the scanned-files counter to the baseline of
// already completed repositories. A resumed repository restarts its own rule
// scan from zero, so the stale partial counter of the interrupted run must not
// inflate the resumed progress past the total.
func resetScanScannedFiles(db *gorm.DB, task *models.ScanTask, scanned int) {
	if db == nil || task == nil {
		return
	}
	task.ScannedFiles = scanned
	_ = db.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("scanned_files", scanned).Error
	events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
		"event": "progress", "status": task.Status, "phase": firstNonEmpty(task.Phase, "scanning"),
		"scanned": scanned, "total": task.TotalFiles, "findings": task.Findings,
	})
}

const preAnalysisPreparedSeedsPhase = "pre_analysis_prepared_seeds"

// preAnalysisSeedScope binds the prepared seed set (after Code-SAG and logic
// discovery) to the exact source tree, root path, and scan configuration.
func preAnalysisSeedScope(task *models.ScanTask, rootPath string) string {
	if task == nil {
		return ""
	}
	fingerprint := scanTaskSourceFingerprint(task)
	if fingerprint == "" {
		var payload struct {
			Source struct {
				Repositories []struct {
					TreeFingerprint string `json:"tree_fingerprint"`
				} `json:"repositories"`
			} `json:"source"`
		}
		if json.Unmarshal([]byte(task.SnapshotJSON), &payload) == nil && len(payload.Source.Repositories) > 0 {
			fingerprint = payload.Source.Repositories[0].TreeFingerprint
		}
	}
	if fingerprint == "" {
		fingerprint = task.ID
	}
	digest := sha256.Sum256([]byte(strings.Join([]string{
		"pre-analysis-prepared-seeds-v1",
		fingerprint,
		strings.TrimSpace(task.Config),
		strings.TrimSpace(rootPath),
	}, "\x00")))
	return fmt.Sprintf("%x", digest)
}

func savePreAnalysisPreparedSeedsCheckpoint(db *gorm.DB, task *models.ScanTask, scope string, findings []models.Finding) {
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return
	}
	state := map[string]interface{}{
		"version":  deterministicSeedCheckpointVersion,
		"scope":    scope,
		"findings": findings,
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	row := models.AgentCheckpoint{
		Base:      models.Base{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(task.ID+":"+preAnalysisPreparedSeedsPhase)).String()},
		TaskID:    task.ID,
		AgentID:   "pre_analysis_prepared_seeds",
		AgentName: "Pre-Analysis Prepared Seeds",
		Phase:     preAnalysisPreparedSeedsPhase,
		Iteration: 1,
		StateJSON: string(raw),
	}
	_ = db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"state_json", "iteration", "updated_at"}),
	}).Create(&row).Error
}

func restorePreAnalysisPreparedSeedsCheckpoint(db *gorm.DB, task *models.ScanTask, scope string) ([]models.Finding, bool) {
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return nil, false
	}
	var checkpoints []models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ?", task.ID, preAnalysisPreparedSeedsPhase).
		Order("created_at DESC").Find(&checkpoints).Error != nil || len(checkpoints) == 0 {
		return nil, false
	}
	checkpoint := checkpoints[0]
	var state struct {
		Version  string           `json:"version"`
		Scope    string           `json:"scope"`
		Findings []models.Finding `json:"findings"`
	}
	if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
		return nil, false
	}
	if state.Scope != scope || len(state.Findings) == 0 {
		return nil, false
	}
	restored := make([]models.Finding, 0, len(state.Findings))
	for _, finding := range state.Findings {
		finding.ScanTaskID = task.ID
		finding.ProjectID = task.ProjectID
		restored = append(restored, finding)
	}
	return restored, true
}
