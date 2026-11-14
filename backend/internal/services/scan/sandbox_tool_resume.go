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
	"github.com/aicr/platform/internal/services/sandbox"
	"gorm.io/gorm"
)

// sandbox_tool_result checkpoints persist every completed sandbox tool run so a
// resumed execution reuses it instead of launching the same container again.
// Each entry is bound to the exact source tree, language and scan configuration
// it was produced with; any change invalidates the stored result.
const (
	sandboxToolCheckpointVersion = "sandbox-tool-result-v2"
	sandboxToolCheckpointPhase   = "sandbox_tool_result"
	sandboxToolRootTarget        = "."
)

func taskCheckpointSourceScope(task *models.ScanTask) string {
	if task == nil || strings.TrimSpace(task.SnapshotJSON) == "" {
		return ""
	}
	var payload struct {
		CheckpointSourceScope string `json:"checkpoint_source_scope"`
	}
	if json.Unmarshal([]byte(task.SnapshotJSON), &payload) != nil {
		return ""
	}
	return strings.TrimSpace(payload.CheckpointSourceScope)
}

func resolveCheckpointSourceScope(task *models.ScanTask, sourceScopes ...string) string {
	for _, s := range sourceScopes {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			return trimmed
		}
	}
	return taskCheckpointSourceScope(task)
}

func taskWithCheckpointSourceScope(task *models.ScanTask, sourceScope string) *models.ScanTask {
	sourceScope = strings.TrimSpace(sourceScope)
	if task == nil || sourceScope == "" {
		return task
	}
	payload := map[string]interface{}{}
	if raw := strings.TrimSpace(task.SnapshotJSON); raw != "" {
		_ = json.Unmarshal([]byte(raw), &payload)
		if payload == nil {
			payload = map[string]interface{}{}
		}
	}
	payload["checkpoint_source_scope"] = sourceScope
	encoded, err := json.Marshal(payload)
	if err != nil {
		return task
	}
	cloned := *task
	cloned.SnapshotJSON = string(encoded)
	return &cloned
}

func shortCheckpointScopeTag(sourceScope string) string {
	sourceScope = strings.TrimSpace(sourceScope)
	if sourceScope == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(sourceScope))
	return fmt.Sprintf("%x", digest[:12])
}

// sandboxToolCheckpointScope binds a persisted tool result to the source tree,
// language, scan configuration and optional repository scope it was produced
// with. An empty scope (no recorded source fingerprint yet) disables checkpoint
// reuse entirely.
func sandboxToolCheckpointScope(task *models.ScanTask, language string, sourceScopes ...string) string {
	fingerprint := scanTaskSourceFingerprint(task)
	if fingerprint == "" {
		return ""
	}
	parts := []string{
		sandboxToolCheckpointVersion,
		fingerprint,
		strings.ToLower(strings.TrimSpace(language)),
		strings.TrimSpace(task.Config),
	}
	if srcScope := resolveCheckpointSourceScope(task, sourceScopes...); srcScope != "" {
		parts = append(parts, srcScope)
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", digest)
}

func sandboxToolJobKey(tool, target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		target = sandboxToolRootTarget
	}
	return strings.ToLower(strings.TrimSpace(tool)) + "\x00" + strings.ToLower(target)
}

// sandboxToolCheckpointPayload builds the persisted state of one successful
// tool run. Secret candidates carry their line-bound proof verdict because
// SecretRaw itself is never stored; a restored result reuses that verdict.
func sandboxToolCheckpointPayload(codePath string, result sandbox.ToolScanResult, durationMS int64) map[string]interface{} {
	tool := firstNonEmpty(result.Tool, "unknown")
	findings := append([]sandbox.ToolFinding(nil), result.Findings...)
	for i := range findings {
		if !findings[i].SecretProof && (strings.EqualFold(findings[i].Tool, "gitleaks") || strings.EqualFold(findings[i].Tool, "trufflehog")) {
			findings[i].SecretProof = secretToolFindingHasLocalProof(codePath, findings[i])
		}
		findings[i].SecretRaw = ""
	}
	return map[string]interface{}{
		"version":               sandboxToolCheckpointVersion,
		"tool":                  tool,
		"success":               true,
		"duration_ms":           durationMS,
		"findings":              findings,
		"source_excluded_paths": result.ExcludedPaths,
	}
}

// saveSandboxToolCheckpoint persists one successful tool run for reuse by a
// resumed execution. Failed or partial runs are never persisted as reusable:
// their coverage must be re-established.
func saveSandboxToolCheckpoint(db *gorm.DB, task *models.ScanTask, codePath, scope, target string, result sandbox.ToolScanResult, durationMS int64) {
	if db == nil || task == nil || scope == "" || strings.TrimSpace(task.ID) == "" {
		return
	}
	if !result.Success || strings.TrimSpace(result.Error) != "" {
		return
	}
	tool := firstNonEmpty(result.Tool, "unknown")
	payload := sandboxToolCheckpointPayload(codePath, result, durationMS)
	payload["scope"] = scope
	payload["target"] = firstNonEmpty(strings.TrimSpace(target), sandboxToolRootTarget)
	recordAgentCheckpoint(db, task.ID, tool, "Sandbox Tool", sandboxToolCheckpointPhase, len(result.Findings), payload)
}

// restoreSandboxToolResults returns the persisted results of this scope that a
// resumed execution can reuse, keyed by (tool, target). The latest checkpoint
// per key wins; entries of other scopes or versions are ignored.
func restoreSandboxToolResults(db *gorm.DB, taskID, scope string) map[string]sandbox.ToolScanResult {
	results := map[string]sandbox.ToolScanResult{}
	if db == nil || scope == "" || strings.TrimSpace(taskID) == "" {
		return results
	}
	var checkpoints []models.AgentCheckpoint
	if err := db.Where("task_id = ? AND phase = ?", taskID, sandboxToolCheckpointPhase).
		Order("created_at DESC, id DESC").Find(&checkpoints).Error; err != nil {
		return results
	}
	for _, checkpoint := range checkpoints {
		var state struct {
			Version       string                `json:"version"`
			Scope         string                `json:"scope"`
			Tool          string                `json:"tool"`
			Target        string                `json:"target"`
			Success       bool                  `json:"success"`
			Error         string                `json:"error"`
			Findings      []sandbox.ToolFinding `json:"findings"`
			ExcludedPaths []string              `json:"source_excluded_paths"`
		}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) != nil {
			continue
		}
		if state.Version != sandboxToolCheckpointVersion || state.Scope != scope || !state.Success || strings.TrimSpace(state.Error) != "" {
			continue
		}
		key := sandboxToolJobKey(state.Tool, state.Target)
		if _, exists := results[key]; exists {
			continue
		}
		results[key] = sandbox.ToolScanResult{
			Tool:          state.Tool,
			Success:       true,
			Findings:      state.Findings,
			ExcludedPaths: state.ExcludedPaths,
		}
	}
	return results
}

// appendRestoredSandboxToolResults re-attaches the persisted results that were
// skipped from execution and reports each reuse as a completed tool event so
// the task timeline shows the checkpoint instead of silently dropping tools.
func appendRestoredSandboxToolResults(db *gorm.DB, task *models.ScanTask, restored map[string]sandbox.ToolScanResult, results []sandbox.ToolScanResult) []sandbox.ToolScanResult {
	if len(restored) == 0 {
		return results
	}
	keys := make([]string, 0, len(restored))
	for key := range restored {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		result := restored[key]
		tool, target, _ := strings.Cut(key, "\x00")
		recordSandboxToolRestoredEvent(db, task, tool, target, len(result.Findings))
		results = append(results, result)
	}
	return results
}

// recordSandboxToolRestoredEvent reports a tool whose result was reused from a
// checkpoint. It uses the same completed-tool event shape so existing timelines
// and phase tracking keep working, with metadata marking the reuse.
func recordSandboxToolRestoredEvent(db *gorm.DB, task *models.ScanTask, tool, target string, findings int) {
	if db == nil || task == nil {
		return
	}
	message := fmt.Sprintf("沙箱工具 %s 已从检查点恢复（发现数=%d），未重新执行", tool, findings)
	metadata := map[string]interface{}{
		"tool": tool, "target": target, "success": true, "findings": findings,
		"resumed": true, "duration_ms": 0, "duration_seconds": 0,
	}
	if task.ScanType == "agent" {
		recordAgentEvent(db, task.ID, "tool_completed", "analysis", "Analysis Agent", "sandbox", tool, "completed", message, metadata)
	} else {
		events.PublishScanEvent(context.Background(), task.ID, map[string]interface{}{
			"event": "tool_completed", "phase": "sandbox", "tool": tool, "status": "completed",
			"message": message, "metadata": metadata,
		})
	}
}
