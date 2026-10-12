package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
	"gorm.io/gorm"
)

func loadPinnedLogicProfile(root string, selection logicTestProfileSelection) (sandbox.LogicTestProfile, error) {
	var p sandbox.LogicTestProfile
	absolute, ok := isolatedSourcePath(root, selection.Path)
	if !ok {
		return p, fmt.Errorf("测试配置不在扫描源码目录内")
	}
	stat, err := os.Stat(absolute)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 128<<10 {
		return p, fmt.Errorf("测试配置不可读或超过 128 KiB")
	}
	raw, err := os.ReadFile(absolute)
	if err != nil {
		return p, err
	}
	if len(selection.SHA256) != 64 || !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(raw)), selection.SHA256) {
		return p, fmt.Errorf("测试配置 SHA256 不匹配；必须由扫描操作者显式选定")
	}
	if json.Unmarshal(raw, &p) != nil {
		return p, fmt.Errorf("测试配置 JSON 无效")
	}
	if err := sandbox.ValidateLogicTestProfile(p); err != nil {
		return p, err
	}
	source, ok := isolatedSourcePath(root, p.SourceFile)
	if !ok {
		return p, fmt.Errorf("目标源码不在扫描目录内")
	}
	code, reason := readAuditableSource(source)
	if reason != "" || fmt.Sprintf("%x", sha256.Sum256(code)) != p.SourceSHA256 {
		return p, fmt.Errorf("目标源码 SHA256 与测试配置不匹配")
	}
	for path, digest := range p.SourcePins {
		absolute, ok := isolatedSourcePath(root, path)
		if !ok {
			return p, fmt.Errorf("防护/调用链源码不在扫描目录内")
		}
		code, reason := readAuditableSource(absolute)
		if reason != "" || fmt.Sprintf("%x", sha256.Sum256(code)) != digest {
			return p, fmt.Errorf("防护/调用链源码 SHA256 与测试配置不匹配")
		}
	}
	return p, nil
}
func isolatedSourcePath(root, relative string) (string, bool) {
	if relative == "" || filepath.IsAbs(relative) || strings.Contains(relative, ":") {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", false
	}
	absolute, err := filepath.EvalSymlinks(filepath.Join(resolvedRoot, filepath.FromSlash(relative)))
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(resolvedRoot, absolute)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return absolute, true
}
func logicProfileMatches(p sandbox.LogicTestProfile, f models.Finding) bool {
	end := max(f.LineNumber, f.EndLine)
	return normalizeRelativePath(p.SourceFile) == normalizeRelativePath(f.FilePath) && p.CWE == f.CWE && p.Line >= f.LineNumber && p.Line <= end
}

func applyLogicScenarioResult(f models.Finding, result sandbox.LogicScenarioResult, profileHash string) models.Finding {
	evidence := map[string]interface{}{"type": "isolated_logic_scenario", "profile_sha256": profileHash, "result": result, "vulnerable": result.Success && result.ObservedViolation, "source_bound": true, "source_file": f.FilePath, "line": f.LineNumber, "cwe": f.CWE}
	if result.Success && result.ObservedViolation {
		if f.VerificationStatus == "rejected" || f.Status == "false_positive" {
			evidence["conflicts_with_static_verdict"] = true
			evidence["vulnerable"] = false
		} else {
			f.Status = "confirmed"
			f.VerificationStatus = "confirmed"
			f.VerificationMethod = "isolated_logic_scenario"
			f.VerificationReason = "绑定当前源码的隔离测试通过正常对照和利用前提检查，并观察到业务不变量被破坏；详见动态验证中的具体场景。"
		}
	}
	if result.Success && result.ObservedProtection && !result.ObservedViolation {
		// A bounded experiment is counterevidence for THESE inputs/environment,
		// not proof that every attack fails. Keep the static decision intact.
		evidence["protection_observed"] = true
		evidence["counterevidence_scope"] = "正常对照、利用前提、业务不变量及显式防护断言均通过；仅证明本次场景的防护生效，不代表所有输入均安全。"
		if f.VerificationStatus == "confirmed" {
			evidence["requires_scope_comparison"] = true
		}
	}
	f.EvidenceJSON = mergeFindingEvidenceSection(f.EvidenceJSON, "dynamic_validation", evidence)
	state := "inconclusive"
	if !result.Success {
		state = "execution_incomplete"
	} else if result.ObservedViolation {
		state = "violation_observed"
	} else if result.ObservedProtection {
		state = "protection_observed"
	}
	f.EvidenceJSON = mergeFindingEvidenceSection(f.EvidenceJSON, "logic_validation_plan", map[string]interface{}{"status": state, "profile_sha256": profileHash})
	return f
}

// Only this source-owned path supplies runtime proof to the final logic gate.
// Historical stdout markers and model-populated booleans are insufficient.
func findingHasIsolatedLogicProof(f models.Finding) bool {
	if f.VerificationMethod != "isolated_logic_scenario" || f.VerificationStatus != "confirmed" {
		return false
	}
	var payload struct {
		Dynamic struct {
			Type          string                      `json:"type"`
			SourceBound   bool                        `json:"source_bound"`
			SourceFile    string                      `json:"source_file"`
			Line          int                         `json:"line"`
			CWE           string                      `json:"cwe"`
			ProfileSHA256 string                      `json:"profile_sha256"`
			Vulnerable    bool                        `json:"vulnerable"`
			Result        sandbox.LogicScenarioResult `json:"result"`
		} `json:"dynamic_validation"`
	}
	if json.Unmarshal([]byte(f.EvidenceJSON), &payload) != nil {
		return false
	}
	d := payload.Dynamic
	if d.Type != "isolated_logic_scenario" || !d.SourceBound || !d.Vulnerable || d.SourceFile != f.FilePath || d.Line != f.LineNumber || d.CWE != f.CWE || len(d.ProfileSHA256) != 64 || len(d.Result.SourceSHA256) != 64 || !d.Result.Success || !d.Result.ObservedViolation {
		return false
	}
	for _, o := range d.Result.Observations {
		if o.ControlPassed && o.PreconditionsPassed && o.ControlResponses > 0 && o.ProbeResponses > 0 && o.Outcome == "observed_violation" && len(o.ViolatedInvariants) > 0 && o.Error == "" {
			return true
		}
	}
	return false
}

func runSelectedLogicScenarios(ctx context.Context, db *gorm.DB, task *models.ScanTask, root string, findings []models.Finding, executor *sandbox.CodeExecutor) []models.Finding {
	if task == nil {
		return findings
	}
	config := parseScanSelection(task.Config)
	if config.LogicDynamicValidation == "off" {
		return findings
	}
	for i := range findings {
		key, _ := findingTaxonomy(findings[i])
		if !findingRequiresLogicEvidence(key, findings[i]) && key != "class:sql_injection" && key != "class:xss" && key != "class:path_traversal" {
			continue
		}
		state := "plan_only"
		if config.LogicDynamicValidation == "isolated" {
			state = "awaiting_matching_pinned_fixture"
		}
		findings[i].EvidenceJSON = mergeFindingEvidenceSection(findings[i].EvidenceJSON, "logic_validation_plan", map[string]interface{}{"status": state, "required": "操作者选定的原始源码测试夹具、正常对照、利用前提、不变量；判定防护生效还需显式 defense_assertions，可用 source_pins 绑定路由/防护代码；仅在无外网的一次性环境执行", "supported_scenarios": []string{"authorization", "sequence", "replay", "concurrency", "input_validation", "output_encoding", "parameter_binding"}})
	}
	if config.LogicDynamicValidation != "isolated" {
		return findings
	}
	selections := config.LogicTestProfiles
	if len(selections) > 8 {
		recordScanNotice(db, task, "隔离逻辑验证配置超过单任务 8 份预算，超出部分未执行。")
		selections = selections[:8]
	}
	for _, selection := range selections {
		if ctx.Err() != nil {
			break
		}
		profile, err := loadPinnedLogicProfile(root, selection)
		if err != nil {
			recordAgentCheckpoint(db, task.ID, "verification", "Logic Runtime", "logic_scenario", 0, map[string]interface{}{"profile": selection.Path, "status": "blocked", "reason": err.Error()})
			continue
		}
		indexes := []int{}
		for i, f := range findings {
			if logicProfileMatches(profile, f) {
				indexes = append(indexes, i)
			}
		}
		if len(indexes) == 0 {
			recordAgentCheckpoint(db, task.ID, "verification", "Logic Runtime", "logic_scenario", 0, map[string]interface{}{"profile": selection.Path, "status": "no_matching_candidate"})
			continue
		}
		recordAgentCheckpoint(db, task.ID, "verification", "Logic Runtime", "logic_scenario", 0, map[string]interface{}{"profile": selection.Path, "status": "running", "scenarios": len(profile.Scenarios)})
		result := executor.RunLogicScenarios(ctx, profile, root)
		recordAgentCheckpoint(db, task.ID, "verification", "Logic Runtime", "logic_scenario", len(result.Observations), map[string]interface{}{"profile": selection.Path, "profile_sha256": selection.SHA256, "result": result})
		for _, i := range indexes {
			findings[i] = applyLogicScenarioResult(findings[i], result, selection.SHA256)
		}
	}
	return findings
}
