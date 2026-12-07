package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

type findingEvidenceDecision struct {
	Action           string
	Reason           string
	Missing          []string
	ConfidenceCap    float64
	ContractOverride bool
}

type findingEvidencePolicy struct {
	// AutoRejectUnproven is enabled only after Scanner, Analyzer and Confirmer
	// all report complete, non-partial execution. CandidateScopedCoverage below
	// ensures a repository-level source gap protects only affected candidates.
	AutoRejectUnproven bool
	// CandidateScopedCoverage is set when the Scanner publishes an exact list
	// of uncovered source paths. A partial repository scan then blocks automatic
	// rejection only for findings which actually touch those paths.
	CandidateScopedCoverage bool
	SourceScopeComplete     bool
	UncoveredSourceFiles    map[string]bool
	// ReviewBlockers are structured task-level reasons why unresolved local
	// candidates cannot be auto-rejected (for example a truncated Analyzer
	// stage). They are copied onto affected findings so the review queue never
	// falls back to a generic "AI needs review" label.
	ReviewBlockers []string
	// BusinessInvariants holds project/task-configured business_rule and
	// runtime_configuration declarations used to deterministically resolve
	// matching open policy/deployment gaps on needs_review findings.
	BusinessInvariants []string
}

func (policy findingEvidencePolicy) autoRejectUnprovenForFinding(finding models.Finding) bool {
	// A reopened rejection requires new independent evidence. Missing proof
	// cannot undo the integrity guard or silently become a false positive.
	if _, reopened := findingMetadataObject(finding.FindingMetadata)["rejection_integrity"]; reopened {
		return false
	}
	if !policy.AutoRejectUnproven {
		return false
	}
	if containsAnyString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred") {
		return false
	}
	if findingHasAutomatedVerificationFailure(finding) {
		return false
	}
	if len(findingSourceNotInScanFiles(finding)) > 0 {
		return false // the deciding source was never part of this scan
	}
	if !policy.CandidateScopedCoverage || policy.SourceScopeComplete {
		return true
	}
	paths := findingLocalEvidencePaths(finding)
	if len(paths) == 0 {
		return false
	}
	for uncovered := range policy.UncoveredSourceFiles {
		for _, candidatePath := range paths {
			if coveragePathsOverlap(candidatePath, uncovered) {
				return false
			}
		}
	}
	return true
}

func findingHasAutomatedVerificationFailure(finding models.Finding) bool {
	if trace := recoveryTraceFromMetadata(finding.FindingMetadata); trace != nil && trace.Blocked {
		return true
	}
	for _, value := range parseFindingStringList(finding.MissingEvidence) {
		normalized := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(value)))
		if strings.HasPrefix(normalized, "evidence_closure_incomplete") {
			return true
		}
		for _, marker := range []string{
			"automated_verification_incomplete", "analyzer_output_missing", "analyzer_request_failed",
			"independent_confirmation_evidence_incomplete",
			"confirmer_request_failed", "confirmer_invalid_output", "confirmer_parallel_failed",
			"confirmer_output_missing", "confirmer_budget_deferred",
		} {
			if normalized == marker || strings.HasPrefix(normalized, marker+"_") {
				return true
			}
		}
	}
	// Backward compatibility for findings saved before structured failure keys
	// were attached. Operational failures must wait for a stage rerun; they must
	// neither be auto-rejected nor become human vulnerability-verification work.
	reason := strings.ToLower(strings.Join([]string{finding.VerificationReason, finding.Description}, "\n"))
	return textContainsAny(reason,
		"analyzer llm 请求失败", "analyzer 批次执行失败", "analyzer 未返回该候选项",
		"确认 agent 请求失败", "confirmer 并行执行失败", "confirmer 未返回判定结果",
		"确认 agent 的判定输出无效")
}

// findingSourceNotInScanFiles returns the files a recovery trace verified as
// absent from the scanned source (the module has no files of that type). It
// reads the host trace, not model-written missing_evidence labels.
func findingSourceNotInScanFiles(finding models.Finding) []string {
	trace := recoveryTraceFromMetadata(finding.FindingMetadata)
	if trace == nil || trace.StopReason != ai.EvidenceStopSourceNotInScan || len(trace.Steps) == 0 {
		return nil
	}
	var files []string
	for _, gap := range trace.Steps[len(trace.Steps)-1].Missing {
		if file, ok := strings.CutPrefix(gap, ai.EvidenceStopSourceNotInScan+":"); ok && strings.TrimSpace(file) != "" {
			files = appendUniqueString(files, strings.TrimSpace(file))
		}
	}
	return files
}

func findingLocalEvidencePaths(finding models.Finding) []string {
	paths := make([]string, 0, 8)
	if value := strings.TrimSpace(finding.FilePath); value != "" {
		paths = append(paths, value)
	}
	for _, node := range modelChainNodesToAgent(finding.ChainNodes) {
		if value := strings.TrimSpace(node.FilePath); value != "" {
			paths = append(paths, value)
		}
	}
	return compactStringList(paths)
}

func coveragePathsOverlap(left, right string) bool {
	normalize := func(value string) string {
		value = strings.ToLower(strings.TrimSpace(filepath.ToSlash(filepath.Clean(value))))
		value = strings.TrimPrefix(value, "./")
		return strings.Trim(value, "/")
	}
	left, right = normalize(left), normalize(right)
	if left == "" || right == "" {
		return false
	}
	return left == right || strings.HasSuffix(left, "/"+right) || strings.HasSuffix(right, "/"+left)
}

func applyFindingEvidenceContract(findings []models.Finding) []models.Finding {
	return applyFindingEvidenceContractWithPolicy(findings, findingEvidencePolicy{})
}

func applyFindingEvidenceContractWithPolicy(findings []models.Finding, policy findingEvidencePolicy) []models.Finding {
	if len(findings) == 0 {
		return findings
	}
	for i := range findings {
		// Reporter merging and checkpoint restoration happen after the normal
		// candidate normalization pass. Rebuild exact, source-backed chain nodes
		// at the final evidence boundary so a later truncated JSON node cannot
		// overturn an Analyzer/Confirmer verdict.
		priorChainNodes := findings[i].ChainNodes
		findings[i].ChainNodes = ensureFindingChainNodes(findings[i])
		if normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "confirmed" {
			findings[i].ChainNodes = preserveSourceVerifiedChainNodes(priorChainNodes, findings[i].ChainNodes, findings[i])
		}
		findings[i].DataFlowPath = findings[i].ChainNodes
		if invDecision, matchedInvs, ok := resolveFindingWithBusinessInvariants(findings[i], policy.BusinessInvariants); ok &&
			(invDecision.Action != "confirmed" || len(policy.ReviewBlockers) == 0) {
			findings[i] = applyBusinessInvariantResolution(findings[i], invDecision, matchedInvs)
			continue
		}
		if normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "rejected" ||
			strings.EqualFold(strings.TrimSpace(findings[i].Status), "false_positive") {
			findings[i] = syncRejectedFindingEvidenceContract(findings[i])
			continue
		}
		candidatePolicy := policy
		candidatePolicy.AutoRejectUnproven = policy.autoRejectUnprovenForFinding(findings[i])
		decision := evaluateFindingEvidenceContractWithPolicy(findings[i], candidatePolicy)
		if _, reopened := findingMetadataObject(findings[i].FindingMetadata)["rejection_integrity"]; reopened && normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "needs_review" {
			decision = findingEvidenceDecision{Action: "review", Reason: "完整性检查已重开；缺少证明、旧模型驳回措辞或缓存不能替代新的独立证据", Missing: parseFindingStringList(findings[i].MissingEvidence), ConfidenceCap: 0.6}
		}
		candidateStillUnresolved := normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "needs_review" ||
			normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "unverified" || strings.TrimSpace(findings[i].VerificationStatus) == ""
		if policy.AutoRejectUnproven && !candidatePolicy.AutoRejectUnproven &&
			(decision.Action == "review" || decision.Action == "pass" && candidateStillUnresolved) {
			decision.Action = "review"
			if _, reopened := findingMetadataObject(findings[i].FindingMetadata)["rejection_integrity"]; reopened {
				decision.Missing = appendUniqueString(decision.Missing, "rejection_integrity_unresolved")
			} else if containsAnyString(parseFindingStringList(findings[i].MissingEvidence), "analyzer_budget_deferred") {
				decision.Reason = appendTextBlock(decision.Reason, "候选尚未进入本次 AI 验证批次；需继续自动验证，不能交由人工代替模型复核。")
				decision.Missing = appendUniqueString(decision.Missing, "analyzer_budget_deferred")
			} else if findingHasAutomatedVerificationFailure(findings[i]) {
				decision.Reason = appendTextBlock(decision.Reason, "自动验证尚未闭合："+automatedEvidenceGapLabel(findings[i])+"。该状态不是漏洞确认或误报结论。")
				decision.Missing = appendUniqueString(decision.Missing, "automated_verification_incomplete")
			} else if files := findingSourceNotInScanFiles(findings[i]); len(files) > 0 {
				decision.Reason = appendTextBlock(decision.Reason, "候选所需源码不在本次扫描源码中："+strings.Join(files, "、")+"；补充该部分源码后重新扫描即可自动验证。该状态不是漏洞确认或误报结论。")
				decision.Missing = appendUniqueString(decision.Missing, "candidate-scoped uncovered source")
			} else {
				decision.Reason = appendTextBlock(decision.Reason, "候选证据涉及未覆盖源码范围，仅保留该候选等待复核，不影响其他已覆盖候选自动收敛。")
				decision.Missing = append(decision.Missing, "candidate-scoped uncovered source")
			}
		}
		if !policy.AutoRejectUnproven && len(policy.ReviewBlockers) > 0 && candidateStillUnresolved {
			decision.Action = "review"
			decision.Reason = appendTextBlock(decision.Reason, "自动验证阶段未完整完成，仅保留受影响候选等待复核。")
			decision.Missing = append(decision.Missing, policy.ReviewBlockers...)
		}
		findings[i] = ApplyFindingEvidenceDecisionMetadata(
			findings[i],
			firstNonEmpty(decision.Action, "pass"),
			decision.Reason,
			decision.Missing,
		)
		if decision.ContractOverride {
			meta := parseFindingObject(findings[i].FindingMetadata)
			meta["contract_override"] = true
			if ec, ok := meta["evidence_contract"].(map[string]interface{}); ok {
				ec["contract_override"] = true
				meta["evidence_contract"] = ec
			}
			findings[i].FindingMetadata = marshalFindingObject(meta)
		}
		if decision.Action == "" || decision.Action == "pass" {
			continue
		}
		if decision.Action == "false_positive" {
			findings[i].Status = "false_positive"
			findings[i].VerificationStatus = "rejected"
			findings[i].FixCode = ""
		} else if decision.Action == "review" {
			// Missing or weak evidence may downgrade an unverified/confirmed
			// candidate to manual review, but it must never resurrect a finding
			// that an earlier verifier already rejected. Dynamic sandbox notes can
			// vary between timeout and inconclusive outcomes; allowing "review" to
			// overwrite "rejected" caused one reportable finding to oscillate.
			status := strings.ToLower(strings.TrimSpace(findings[i].Status))
			if normalizeAgentVerificationStatus(findings[i].VerificationStatus) != "rejected" &&
				status != "false_positive" && status != "ignored" {
				findings[i].VerificationStatus = "needs_review"
				findings[i].Status = "open"
			}
			missing := parseFindingStringList(findings[i].MissingEvidence)
			for _, value := range decision.Missing {
				if strings.TrimSpace(value) != "" {
					missing = appendUniqueFindingString(missing, value)
				}
			}
			findings[i].MissingEvidence = marshalFindingList(missing)
		}
		if decision.ConfidenceCap > 0 && findings[i].Confidence > decision.ConfidenceCap {
			findings[i].Confidence = decision.ConfidenceCap
		}
		note := findingEvidenceContractNote(decision)
		findings[i].Description = appendTextBlock(findings[i].Description, note)
		findings[i].VerificationReason = appendTextBlock(findings[i].VerificationReason, note)
		if normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "rejected" ||
			strings.EqualFold(strings.TrimSpace(findings[i].Status), "false_positive") {
			findings[i] = syncRejectedFindingEvidenceContract(findings[i])
		}
	}
	return findings
}

const rejectedByCounterexampleReason = "独立审查已由源码反例或有效防护否证该候选"

func syncRejectedFindingEvidenceContract(finding models.Finding) models.Finding {
	statusLower := strings.ToLower(strings.TrimSpace(finding.Status))
	if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && statusLower != "false_positive" {
		return finding
	}
	finding.VerificationStatus = "rejected"
	if statusLower != "ignored" {
		finding.Status = "false_positive"
	}
	finding.IsVerified = false
	finding.FixCode = ""
	finding.MissingEvidence = "[]"
	metadata := parseFindingObject(finding.FindingMetadata)
	ec := map[string]interface{}{
		"action":         "rejected_by_counterexample",
		"reason":         rejectedByCounterexampleReason,
		"missing":        make([]string, 0),
		"evidence_grade": strings.TrimSpace(finding.EvidenceGrade),
	}
	metadata["evidence_contract"] = ec
	if card, ok := metadata["decision_card"].(map[string]interface{}); ok && card != nil {
		card["evidence_contract"] = ec
		card["review_only"] = false
		card["verdict"] = "rejected"
		card["status"] = findingDecisionStatus(finding)
		card["is_verified"] = false
		card["missing_evidence"] = make([]string, 0)
		metadata["decision_card"] = card
	}
	finding.FindingMetadata = marshalFindingObject(metadata)
	return finding
}

func syncRejectedFindingsEvidenceContract(findings []models.Finding) []models.Finding {
	for i := range findings {
		if normalizeAgentVerificationStatus(findings[i].VerificationStatus) == "rejected" ||
			strings.EqualFold(strings.TrimSpace(findings[i].Status), "false_positive") {
			findings[i] = syncRejectedFindingEvidenceContract(findings[i])
		}
	}
	return findings
}

func evaluateFindingEvidenceContract(finding models.Finding) findingEvidenceDecision {
	return evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{})
}

func evaluateFindingEvidenceContractWithPolicy(finding models.Finding, policy findingEvidencePolicy) findingEvidenceDecision {
	if finding.VerificationMethod == "independent_blind_review" && normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review" {
		return findingEvidenceDecision{Action: "review", Reason: "独立盲审尚未闭合；不能用旧结论、覆盖率或缺少证据替代本轮验证", Missing: parseFindingStringList(finding.MissingEvidence), ConfidenceCap: 0.6}
	}
	if strings.Contains(finding.MissingEvidence, "independent_confirmation_evidence_incomplete") &&
		normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" {
		return findingEvidenceDecision{Action: "review", Reason: "独立盲审的源码证明或反证尚未通过校验，不能凭覆盖率或上一轮结论确认/驳回", Missing: []string{"independent_confirmation_evidence_incomplete"}, ConfidenceCap: 0.6}
	}
	key, _ := findingTaxonomy(finding)
	text := findingEvidenceText(finding)
	hasFile := strings.TrimSpace(finding.FilePath) != ""
	hasLine := finding.LineNumber > 0
	hasSnippet := strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != ""
	hasTool := findingHasToolEvidence(finding)
	findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON)
	if isTrivyFinding(finding) && strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON)) != "" && hasFile &&
		(findingType == "license" || findingType == "misconfiguration") {
		// These deterministic tool records are compliance/configuration facts,
		// not taint-flow hypotheses. Do not run a stale CWE/category through the
		// source-to-sink contract and turn the item into a false positive.
		return findingEvidenceDecision{Action: "pass"}
	}
	if isChangeRiskTestPath(finding.FilePath) && !isExternalToolScanner(finding.Scanner) &&
		ToolFindingTypeFromEvidence(finding.EvidenceJSON) == "" {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "候选仅位于测试源码或测试夹具中，不属于可部署生产代码的漏洞",
			ConfidenceCap: 0.35,
		}
	}
	if isAIGeneratedFinding(finding) && (findingHasNegativeIdentity(finding) || findingHasExplicitNegativeVerdict(finding)) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "AI 验证理由明确否定该漏洞，不能同时按已确认漏洞落库",
			ConfidenceCap: 0.35,
		}
	}
	if !findingHasSpecificIssueIdentity(finding) && (isAIGeneratedFinding(finding) || !hasTool) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "候选结果没有识别出具体漏洞类型，也没有提供可解释的 CWE",
			Missing:       []string{"具体漏洞类型"},
			ConfidenceCap: 0.35,
		}
	}
	if isAIGeneratedFinding(finding) && !findingHasCanonicalAITaxonomy(key, finding) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "AI 候选只给出了场景句或自定义标签，无法映射到可解释的标准漏洞类型",
			Missing:       []string{"标准漏洞名称或可解释的 CWE"},
			ConfidenceCap: 0.35,
		}
	}
	storageClaim, storageWrite := findingStorageWriteEvidenceState(finding)
	if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && storageClaim && !storageWrite {
		return findingEvidenceDecision{Action: "review", Reason: "字段声明或列映射不是明文存储证明，需要实际写入语句与转换路径的源码证据", Missing: []string{"persistence_mapping:actual_write_and_transform"}, ConfidenceCap: 0.6}
	}
	if containsAnyString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred") &&
		normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" &&
		normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" {
		return findingEvidenceDecision{
			Action: "review", Reason: "候选尚未进入 AI 深度验证批次，不能以缺少模型证据为由判误报",
			Missing: []string{"analyzer_budget_deferred"}, ConfidenceCap: 0.6,
		}
	}
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "sink_discovery") &&
		(normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" || !findingHasFlowEvidence(finding)) {
		if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && findingHasAutomatedVerificationFailure(finding) {
			return findingEvidenceDecision{Action: "review", Reason: "自动补证未完成，不能把未知传播链作为误报反证", Missing: []string{"automated_verification_incomplete"}, ConfidenceCap: 0.6}
		}
		if normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review" &&
			strings.Contains(finding.VerificationReason, "Conflicting verification evidence") {
			return findingEvidenceDecision{Action: "review", Reason: "同一候选存在确认与驳回冲突，必须重新核对具体函数和防护证据，不能将结论冲突当作误报证据", Missing: []string{"冲突证据裁决"}, ConfidenceCap: 0.6}
		}
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "sink discovery candidate was not proven by a source-backed confirmed flow",
			Missing:       []string{"source-backed confirmed flow"},
			ConfidenceCap: 0.35,
		}
	}
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "baseline_regression_seed") &&
		normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" {
		if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && findingHasAutomatedVerificationFailure(finding) {
			return findingEvidenceDecision{Action: "review", Reason: "基线回归种子的自动重验尚未完成，不能在未复核前静默丢弃", Missing: []string{"automated_verification_incomplete"}, ConfidenceCap: 0.6}
		}
		if !findingHasExternalEvidenceGap(finding) {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "baseline regression seed was not re-confirmed against current source",
				Missing:       []string{"current-source re-confirmation"},
				ConfidenceCap: 0.35,
			}
		}
	}

	if key == "class:secret_exposure" {
		if dedicatedSecretScanner(finding.Scanner) && ToolFindingTypeFromEvidence(finding.EvidenceJSON) == "secret" &&
			!findingHasStableSecretToolEvidence(finding) {
			return findingEvidenceDecision{
				Action: "false_positive", Reason: "敏感信息工具未证明凭据值位于报告行，或命中内容仅为不含凭据的连接地址",
				Missing: []string{"报告行上的真实敏感值"}, ConfidenceCap: 0.35,
			}
		}
		if findingSecretLooksPlaceholder(finding) {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "secret-like evidence is a sample, placeholder, or intentionally fake value",
				ConfidenceCap: 0.35,
			}
		}
		if !hasSnippet && !hasTool {
			return findingEvidenceDecision{
				Action:        "review",
				Reason:        "secret finding lacks extracted secret context or a dedicated secret-scanning source",
				Missing:       []string{"secret context"},
				ConfidenceCap: 0.55,
			}
		}
		if findingEligibleForHardcodedSecretGate(finding) && !hasTool && !storageWrite && !findingSecretHasConcreteExposureEvidence(finding) {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "仅发现运行时敏感键名读取，未发现硬编码凭据或将敏感值输出到外部的泄露点",
				Missing:       []string{"硬编码敏感值或明确的敏感信息泄露点"},
				ConfidenceCap: 0.35,
			}
		}
		return findingEvidenceDecision{Action: "pass"}
	}

	if findingUsesDirectCodeSnippetContract(key) {
		if findingHasNegativeIdentity(finding) || findingHasExplicitNegativeVerdict(finding) {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "AI 验证理由明确否定该漏洞，不能同时按已确认漏洞落库",
				ConfidenceCap: 0.35,
			}
		}
		missing := make([]string, 0, 3)
		if !hasFile {
			missing = append(missing, "file")
		}
		if !hasLine {
			missing = append(missing, "line")
		}
		if !hasSnippet {
			missing = append(missing, "code snippet")
		}
		if len(missing) > 0 {
			action := "review"
			confidenceCap := 0.55
			if policy.AutoRejectUnproven && !findingHasExternalEvidenceGap(finding) {
				action = "false_positive"
				confidenceCap = 0.35
			}
			return findingEvidenceDecision{
				Action:        action,
				Reason:        "intrinsic or lifecycle weakness lacks file, line, or source snippet evidence",
				Missing:       missing,
				ConfidenceCap: confidenceCap,
			}
		}
		verification := normalizeAgentVerificationStatus(finding.VerificationStatus)
		if policy.AutoRejectUnproven && (verification == "" || verification == "unverified" || verification == "needs_review") &&
			!findingHasExternalEvidenceGap(finding) {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "完整自动审查后 Analyzer/Confirmer 仍未建立可落库的本地漏洞证据",
				Missing:       []string{"可验证的本地漏洞证据"},
				ConfidenceCap: 0.35,
			}
		}
		return findingEvidenceDecision{Action: "pass"}
	}

	if findingLooksDependencyIssue(finding, text) {
		hasAdvisory := strings.TrimSpace(finding.CVE) != "" || strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-") || strings.Contains(text, "osv-")
		hasManifest := findingHasDependencyManifestEvidence(finding, text)
		hasStableDependencyTool := findingHasStableDependencyToolEvidence(finding)
		if hasStableDependencyTool && hasAdvisory && hasManifest {
			return findingEvidenceDecision{Action: "pass"}
		}
		missing := []string{}
		if !hasAdvisory {
			missing = append(missing, "advisory ID")
		}
		if !hasStableDependencyTool {
			missing = append(missing, "stable dependency scanner evidence")
		}
		if !hasManifest {
			missing = append(missing, "manifest or lockfile evidence")
		}
		action := "review"
		confidenceCap := 0.55
		if policy.AutoRejectUnproven || !hasAdvisory && !hasStableDependencyTool {
			action = "false_positive"
			confidenceCap = 0.35
		}
		return findingEvidenceDecision{
			Action:        action,
			Reason:        "dependency issue lacks stable advisory/tool and manifest evidence",
			Missing:       missing,
			ConfidenceCap: confidenceCap,
		}
	}

	if findingRequiresLogicEvidence(key, finding) {
		if hasFile && hasLine && hasSnippet && findingHasIsolatedLogicProof(finding) {
			return findingEvidenceDecision{Action: "pass", Reason: "源码绑定的隔离业务对照测试已观察到不变量被破坏"}
		}
		missing := make([]string, 0, 5)
		if !hasFile {
			missing = append(missing, "file")
		}
		if !hasLine {
			missing = append(missing, "line")
		}
		if !hasSnippet {
			missing = append(missing, "code snippet")
		}
		if !findingHasVerifiedLogicChain(finding, key) {
			missing = append(missing, "business entry/object-or-state/sensitive-effect chain")
		}
		if !findingLogicCounterexamplesInspected(finding) {
			missing = append(missing, "global control and counterexample inspection")
		}
		if len(missing) > 0 {
			action := "review"
			reason := "logic vulnerability lacks a complete invariant and counterexample evidence contract"
			confidenceCap := 0.68
			contractOverride := false
			if policy.AutoRejectUnproven && !findingHasExternalEvidenceGap(finding) &&
				!strings.Contains(finding.MissingEvidence, "local_security_invariant_unresolved") &&
				containsAnyString(missing, "file", "line", "code snippet", "business entry/object-or-state/sensitive-effect chain") {
				action = "false_positive"
				reason = "完整自动审查后仍未证明业务入口、受保护对象/状态与敏感操作构成可利用逻辑链"
				confidenceCap = 0.35
			}
			if action == "false_positive" && findingConfirmedVerdictGuardApplies(finding, false) {
				action = "review"
				reason = "已确认结论具备至少 2 个源码绑定调用链节点且无确定性反证，证据合同仅降级为待复核：" + reason
				confidenceCap = 0.65
				contractOverride = true
			}
			return findingEvidenceDecision{
				Action:           action,
				Reason:           reason,
				Missing:          missing,
				ConfidenceCap:    confidenceCap,
				ContractOverride: contractOverride,
			}
		}
		return findingEvidenceDecision{Action: "pass"}
	}

	if findingRequiresTaintEvidence(key) {
		if normalizeAgentVerificationStatus(finding.VerificationStatus) != "rejected" && findingHasAutomatedVerificationFailure(finding) {
			return findingEvidenceDecision{Action: "review", Reason: "自动补证未完成，不能因当前片段缺少跨文件危险点而判为误报", Missing: []string{"automated_verification_incomplete"}, ConfidenceCap: 0.6}
		}
		missing := make([]string, 0, 3)
		taintState := findingTaintEvidenceStateFor(finding, key)
		if !hasFile {
			missing = append(missing, "file")
		}
		if !hasLine {
			missing = append(missing, "line")
		}
		if !hasSnippet {
			missing = append(missing, "code snippet")
		}
		if !taintState.HasSource || !taintState.HasSink || !taintState.Connected {
			missing = append(missing, "verified source-to-sink flow")
		}
		if len(missing) > 0 {
			action := "review"
			reason := "code-level vulnerability lacks enough reproducible evidence"
			confidenceCap := 0.55
			contractOverride := false
			scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
			if hasSnippet && !findingHasCategorySinkEvidence(finding, key) {
				action = "false_positive"
				reason = "reported vulnerability has no category-appropriate sink in the supplied source"
				confidenceCap = 0.35
			} else if strings.HasPrefix(scanner, "rule:") {
				// A regex hit is only a discovery hint. If Analyzer/Confirmer and
				// Code-SAG could not establish the complete source-to-sink flow, it
				// must not remain as a vulnerability-like review item. Dedicated
				// Semgrep/Bandit/gosec results keep their explicit LLM-review path.
				action = "false_positive"
				reason = "regex candidate did not establish a reproducible external-input-to-sensitive-sink flow"
				confidenceCap = 0.35
			} else if policy.AutoRejectUnproven && !findingHasExternalEvidenceGap(finding) {
				action = "false_positive"
				reason = "完整自动审查后仍未证明外部输入传播到对应危险函数"
				confidenceCap = 0.35
			}
			if action == "false_positive" && findingConfirmedVerdictGuardApplies(finding, taintState.Defended) {
				action = "review"
				reason = "已确认结论具备至少 2 个源码绑定调用链节点且无确定性防御反证，证据合同仅降级为待复核：" + reason
				confidenceCap = 0.65
				contractOverride = true
			}
			return findingEvidenceDecision{
				Action:           action,
				Reason:           reason,
				Missing:          missing,
				ConfidenceCap:    confidenceCap,
				ContractOverride: contractOverride,
			}
		}
		if taintState.Defended {
			return findingEvidenceDecision{
				Action:        "false_positive",
				Reason:        "已验证的安全防护在同一传播路径上、危险函数执行前阻断或中和了外部输入：" + taintState.DefenseReason,
				ConfidenceCap: 0.35,
			}
		}
		// Sandbox context notes are an early heuristic. Once Analyzer/Confirmer
		// has confirmed a complete, connected source-to-sink flow, a stale
		// "context insufficient" sentence appended to Description must not
		// downgrade the finding back to manual review.
		if normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" && findingContextMarkedWeak(text) {
			return findingEvidenceDecision{
				Action:        "review",
				Reason:        "sandbox/context check found incomplete exploit evidence",
				Missing:       []string{"context support"},
				ConfidenceCap: 0.60,
			}
		}
		return findingEvidenceDecision{Action: "pass"}
	}

	if !hasFile && !hasSnippet && !hasTool {
		action := "review"
		reason := "generic finding lacks file, code, or scanner evidence"
		confidenceCap := 0.55
		if policy.AutoRejectUnproven && !findingHasExternalEvidenceGap(finding) {
			action = "false_positive"
			reason = "完整自动审查后仍未提供文件位置、源码或扫描器证据"
			confidenceCap = 0.35
		}
		return findingEvidenceDecision{
			Action:        action,
			Reason:        reason,
			Missing:       []string{"file", "code or scanner evidence"},
			ConfidenceCap: confidenceCap,
		}
	}
	verification := normalizeAgentVerificationStatus(finding.VerificationStatus)
	if policy.AutoRejectUnproven && (verification == "" || verification == "unverified" || verification == "needs_review") &&
		!findingHasExternalEvidenceGap(finding) {
		return findingEvidenceDecision{
			Action:        "false_positive",
			Reason:        "完整自动审查后 Analyzer/Confirmer 仍未建立可落库的本地漏洞证据",
			Missing:       []string{"可验证的本地漏洞证据"},
			ConfidenceCap: 0.35,
		}
	}
	return findingEvidenceDecision{Action: "pass"}
}

func containsAnyString(values []string, expected ...string) bool {
	for _, value := range values {
		for _, candidate := range expected {
			if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(candidate)) {
				return true
			}
		}
	}
	return false
}

func findingHasExternalEvidenceGap(finding models.Finding) bool {
	allowed := []string{"cross_repository", "external_service", "reflection_target", "runtime_configuration"}
	for _, raw := range parseFindingStringList(finding.MissingEvidence) {
		gap := strings.ToLower(strings.TrimSpace(raw))
		gap = strings.NewReplacer("-", "_", " ", "_").Replace(gap)
		for _, category := range allowed {
			if gap == category || strings.HasPrefix(gap, category+"_") || strings.HasPrefix(gap, category+":") {
				return true
			}
		}
		if findingBusinessRuleGap(finding, gap) {
			return true
		}
	}
	return false
}

// findingBusinessRuleGap: a logic candidate whose open question is the
// product's intended rule (see ai.findingDecisionHasExternalGap) is a human
// decision, not an unproven candidate to auto-reject. Authorization is not a
// business rule: the source's role and ownership model decides it.
func findingBusinessRuleGap(finding models.Finding, gap string) bool {
	rule, ok := strings.CutPrefix(gap, "business_rule:")
	if !ok || strings.Trim(rule, "_ ") == "" {
		return false
	}
	key, _ := findingTaxonomy(finding)
	switch key {
	case "class:authorization", "class:object_authorization", "class:function_authorization", "class:role_escalation":
		return false
	}
	return findingRequiresLogicEvidence(key, finding)
}

func agentAutomatedEvidenceReviewComplete(db *gorm.DB, task *models.ScanTask) bool {
	return agentAutomatedEvidenceReviewPolicy(db, task).AutoRejectUnproven
}

func agentAutomatedEvidenceReviewPolicy(db *gorm.DB, task *models.ScanTask) findingEvidencePolicy {
	policy := findingEvidencePolicy{
		BusinessInvariants: loadEffectiveTaskBusinessInvariants(db, task),
	}
	if db == nil || task == nil || task.ScanType != "agent" || strings.TrimSpace(task.ID) == "" {
		return policy
	}
	for _, agentID := range []string{"scanner", "analyzer", "reporter"} {
		event, found, err := latestAgentLifecycleEvent(db, task.ID, agentID)
		if err != nil {
			policy.ReviewBlockers = append(policy.ReviewBlockers, agentID+"_stage_status_error")
			return policy
		}
		allowsPartialCandidateIsolation := agentID == "scanner" || agentID == "analyzer"
		lifecycleComplete := agentLifecycleAllowsAutomatedEvidenceReview(event, found, false)
		if allowsPartialCandidateIsolation {
			lifecycleComplete = agentLifecycleCompletedEvenIfPartial(event, found, false)
		}
		if !lifecycleComplete {
			policy.ReviewBlockers = append(policy.ReviewBlockers, agentLifecycleReviewBlocker(agentID, event, found))
			return policy
		}
		var metadata map[string]interface{}
		_ = json.Unmarshal([]byte(event.MetadataJSON), &metadata)
		if agentID == "scanner" {
			// Scanner request failures reduce discovery recall and keep the task in
			// warning state, but they do not invalidate Analyzer/Confirmer evidence
			// for every already-discovered candidate. Physical source-scope gaps are
			// still protected candidate by candidate below.
			if _, present := metadata["source_scope_complete"]; present {
				policy.CandidateScopedCoverage = true
				policy.SourceScopeComplete = metadataBool(metadata, "source_scope_complete")
				policy.UncoveredSourceFiles = metadataStringSet(metadata, "source_uncovered_files")
				if !policy.SourceScopeComplete && len(policy.UncoveredSourceFiles) == 0 {
					// Old or malformed metadata cannot safely identify which candidates
					// were affected, so retain the previous conservative behavior.
					policy.ReviewBlockers = append(policy.ReviewBlockers, "scanner_source_scope_unknown")
					return policy
				}
			}
		}
	}
	// Confirmer is intentionally skipped when Analyzer produced no high-risk
	// finding with concrete evidence. If it was invoked, however, it must also
	// have completed without a partial/truncated result.
	confirmer, found, err := latestAgentLifecycleEvent(db, task.ID, "confirmer")
	if err != nil {
		policy.ReviewBlockers = append(policy.ReviewBlockers, "confirmer_stage_status_error")
		return policy
	}
	if !agentLifecycleCompletedEvenIfPartial(confirmer, found, true) {
		policy.ReviewBlockers = append(policy.ReviewBlockers, agentLifecycleReviewBlocker("confirmer", confirmer, found))
		return policy
	}
	policy.AutoRejectUnproven = true
	return policy
}

func agentLifecycleCompletedEvenIfPartial(event models.AgentEvent, found, optional bool) bool {
	if !found {
		return optional
	}
	return strings.EqualFold(strings.TrimSpace(event.EventType), "agent_complete") &&
		strings.EqualFold(strings.TrimSpace(event.Status), "completed")
}

func agentLifecycleReviewBlocker(agentID string, event models.AgentEvent, found bool) string {
	agentID = strings.ToLower(strings.TrimSpace(agentID))
	if agentID == "" {
		agentID = "agent"
	}
	if !found {
		return agentID + "_stage_missing"
	}
	var metadata map[string]interface{}
	_ = json.Unmarshal([]byte(event.MetadataJSON), &metadata)
	if metadataBool(metadata, "partial") {
		return agentID + "_stage_partial_or_truncated"
	}
	if strings.EqualFold(strings.TrimSpace(event.EventType), "agent_error") || strings.EqualFold(strings.TrimSpace(event.Status), "failed") {
		return agentID + "_stage_failed"
	}
	return agentID + "_stage_incomplete"
}

func metadataStringSet(metadata map[string]interface{}, key string) map[string]bool {
	result := make(map[string]bool)
	if metadata == nil {
		return result
	}
	raw, exists := metadata[key]
	if !exists {
		return result
	}
	var values []string
	switch typed := raw.(type) {
	case []string:
		values = append(values, typed...)
	case []interface{}:
		for _, item := range typed {
			values = append(values, fmt.Sprint(item))
		}
	case string:
		if json.Unmarshal([]byte(strings.TrimSpace(typed)), &values) != nil {
			values = strings.Fields(strings.Trim(strings.TrimSpace(typed), "[]"))
		}
	}
	for _, value := range values {
		if normalized := normalizedAIAgentPath(value); normalized != "" {
			result[normalized] = true
		}
	}
	return result
}

func latestAgentLifecycleEvent(db *gorm.DB, taskID, agentID string) (models.AgentEvent, bool, error) {
	var event models.AgentEvent
	err := agentLifecycleEventQuery(db, taskID, agentID).First(&event).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return models.AgentEvent{}, false, nil
	}
	if err != nil {
		return models.AgentEvent{}, false, err
	}
	return event, true, nil
}

func agentLifecycleEventQuery(db *gorm.DB, taskID, agentID string) *gorm.DB {
	return db.Where(
		"task_id = ? AND agent_id = ? AND event_type IN ?",
		taskID,
		agentID,
		[]string{"agent_start", "agent_complete", "agent_error"},
	).Order("sequence DESC")
}

func agentLifecycleAllowsAutomatedEvidenceReview(event models.AgentEvent, found, optional bool) bool {
	if !found {
		return optional
	}
	if event.EventType != "agent_complete" || !strings.EqualFold(strings.TrimSpace(event.Status), "completed") {
		return false
	}
	var metadata map[string]interface{}
	if json.Unmarshal([]byte(event.MetadataJSON), &metadata) != nil {
		return false
	}
	return !metadataBool(metadata, "partial")
}

func metadataBool(metadata map[string]interface{}, key string) bool {
	value, exists := metadata[key]
	if !exists {
		return false
	}
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		parsed, _ := strconv.ParseBool(strings.TrimSpace(typed))
		return parsed
	default:
		return false
	}
}

func metadataBoolPresentAndFalse(metadata map[string]interface{}, key string) bool {
	if _, exists := metadata[key]; !exists {
		return false
	}
	return !metadataBool(metadata, key)
}

func findingHasCanonicalAITaxonomy(key string, finding models.Finding) bool {
	if strings.HasPrefix(key, "class:") {
		return true
	}
	return strings.HasPrefix(key, "cwe:") && ai.LocalizedCWEIdentity(finding.CWE, "zh-CN") != ""
}

// canonicalizeAIFindingIdentity is deliberately used both during candidate
// normalization and immediately before persistence. The second call protects
// resumed/imported checkpoints from bypassing the normal candidate pipeline.
func canonicalizeAIFindingIdentity(finding models.Finding) (models.Finding, bool) {
	key, label := findingTaxonomy(finding)
	if !findingHasCanonicalAITaxonomy(key, finding) {
		return finding, false
	}
	// AI findings are persisted with a Chinese weakness name regardless of the
	// model response language. This is a storage contract, not a UI fallback:
	// English or opaque identities must never leak into new finding rows.
	identity := localizedTaxonomyLabel(key, label, "zh-CN")
	if strings.TrimSpace(identity) == "" || !containsHan(identity) {
		return finding, false
	}
	// Keep a concrete Chinese weakness name supplied by the analyzer (for
	// example “PBKDF2 迭代次数过低” or “Session Cookie 缺少 HttpOnly”), while
	// still storing the broad canonical taxonomy in Category. This avoids
	// presenting every cryptographic issue merely as “弱加密/密码学风险”.
	specificIdentity := ""
	for _, candidate := range []string{finding.VulnerabilityType, finding.Title} {
		candidate = strings.TrimSpace(candidate)
		if isRecognizedSpecificWeaknessPhrase(candidate) &&
			compactFindingIdentity(candidate) != compactFindingIdentity(identity) {
			specificIdentity = candidate
			break
		}
	}
	finding.Title = firstNonEmpty(specificIdentity, identity)
	finding.Category = identity
	finding.VulnerabilityType = firstNonEmpty(specificIdentity, identity)
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	if scanner == "candidate" || strings.HasPrefix(scanner, "aicr") {
		finding.Scanner = "ai_llm"
	}
	return finding, true
}

func isRecognizedSpecificWeaknessPhrase(candidate string) bool {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" || !containsHan(candidate) {
		return false
	}
	if !ai.IsSpecificFindingIdentity(candidate) || ai.IsGenericFindingIdentity(candidate) {
		return false
	}
	if len([]rune(candidate)) > 25 {
		return false
	}
	if strings.ContainsAny(candidate, "，。；！？\n\r,;!?") {
		return false
	}
	for _, clause := range []string{
		"未校验", "导致", "缺少", "未对", "未进行", "未做", "未验证", "引发", "造成", "未经",
		"建议", "应当", "应该", "存在",
	} {
		if strings.Contains(candidate, clause) {
			return false
		}
	}
	if strings.Contains(candidate, "风险") && len([]rune(candidate)) > 8 {
		return false
	}

	lower := strings.ToLower(candidate)
	for _, kw := range recognizedSpecificWeaknessKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

var recognizedSpecificWeaknessKeywords = []string{
	"pbkdf2", "md5", "sha1", "des", "rc4", "aes", "rsa", "jwt",
	"迭代次数过低", "弱哈希", "口令哈希", "密码哈希", "硬编码", "弱加密", "静态iv", "固定iv",
	"私有盐", "固定盐", "硬编码盐", "明文存储", "明文传输", "弱随机数", "私钥",
	"sql注入", "sql 注入", "命令注入", "代码注入", "表达式注入", "ldap注入", "xpath注入",
	"路径遍历", "目录遍历", "任意文件读取", "任意文件下载", "任意文件写入", "任意文件上传",
	"跨站脚本", "xss", "跨站请求伪造", "csrf", "服务端请求伪造", "ssrf",
	"反序列化", "xml外部实体", "xxe", "开放重定向", "模板注入", "ssti",
	"越界写入", "越界读取", "内存泄漏", "空指针解引用", "缓冲区溢出", "整数溢出",
	"条件竞争", "竞争条件", "死锁",
}

func compactFindingIdentity(value string) string {
	return strings.ToLower(regexp.MustCompile(`[^\p{L}\p{N}]+`).ReplaceAllString(strings.TrimSpace(value), ""))
}

func findingEvidenceText(finding models.Finding) string {
	return strings.ToLower(strings.Join([]string{
		finding.Title,
		finding.Category,
		finding.Scanner,
		finding.Description,
		finding.DataFlow,
		finding.CodeSnippet,
		finding.FunctionCode,
		finding.POC,
		finding.Suggestion,
		finding.CWE,
		finding.CVE,
		ToolRuleIDFromEvidence(finding.EvidenceJSON),
		finding.FilePath,
	}, " "))
}

func findingEligibleForHardcodedSecretGate(finding models.Finding) bool {
	if findingHasExactCWE(finding, "200", "203", "204", "359", "460", "472", "476", "494", "602", "613", "620", "640", "662", "754", "755", "799", "829", "840", "1104", "1395") {
		return false
	}
	if findingHasExactCWE(finding, "798", "321", "259", "522") {
		return true
	}
	scannerLower := strings.ToLower(strings.TrimSpace(finding.Scanner))
	if dedicatedSecretScanner(finding.Scanner) || strings.Contains(scannerLower, "硬编码密钥") {
		return true
	}
	return strings.TrimSpace(finding.CWE) == ""
}

func findingUsesDirectCodeSnippetContract(key string) bool {
	switch key {
	case "class:credential_lifecycle", "class:user_enumeration", "class:supply_chain_untrusted_inclusion":
		return true
	default:
		return false
	}
}

func findingConfirmedVerdictGuardApplies(finding models.Finding, hasDeterministicCounterproof bool) bool {
	if hasDeterministicCounterproof || isChangeRiskTestPath(finding.FilePath) {
		return false
	}
	if normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" {
		return false
	}
	if findingHasNegativeIdentity(finding) || findingHasExplicitNegativeVerdict(finding) {
		return false
	}
	return countSourceVerifiedChainNodes(finding) >= 2
}

func countSourceVerifiedChainNodes(finding models.Finding) int {
	nodes := modelChainNodesToAgent(firstNonEmpty(finding.ChainNodes, finding.DataFlowPath))
	if len(nodes) < 2 {
		return 0
	}
	repoEvidence := repositoryEvidenceFromMetadata(finding.FindingMetadata)
	findingPath := normalizeRelativePath(finding.FilePath)
	count := 0
	for _, node := range nodes {
		evidence := strings.TrimSpace(node.Evidence)
		if evidence == "" || nonExecutableEvidenceLine(evidence) {
			continue
		}
		matched := false
		if strings.TrimSpace(node.FunctionCode) != "" && flowEvidenceMatchesSource(evidence, node.FunctionCode) {
			matched = true
		}
		nodePath := normalizeRelativePath(node.FilePath)
		if !matched && (nodePath == "" || nodePath == findingPath) {
			for _, candidateSrc := range []string{finding.FunctionCode, finding.CodeSnippet, finding.CodeContext} {
				if strings.TrimSpace(candidateSrc) != "" && flowEvidenceMatchesSource(evidence, candidateSrc) {
					matched = true
					break
				}
			}
		}
		if !matched && repoEvidence != nil {
			for _, ref := range repoEvidence.References {
				if (nodePath == "" || normalizeRelativePath(ref.FilePath) == nodePath) &&
					strings.TrimSpace(ref.Code) != "" && flowEvidenceMatchesSource(evidence, ref.Code) {
					matched = true
					break
				}
			}
		}
		if matched {
			count++
		}
	}
	return count
}

func preserveSourceVerifiedChainNodes(priorRaw, rebuiltRaw string, finding models.Finding) string {
	priorNodes := modelChainNodesToAgent(priorRaw)
	if len(priorNodes) == 0 {
		return rebuiltRaw
	}
	rebuiltNodes := modelChainNodesToAgent(rebuiltRaw)
	seen := make(map[string]bool, len(rebuiltNodes))
	for _, n := range rebuiltNodes {
		key := strings.ToLower(strings.TrimSpace(n.Role)) + "|" + normalizeRelativePath(n.FilePath) + "|" + normalizeSourceText(n.Evidence)
		seen[key] = true
	}
	repoEvidence := repositoryEvidenceFromMetadata(finding.FindingMetadata)
	findingPath := normalizeRelativePath(finding.FilePath)
	changed := false
	for _, node := range priorNodes {
		evidence := strings.TrimSpace(node.Evidence)
		if evidence == "" || nonExecutableEvidenceLine(evidence) {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(node.Role)) + "|" + normalizeRelativePath(firstNonEmpty(node.FilePath, finding.FilePath)) + "|" + normalizeSourceText(evidence)
		if seen[key] {
			continue
		}
		matched := false
		if strings.TrimSpace(node.FunctionCode) != "" && flowEvidenceMatchesSource(evidence, node.FunctionCode) {
			matched = true
		}
		nodePath := normalizeRelativePath(node.FilePath)
		if !matched && (nodePath == "" || nodePath == findingPath) {
			for _, candidateSrc := range []string{finding.FunctionCode, finding.CodeSnippet, finding.CodeContext} {
				if strings.TrimSpace(candidateSrc) != "" && flowEvidenceMatchesSource(evidence, candidateSrc) {
					matched = true
					break
				}
			}
		}
		if !matched && repoEvidence != nil {
			for _, ref := range repoEvidence.References {
				if (nodePath == "" || normalizeRelativePath(ref.FilePath) == nodePath) &&
					strings.TrimSpace(ref.Code) != "" && flowEvidenceMatchesSource(evidence, ref.Code) {
					matched = true
					break
				}
			}
		}
		if matched {
			node.FilePath = firstNonEmpty(node.FilePath, finding.FilePath)
			rebuiltNodes = append(rebuiltNodes, node)
			seen[key] = true
			changed = true
		}
	}
	if !changed {
		return rebuiltRaw
	}
	return agentChainNodesJSON(rebuiltNodes)
}

func taskDeclaredBusinessInvariants(task models.ScanTask) []string {
	var combined []string
	if strings.TrimSpace(task.Config) != "" {
		combined = append(combined, parseScanSelection(task.Config).BusinessInvariants...)
	}
	if strings.TrimSpace(task.SnapshotJSON) != "" {
		var snap map[string]interface{}
		if json.Unmarshal([]byte(task.SnapshotJSON), &snap) == nil {
			if rawList, ok := snap["business_invariants"].([]interface{}); ok {
				for _, item := range rawList {
					combined = append(combined, fmt.Sprint(item))
				}
			}
		}
	}
	return NormalizeProjectBusinessInvariants(combined)
}

func loadEffectiveTaskBusinessInvariants(db *gorm.DB, task *models.ScanTask) []string {
	if task == nil {
		return nil
	}
	invariants := taskDeclaredBusinessInvariants(*task)
	if len(invariants) == 0 && db != nil && strings.TrimSpace(task.ProjectID) != "" {
		invariants = LoadProjectBusinessInvariants(db, task.ProjectID)
	}
	return invariants
}

// ResolveFindingsWithBusinessInvariants resolves needs_review findings whose
// open policy/deployment gaps (business_rule / runtime_configuration /
// external_dependency) are deterministically answered by declared project
// business_invariants, while leaving automated_verification_incomplete and
// local source/recovery failures untouched.
func ResolveFindingsWithBusinessInvariants(findings []models.Finding, invariants []string) []models.Finding {
	normalized := NormalizeProjectBusinessInvariants(invariants)
	if len(findings) == 0 || len(normalized) == 0 {
		return findings
	}
	return applyFindingEvidenceContractWithPolicy(findings, findingEvidencePolicy{
		BusinessInvariants: normalized,
	})
}

type parsedBusinessInvariant struct {
	raw                 string
	category            string
	lhsRaw              string
	rhsRaw              string
	cleanNorm           string
	lhsNorm             string
	lhsASCIITokens      []string
	domainASCIITokens   []string
	cjkBigrams          []string
	polarity            string // "false_positive" | "confirmed" | ""
	wrapperEnforcesSafe bool
}

var (
	invariantASCIITokenPattern = regexp.MustCompile(`[a-z0-9]+`)
	invariantASCIIStopwords    = map[string]bool{
		"business": true, "rule": true, "runtime": true, "configuration": true,
		"external": true, "dependency": true, "service": true, "deployment": true,
		"policy": true, "invariant": true, "invariants": true, "allow": true,
		"allowed": true, "accept": true, "accepted": true, "tolerance": true,
		"require": true, "required": true, "strict": true, "must": true,
		"not": true, "forbid": true, "prohibit": true, "true": true, "false": true,
		"the": true, "and": true, "for": true, "with": true, "from": true,
	}
	invariantEntityTokens = map[string]bool{
		"client": true, "invoice": true, "payment": true, "quote": true,
		"order": true, "lead": true, "offer": true, "setting": true,
		"storepersist": true, "customer": true, "supplier": true,
	}
	invariantCJKStopPhrases = []string{
		"确认后可写入", "业务归属与权限约束", "运行与部署配置声明", "外部依赖安全边界声明",
		"外部或网关部署事实", "的强制配置状态", "的防护约定", "生产环境对", "外部组件",
		"不允许", "不接受", "不容忍", "不要求", "不需要",
		"允许", "接受", "容忍", "禁止", "严禁", "不得", "必须", "要求", "无需",
		"是否", "需产品负责人明确", "需确认", "待确认", "源码未定义该不变量", "未声明该不变量",
		"不在本次源码范围内", "产品", "业务规则", "不变量", "配置", "部署", "声明",
	}
)

func normalizeInvariantMatchText(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastSpace := true
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (r >= 0x4E00 && r <= 0x9FFF):
			b.WriteRune(r)
			lastSpace = false
		default:
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func extractInvariantASCIITokens(s string) []string {
	matches := invariantASCIITokenPattern.FindAllString(strings.ToLower(s), -1)
	seen := map[string]bool{}
	var out []string
	for _, tok := range matches {
		if len(tok) < 3 || invariantASCIIStopwords[tok] || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
	}
	return out
}

func extractInvariantCJKBigrams(s string) []string {
	cleaned := s
	for _, phrase := range invariantCJKStopPhrases {
		cleaned = strings.ReplaceAll(cleaned, phrase, " ")
	}
	seen := map[string]bool{}
	var out []string
	var run []rune
	flushRun := func() {
		if len(run) >= 2 {
			for i := 0; i+1 < len(run); i++ {
				bg := string(run[i : i+2])
				if !seen[bg] {
					seen[bg] = true
					out = append(out, bg)
				}
			}
		}
		run = run[:0]
	}
	for _, r := range cleaned {
		if r >= 0x4E00 && r <= 0x9FFF {
			run = append(run, r)
		} else {
			flushRun()
		}
	}
	flushRun()
	return out
}

func parseDeclaredBusinessInvariant(raw string) parsedBusinessInvariant {
	p := parsedBusinessInvariant{raw: strings.TrimSpace(raw)}
	if p.raw == "" {
		return p
	}
	work := p.raw
	switch {
	case strings.HasPrefix(work, "业务归属与权限约束（确认后可写入 business_invariants）："):
		p.category = "business_rule"
		work = strings.TrimSpace(strings.TrimPrefix(work, "业务归属与权限约束（确认后可写入 business_invariants）："))
	case strings.HasPrefix(work, "运行与部署配置声明（确认后可写入 business_invariants）："):
		p.category = "runtime_configuration"
		p.wrapperEnforcesSafe = true
		work = strings.TrimSpace(strings.TrimPrefix(work, "运行与部署配置声明（确认后可写入 business_invariants）："))
		work = strings.TrimSpace(strings.TrimPrefix(work, "生产环境对"))
		work = strings.TrimSpace(strings.TrimSuffix(work, "的强制配置状态"))
	case strings.HasPrefix(work, "外部依赖安全边界声明（确认后可写入 business_invariants）："):
		p.category = "external_dependency"
		p.wrapperEnforcesSafe = true
		work = strings.TrimSpace(strings.TrimPrefix(work, "外部依赖安全边界声明（确认后可写入 business_invariants）："))
		work = strings.TrimSpace(strings.TrimPrefix(work, "外部组件/服务对"))
		work = strings.TrimSpace(strings.TrimSuffix(work, "的防护约定"))
	case strings.HasPrefix(work, "外部或网关部署事实（确认后可写入 business_invariants）："):
		p.category = "external_or_deployment"
		p.wrapperEnforcesSafe = true
		work = strings.TrimSpace(strings.TrimPrefix(work, "外部或网关部署事实（确认后可写入 business_invariants）："))
	}

	lowerWork := strings.ToLower(work)
	for _, cat := range []string{"business_rule", "runtime_configuration", "external_dependency", "external_service", "external_or_deployment"} {
		if strings.HasPrefix(lowerWork, cat+":") || strings.HasPrefix(lowerWork, cat+"：") {
			if p.category == "" {
				p.category = cat
			}
			work = strings.TrimSpace(work[len(cat):])
			work = strings.TrimLeft(work, ":： ")
			break
		}
	}

	if idx := strings.IndexAny(work, ":："); idx > 0 {
		candidateLHS := strings.TrimSpace(work[:idx])
		sepLen := 1
		if strings.HasPrefix(work[idx:], "：") {
			sepLen = len("：")
		}
		candidateRHS := strings.TrimSpace(work[idx+sepLen:])
		if len([]rune(candidateLHS)) <= 56 && !strings.ContainsAny(candidateLHS, "。；！？\n") && candidateRHS != "" {
			p.lhsRaw = candidateLHS
			p.rhsRaw = candidateRHS
		}
	}
	if p.rhsRaw == "" {
		p.rhsRaw = work
	}

	p.cleanNorm = normalizeInvariantMatchText(work)
	p.lhsNorm = normalizeInvariantMatchText(p.lhsRaw)
	p.lhsASCIITokens = extractInvariantASCIITokens(p.lhsRaw)
	p.domainASCIITokens = extractInvariantASCIITokens(work)
	p.cjkBigrams = extractInvariantCJKBigrams(work)
	p.polarity = inferBusinessInvariantPolarity(p)
	return p
}

func inferBusinessInvariantPolarity(p parsedBusinessInvariant) string {
	policyLower := strings.ToLower(strings.TrimSpace(firstNonEmpty(p.rhsRaw, p.raw)))
	lhsLower := strings.ToLower(strings.TrimSpace(p.lhsRaw))

	externalMitigated := textContainsAny(policyLower,
		"同源无", "无第三方不可信", "无不可信", "已由网关", "网关已", "反向代理已",
		"生产环境已", "已在生产环境", "数据库已", "已强制剥离", "已配置", "已开启", "已隔离",
	)
	strictProhibition := !externalMitigated && (textContainsAny(policyLower,
		"不允许", "不接受", "不容忍", "禁止", "严禁", "不得", "不可变",
		"必须唯一", "必须原子", "必须全部生效或全部回滚", "只能由服务端", "必须校验", "必须拦截",
		"must_not", "must not", "forbid", "prohibit", "disallow", "not_allowed",
	) || strings.HasPrefix(lhsLower, "strict_") || strings.HasSuffix(lhsLower, "_required") && !textContainsAny(policyLower, "允许", "接受", "无需", "不要求"))

	if strictProhibition {
		return "confirmed"
	}

	acceptance := externalMitigated || p.wrapperEnforcesSafe ||
		textContainsAny(policyLower,
			"允许", "接受", "容忍", "可重复", "无需", "不需要", "不要求",
			"共享", "可下调", "可修改", "正常业务", "预期行为", "风险可接受",
			"allow", "accept", "tolerat", "permit", "shared", "by_design", "safe", "trusted",
		) ||
		textContainsAny(lhsLower, "tolerance", "allowed", "accepted", "shared_ledger", "shared_admin")
	if acceptance {
		return "false_positive"
	}
	return ""
}

func classifyPolicyEvidenceGap(raw string) (category, body string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	norm := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(trimmed))
	for _, cat := range []string{"business_rule", "runtime_configuration", "external_dependency", "external_service", "external_or_deployment"} {
		if norm == cat || strings.HasPrefix(norm, cat+":") || strings.HasPrefix(norm, cat+"：") || strings.HasPrefix(norm, cat+"_") {
			rest := trimmed
			if len(trimmed) >= len(cat) {
				rest = strings.TrimLeft(trimmed[len(cat):], " :：-_")
			}
			return cat, firstNonEmpty(rest, trimmed), true
		}
	}
	return "", "", false
}

func invariantTopicMatchesGap(inv parsedBusinessInvariant, gapCat, gapBody string, finding models.Finding) bool {
	if inv.cleanNorm == "" {
		return false
	}
	if inv.category != "" && gapCat != "" && inv.category != gapCat &&
		inv.category != "external_or_deployment" && gapCat != "external_or_deployment" {
		isBizInv := inv.category == "business_rule"
		isBizGap := gapCat == "business_rule"
		if isBizInv != isBizGap && inv.lhsNorm == "" {
			return false
		}
	}

	gapNorm := normalizeInvariantMatchText(gapBody)
	fileNorm := normalizeInvariantMatchText(finding.FilePath + " " + finding.FunctionName)
	contextNorm := normalizeInvariantMatchText(strings.Join([]string{
		gapBody, finding.FilePath, finding.FunctionName, finding.Title, finding.Description, finding.VerificationReason,
	}, " "))

	if len([]rune(inv.cleanNorm)) >= 6 && (strings.Contains(gapNorm, inv.cleanNorm) || strings.Contains(inv.cleanNorm, gapNorm)) {
		return true
	}
	if len(inv.lhsNorm) >= 6 && (strings.Contains(gapNorm, inv.lhsNorm) || strings.Contains(contextNorm, inv.lhsNorm)) {
		return true
	}

	// Guard against cross-entity false matches (e.g. client_create invariant vs invoiceController/create.js).
	var entityReqs []string
	for _, tok := range inv.lhsASCIITokens {
		if invariantEntityTokens[tok] {
			entityReqs = append(entityReqs, tok)
		}
	}

	matchedCJK := 0
	for _, bg := range inv.cjkBigrams {
		if strings.Contains(gapNorm, bg) || strings.Contains(contextNorm, bg) {
			matchedCJK++
		}
	}
	cjkRatio := 0.0
	if len(inv.cjkBigrams) > 0 {
		cjkRatio = float64(matchedCJK) / float64(len(inv.cjkBigrams))
	}

	if len(entityReqs) > 0 {
		entityHit := false
		for _, ent := range entityReqs {
			if strings.Contains(contextNorm, ent) {
				entityHit = true
				break
			}
		}
		if !entityHit && !(matchedCJK >= 4 && cjkRatio >= 0.65) {
			return false
		}
	}

	if len(inv.lhsASCIITokens) >= 2 {
		allLHS := true
		anchorHit := false
		for _, tok := range inv.lhsASCIITokens {
			if !strings.Contains(contextNorm, tok) {
				allLHS = false
				break
			}
			if strings.Contains(gapNorm, tok) || strings.Contains(fileNorm, tok) {
				anchorHit = true
			}
		}
		if allLHS && anchorHit {
			return true
		}
	}

	matchedASCII := 0
	for _, tok := range inv.domainASCIITokens {
		if strings.Contains(gapNorm, tok) || strings.Contains(fileNorm, tok) {
			matchedASCII++
		}
	}

	if len(inv.cjkBigrams) >= 3 && matchedCJK >= 3 && cjkRatio >= 0.5 {
		return true
	}
	if matchedASCII >= 2 && (len(inv.cjkBigrams) == 0 || matchedCJK >= 1) {
		return true
	}
	if matchedASCII >= 1 && matchedCJK >= 2 {
		return true
	}
	return false
}

func resolveFindingWithBusinessInvariants(finding models.Finding, invariants []string) (findingEvidenceDecision, []string, bool) {
	if len(invariants) == 0 {
		return findingEvidenceDecision{}, nil, false
	}
	if normalizeAgentVerificationStatus(finding.VerificationStatus) != "needs_review" {
		return findingEvidenceDecision{}, nil, false
	}
	status := strings.ToLower(strings.TrimSpace(finding.Status))
	if status == "false_positive" || status == "ignored" {
		return findingEvidenceDecision{}, nil, false
	}
	// Never weaken automated_verification_incomplete, rejection_integrity,
	// unverified blind-review proof gaps, deferred batches, or missing scan source.
	if findingHasAutomatedVerificationFailure(finding) {
		return findingEvidenceDecision{}, nil, false
	}
	if _, reopened := findingMetadataObject(finding.FindingMetadata)["rejection_integrity"]; reopened {
		return findingEvidenceDecision{}, nil, false
	}
	if len(findingSourceNotInScanFiles(finding)) > 0 {
		return findingEvidenceDecision{}, nil, false
	}
	if strings.Contains(finding.MissingEvidence, "independent_confirmation_evidence_incomplete") ||
		containsAnyString(parseFindingStringList(finding.MissingEvidence), "analyzer_budget_deferred") {
		return findingEvidenceDecision{}, nil, false
	}

	rawMissing := parseFindingStringList(finding.MissingEvidence)
	type policyGap struct {
		category string
		body     string
	}
	var gaps []policyGap
	for _, item := range rawMissing {
		if strings.TrimSpace(item) == "" || isEvidenceContractReviewPlaceholder(item) {
			continue
		}
		cat, body, ok := classifyPolicyEvidenceGap(item)
		if !ok {
			return findingEvidenceDecision{}, nil, false
		}
		gaps = append(gaps, policyGap{category: cat, body: body})
	}
	if len(gaps) == 0 {
		return findingEvidenceDecision{}, nil, false
	}

	parsedInvs := make([]parsedBusinessInvariant, 0, len(invariants))
	for _, inv := range invariants {
		parsed := parseDeclaredBusinessInvariant(inv)
		if parsed.polarity != "" && parsed.cleanNorm != "" {
			parsedInvs = append(parsedInvs, parsed)
		}
	}
	if len(parsedInvs) == 0 {
		return findingEvidenceDecision{}, nil, false
	}

	hasConcreteAnchor := strings.TrimSpace(finding.FilePath) != "" &&
		finding.LineNumber > 0 &&
		(strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != "")

	var matchedInvariants []string
	anyConfirmed := false
	for _, g := range gaps {
		gapMatched := false
		for _, inv := range parsedInvs {
			if inv.polarity == "confirmed" && !hasConcreteAnchor {
				continue
			}
			if invariantTopicMatchesGap(inv, g.category, g.body, finding) {
				gapMatched = true
				matchedInvariants = appendUniqueFindingString(matchedInvariants, inv.raw)
				if inv.polarity == "confirmed" {
					anyConfirmed = true
				}
			}
		}
		if !gapMatched {
			return findingEvidenceDecision{}, nil, false
		}
	}

	if anyConfirmed {
		return findingEvidenceDecision{
			Action: "confirmed",
			Reason: "项目已配置业务/部署不变量明确要求该安全约束（" + strings.Join(matchedInvariants, "；") + "），结合当前源码证据收敛为已确认漏洞。",
		}, matchedInvariants, true
	}
	return findingEvidenceDecision{
		Action:        "false_positive",
		Reason:        "项目已配置业务/部署不变量明确接受该行为或声明外部安全边界满足（" + strings.Join(matchedInvariants, "；") + "），待复核缺口已按项目策略收敛关闭。",
		ConfidenceCap: 0.35,
	}, matchedInvariants, true
}

func applyBusinessInvariantResolution(finding models.Finding, decision findingEvidenceDecision, matchedInvariants []string) models.Finding {
	contractAction := "false_positive"
	if decision.Action == "confirmed" {
		contractAction = "pass"
		finding.Status = "confirmed"
		finding.VerificationStatus = "confirmed"
		finding.IsVerified = true
		if finding.Confidence < 0.85 {
			finding.Confidence = 0.85
		}
	} else {
		finding.Status = "false_positive"
		finding.VerificationStatus = "rejected"
		finding.IsVerified = false
		finding.FixCode = ""
		if decision.ConfidenceCap > 0 && finding.Confidence > decision.ConfidenceCap {
			finding.Confidence = decision.ConfidenceCap
		}
	}
	finding.MissingEvidence = "[]"
	finding = ApplyFindingEvidenceDecisionMetadata(finding, contractAction, decision.Reason, nil)
	meta := parseFindingObject(finding.FindingMetadata)
	meta["business_invariant_resolution"] = map[string]interface{}{
		"resolved":           true,
		"action":             decision.Action,
		"matched_invariants": matchedInvariants,
	}
	finding.FindingMetadata = marshalFindingObject(meta)
	note := findingEvidenceContractNote(findingEvidenceDecision{
		Action: contractAction,
		Reason: decision.Reason,
	})
	if strings.TrimSpace(note) == "" {
		note = decision.Reason
	}
	finding.Description = appendTextBlock(finding.Description, note)
	finding.VerificationReason = appendTextBlock(finding.VerificationReason, note)
	if normalizeAgentVerificationStatus(finding.VerificationStatus) == "rejected" {
		finding = syncRejectedFindingEvidenceContract(finding)
	}
	return finding
}

func businessChainFactResolvedByInvariants(factText, dimension string, invariants []string) bool {
	if strings.TrimSpace(factText) == "" || len(invariants) == 0 {
		return false
	}
	synthetic := models.Finding{
		Description: dimension,
	}
	for _, raw := range invariants {
		inv := parseDeclaredBusinessInvariant(raw)
		if inv.polarity == "" || inv.cleanNorm == "" {
			continue
		}
		if invariantTopicMatchesGap(inv, "external_or_deployment", factText, synthetic) {
			return true
		}
	}
	return false
}
