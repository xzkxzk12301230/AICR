package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

func prepareSeedFindings(task *models.ScanTask, findings []models.Finding) []models.Finding {
	return mergeScanFindings(normalizeCandidateFindings(task, findings))
}

func finalizeQuickCandidateFindings(db *gorm.DB, task *models.ScanTask, sourcePrefix string, findings []models.Finding) ([]models.Finding, error) {
	if activeScanCancelled(task) {
		return nil, errScanCancelled
	}
	findings = filterFindingsBySelectedDimensions(task, findings)
	candidates := prepareSeedFindings(task, findings)
	if len(candidates) == 0 {
		return nil, nil
	}
	candidates = prefixSourceFindings(db, candidates, sourcePrefix)
	candidates = applyFindingEvidenceContract(candidates)
	var err error
	candidates, _, err = applyExactAutomatedVerdictKnowledge(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applyFindingReviewKnowledge(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applyFindingSuppressionRules(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applySimilarFalsePositiveSuppression(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates, err = applyFindingEvidenceBreakdown(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates = restoreToolFindingPresentations(candidates)
	candidates = syncRejectedFindingsEvidenceContract(candidates)
	candidates, err = generateScanFindingRepairs(db, task, candidates)
	if err != nil {
		return nil, err
	}
	return saveFinalFindings(db, task, candidates)
}
func prepareCandidateFindings(db *gorm.DB, task *models.ScanTask, codePath string, findings []models.Finding) []models.Finding {
	if len(findings) == 0 || activeScanCancelled(task) {
		return nil
	}
	candidates := normalizeCandidateFindings(task, findings)
	if activeScanCancelled(task) {
		return nil
	}
	candidates = validateFindingsWithSandbox(db, task, codePath, candidates)
	if activeScanCancelled(task) {
		return nil
	}
	// Code-SAG works on logical candidates, not duplicate copies from rule,
	// sandbox, and AI sources. Agent scans normally completed this stage before
	// Analyzer so running it again here would rebuild the same graph and could
	// make wall-clock load affect results. Legacy/resumed tasks without the
	// pre-analysis checkpoint retain the finalization fallback.
	candidates = mergeScanFindings(candidates)
	recordAgentFindingSetCheckpoint(db, task, "verification", "pre_code_sag", candidates)
	if !agentPreAnalysisCodeSagComplete(db, task) {
		candidates = enrichFindingsWithCodeSAG(db, task, codePath, candidates)
		candidates = mergeScanFindings(candidates)
		recordAgentFindingSetCheckpoint(db, task, "verification", "post_code_sag", candidates)
	} else if scanLLMExecutionMode(task) == "stability" {
		recordAgentFindingSetCheckpoint(db, task, "verification", "post_code_sag", candidates)
	}

	return candidates
}

func findingChainNodeTotal(findings []models.Finding) int {
	total := 0
	for _, finding := range findings {
		total += chainNodeCount(finding.ChainNodes)
	}
	return total
}

func agentPreAnalysisCodeSagComplete(db *gorm.DB, task *models.ScanTask) bool {
	if db == nil || task == nil || task.ScanType != "agent" || strings.TrimSpace(task.ID) == "" {
		return false
	}
	var count int64
	if err := db.Model(&models.AgentCheckpoint{}).
		Where("task_id = ? AND agent_id = ? AND phase = ?", task.ID, "code_sag_pre_analysis", "verification").
		Count(&count).Error; err != nil {
		return false
	}
	return count > 0
}

func finalizeCandidateFindings(db *gorm.DB, task *models.ScanTask, codePath, sourcePrefix string, findings []models.Finding) ([]models.Finding, error) {
	if activeScanCancelled(task) {
		return nil, errScanCancelled
	}
	findings = filterFindingsBySelectedDimensions(task, findings)
	// Deterministic part of tool triage for paths where the AI stage did not
	// run (or failed); idempotent when it already ran.
	var triageFiles []string
	if findingsNeedDependencyReachability(findings) {
		triageFiles, _ = collectFiles(codePath, "", task.Config)
	}
	findings, _ = triageDeterministicToolFindings(codePath, triageFiles, findings, toolTriageOptions{})
	if triageFiles == nil {
		triageFiles, _ = collectFiles(codePath, "", task.Config)
	}
	noopSanitizers := buildNoopSanitizerIndex(codePath, triageFiles)
	candidates := prepareCandidateFindings(db, task, codePath, findings)
	if len(candidates) == 0 || activeScanCancelled(task) {
		if activeScanCancelled(task) {
			return nil, errScanCancelled
		}
		return nil, nil
	}
	candidates = arbitrateConflictingMergedFindings(activeScanContext(task.ID), db, task, codePath, candidates, nil)
	// Re-derive claimed flows from the original source before the evidence
	// contract and persistence (paths are still repository-relative here).
	proofModels := loadSecurityModelLibrary(db, task.ProjectID, codePath)
	candidates, _ = applyAnalystPathRules(candidates, proofModels)
	var proofCounts map[string]int
	candidates, proofCounts = applyChainProofs(codePath, candidates, proofModels, noopSanitizers)
	if len(proofCounts) > 0 {
		recordAgentCheckpoint(db, task.ID, "chain_proof", "Deterministic Chain Proof", "verification", proofCounts[proofStatusVerified], map[string]interface{}{"version": chainProofVersion, "counts": proofCounts})
		if proofCounts["downgraded"] > 0 {
			recordScanNotice(db, task, fmt.Sprintf("确定性链路检查将 %d 个模型确认的发现降为待复核：引用节点不在源码中、经过净化函数或函数内无数据流；断点已写入缺失证据。", proofCounts["downgraded"]))
		}
	}
	var integrityCounts map[string]int
	candidates, integrityCounts = applyRejectionIntegrityGuard(codePath, candidates, noopSanitizers)
	if integrityCounts["reopened"] > 0 {
		recordAgentCheckpoint(db, task.ID, "rejection_integrity", "Rejection Integrity Guard", "verification", integrityCounts["reopened"], map[string]interface{}{"policy": rejectionIntegrityPolicy, "counts": integrityCounts, "noop_sanitizers": len(noopSanitizers.facts())})
		recordScanNotice(db, task, fmt.Sprintf("驳回完整性检查重新打开 %d 个模型驳回的候选：附近源码含面向审计模型的指令 %d 个、仅以注释作为防御 %d 个、引用了空操作净化函数 %d 个。", integrityCounts["reopened"], integrityCounts[rejectionReasonInjection], integrityCounts[rejectionReasonCommentGuard], integrityCounts[rejectionReasonNoopDefense]))
	}
	// Archive complete function/config repair source only after rejection-integrity
	// reopening, skipping definitively rejected false positives to save disk I/O and heap.
	for index := range candidates {
		status := strings.ToLower(strings.TrimSpace(candidates[index].Status))
		if status == "false_positive" || status == "ignored" || normalizeAgentVerificationStatus(candidates[index].VerificationStatus) == "rejected" {
			continue
		}
		candidates[index] = archiveFindingRepairSource(codePath, candidates[index])
	}
	candidates = prefixSourceFindings(db, candidates, sourcePrefix)
	if activeScanCancelled(task) {
		return nil, errScanCancelled
	}
	evidencePolicy := agentAutomatedEvidenceReviewPolicy(db, task)
	autoRejectEligible := 0
	for _, finding := range candidates {
		if evidencePolicy.autoRejectUnprovenForFinding(finding) {
			autoRejectEligible++
		}
	}
	log.Printf("[Scan %s] final evidence gate started: auto_reject_unproven=%t source_scope_complete=%t candidate_auto_reject_eligible=%d/%d uncovered_source_files=%d",
		task.ID, evidencePolicy.AutoRejectUnproven, evidencePolicy.SourceScopeComplete,
		autoRejectEligible, len(candidates), len(evidencePolicy.UncoveredSourceFiles))
	isStabilityMode := scanLLMExecutionMode(task) == "stability"
	candidates = applyFindingEvidenceContractWithPolicy(candidates, evidencePolicy)
	if isStabilityMode {
		recordAgentFindingSetCheckpoint(db, task, "verification", "final_evidence_contract", candidates)
	}
	var err error
	if !isStabilityMode {
		var cacheStats exactVerdictCacheStats
		candidates, cacheStats, err = applyExactAutomatedVerdictKnowledge(db, task, candidates)
		if err != nil {
			return nil, err
		}
		if cacheStats.Eligible > 0 {
			recordAgentCheckpoint(db, task.ID, "verdict_cache", "P2 Exact Verdict Cache", "verification", cacheStats.Matched, map[string]interface{}{
				"eligible": cacheStats.Eligible, "matched": cacheStats.Matched,
				"confirmed": cacheStats.Confirmed, "rejected": cacheStats.Rejected,
				"source_fingerprint": scanTaskSourceFingerprint(task),
			})
		}
	} else {
		recordAgentCheckpoint(db, task.ID, "verdict_cache", "Stability Mode", "verification", 0, map[string]interface{}{
			"execution_mode": "stability", "exact_verdict_cache_disabled": true,
		})
		recordAgentFindingSetCheckpoint(db, task, "verification", "final_exact_verdict_cache", candidates)
	}
	candidates, err = applyFindingReviewKnowledge(db, task, candidates)
	if err != nil {
		return nil, err
	}
	if isStabilityMode {
		recordAgentFindingSetCheckpoint(db, task, "verification", "final_review_knowledge", candidates)
	}
	candidates, err = applyFindingSuppressionRules(db, task, candidates)
	if err != nil {
		return nil, err
	}
	if isStabilityMode {
		recordAgentFindingSetCheckpoint(db, task, "verification", "final_suppression_rules", candidates)
	}
	candidates, err = applySimilarFalsePositiveSuppression(db, task, candidates)
	if err != nil {
		return nil, err
	}
	if isStabilityMode {
		recordAgentFindingSetCheckpoint(db, task, "verification", "final_similar_suppression", candidates)
	}
	candidates, err = applyFindingEvidenceBreakdown(db, task, candidates)
	if err != nil {
		return nil, err
	}
	candidates = restoreToolFindingPresentations(candidates)
	candidates = syncRejectedFindingsEvidenceContract(candidates)
	recordAgentFindingSetCheckpoint(db, task, "verification", "pre_persistence", candidates)
	candidates, err = generateScanFindingRepairs(db, task, candidates)
	if err != nil {
		return nil, err
	}
	saved, err := saveFinalFindings(db, task, candidates)
	if err != nil {
		return nil, err
	}
	recordUnfinishedEvidenceWarning(db, task, saved)
	return saved, nil
}

// Count unfinished automated evidence on the set that is actually saved. The
// exact verdict cache, review knowledge and suppression rules run after the
// evidence contract and can close a candidate; on 2026-10-13 a Java scan
// warned about 3 unfinished candidates that were all closed before saving.
func recordUnfinishedEvidenceWarning(db *gorm.DB, task *models.ScanTask, candidates []models.Finding) {
	blockedCandidates := make([]models.Finding, 0)
	externalRuleOnly := 0
	for _, candidate := range candidates {
		if normalizeAgentVerificationStatus(candidate.VerificationStatus) != "needs_review" {
			continue
		}
		trace := recoveryTraceFromMetadata(candidate.FindingMetadata)
		if isExternalOrRuleBoundaryOnly(candidate, trace) {
			externalRuleOnly++
			continue
		}
		if automatedEvidenceUnfinished(candidate) {
			blockedCandidates = append(blockedCandidates, candidate)
		}
	}
	if len(blockedCandidates) > 0 {
		recordScanWarning(db, task, fmt.Sprintf("%d 个候选的自动补证尚未完成：%s。这些候选不是已确认漏洞，也不能按误报处理；请按补证轨迹区分检索缺口与执行失败。", len(blockedCandidates), automatedEvidenceGapSummary(blockedCandidates)))
	}
	if externalRuleOnly > 0 {
		recordScanNotice(db, task, fmt.Sprintf("%d 个待复核候选的本地代码链路已核查完毕，剩余待确认项为业务规则或部署/外部依赖边界", externalRuleOnly))
	}
	// Source the upload never contained cannot be retrieved by a rerun; say
	// what is missing instead of reporting an unfinished automated stage.
	sourceGaps, missingFiles := 0, []string{}
	for _, candidate := range candidates {
		if normalizeAgentVerificationStatus(candidate.VerificationStatus) != "needs_review" {
			continue
		}
		if files := findingSourceNotInScanFiles(candidate); len(files) > 0 {
			sourceGaps++
			for _, file := range files {
				missingFiles = appendUniqueString(missingFiles, file)
			}
		}
	}
	if sourceGaps > 0 {
		sort.Strings(missingFiles)
		shown := missingFiles[:min(3, len(missingFiles))]
		more := ""
		if len(missingFiles) > len(shown) {
			more = fmt.Sprintf(" 等 %d 个文件", len(missingFiles))
		}
		recordScanNotice(db, task, fmt.Sprintf("%d 个候选依赖本次扫描源码中不存在的文件（%s%s）：所在模块没有该类型源码，重跑无法补齐。请补充上传这部分源码后重新扫描；这些候选保留为待复核，不是已确认漏洞，也不按误报处理。", sourceGaps, strings.Join(shown, "、"), more))
	}
}

func automatedEvidenceUnfinished(finding models.Finding) bool {
	return normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review" && findingHasAutomatedVerificationFailure(finding)
}

func isExternalOrRuleBoundaryOnly(finding models.Finding, trace *ai.EvidenceRecoveryTrace) bool {
	if trace == nil || trace.Blocked || len(findingSourceNotInScanFiles(finding)) > 0 {
		return false
	}
	switch strings.TrimSpace(trace.StopReason) {
	case "request_failed", "queue_retry_exhausted", "invalid_output", "incomplete_verification_fields",
		"request_budget_exhausted", "input_budget_exhausted", "no_new_evidence_after_compaction",
		"round_limit", "no_unattempted_targets", "progress_stalled", "integrity_repair_incomplete",
		"no_new_evidence", ai.EvidenceStopSourceNotInScan:
		return false
	}
	reason := strings.ToLower(strings.Join([]string{finding.VerificationReason, finding.Description}, "\n"))
	if textContainsAny(reason,
		"analyzer llm 请求失败", "analyzer 批次执行失败", "analyzer 未返回该候选项",
		"确认 agent 请求失败", "confirmer 并行执行失败", "confirmer 未返回判定结果",
		"确认 agent 的判定输出无效") {
		return false
	}
	matchedExternal := false
	for _, gap := range trace.RemainingGaps {
		if strings.TrimSpace(gap) == "" {
			continue
		}
		if !isExternalOrUnmountedGapToken(gap) {
			return false
		}
		matchedExternal = true
	}
	for _, gap := range parseFindingStringList(finding.MissingEvidence) {
		if strings.TrimSpace(gap) == "" {
			continue
		}
		if isEvidenceContractReviewPlaceholder(gap) {
			continue
		}
		if !isExternalOrUnmountedGapToken(gap) {
			return false
		}
		matchedExternal = true
	}
	return matchedExternal
}

func isExternalOrUnmountedGapToken(raw string) bool {
	normalized := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(raw)))
	if normalized == "" {
		return false
	}
	if strings.Contains(normalized, "unmounted_entrypoint") {
		return true
	}
	for _, prefix := range []string{"business_rule", "runtime_configuration", "cross_repository"} {
		if normalized == prefix || strings.HasPrefix(normalized, prefix+":") || strings.HasPrefix(normalized, prefix+"_") {
			return true
		}
	}
	return false
}

func isEvidenceContractReviewPlaceholder(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "file", "line", "code snippet", "verified source-to-sink flow",
		"business entry/object-or-state/sensitive-effect chain",
		"global control and counterexample inspection",
		"context support", "code or scanner evidence":
		return true
	default:
		return false
	}
}

func filterFindingsBySelectedDimensions(task *models.ScanTask, findings []models.Finding) []models.Finding {
	if task == nil || len(findings) == 0 {
		return findings
	}
	selected := selectedScanDimensions(task.Config)
	if len(selected) == len(supportedScanDimensions) {
		return findings
	}
	filtered := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		dimension := normalizeFindingDimension(finding.Dimension, finding.Category)
		if selected[dimension] {
			filtered = append(filtered, finding)
		}
	}
	return filtered
}
func ensureFindingChainNodes(finding models.Finding) string {
	if !findingNeedsSourceFlow(finding) {
		return "[]"
	}
	finding = guardCandidateResources(finding)
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	if len(nodes) == 0 {
		nodes = chainNodesFromDataFlow(finding.DataFlow, finding.FilePath, finding.LineNumber, finding.FunctionCode, estimatedFunctionStartLine(finding))
	}
	functionStartLine := estimatedFunctionStartLine(finding)
	for index := range nodes {
		nodes[index].FilePath = firstNonEmpty(nodes[index].FilePath, finding.FilePath)
		if nodes[index].Line < 1 {
			nodes[index].Line = finding.LineNumber
		}
		if strings.TrimSpace(nodes[index].FunctionCode) == "" {
			nodes[index].FunctionCode = finding.FunctionCode
			nodes[index].FunctionStartLine = functionStartLine
		}
	}
	nodes = repairFindingNodeEvidenceFromSource(nodes)
	inferred := inferFunctionChainNodes(finding.FunctionCode, functionStartLine, finding.FilePath, finding.LineNumber)
	nodes = completeFindingChainNodes(nodes, inferred)
	key, _ := findingTaxonomy(finding)
	nodes = repairFindingSinkNodes(nodes, inferred, key)
	nodes = validateFindingChainNodes(nodes, finding.FunctionCode, functionStartLine, finding.FilePath, finding.LineNumber)
	return agentChainNodesJSON(nodes)
}

func estimatedFunctionStartLine(finding models.Finding) int {
	if strings.TrimSpace(finding.FunctionCode) == "" || finding.LineNumber < 1 {
		return max(1, finding.LineNumber)
	}
	linePattern := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(fmt.Sprintf("%d", finding.LineNumber)) + `\s*\|\s*(.*)$`)
	match := linePattern.FindStringSubmatch(finding.CodeSnippet)
	if len(match) < 2 {
		return finding.LineNumber
	}
	target := normalizeSourceText(match[1])
	for index, line := range strings.Split(strings.ReplaceAll(finding.FunctionCode, "\r\n", "\n"), "\n") {
		if source := normalizeSourceText(line); source != "" && source == target {
			return max(1, finding.LineNumber-index)
		}
	}
	return finding.LineNumber
}
func normalizeCandidateFindings(task *models.ScanTask, findings []models.Finding) []models.Finding {
	return normalizeCandidateFindingsObserved(task, findings, nil)
}
func normalizeCandidateFindingsObserved(task *models.ScanTask, findings []models.Finding, progress func(int)) []models.Finding {
	normalized := make([]models.Finding, 0, len(findings))
	for i, finding := range findings {
		if progress != nil {
			progress(i)
		} // all preceding inputs, including filtered ones, are finished
		finding = guardCandidateResources(finding)
		finding = RestoreToolFindingPresentation(finding)
		if strings.TrimSpace(finding.FilePath) == "" && strings.TrimSpace(finding.Title) == "" {
			continue
		}
		finding.ID = ""
		if task != nil {
			finding.ScanTaskID = task.ID
			finding.ProjectID = task.ProjectID
		}
		finding.FilePath = normalizeRelativePath(finding.FilePath)
		finding.Severity = normalizeRuleSeverity(finding.Severity)
		finding.Scanner = firstNonEmpty(finding.Scanner, "candidate")
		externalToolFinding := isExternalToolScanner(finding.Scanner)
		finding.Category = cleanFindingDisplayValue(finding.Category)
		finding.Title = cleanFindingDisplayValue(finding.Title)
		if !externalToolFinding {
			finding.Description = cleanFindingDisplayValue(finding.Description)
		}
		finding.CWE = normalizeCWEValue(finding.CWE)
		finding = normalizeFindingCWEIdentityPresentation(finding)
		aiGenerated := isAIGeneratedFinding(finding)
		if aiGenerated {
			scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
			if scanner == "candidate" || strings.HasPrefix(scanner, "aicr") {
				finding.Scanner = "ai_llm"
			}
		}
		if isGeneratedOrBundledSourceFinding(finding) {
			continue
		}
		if aiGenerated && findingHasNegativeIdentity(finding) {
			continue
		}
		if aiGenerated && ai.IsGenericFindingIdentity(finding.Category) {
			finding.Category = ""
		}
		if aiGenerated && ai.IsGenericFindingIdentity(finding.Title) {
			finding.Title = ""
		}
		if aiGenerated && ai.IsGenericFindingIdentity(finding.VulnerabilityType) {
			finding.VulnerabilityType = ""
		}
		key, label := findingTaxonomy(finding)
		inferredIdentity := localizedTaxonomyLabel(key, label, scanOutputLanguage(task))
		if aiGenerated {
			var canonical bool
			finding, canonical = canonicalizeAIFindingIdentity(finding)
			if !canonical {
				continue
			}
			inferredIdentity = finding.Title
		}
		finding.Category = firstNonEmpty(finding.Category, finding.Title, inferredIdentity)
		finding.Title = firstNonEmpty(finding.Title, finding.Category, inferredIdentity)
		// AI candidates must explain a concrete issue. A source location and a
		// syntactically valid line are evidence of code, not evidence of a flaw.
		if aiGenerated && (!findingHasSpecificIssueIdentity(finding) || strings.TrimSpace(finding.Description) == "") {
			continue
		}
		finding.Category = firstNonEmpty(finding.Category, localizedFindingCategory(scanOutputLanguage(task)))
		finding.Dimension = normalizeFindingDimension(finding.Dimension, finding.Category)
		finding.Title = firstNonEmpty(finding.Title, finding.Category, localizedFindingTitle(finding, scanOutputLanguage(task)))
		if !externalToolFinding {
			finding = localizeFindingText(finding, scanOutputLanguage(task))
		}
		if aiGenerated && !findingHasSpecificIssueIdentity(finding) {
			continue
		}
		finding.Status = firstNonEmpty(finding.Status, "open")
		finding.VerificationStatus = firstNonEmpty(normalizeAgentVerificationStatus(finding.VerificationStatus), "unverified")
		if strings.TrimSpace(finding.ChainNodes) == "" {
			finding.ChainNodes = "[]"
		}
		if finding.LineNumber < 0 {
			finding.LineNumber = 0
		}
		if finding.EndLine < finding.LineNumber {
			finding.EndLine = finding.LineNumber
		}
		if finding.Confidence <= 0 || finding.Confidence > 1 {
			finding.Confidence = 0.55
		}
		// 验证和清理 FixCode：如果不是实际代码则清空
		finding.FixCode = sanitizeFixCode(finding.FixCode, finding.FunctionCode)
		if finding.FixCode != "" && !fixCodeHasSourceEvidence(finding.FixCode, finding.FunctionCode, finding.CodeSnippet) {
			finding.FixCode = ""
		}
		if finding.FixCode == "" && !externalToolFinding && !strings.EqualFold(finding.Status, "false_positive") && !strings.EqualFold(finding.VerificationStatus, "rejected") {
			finding.FixCode = defaultFixCode(models.AuditRule{Category: finding.Category, Name: finding.Title, CWE: finding.CWE}, finding.FunctionCode, finding.CodeSnippet)
		}
		finding.POC = sanitizePOC(finding.POC)
		if strings.TrimSpace(finding.POC) == "" && !isExternalToolScanner(finding.Scanner) {
			finding.POC = verificationMethodForFinding(finding, scanOutputLanguage(task))
		}
		// 如果 DataFlow 为空，使用默认数据流
		if strings.TrimSpace(finding.DataFlow) == "" && !isExternalToolScanner(finding.Scanner) {
			finding.DataFlow = defaultDataFlowDetailed(
				finding.Category,
				finding.Title,
				finding.FilePath,
				finding.LineNumber,
				firstNonEmpty(finding.FunctionCode, finding.CodeSnippet),
			)
		}
		finding.ChainNodes = ensureFindingChainNodes(finding)
		finding = PrepareFindingForDetail(finding)
		finding = RestoreToolFindingPresentation(finding)
		normalized = append(normalized, finding)
	}
	if progress != nil {
		progress(len(findings))
	}
	return normalized
}

func findingNeedsConflictArbitration(f models.Finding) bool {
	meta := findingMetadataObject(f.FindingMetadata)
	return metadataBool(meta, "conflict_arbitration_required")
}

func countUnresolvedConflictGapTokens(raw interface{}) int {
	var items []string
	switch typed := raw.(type) {
	case []string:
		items = typed
	case []interface{}:
		for _, v := range typed {
			items = append(items, fmt.Sprint(v))
		}
	}
	count := 0
	for _, g := range items {
		lower := strings.ToLower(strings.TrimSpace(g))
		if lower == "" {
			continue
		}
		if textContainsAny(lower, "inventory_not_found", "local_lookup_unresolved", "reference_not_found", "automated_verification_incomplete", "round_limit") {
			count++
		}
	}
	return count
}

func collectConflictArbitrationNodeSnippets(codePath string, finding models.Finding, meta map[string]interface{}) string {
	nodesRaw := firstNonEmpty(fmt.Sprint(meta["conflict_chain_nodes"]), finding.ChainNodes)
	nodes := modelChainNodesToAgent(nodesRaw)
	seen := map[string]bool{}
	var sections []string
	for _, node := range nodes {
		fp := normalizeRelativePath(firstNonEmpty(node.FilePath, finding.FilePath))
		if fp == "" {
			continue
		}
		key := fmt.Sprintf("%s:%d", fp, node.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		excerpt := strings.TrimSpace(firstNonEmpty(node.FunctionCode, node.Evidence))
		if strings.TrimSpace(codePath) != "" && node.Line > 0 {
			absPath := filepath.Join(codePath, filepath.FromSlash(fp))
			if raw, err := os.ReadFile(absPath); err == nil {
				lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
				if snip, _ := codeSnippet(lines, node.Line, 6); strings.TrimSpace(snip) != "" {
					excerpt = snip
				}
			}
		}
		if excerpt != "" {
			sections = append(sections, fmt.Sprintf("[%s] %s:%d\n%s", firstNonEmpty(node.Role, "node"), fp, node.Line, truncateUTF8Bytes(excerpt, 2048)))
		}
		if len(sections) >= 8 {
			break
		}
	}
	return strings.Join(sections, "\n\n")
}

func offlineDeterministicConflictVerdict(finding models.Finding, meta map[string]interface{}) (string, string) {
	confirmedReason := strings.TrimSpace(fmt.Sprint(meta["conflict_confirmed_reason"]))
	rejectedReason := strings.TrimSpace(fmt.Sprint(meta["conflict_rejected_reason"]))
	if confirmedReason == "<nil>" {
		confirmedReason = ""
	}
	if rejectedReason == "<nil>" {
		rejectedReason = ""
	}
	confirmedGaps := countUnresolvedConflictGapTokens(meta["conflict_confirmed_unresolved_gaps"])
	rejectedGaps := countUnresolvedConflictGapTokens(meta["conflict_rejected_unresolved_gaps"])
	if rejectedGaps == 0 && confirmedGaps > 0 {
		return "rejected", firstNonEmpty(rejectedReason, "冲突终局裁决：驳回方已完成无缺口本地源码核验，确认方仍存在未闭合检索缺口。")
	}
	if confirmedGaps == 0 && rejectedGaps > 0 {
		return "confirmed", firstNonEmpty(confirmedReason, "冲突终局裁决：确认方已完成无缺口本地源码链路核验，驳回方存在未闭合检索缺口。")
	}

	confirmedTier := jsonIntWithFallback(meta["conflict_confirmed_tier"], 2)
	rejectedTier := jsonIntWithFallback(meta["conflict_rejected_tier"], 2)
	rejectedHasConcreteCounterproof := textContainsAny(strings.ToLower(rejectedReason),
		"override", "overridden", "methods.", "覆盖", "重写",
		"unmounted", "未挂载", "dead code", "死代码", "0 callers", "0 处静态路由", "0 处跨文件调用",
		"parameterized", "参数化", "allowlist", "whitelist", "白名单", "joi.", "schema.validate",
	)
	if rejectedHasConcreteCounterproof && rejectedTier >= confirmedTier {
		return "rejected", firstNonEmpty(rejectedReason, "冲突终局裁决：源码反例证明该路径已被具体控制器覆盖、未挂载或存在有效防护。")
	}
	if confirmedTier > rejectedTier {
		return "confirmed", firstNonEmpty(confirmedReason, "冲突终局裁决：独立盲审级源码链路证明优先于低层级驳回。")
	}
	if rejectedTier > confirmedTier {
		return "rejected", firstNonEmpty(rejectedReason, "冲突终局裁决：独立盲审级源码反证优先于低层级确认。")
	}
	confirmedNodesRaw := strings.TrimSpace(fmt.Sprint(meta["conflict_confirmed_chain_nodes"]))
	rejectedNodesRaw := strings.TrimSpace(fmt.Sprint(meta["conflict_rejected_chain_nodes"]))
	if chainNodeCount(confirmedNodesRaw) > chainNodeCount(rejectedNodesRaw) && !rejectedHasConcreteCounterproof {
		return "confirmed", firstNonEmpty(confirmedReason, "冲突终局裁决：确认方提供了更完整的跨节点源码传播链证据。")
	}
	if rejectedHasConcreteCounterproof || rejectedReason != "" {
		return "rejected", firstNonEmpty(rejectedReason, "冲突终局裁决：源码反例推翻了未闭合假设。")
	}
	return "confirmed", firstNonEmpty(confirmedReason, "冲突终局裁决：确认方源码链路成立。")
}

func parseConflictArbitrationLLMVerdict(raw string) (string, string, bool) {
	cleaned := strings.TrimSpace(raw)
	if start := strings.Index(cleaned, "{"); start >= 0 {
		if end := strings.LastIndex(cleaned, "}"); end > start {
			cleaned = cleaned[start : end+1]
		}
	}
	var payload struct {
		Verdict string `json:"verdict"`
		Status  string `json:"status"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal([]byte(cleaned), &payload) != nil {
		return "", "", false
	}
	v := normalizeAgentVerificationStatus(firstNonEmpty(payload.Verdict, payload.Status))
	if v != "confirmed" && v != "rejected" {
		return "", "", false
	}
	return v, strings.TrimSpace(payload.Reason), true
}

func arbitrateConflictingMergedFindings(
	ctx context.Context,
	db *gorm.DB,
	task *models.ScanTask,
	codePath string,
	findings []models.Finding,
	explicitAdapter ai.LLMAdapter,
) []models.Finding {
	hasConflict := false
	for i := range findings {
		if findingNeedsConflictArbitration(findings[i]) {
			hasConflict = true
			break
		}
	}
	if !hasConflict {
		return findings
	}
	if ctx == nil {
		ctx = context.Background()
	}
	adapter := explicitAdapter
	if adapter == nil && db != nil && task != nil {
		llmRuntime := ai.EffectiveRuntimeConfig(db, task.UserID)
		if ai.RuntimeConfigAvailable(llmRuntime) {
			agentRuntime := ai.AgentRuntimeConfig(llmRuntime)
			agentRuntime.Model = firstNonEmpty(agentRuntime.ConfirmerModel, agentRuntime.AnalyzerModel, agentRuntime.Model)
			adapter = ai.NewAdapterWithRuntimeConfig(agentRuntime)
		}
	}

	resolvedCount := 0
	for i := range findings {
		if !findingNeedsConflictArbitration(findings[i]) {
			continue
		}
		meta := findingMetadataObject(findings[i].FindingMetadata)
		functionSrc := strings.TrimSpace(firstNonEmpty(findings[i].FunctionCode, findings[i].CodeSnippet))
		if functionSrc == "" && strings.TrimSpace(codePath) != "" && strings.TrimSpace(findings[i].FilePath) != "" {
			absPath := filepath.Join(codePath, filepath.FromSlash(normalizeRelativePath(findings[i].FilePath)))
			if raw, err := os.ReadFile(absPath); err == nil {
				lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
				functionSrc = hydratedSinkFunctionCode(findings[i].FilePath, absPath, string(raw), lines, max(1, findings[i].LineNumber))
			}
		}
		confirmedReason := strings.TrimSpace(fmt.Sprint(meta["conflict_confirmed_reason"]))
		rejectedReason := strings.TrimSpace(fmt.Sprint(meta["conflict_rejected_reason"]))
		nodeSnippets := collectConflictArbitrationNodeSnippets(codePath, findings[i], meta)

		verdict, reason, mode := "", "", "deterministic_tiebreak"
		if adapter != nil {
			callCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
			messages := []ai.Message{
				{
					Role:    "system",
					Content: "你是独立终局安全仲裁器（Conflict Arbitrator）。同一源码位置出现了 confirmed 与 rejected 的冲突结论。请严格核对下方真实函数源码与双方调用链节点：若路由未挂载、被具体控制器方法覆盖（override）、或存在有效类型/权限/参数化防护，必须输出 rejected；仅当外部可控输入真实可达该汇点且无有效防护时输出 confirmed。禁止输出 needs_review，仅输出严格 JSON：{\"verdict\":\"confirmed\"|\"rejected\",\"reason\":\"基于源码行号的终局裁决理由\"}。",
				},
				{
					Role: "user",
					Content: fmt.Sprintf(
						"候选位置: %s:%d (%s %s)\n\n[确认方理由]\n%s\n\n[驳回方理由]\n%s\n\n[目标函数源码]\n%s\n\n[双方关联调用链节点源码]\n%s",
						findings[i].FilePath, findings[i].LineNumber, findings[i].CWE, findings[i].Title,
						confirmedReason, rejectedReason,
						truncateUTF8Bytes(functionSrc, 8192),
						truncateUTF8Bytes(nodeSnippets, 8192),
					),
				},
			}
			resp, err := adapter.Chat(callCtx, messages)
			cancel()
			if err == nil {
				if llmVerdict, llmReason, ok := parseConflictArbitrationLLMVerdict(resp); ok {
					verdict = llmVerdict
					reason = firstNonEmpty(llmReason, confirmedReason, rejectedReason)
					mode = "llm_blind_arbitration"
				}
			}
		}
		if verdict == "" {
			verdict, reason = offlineDeterministicConflictVerdict(findings[i], meta)
		}

		delete(meta, "conflict_arbitration_required")
		meta["conflict_arbitration"] = map[string]interface{}{
			"resolved": true,
			"verdict":  verdict,
			"mode":     mode,
		}
		findings[i].FindingMetadata = marshalFindingObject(meta)
		findings[i].VerificationStatus = verdict
		findings[i].VerificationReason = reason
		if mode == "llm_blind_arbitration" || strings.TrimSpace(findings[i].VerificationMethod) == "" {
			findings[i].VerificationMethod = "independent_blind_review"
		}
		findings[i].Status = statusWithVerification(findings[i].Status, verdict)
		findings[i].MissingEvidence = "[]"
		if verdict == "confirmed" {
			findings[i].IsVerified = true
			if findings[i].Confidence < 0.85 {
				findings[i].Confidence = 0.85
			}
		} else {
			findings[i].IsVerified = false
			findings[i].FixCode = ""
			if findings[i].Confidence > 0.35 {
				findings[i].Confidence = 0.35
			}
			findings[i] = syncRejectedFindingEvidenceContract(findings[i])
		}
		resolvedCount++
	}
	if resolvedCount > 0 && task != nil && strings.TrimSpace(task.ID) != "" {
		recordAgentCheckpoint(db, task.ID, "conflict_arbitration", "Conflict Arbitration", "verification", resolvedCount, map[string]interface{}{
			"resolved_conflicts": resolvedCount,
		})
	}
	return findings
}
