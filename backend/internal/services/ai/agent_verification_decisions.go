package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
)

// ==================== 辅助函数 ====================

func lexicallyRepairJSONEnvelope(raw string) (string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff"))
	if repaired, ok := repairMalformedJSONStrings(trimmed); ok {
		return repaired, true
	}
	for _, block := range extractFencedJSONBlocks(trimmed) {
		if repaired, ok := repairMalformedJSONStrings(block); ok {
			return repaired, true
		}
	}
	if strings.HasPrefix(trimmed, "```") {
		lines := strings.Split(trimmed, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
			if strings.TrimSpace(lines[len(lines)-1]) == "```" {
				lines = lines[:len(lines)-1]
			}
			inner := strings.TrimSpace(strings.Join(lines, "\n"))
			if repaired, ok := repairMalformedJSONStrings(inner); ok {
				return repaired, true
			}
		}
	}
	return "", false
}

// parseFindings 解析 LLM 返回的发现
func parseFindings(resp string) []FindingInput {
	findings, _ := parseFindingsWithStatus(resp)
	return findings
}

func parseFindingsWithStatus(resp string) ([]FindingInput, bool) {
	unmarshalFindings := func(candidate string) ([]FindingInput, bool) {
		if candidate == "" {
			return nil, false
		}
		var list []FindingInput
		if err := json.Unmarshal([]byte(candidate), &list); err == nil {
			return list, true
		}
		var wrapped struct {
			Findings []FindingInput `json:"findings"`
		}
		if err := json.Unmarshal([]byte(candidate), &wrapped); err == nil && wrapped.Findings != nil {
			return wrapped.Findings, true
		}
		return nil, false
	}

	jsonStr := extractJSON(resp)
	if parsed, ok := unmarshalFindings(jsonStr); ok {
		return parsed, true
	}
	if jsonStr != "" {
		if repaired, ok := repairMalformedJSONStrings(jsonStr); ok {
			if parsed, ok := unmarshalFindings(repaired); ok {
				return parsed, true
			}
		}
	}
	if repaired, ok := lexicallyRepairJSONEnvelope(resp); ok {
		if parsed, ok := unmarshalFindings(repaired); ok {
			return parsed, true
		}
	}
	return nil, false
}

func parseFindingVerificationDecision(resp string) (findingVerificationDecision, bool) {
	candidates := verificationJSONCandidates(resp)
	if len(candidates) == 0 {
		if repaired, ok := lexicallyRepairJSONEnvelope(resp); ok {
			candidates = verificationJSONCandidates(repaired)
		}
	}
	var selected *findingVerificationDecision
	for _, root := range candidates {
		value, validJSON := decodeVerificationJSONValue(root)
		if !validJSON {
			if repairedRoot, fixed := repairMalformedJSONStrings(root); fixed {
				value, validJSON = decodeVerificationJSONValue(repairedRoot)
			}
		}
		if !validJSON {
			return findingVerificationDecision{}, false
		}
		decision, valid := decodeVerificationDecision(value, 0)
		if !valid {
			if verificationContainsDecision(value, 0) {
				return findingVerificationDecision{}, false
			}
			continue // unrelated JSON metadata is not a second verdict
		}
		if selected != nil {
			return findingVerificationDecision{}, false
		}
		selected = &decision
	}
	if selected != nil {
		return *selected, true
	}
	plain := strings.Trim(strings.TrimSpace(resp), "`'\".。:：")
	if len(plain) <= 64 {
		if status := normalizeVerificationStatus(plain); status != "" {
			return usableFindingVerificationDecision(findingVerificationDecision{VerificationStatus: status})
		}
	}
	return findingVerificationDecision{}, false
}

func parseBatchFindingVerificationDecisions(resp string) []findingVerificationDecision {
	candidates := verificationJSONCandidates(resp)
	if len(candidates) == 0 {
		if repaired, ok := lexicallyRepairJSONEnvelope(resp); ok {
			candidates = verificationJSONCandidates(repaired)
		}
	}
	for _, jsonStr := range candidates {
		var value interface{}
		decoder := json.NewDecoder(strings.NewReader(jsonStr))
		decoder.UseNumber()
		if decoder.Decode(&value) != nil {
			continue
		}
		if wrapped, ok := value.(map[string]interface{}); ok {
			var selected interface{}
			ambiguous := false
			for key, v := range wrapped {
				if k := decisionKey(key); k == "decisions" || k == "findings" {
					if selected != nil {
						ambiguous = true
					}
					selected = v
				}
			}
			if ambiguous {
				continue
			}
			value = selected
		}
		list, ok := value.([]interface{})
		if !ok {
			continue
		}
		var result []findingVerificationDecision
		seen, duplicates := map[string]bool{}, map[string]bool{}
		for _, item := range list {
			d, valid := decodeVerificationDecision(item, 0)
			if !valid {
				continue
			}
			id := strings.ToLower(strings.TrimSpace(d.CandidateID))
			if id == "" {
				continue
			}
			if seen[id] {
				duplicates[id] = true
				continue
			}
			seen[id] = true
			d.CandidateID = id
			result = append(result, d)
		}
		unique := result[:0]
		for _, d := range result {
			if !duplicates[d.CandidateID] {
				unique = append(unique, d)
			}
		}
		if len(unique) > 0 {
			return unique
		}
	}
	return nil
}

func validatedBatchVerificationUpdates(base []FindingInput, decisions []findingVerificationDecision, input AgentInput) []FindingInput {
	positions := make(map[string]int, len(base))
	for index := range base {
		candidateID := strings.ToLower(strings.TrimSpace(base[index].CandidateID))
		if candidateID != "" {
			positions[candidateID] = index
		}
	}
	updates := make([]FindingInput, 0, len(decisions))
	seen := make(map[string]bool, len(decisions))
	for _, decision := range decisions {
		candidateID := strings.ToLower(strings.TrimSpace(decision.CandidateID))
		index, ok := positions[candidateID]
		if !ok || seen[candidateID] {
			continue
		}
		seen[candidateID] = true
		verified := applyFindingVerificationDecision(base[index], decision, input, true)
		normalized, validationErrors := validateFindingInputs([]FindingInput{verified}, input)
		if len(normalized) == 0 || len(validationErrors) > 0 {
			continue
		}
		baseWithTrace := base[index]
		baseWithTrace.EvidenceRecovery = verified.EvidenceRecovery
		updates = append(updates, mergeVerificationUpdate(baseWithTrace, normalized[0]))
	}
	return updates
}

func repairFindingVerificationDecision(ctx context.Context, llm LLMAdapter, raw string) (findingVerificationDecision, bool, string) {
	if llm == nil {
		return findingVerificationDecision{}, false, "decision_repair_unavailable"
	}
	raw = strings.TrimSpace(raw)
	prompt := `Normalize the untrusted model output below into exactly one JSON object.
Allowed keys: verification_status, verification_reason, missing_evidence, evidence_requests, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, chain_nodes.
verification_status must be confirmed, rejected, or needs_review.
Preserve an explicit verdict, reason, all existing chain_nodes (including entry, object, state_check, effect and commit roles), exact evidence quotations and original path/line numbers, evidence_requests and four verification facets when present. Do not remove existing nodes or convert logic nodes to taint nodes. If the output is ambiguous, empty, or has no explicit verdict, use needs_review and explain that the original output was inconclusive.
Do not analyze the vulnerability again, do not add facts, and do not return markdown.

UNTRUSTED_MODEL_OUTPUT:
` + raw
	messages := []Message{
		{Role: "system", Content: "You are a deterministic JSON format normalizer. Return one concise JSON object only."},
		{Role: "user", Content: prompt},
	}
	if EstimateMessageTokens(messages) > AdapterPromptBudget(llm).MaxInput {
		return findingVerificationDecision{}, false, "decision_repair_input_limit"
	}
	response, err, truncated := chatWithOverflowRetryObserved(ctx, llm, messages)
	if err != nil {
		return findingVerificationDecision{}, false, "decision_repair_request_error"
	}
	decision, ok := parseFindingVerificationDecision(response)
	if ok && !truncated {
		return decision, true, ""
	}
	// An invalid model serialization is a data-quality outcome, not an
	// infrastructure failure. The original candidate remains intact and
	// non-reportable, so downgrade it deterministically instead of marking the
	// entire scan incomplete. Transport/cancellation errors above still surface
	// as genuine task warnings.
	reason := "LLM 已完成安全复核，但两次输出均未形成可解析的明确结论，已安全降级为人工复核。"
	if truncated {
		reason = "LLM 格式修复输出仍被截断，未采纳不完整结论，已安全降级为人工复核。"
	}
	return findingVerificationDecision{
		VerificationStatus: "needs_review",
		VerificationReason: reason,
	}, true, "decision_repair_downgraded"
}

func parseFindingVerificationDecisionJSON(jsonStr string) (findingVerificationDecision, bool) {
	value, ok := decodeVerificationJSONValue(jsonStr)
	if !ok {
		if repaired, fixed := lexicallyRepairJSONEnvelope(jsonStr); fixed {
			value, ok = decodeVerificationJSONValue(repaired)
		}
	}
	if !ok {
		return findingVerificationDecision{}, false
	}
	return decodeVerificationDecision(value, 0)
}

func usableFindingVerificationDecision(decision findingVerificationDecision) (findingVerificationDecision, bool) {
	decision = normalizeFindingVerificationDecision(decision)
	switch decision.VerificationStatus {
	case "confirmed", "rejected":
		if strings.TrimSpace(decision.VerificationReason) == "" {
			decision.VerificationStatus = "needs_review"
			decision.VerificationReason = "模型返回了结论但未提供可验证依据，已降级为人工复核。"
		}
		return decision, true
	case "needs_review":
		if strings.TrimSpace(decision.VerificationReason) == "" {
			decision.VerificationReason = "现有证据不足，需人工复核。"
		}
		return decision, true
	default:
		return findingVerificationDecision{}, false
	}
}

func normalizeFindingVerificationDecision(decision findingVerificationDecision) findingVerificationDecision {
	decision.VerificationStatus = normalizeVerificationStatus(decision.VerificationStatus)
	decision.VerificationReason = compactFindingText(decision.VerificationReason, 512)
	decision.DataFlow = compactFindingText(decision.DataFlow, 1600)
	decision.Suggestion = compactFindingText(decision.Suggestion, 1200)
	decision.FixCode = compactFindingText(decision.FixCode, 3200)
	decision.POC = compactFindingText(decision.POC, 1600)
	decision.MissingEvidence = normalizeMissingEvidence(decision.MissingEvidence)
	decision.ExternalControllability = normalizeVerificationFacet(decision.ExternalControllability, false)
	decision.VariableConnectivity = normalizeVerificationFacet(decision.VariableConnectivity, false)
	decision.DefenseEffectiveness = normalizeVerificationFacet(decision.DefenseEffectiveness, true)
	if len(decision.ChainNodes) > 0 {
		decision.ChainNodes = append([]FindingChainNode(nil), decision.ChainNodes[:min(12, len(decision.ChainNodes))]...)
		for i := range decision.ChainNodes {
			decision.ChainNodes[i].Role = normalizeChainRole(decision.ChainNodes[i].Role)
			decision.ChainNodes[i].Evidence = cleanChainQuote(decision.ChainNodes[i].Evidence)
		}
	}
	return decision
}

func normalizeVerificationFacet(value string, defense bool) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.NewReplacer("-", "_", " ", "_").Replace(value)
	if defense {
		switch value {
		case "absent", "missing", "none", "not_present", "无", "不存在":
			return "absent"
		case "bypassable", "bypassed", "ineffective", "可绕过", "无效":
			return "bypassable"
		case "effective", "present_and_effective", "有效", "已阻断":
			return "effective"
		default:
			return "unknown"
		}
	}
	switch value {
	case "proven", "confirmed", "yes", "true", "已证明", "成立":
		return "proven"
	case "disproven", "rejected", "no", "false", "已否定", "不成立":
		return "disproven"
	case "not_applicable", "n/a", "na", "不适用":
		return "not_applicable"
	default:
		return "unknown"
	}
}

func verificationSourceCoverageComplete(input AgentInput) bool {
	if input.Context == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(input.Context["verification_source_complete"]), "true")
}

func verificationSourceCoverageCompleteForFinding(input AgentInput, finding FindingInput) bool {
	if finding.EvidenceRecovery != nil && (finding.EvidenceRecovery.Blocked || finding.EvidenceRecovery.StopReason == EvidenceStopSourceNotInScan) {
		return false // required source is not in this scan: not a local unproven result
	}
	if finding.RepositoryEvidence != nil && !finding.RepositoryEvidence.Complete {
		return false
	}
	if input.Context == nil || !strings.EqualFold(strings.TrimSpace(input.Context["scanner_coverage_complete"]), "true") {
		return verificationSourceCoverageComplete(input)
	}
	if verificationSourceCoverageComplete(input) {
		return true
	}
	raw := strings.TrimSpace(input.Context["verification_source_uncovered_files"])
	if raw == "" {
		return false
	}
	var uncovered []string
	if json.Unmarshal([]byte(raw), &uncovered) != nil {
		return false
	}
	if len(uncovered) == 0 {
		return false
	}
	paths := []string{finding.FilePath}
	for _, node := range finding.ChainNodes {
		paths = append(paths, node.FilePath)
	}
	hasLocalPath := false
	for _, candidatePath := range paths {
		if strings.TrimSpace(candidatePath) == "" {
			continue
		}
		hasLocalPath = true
		for _, uncoveredPath := range uncovered {
			if agentCoveragePathsOverlap(candidatePath, uncoveredPath) {
				return false
			}
		}
	}
	return hasLocalPath
}

func agentCoveragePathsOverlap(left, right string) bool {
	normalize := func(value string) string {
		value = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, "\\", "/")))
		value = strings.TrimPrefix(path.Clean(value), "./")
		return strings.Trim(value, "/")
	}
	left, right = normalize(left), normalize(right)
	if left == "" || right == "" {
		return false
	}
	return left == right || strings.HasSuffix(left, "/"+right) || strings.HasSuffix(right, "/"+left)
}

func verificationDecisionHasExternalGap(decision findingVerificationDecision) bool {
	// The category must be returned as structured missing evidence. Looking for
	// words such as "external service" only in free-form prose lets a model keep
	// every uncertain local candidate in the manual-review queue.
	allowed := []string{"cross_repository", "external_service", "reflection_target", "runtime_configuration"}
	for _, gap := range normalizeMissingEvidence(decision.MissingEvidence) {
		for _, category := range allowed {
			if gap == category || strings.HasPrefix(gap, category+"_") || strings.HasPrefix(gap, category+":") {
				return true
			}
		}
	}
	return false
}

// findingDecisionHasExternalGap also accepts "business_rule:<invariant>" for
// logic candidates whose open question is the intended rule itself (which
// status transitions the product allows, whether a paid invoice stays
// editable). Source can show that no check exists, not what a product owner
// intended. Taint and intrinsic findings never use it, and neither do
// authorization findings: who may act is decided by the source's own role and
// ownership model. On 2026-10-15, 12 idurar admin-vs-admin IDOR candidates,
// rejected a scan earlier under the single-owner rule, became business_rule
// questions for human review.
func findingDecisionHasExternalGap(f FindingInput, decision findingVerificationDecision) bool {
	if verificationDecisionHasExternalGap(decision) {
		return true
	}
	if !findingUsesLogicEvidence(f) || confirmationCategory(f) == "authorization" {
		return false
	}
	for _, gap := range normalizeMissingEvidence(decision.MissingEvidence) {
		if businessRuleGap(gap) {
			return true
		}
	}
	return false
}

func businessRuleGap(gap string) bool {
	rule, ok := strings.CutPrefix(gap, "business_rule:")
	return ok && strings.Trim(rule, "_ ") != ""
}

// recoveryGapsAllExternal reports whether every remaining missing_evidence
// entry names an explicit external category for this finding.
func recoveryGapsAllExternal(f FindingInput, decision findingVerificationDecision) bool {
	gaps := normalizeMissingEvidence(decision.MissingEvidence)
	for _, gap := range gaps {
		if !findingDecisionHasExternalGap(f, findingVerificationDecision{MissingEvidence: []string{gap}}) {
			return false
		}
	}
	return len(gaps) > 0
}

func canPromoteIntrinsicBlindReview(base FindingInput, decision findingVerificationDecision) bool {
	if !findingUsesIntrinsicEvidence(base) || isNonProductionFinding(base) {
		return false
	}
	if verificationDecisionHasExternalGap(decision) || containsChainString(decision.MissingEvidence, "invalid_evidence_id") {
		return false
	}
	if decision.DangerousCall != "proven" || (decision.DefenseEffectiveness != "absent" && decision.DefenseEffectiveness != "bypassable") {
		return false
	}
	if len(decision.ChainNodes) == 0 {
		return false
	}
	if base.RepositoryEvidence != nil {
		if containsChainString(base.RepositoryEvidence.Gaps, "repository_evidence_prompt_budget") {
			return false
		}
		bound := 0
		for _, n := range decision.ChainNodes {
			if _, _, ok := confirmationNodeSource(base, n); ok {
				bound++
				continue
			}
			if !confirmationNodeQuotesComment(base, n) {
				return false
			}
		}
		return bound > 0
	}
	for _, n := range decision.ChainNodes {
		if n.Line > 0 && strings.TrimSpace(n.Evidence) != "" {
			return true
		}
	}
	return false
}

func removeMissingEvidenceKeys(values []string, dropKeys ...string) []string {
	if len(values) == 0 {
		return nil
	}
	drop := make(map[string]bool, len(dropKeys))
	for _, k := range dropKeys {
		drop[strings.ToLower(strings.TrimSpace(k))] = true
	}
	kept := make([]string, 0, len(values))
	for _, v := range values {
		if !drop[strings.ToLower(strings.TrimSpace(v))] {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

func tightenVerificationDecisionForCoverage(base FindingInput, decision findingVerificationDecision, input AgentInput) (findingVerificationDecision, string) {
	base.CWE = InferFindingCWE(base)
	decision = resolveVerificationEvidenceIDs(base, decision)
	decision = normalizeFindingVerificationDecision(decision)
	if base.VerificationMethod == "independent_blind_review" && decision.VerificationStatus == "needs_review" {
		// Coverage and inherited positive facets cannot override an incomplete
		// independent source contract or convert it into a false-positive verdict.
		// Intrinsic weaknesses with source-bound proof of the unsafe statement and
		// absent/bypassable defense proceed to intrinsic promotion.
		if !canPromoteIntrinsicBlindReview(base, decision) {
			return decision, "independent_review_incomplete"
		}
	}
	if isNonProductionFinding(base) {
		decision.VerificationStatus = "rejected"
		decision.VerificationReason = "候选位于测试代码、Mock 或测试夹具文件，不属于生产环境可利用安全风险。"
		decision.MissingEvidence = nil
		return decision, "non_production_code_rejected"
	}
	if findingUsesLogicEvidence(base) {
		return tightenLogicVerificationDecisionForCoverage(base, decision, input)
	}
	if isDeterministicDependencyFinding(base) || isDeterministicTrivyConfigurationFinding(base) || isDeterministicTrivyLicenseFinding(base) || isDeterministicSecretFinding(base) {
		return decision, "not_applicable"
	}
	if findingUsesIntrinsicEvidence(base) || isDependencyWeaknessFinding(base) {
		return tightenIntrinsicVerificationDecisionForCoverage(base, decision, input)
	}
	allPositive := decision.ExternalControllability == "proven" &&
		decision.VariableConnectivity == "proven" &&
		decision.DangerousCall == "proven" &&
		(decision.DefenseEffectiveness == "absent" || decision.DefenseEffectiveness == "bypassable")

	if decision.VerificationStatus == "confirmed" {
		if decision.ExternalControllability == "disproven" || decision.VariableConnectivity == "disproven" || decision.DangerousCall == "disproven" || decision.DefenseEffectiveness == "effective" {
			decision.VerificationStatus = "rejected"
			decision.VerificationReason = "四项证据检查中至少一项已被源码证据否定，不能确认该漏洞。"
			decision.MissingEvidence = nil
			return decision, "contradictory_confirmation_rejected"
		}
		if allPositive {
			return decision, "unchanged"
		}
		if verificationDecisionHasExternalGap(decision) {
			decision.VerificationStatus = "needs_review"
			return decision, "external_review_preserved"
		}
		if !verificationSourceCoverageCompleteForFinding(input, base) {
			decision.VerificationStatus = "needs_review"
			decision.VerificationReason = "模型未完整回答外部可控性、变量连通性、危险调用和防护有效性，不能采纳确认结论；该候选的证据完整性也尚未闭合（不等同于全项目文件未扫描）。"
			decision.MissingEvidence = normalizeMissingEvidence(append(append([]string(nil), decision.MissingEvidence...), "automated_verification_incomplete"))
			return decision, "incomplete_confirmation_downgraded"
		}
		decision.VerificationStatus = "needs_review"
		decision.VerificationReason = "模型返回确认但四项验证字段不完整，不能将未知字段当作反证；需补齐该候选的自动验证。"
		decision.MissingEvidence = normalizeMissingEvidence(append(append([]string(nil), decision.MissingEvidence...), "automated_verification_incomplete"))
		return decision, "incomplete_confirmation_downgraded"
	}
	if decision.VerificationStatus != "needs_review" {
		return decision, "unchanged"
	}
	if verificationDecisionHasExternalGap(decision) {
		return decision, "external_review_preserved"
	}
	if !verificationSourceCoverageCompleteForFinding(input, base) {
		return decision, "incomplete_coverage_preserved"
	}

	if allPositive {
		decision.VerificationStatus = "confirmed"
		decision.VerificationReason = firstNonEmpty(decision.VerificationReason, "外部可控性、变量连通性、危险调用和防护缺失均已由源码证据证明。")
		decision.MissingEvidence = nil
		return decision, "local_review_confirmed"
	}

	decision.VerificationStatus = "rejected"
	decision.VerificationReason = "完整本地源码范围内仍未建立外部输入到危险调用的连续变量传播，且未指出跨仓库、外部服务、反射目标或运行时配置缺口，按未证明候选驳回。"
	decision.MissingEvidence = nil
	return decision, "local_unproven_rejected"
}

func isAgentDependencyLockfilePath(filePath string) bool {
	trimmed := strings.TrimSpace(strings.ReplaceAll(filePath, "\\", "/"))
	if trimmed == "" {
		return false
	}
	switch strings.ToLower(path.Base(trimmed)) {
	case "package-lock.json",
		"npm-shrinkwrap.json",
		"yarn.lock",
		"pnpm-lock.yaml",
		"composer.lock",
		"cargo.lock",
		"poetry.lock",
		"pipfile.lock",
		"go.sum",
		"gemfile.lock",
		"gradle.lockfile",
		"packages.lock.json",
		"bun.lockb",
		"bun.lock":
		return true
	default:
		return false
	}
}

func isDependencyWeaknessFinding(f FindingInput) bool {
	cweLower := strings.ToLower(strings.TrimSpace(f.CWE))
	if containsCWEToken(cweLower, "cwe-1104") || containsCWEToken(cweLower, "cwe-1395") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(f.ToolFindingType), "dependency") {
		return true
	}
	if isAgentDependencyLockfilePath(f.FilePath) {
		toolType := strings.ToLower(strings.TrimSpace(f.ToolFindingType))
		if toolType == "" || toolType == "dependency" {
			return true
		}
	}
	return false
}

// Intrinsic weaknesses are proven by the local primitive or configuration
// itself: MD5/SHA-1, raw RSA, cleartext keyset persistence, a hard-coded
// credential, or a disabled cookie/security flag. Requiring an attacker input
// source and variable propagation for those categories incorrectly rejected
// exact LLM findings even though the unsafe statement was fully visible.
func tightenIntrinsicVerificationDecisionForCoverage(base FindingInput, decision findingVerificationDecision, input AgentInput) (findingVerificationDecision, string) {
	if (decision.VerificationStatus == "confirmed" || decision.VerificationStatus == "needs_review") &&
		decision.DangerousCall != "disproven" && decision.DefenseEffectiveness != "effective" &&
		findingClaimsCleartextStorage(base) && !storageDecisionHasWrite(base, decision) {
		decision.VerificationStatus = "needs_review"
		decision.VerificationReason = "字段名、注释或 ORM 列映射不能证明明文落库；需核对真实写入语句及其加密转换路径。"
		decision.MissingEvidence = normalizeMissingEvidence(append(decision.MissingEvidence, "persistence_mapping:actual_write_and_transform"))
		return decision, "storage_write_evidence_required"
	}
	switch decision.VerificationStatus {
	case "confirmed":
		if decision.DangerousCall == "disproven" || decision.DefenseEffectiveness == "effective" {
			decision.VerificationStatus = "rejected"
			decision.VerificationReason = "源码证据已否定不安全原语/配置或证明了有效防护，不能确认该漏洞。"
			decision.MissingEvidence = nil
			return decision, "intrinsic_contradiction_rejected"
		}
		decision.MissingEvidence = removeMissingEvidenceKeys(decision.MissingEvidence, "automated_verification_incomplete", "independent_confirmation_evidence_incomplete")
		return decision, "intrinsic_confirmation_preserved"
	case "needs_review":
		if verificationDecisionHasExternalGap(decision) {
			return decision, "external_review_preserved"
		}
		if decision.DangerousCall == "proven" &&
			(decision.DefenseEffectiveness == "absent" || decision.DefenseEffectiveness == "bypassable") &&
			(verificationSourceCoverageCompleteForFinding(input, base) || (base.VerificationMethod == "independent_blind_review" && canPromoteIntrinsicBlindReview(base, decision))) {
			decision.VerificationStatus = "confirmed"
			decision.VerificationReason = firstNonEmpty(decision.VerificationReason, "不安全原语或配置及其防护缺失已由本地源码直接证明。")
			decision.MissingEvidence = removeMissingEvidenceKeys(decision.MissingEvidence, "automated_verification_incomplete", "independent_confirmation_evidence_incomplete")
			decision.MissingEvidence = nil
			return decision, "intrinsic_review_confirmed"
		}
		if !verificationSourceCoverageCompleteForFinding(input, base) {
			return decision, "incomplete_coverage_preserved"
		}
		decision.VerificationStatus = "rejected"
		decision.VerificationReason = "完整本地源码范围内仍未证明存在具体的不安全原语或配置，按未证明候选驳回。"
		decision.MissingEvidence = nil
		return decision, "intrinsic_local_unproven_rejected"
	default:
		return decision, "unchanged"
	}
}

func tightenLogicVerificationDecisionForCoverage(base FindingInput, decision findingVerificationDecision, input AgentInput) (findingVerificationDecision, string) {
	switch decision.VerificationStatus {
	case "confirmed", "rejected":
		return decision, "unchanged"
	case "needs_review":
		if base.EvidenceRecovery != nil && base.EvidenceRecovery.Blocked {
			return decision, "logic_evidence_recovery_incomplete"
		}
		if base.RepositoryEvidence != nil && !base.RepositoryEvidence.Complete {
			return decision, "logic_repository_evidence_incomplete"
		}
		if findingDecisionHasExternalGap(base, decision) {
			return decision, "logic_external_review_preserved"
		}
		// Logic candidates can be disproved by global middleware, sibling
		// endpoints, ORM plugins, or database constraints outside the candidate
		// file. Candidate-scoped coverage is therefore insufficient here.
		if !verificationSourceCoverageComplete(input) {
			return decision, "logic_incomplete_coverage_preserved"
		}
		// Reading all files is not counterevidence. A business invariant can
		// remain unresolved even when no repository files are missing.
		decision.MissingEvidence = normalizeMissingEvidence(append([]string{"local_security_invariant_unresolved"}, decision.MissingEvidence...))
		return decision, "logic_local_invariant_unresolved"
	default:
		return decision, "unchanged"
	}
}

func cloneEvidenceRecoveryTrace(src *EvidenceRecoveryTrace) *EvidenceRecoveryTrace {
	if src == nil {
		return nil
	}
	trace := *src
	trace.Steps = append([]EvidenceRecoveryStep(nil), src.Steps...)
	trace.Seen = append([]string(nil), src.Seen...)
	trace.PendingRequests = append([]EvidenceRequest(nil), src.PendingRequests...)
	trace.RemainingGaps = append([]string(nil), src.RemainingGaps...)
	return &trace
}

func tightenFindingInputForCoverage(finding FindingInput, input AgentInput) (FindingInput, string) {
	finding.CWE = InferFindingCWE(finding)
	if finding.EvidenceRecovery != nil {
		finding.EvidenceRecovery = cloneEvidenceRecoveryTrace(finding.EvidenceRecovery)
	}
	decision := findingVerificationDecision{
		VerificationStatus:      finding.VerificationStatus,
		VerificationReason:      finding.VerificationReason,
		MissingEvidence:         append([]string(nil), finding.MissingEvidence...),
		ChainNodes:              append([]FindingChainNode(nil), finding.ChainNodes...),
		ExternalControllability: finding.ExternalControllability,
		VariableConnectivity:    finding.VariableConnectivity,
		DangerousCall:           finding.DangerousCall,
		DefenseEffectiveness:    finding.DefenseEffectiveness,
	}
	decision, outcome := tightenVerificationDecisionForCoverage(finding, decision, input)
	finding.VerificationStatus = decision.VerificationStatus
	finding.VerificationReason = decision.VerificationReason
	finding.MissingEvidence = append([]string(nil), decision.MissingEvidence...)
	finding.ExternalControllability = decision.ExternalControllability
	finding.VariableConnectivity = decision.VariableConnectivity
	finding.DangerousCall = decision.DangerousCall
	finding.DefenseEffectiveness = decision.DefenseEffectiveness
	if (outcome == "incomplete_confirmation_downgraded" || (normalizeVerificationStatus(decision.VerificationStatus) == "needs_review" && containsChainString(decision.MissingEvidence, "automated_verification_incomplete"))) &&
		finding.EvidenceRecovery != nil && finding.EvidenceRecovery.StopReason == "decision_reached" {
		finding.EvidenceRecovery.StopReason = "incomplete_verification_fields"
	}
	switch decision.VerificationStatus {
	case "confirmed":
		finding.Status = "confirmed"
	case "rejected":
		finding.Status = "false_positive"
	case "needs_review":
		finding.Status = "open"
	}
	return finding, outcome
}

func tightenFindingInputsForCoverage(findings []FindingInput, input AgentInput) ([]FindingInput, map[string]int) {
	result := append([]FindingInput(nil), findings...)
	counts := map[string]int{}
	for index := range result {
		var outcome string
		result[index], outcome = tightenFindingInputForCoverage(result[index], input)
		if outcome != "" && outcome != "unchanged" && outcome != "not_applicable" {
			counts[outcome]++
		}
	}
	return result, counts
}

func attachVerificationTighteningMetadata(metadata map[string]interface{}, counts map[string]int, input AgentInput) map[string]interface{} {
	if metadata == nil {
		metadata = map[string]interface{}{}
	}
	if len(counts) > 0 {
		metadata["p2_verdict_tightening"] = counts
	}
	metadata["verification_source_complete"] = verificationSourceCoverageComplete(input)
	return metadata
}

func mergeVerificationTighteningCounts(target map[string]int, metadata map[string]interface{}) {
	if target == nil || metadata == nil {
		return
	}
	switch values := metadata["p2_verdict_tightening"].(type) {
	case map[string]int:
		for key, count := range values {
			target[key] += count
		}
	case map[string]interface{}:
		for key, raw := range values {
			switch count := raw.(type) {
			case int:
				target[key] += count
			case float64:
				target[key] += int(count)
			}
		}
	}
}

func formatVerificationTighteningCounts(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for key, count := range counts {
		if count > 0 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ",")
}

func normalizeMissingEvidence(values []string) []string {
	result := make([]string, 0, min(len(values), 12))
	seen := make(map[string]bool)
	for _, value := range values {
		if kind, symbol, ok := strings.Cut(strings.TrimSpace(value), ":"); ok && recoveryRequestKind(strings.TrimSpace(strings.ToLower(kind))) {
			// Canonicalize the key, not a case-sensitive class, path or Gate
			// ability. Earlier normalization changed vault-viewer to vault_viewer.
			value = strings.ToLower(strings.TrimSpace(kind)) + ":" + strings.TrimLeft(strings.TrimSpace(compactFindingText(symbol, 512)), ":")
			if !seen[value] {
				seen[value] = true
				result = append(result, value)
			}
			if len(result) >= 12 {
				break
			}
			continue
		}
		value = strings.ToLower(strings.TrimSpace(compactFindingText(value, 120)))
		value = strings.NewReplacer(" ", "_", "-", "_", "/", "_").Replace(value)
		value = strings.Trim(value, "_,.:;：；")
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
		if len(result) >= 12 {
			break
		}
	}
	return result
}

func applyFindingVerificationDecision(base FindingInput, decision findingVerificationDecision, input AgentInput, allowEnrichment bool) FindingInput {
	base.CWE = InferFindingCWE(base)
	decision = resolveVerificationEvidenceIDs(base, decision)
	if base.EvidenceRecovery != nil {
		trace := cloneEvidenceRecoveryTrace(base.EvidenceRecovery)
		if normalizeVerificationStatus(decision.VerificationStatus) == "needs_review" &&
			containsChainString(decision.MissingEvidence, "automated_verification_incomplete") &&
			trace.StopReason == "decision_reached" {
			trace.StopReason = "incomplete_verification_fields"
		}
		base.EvidenceRecovery = trace
	}
	incoming := FindingInput{
		VerificationStatus: decision.VerificationStatus,
		VerificationReason: decision.VerificationReason,
		ChainNodes: normalizeFindingChainNodes(
			decision.ChainNodes,
			base.FilePath,
			agentAllowedFilePaths(input),
		),
		MissingEvidence:         decision.MissingEvidence,
		ExternalControllability: decision.ExternalControllability,
		VariableConnectivity:    decision.VariableConnectivity,
		DangerousCall:           decision.DangerousCall,
		DefenseEffectiveness:    decision.DefenseEffectiveness,
	}
	if allowEnrichment {
		incoming.DataFlow = decision.DataFlow
		incoming.Suggestion = decision.Suggestion
		incoming.FixCode = decision.FixCode
		incoming.POC = decision.POC
		if decision.Confidence != nil {
			incoming.Confidence = *decision.Confidence
		}
	}
	return mergeVerificationUpdate(base, incoming)
}
