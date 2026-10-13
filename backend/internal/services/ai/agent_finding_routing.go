package ai

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

func isHeuristicStaticToolFinding(finding FindingInput) bool {
	scanners := append([]string{finding.Scanner}, finding.EvidenceScanners...)
	for _, scanner := range scanners {
		switch strings.ToLower(strings.TrimSpace(scanner)) {
		case "semgrep", "joern", "bandit", "gosec":
			return true
		}
	}
	return false
}

func partitionLLMChainAnalysisFindings(findings []FindingInput) ([]FindingInput, []FindingInput) {
	reviewable := make([]FindingInput, 0, len(findings))
	bypassed := make([]FindingInput, 0)
	for _, finding := range findings {
		if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") {
			bypassed = append(bypassed, finding)
			continue
		}
		if isNonProductionFinding(finding) {
			finding.VerificationStatus = "rejected"
			finding.Status = "false_positive"
			finding.VerificationReason = "候选位于测试代码、Mock 或测试夹具文件，不属于生产环境可利用安全风险。"
			bypassed = append(bypassed, finding)
			continue
		}
		if isHeuristicStaticToolFinding(finding) {
			reviewable = append(reviewable, finding)
			continue
		}
		isDependency := isDeterministicDependencyFinding(finding)
		isConfiguration := isDeterministicTrivyConfigurationFinding(finding)
		isLicense := isDeterministicTrivyLicenseFinding(finding)
		isSecret := isDeterministicSecretFinding(finding)
		if !isDependency && !isConfiguration && !isLicense && !isSecret {
			reviewable = append(reviewable, finding)
			continue
		}
		if isSecret {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "专用敏感信息扫描器已给出确定规则、文件位置和命中语句；该类工具证据不适用源码传播链复核。"
			bypassed = append(bypassed, finding)
			continue
		}
		if isConfiguration {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "Trivy 已给出具体配置规则、文件位置和命中代码行；配置基线问题不适用 Source/Propagation/Sink 传播链复核。"
			bypassed = append(bypassed, finding)
			continue
		}
		if isLicense {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			finding.VerificationReason = "Trivy 已给出确定的组件许可证和依赖清单位置；许可证合规问题不适用源码传播链复核。"
			bypassed = append(bypassed, finding)
			continue
		}
		if status := normalizeVerificationStatus(finding.VerificationStatus); status != "confirmed" && status != "rejected" {
			finding.VerificationStatus = "not_required"
			finding.Status = "open"
			if strings.TrimSpace(finding.VerificationReason) == "" {
				finding.VerificationReason = "确定性依赖扫描器已提供组件、实际版本和漏洞公告证据；该类问题不适用源码 Source/Propagation/Sink 传播链复核，无需人工确认传播链。"
			}
		}
		bypassed = append(bypassed, finding)
	}
	return reviewable, bypassed
}

func isDeterministicDependencyFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	switch scanner {
	case "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		return true
	case "trivy":
		switch strings.ToLower(strings.TrimSpace(finding.ToolFindingType)) {
		case "dependency":
			return true
		case "misconfiguration", "secret", "license":
			return false
		}
		vulnerabilityType := strings.ToLower(strings.TrimSpace(finding.VulnerabilityType))
		if strings.Contains(vulnerabilityType, "第三方依赖") || strings.Contains(vulnerabilityType, "dependency") {
			return true
		}
		if strings.TrimSpace(finding.CVE) != "" {
			return true
		}
		ruleID := strings.ToLower(strings.TrimSpace(finding.ToolRuleID))
		return strings.HasPrefix(ruleID, "cve-") || strings.HasPrefix(ruleID, "ghsa-") || strings.HasPrefix(ruleID, "osv-")
	default:
		return false
	}
}

func isDeterministicTrivyConfigurationFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(finding.ToolFindingType), "misconfiguration") {
		return true
	}
	vulnerabilityType := strings.ToLower(strings.TrimSpace(finding.VulnerabilityType))
	if strings.Contains(vulnerabilityType, "配置基线") || strings.Contains(vulnerabilityType, "misconfiguration") {
		return true
	}
	ruleID := strings.ToUpper(strings.TrimSpace(finding.ToolRuleID))
	return strings.HasPrefix(ruleID, "DS-") || strings.HasPrefix(ruleID, "AVD-DS-")
}

func isDeterministicTrivyLicenseFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(finding.ToolFindingType), "license") {
		return strings.TrimSpace(finding.ToolRuleID) != "" && strings.TrimSpace(finding.FilePath) != ""
	}
	text := strings.ToLower(strings.Join([]string{finding.VulnerabilityType, finding.Title, finding.Category}, " "))
	return textContainsAnyAgent(text, "许可证", "license") && strings.TrimSpace(finding.ToolRuleID) != ""
}

// SecretModelTriageTag marks dedicated-scanner secrets whose value is
// line-proven but not live-verified; the model decides whether it is a real
// credential instead of the hit bypassing verification.
const SecretModelTriageTag = "secret_llm_triage"

func isDeterministicSecretFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	for _, tag := range finding.Tags {
		if tag == SecretModelTriageTag {
			return false
		}
	}
	if !strings.EqualFold(strings.TrimSpace(finding.ToolFindingType), "secret") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(finding.Scanner)) {
	case "trivy", "gitleaks", "trufflehog":
	default:
		return false
	}
	return strings.TrimSpace(finding.ToolRuleID) != "" &&
		strings.TrimSpace(finding.FilePath) != "" && finding.LineNumber > 0 &&
		(strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != "")
}

func isNonProductionFinding(finding FindingInput) bool {
	if requiresMandatorySourceReview(finding) {
		return false
	}
	if isDeterministicDependencyFinding(finding) || isDeterministicTrivyConfigurationFinding(finding) || isDeterministicTrivyLicenseFinding(finding) {
		return false
	}
	return isNonProductionPath(finding.FilePath)
}

// IsNonProductionPath reports test, mock and fixture paths.
func IsNonProductionPath(pathValue string) bool { return isNonProductionPath(pathValue) }

func isNonProductionPath(pathValue string) bool {
	normalized := "/" + strings.Trim(filepath.ToSlash(strings.ToLower(pathValue)), "/") + "/"
	if normalized == "//" {
		return false
	}
	for _, seg := range []string{
		"/test/", "/tests/", "/__tests__/", "/spec/", "/specs/",
		"/mock/", "/mocks/", "/mocking/",
		"/fixtures/", "/fixture/", "/testdata/",
		"/e2e/", "/cypress/", "/playwright/",
	} {
		if strings.Contains(normalized, seg) {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(pathValue))
	return strings.HasPrefix(base, "test_") || strings.Contains(base, "_test.") ||
		strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, "test.php") ||
		strings.HasSuffix(base, "test.java") || strings.HasSuffix(base, "testcase.java") ||
		strings.HasSuffix(base, "tests.java") || strings.HasSuffix(base, "it.java")
}

func mergeAnalyzedAndBypassedFindings(original, analyzed []FindingInput) []FindingInput {
	result := make([]FindingInput, 0, len(original))
	analyzedIndex := 0
	for _, finding := range original {
		if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") ||
			isNonProductionFinding(finding) ||
			isDeterministicDependencyFinding(finding) || isDeterministicTrivyConfigurationFinding(finding) ||
			isDeterministicTrivyLicenseFinding(finding) || isDeterministicSecretFinding(finding) {
			_, bypassed := partitionLLMChainAnalysisFindings([]FindingInput{finding})
			result = append(result, bypassed[0])
			continue
		}
		if analyzedIndex < len(analyzed) {
			result = append(result, analyzed[analyzedIndex])
			analyzedIndex++
			continue
		}
		result = append(result, findingsNeedingReview([]FindingInput{finding}, "Analyzer 未返回该候选项；已保留原始候选项等待人工复核。")[0])
	}
	if analyzedIndex < len(analyzed) {
		result = append(result, analyzed[analyzedIndex:]...)
	}
	return result
}

func summarizeAgentBatchErrors(agent string, batchErrors []string) string {
	if len(batchErrors) == 0 {
		return ""
	}
	const displayed = 3
	limit := min(displayed, len(batchErrors))
	items := make([]string, 0, limit)
	for _, item := range batchErrors[:limit] {
		items = append(items, TruncateTextToTokens(strings.TrimSpace(item), 120))
	}
	agentLabel := map[string]string{
		"scanner":   "扫描 Agent",
		"analyzer":  "分析 Agent",
		"confirmer": "确认 Agent",
	}[strings.ToLower(strings.TrimSpace(agent))]
	if agentLabel == "" {
		agentLabel = firstNonEmpty(strings.TrimSpace(agent), "AI Agent")
	}
	summary := fmt.Sprintf("%s 跳过了 %d 个失败批次：%s", agentLabel, len(batchErrors), strings.Join(items, "；"))
	if len(batchErrors) > limit {
		summary += fmt.Sprintf("；另有 %d 个错误已省略", len(batchErrors)-limit)
	}
	return summary
}

func findingsNeedingReview(findings []FindingInput, reason string) []FindingInput {
	reason = strings.TrimSpace(TruncateTextToTokens(reason, 180))
	result := append([]FindingInput(nil), findings...)
	for i := range result {
		status := normalizeVerificationStatus(result[i].VerificationStatus)
		if status == "confirmed" || status == "rejected" {
			continue
		}
		result[i].VerificationStatus = "needs_review"
		result[i].Status = "open"
		appendFindingMissingEvidenceKey(&result[i], "automated_verification_incomplete")
		if strings.TrimSpace(result[i].VerificationReason) == "" {
			result[i].VerificationReason = reason
		}
	}
	return result
}

func appendFindingMissingEvidenceKey(finding *FindingInput, key string) {
	if finding == nil || strings.TrimSpace(key) == "" {
		return
	}
	for _, existing := range finding.MissingEvidence {
		if strings.EqualFold(strings.TrimSpace(existing), strings.TrimSpace(key)) {
			return
		}
	}
	finding.MissingEvidence = append(finding.MissingEvidence, strings.TrimSpace(key))
}

func compactFindingForBudget(finding FindingInput, tokenBudget int) FindingInput {
	if tokenBudget < 256 {
		tokenBudget = 256
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}
	finding.RepositoryEvidence = compactRepositoryEvidence(finding.RepositoryEvidence, max(96, tokenBudget/3))
	// A prompt projection must not mutate immutable chain nodes shared with a
	// concurrent Analyzer/Confirmer or a checkpoint snapshot.
	finding.ChainNodes = append([]FindingChainNode(nil), finding.ChainNodes...)

	// Findings can contain several copies of the same source file: function_code,
	// code_context, code_snippet, fix/PoC code, and source code embedded in every
	// chain node. Cap every variable-width field before applying the staged
	// fallback below. Trimming only function_code is not sufficient: one imported
	// finding with a full-file code_context previously produced a 400k-token
	// confirmation request.
	large := max(128, min(4096, tokenBudget/4))
	medium := max(64, min(1024, tokenBudget/10))
	small := max(24, min(256, tokenBudget/32))
	finding.CandidateID = compactFindingText(finding.CandidateID, 64)
	finding.Severity = compactFindingText(finding.Severity, small)
	finding.Dimension = compactFindingText(finding.Dimension, small)
	finding.Category = compactFindingText(finding.Category, medium)
	finding.VulnerabilityType = compactFindingText(finding.VulnerabilityType, medium)
	finding.Title = compactFindingText(finding.Title, medium)
	finding.Description = compactFindingText(finding.Description, medium)
	finding.DataFlow = compactFindingText(finding.DataFlow, medium)
	finding.Source = compactFindingText(finding.Source, medium)
	finding.Sink = compactFindingText(finding.Sink, medium)
	finding.SourceVariable = compactFindingText(finding.SourceVariable, small)
	finding.FunctionName = compactFindingText(finding.FunctionName, small)
	finding.ClassName = compactFindingText(finding.ClassName, small)
	finding.CodeSnippet = compactFindingText(finding.CodeSnippet, medium)
	finding.CodeContext = compactFindingText(finding.CodeContext, medium)
	finding.FunctionCode = compactFindingText(finding.FunctionCode, large)
	finding.Suggestion = compactFindingText(finding.Suggestion, medium)
	finding.FixCode = compactFindingText(finding.FixCode, max(medium, large/2))
	finding.FixDescription = compactFindingText(finding.FixDescription, medium)
	finding.POC = compactFindingText(finding.POC, medium)
	finding.POCCode = compactFindingText(finding.POCCode, medium)
	finding.POCDescription = compactFindingText(finding.POCDescription, medium)
	finding.CWE = compactFindingText(finding.CWE, small)
	finding.CVE = compactFindingText(finding.CVE, small)
	finding.Scanner = compactFindingText(finding.Scanner, small)
	finding.EvidenceScanners = compactFindingTextList(finding.EvidenceScanners, 8, small)
	finding.ToolRuleID = compactFindingText(finding.ToolRuleID, medium)
	finding.ToolFindingType = compactFindingText(finding.ToolFindingType, 32)
	finding.Status = compactFindingText(finding.Status, small)
	finding.VerificationStatus = compactFindingText(finding.VerificationStatus, small)
	finding.VerificationReason = compactFindingText(finding.VerificationReason, medium)
	finding.VerificationMethod = compactFindingText(finding.VerificationMethod, medium)
	finding.AIExplanation = compactFindingText(finding.AIExplanation, medium)
	finding.CVSSVector = compactFindingText(finding.CVSSVector, small)
	finding.References = compactFindingTextList(finding.References, 8, small)
	finding.Tags = compactFindingTextList(finding.Tags, 12, small)
	finding.MissingEvidence = compactFindingTextList(finding.MissingEvidence, 12, small)
	finding.POCSteps = compactFindingTextList(finding.POCSteps, 8, small)
	if len(finding.ChainNodes) > 12 {
		finding.ChainNodes = limitFindingChainNodesPreservingEndpoints(finding.ChainNodes, 12)
	}
	for i := range finding.ChainNodes {
		finding.ChainNodes[i].Role = compactFindingText(finding.ChainNodes[i].Role, small)
		finding.ChainNodes[i].Name = compactFindingText(finding.ChainNodes[i].Name, small)
		finding.ChainNodes[i].Evidence = compactFindingText(finding.ChainNodes[i].Evidence, medium)
		finding.ChainNodes[i].FunctionCode = compactFindingText(finding.ChainNodes[i].FunctionCode, medium)
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Remove redundant presentation and remediation copies first. The original
	// finding is retained by reconcileVerificationFindings/mergeVerificationUpdate,
	// so omitting these fields from an AI review prompt cannot erase persisted
	// evidence or remediation.
	finding.References = nil
	finding.Tags = nil
	finding.EvidenceScanners = compactFindingTextList(finding.EvidenceScanners, 4, 24)
	finding.POCSteps = nil
	finding.CodeContext = ""
	finding.FixDescription = ""
	finding.POCCode = ""
	finding.POCDescription = ""
	finding.VerificationMethod = ""
	finding.AIExplanation = ""
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	finding.FixCode = ""
	finding.POC = ""
	for i := range finding.ChainNodes {
		finding.ChainNodes[i].FunctionCode = ""
		finding.ChainNodes[i].Evidence = compactFindingText(finding.ChainNodes[i].Evidence, max(24, tokenBudget/64))
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Keep the primary source evidence and triad fields, but shrink them as a
	// group so the serialized finding has a real post-condition instead of a
	// best-effort estimate.
	finding.FunctionCode = compactFindingText(finding.FunctionCode, max(96, tokenBudget/4))
	finding.CodeSnippet = compactFindingText(finding.CodeSnippet, max(48, tokenBudget/10))
	finding.Description = compactFindingText(finding.Description, max(48, tokenBudget/16))
	finding.DataFlow = compactFindingText(finding.DataFlow, max(48, tokenBudget/12))
	finding.Source = compactFindingText(finding.Source, max(24, tokenBudget/32))
	finding.Sink = compactFindingText(finding.Sink, max(24, tokenBudget/32))
	finding.Suggestion = compactFindingText(finding.Suggestion, max(48, tokenBudget/16))
	if len(finding.ChainNodes) > 6 {
		finding.ChainNodes = append([]FindingChainNode(nil), finding.ChainNodes[:6]...)
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	finding.ChainNodes = nil
	finding.CodeSnippet = ""
	finding.Source = compactFindingText(finding.Source, 24)
	finding.Sink = compactFindingText(finding.Sink, 24)
	finding.DataFlow = compactFindingText(finding.DataFlow, max(32, tokenBudget/16))
	finding.FunctionCode = compactFindingText(finding.FunctionCode, max(64, tokenBudget/5))
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Last-resort projection. File paths are immutable finding identity and must
	// stay byte-for-byte exact; all expendable evidence is reduced around them.
	finding = FindingInput{
		RepositoryEvidence: compactRepositoryEvidence(finding.RepositoryEvidence, 96),
		FilePath:           finding.FilePath,
		LineNumber:         finding.LineNumber,
		EndLine:            finding.EndLine,
		Severity:           compactFindingText(finding.Severity, 16),
		Category:           compactFindingText(finding.Category, 32),
		VulnerabilityType:  compactFindingText(finding.VulnerabilityType, 32),
		Title:              compactFindingText(finding.Title, max(24, tokenBudget/12)),
		Description:        compactFindingText(finding.Description, max(24, tokenBudget/12)),
		DataFlow:           compactFindingText(finding.DataFlow, max(24, tokenBudget/12)),
		FunctionName:       compactFindingText(finding.FunctionName, 24),
		CodeSnippet:        compactFindingText(finding.CodeSnippet, max(24, tokenBudget/12)),
		FunctionCode:       compactFindingText(finding.FunctionCode, max(32, tokenBudget/6)),
		Suggestion:         compactFindingText(finding.Suggestion, max(24, tokenBudget/12)),
		CWE:                compactFindingText(finding.CWE, 24),
		CVE:                compactFindingText(finding.CVE, 24),
		Scanner:            compactFindingText(finding.Scanner, 16),
		EvidenceScanners:   compactFindingTextList(finding.EvidenceScanners, 3, 16),
		ToolRuleID:         compactFindingText(finding.ToolRuleID, 32),
		ToolFindingType:    compactFindingText(finding.ToolFindingType, 16),
		Confidence:         finding.Confidence,
		Status:             compactFindingText(finding.Status, 16),
		VerificationStatus: compactFindingText(finding.VerificationStatus, 16),
		VerificationReason: compactFindingText(finding.VerificationReason, max(24, tokenBudget/12)),
	}
	if findingInputTokens(finding) <= tokenBudget {
		return finding
	}

	// Clear optional fields and tightly cap the remaining presentation fields.
	// A pathological path can itself exceed the budget; corrupting its identity
	// is worse than rejecting that prompt in the adapter preflight.
	finding.VulnerabilityType = ""
	if finding.RepositoryEvidence != nil {
		finding.RepositoryEvidence = &RepositoryEvidence{Complete: false, Gaps: []string{"repository_evidence_prompt_budget"}}
	}
	finding.DataFlow = ""
	finding.FunctionName = ""
	finding.CodeSnippet = ""
	finding.FunctionCode = ""
	finding.CWE = ""
	finding.CVE = ""
	finding.Scanner = ""
	finding.ToolRuleID = ""
	finding.ToolFindingType = ""
	finding.Status = ""
	finding.VerificationStatus = ""
	finding.VerificationReason = ""
	finding.Severity = compactFindingText(finding.Severity, 8)
	finding.Category = compactFindingText(finding.Category, 16)
	finding.Title = compactFindingText(finding.Title, 24)
	finding.Description = compactFindingText(finding.Description, 24)
	finding.Suggestion = compactFindingText(finding.Suggestion, 24)
	return finding
}

func limitFindingChainNodesPreservingEndpoints(nodes []FindingChainNode, limit int) []FindingChainNode {
	if limit <= 0 || len(nodes) <= limit {
		return append([]FindingChainNode(nil), nodes...)
	}
	selected := make(map[int]bool, limit)
	// Preserve at least one node for each semantic endpoint before filling with
	// intermediate propagation. A simple [:12] slice could remove every sink
	// from a Code-SAG cross-file dossier containing many call references.
	for _, role := range []string{"entry", "subject", "source", "object", "guard", "state_check", "defense", "effect", "sink", "commit"} {
		for index, node := range nodes {
			if len(selected) >= limit {
				break
			}
			if strings.EqualFold(strings.TrimSpace(node.Role), role) {
				selected[index] = true
				break
			}
		}
	}
	for index := range nodes {
		if len(selected) >= limit {
			break
		}
		selected[index] = true
	}
	indices := make([]int, 0, len(selected))
	for index := range selected {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	result := make([]FindingChainNode, 0, len(indices))
	for _, index := range indices {
		result = append(result, nodes[index])
	}
	return result
}

// CompactFindingForBudget exposes the same hard-bounded representation to
// durable checkpoint writers. Prompt and resume snapshots must apply one
// compaction contract or a restart can reload the oversized representation
// which the live request path deliberately avoided.
func CompactFindingForBudget(finding FindingInput, tokenBudget int) FindingInput {
	return compactFindingForBudget(finding, tokenBudget)
}

func findingInputTokens(finding FindingInput) int {
	raw, _ := json.Marshal(finding)
	return EstimateTextTokens(string(raw))
}

func compactFindingText(value string, maxTokens int) string {
	return strings.TrimSpace(PrefixTextToTokens(value, maxTokens))
}

func compactFindingTextList(values []string, maxItems, maxTokens int) []string {
	if len(values) == 0 || maxItems <= 0 || maxTokens <= 0 {
		return nil
	}
	if len(values) > maxItems {
		values = values[:maxItems]
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if compact := compactFindingText(value, maxTokens); compact != "" {
			result = append(result, compact)
		}
	}
	return result
}
