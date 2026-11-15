package ai

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

func agentFixMateriallyChangesSource(fixCode, functionCode string) bool {
	normalize := func(value string) string {
		lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
		kept := make([]string, 0, len(lines))
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "# ") || strings.HasPrefix(trimmed, "-- ") {
				continue
			}
			kept = append(kept, trimmed)
		}
		return strings.Join(strings.Fields(strings.Join(kept, " ")), " ")
	}
	fix := normalize(fixCode)
	source := normalize(functionCode)
	return fix != "" && source != "" && fix != source
}

func agentAllowedFilePaths(input AgentInput) map[string]string {
	allowed := make(map[string]string)
	for _, item := range input.Files {
		for _, line := range strings.Split(item, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(strings.ToLower(trimmed), "file:") {
				continue
			}
			cleaned := cleanValidatedAgentFilePath(strings.TrimSpace(trimmed[len("File:"):]))
			if cleaned != "" {
				allowed[strings.ToLower(cleaned)] = cleaned
			}
			break
		}
	}
	return allowed
}

// withImmutableFindingEvidence extends Analyzer/Confirmer validation with the
// source locations already attached to seed candidates. Scanner discovery is
// intentionally not changed: a model still cannot introduce a new path outside
// its source batch. Analyzer candidates, however, are selected independently
// from the capped code batch, so rejecting their immutable source path turns a
// valid verdict into a false partial-stage warning.
func withImmutableFindingEvidence(input AgentInput, findings []FindingInput) AgentInput {
	result := input
	result.Files = append([]string(nil), input.Files...)
	allowed := agentAllowedFilePaths(input)
	// An empty allowlist deliberately means unrestricted validation for callers
	// without source batches. Do not accidentally make it restrictive here.
	if len(allowed) == 0 {
		return result
	}
	appendEvidence := func(filePath, evidence string, line int) {
		cleaned := cleanValidatedAgentFilePath(filePath)
		if cleaned == "" {
			return
		}
		if _, ok := matchAllowedAgentPath(cleaned, allowed); ok {
			return
		}
		if strings.TrimSpace(evidence) == "" {
			evidence = "immutable candidate location; source body was not retained"
		}
		var block strings.Builder
		fmt.Fprintf(&block, "File: %s\n", cleaned)
		if line > 0 {
			fmt.Fprintf(&block, "Line %d | ", line)
		}
		block.WriteString(evidence)
		result.Files = append(result.Files, block.String())
		allowed[strings.ToLower(cleaned)] = cleaned
	}
	for _, finding := range findings {
		appendEvidence(finding.FilePath, firstNonEmpty(finding.FunctionCode, finding.CodeContext, finding.CodeSnippet), finding.LineNumber)
		if finding.RepositoryEvidence != nil {
			for _, ref := range finding.RepositoryEvidence.References {
				appendEvidence(ref.FilePath, ref.Code, ref.Line)
			}
		}
		for _, node := range finding.ChainNodes {
			appendEvidence(node.FilePath, firstNonEmpty(node.FunctionCode, node.Evidence), node.Line)
		}
	}
	return result
}

func sortedAllowedAgentPaths(input AgentInput) []string {
	allowed := agentAllowedFilePaths(input)
	paths := make([]string, 0, len(allowed))
	for _, value := range allowed {
		paths = append(paths, value)
	}
	sort.Strings(paths)
	return paths
}

func matchAllowedAgentPath(filePath string, allowed map[string]string) (string, bool) {
	if len(allowed) == 0 {
		return filePath, true
	}
	key := strings.ToLower(filePath)
	if value, ok := allowed[key]; ok {
		return value, true
	}
	var matched string
	for allowedKey, value := range allowed {
		if strings.HasSuffix(allowedKey, "/"+key) || strings.HasSuffix(key, "/"+allowedKey) {
			if matched != "" && matched != value {
				return "", false
			}
			matched = value
		}
	}
	if matched != "" {
		return matched, true
	}
	return "", false
}

func cleanValidatedAgentFilePath(filePath string) string {
	cleaned := strings.TrimSpace(filePath)
	cleaned = strings.TrimPrefix(cleaned, "File:")
	cleaned = strings.TrimPrefix(cleaned, "file:")
	cleaned = strings.Trim(cleaned, "`'\" ")
	if marker := strings.LastIndex(cleaned, " (part "); marker > 0 && strings.HasSuffix(cleaned, ")") {
		cleaned = cleaned[:marker]
	}
	if idx := strings.IndexAny(cleaned, "\r\n\t"); idx >= 0 {
		cleaned = strings.TrimSpace(cleaned[:idx])
	}
	cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	if len(cleaned) >= 2 && cleaned[1] == ':' {
		return ""
	}
	if strings.HasPrefix(cleaned, "/") {
		return ""
	}
	cleaned = path.Clean(cleaned)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func findingSeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "crit":
		return 4
	case "high":
		return 3
	case "medium", "moderate":
		return 2
	case "low":
		return 1
	case "info", "informational":
		return 0
	default:
		return -1
	}
}

func isDeterministicScannerFinding(finding FindingInput) bool {
	if isProtectedToolFindingInput(finding) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(finding.Scanner)) {
	case "trivy", "osv-scanner", "npm-audit", "pip-audit", "semgrep", "joern", "bandit", "gosec", "gitleaks", "trufflehog":
		return true
	}
	return strings.TrimSpace(finding.ToolRuleID) != ""
}

func normalizeFindingSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational":
		return "info"
	default:
		return "medium"
	}
}

func normalizeFindingStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open", "":
		return "open"
	case "confirmed":
		return "confirmed"
	case "fixed":
		return "fixed"
	case "false_positive", "false-positive", "rejected":
		return "false_positive"
	case "ignored", "ignore":
		return "ignored"
	default:
		return "open"
	}
}

func normalizeFindingChainNodes(nodes []FindingChainNode, fallbackPath string, allowed map[string]string) []FindingChainNode {
	if len(nodes) == 0 {
		return nil
	}
	normalized := make([]FindingChainNode, 0, len(nodes))
	for _, node := range nodes {
		node.Role = normalizeChainRole(node.Role)
		node.Name = cleanFindingFlowEndpoint(node.Name)
		if IsGenericFindingIdentity(node.Evidence) || IsBareCWEFindingIdentity(node.Evidence) {
			node.Evidence = ""
		}
		if strings.TrimSpace(node.Name) == "" && strings.TrimSpace(node.Evidence) == "" {
			continue
		}
		node.FilePath = cleanValidatedAgentFilePath(firstNonEmpty(node.FilePath, fallbackPath))
		if matched, ok := matchAllowedAgentPath(node.FilePath, allowed); ok {
			node.FilePath = matched
		} else {
			node.FilePath = fallbackPath
		}
		if node.Line < 0 {
			node.Line = 0
		}
		normalized = append(normalized, node)
	}
	return normalized
}

func normalizeChainRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "source", "input", "param", "parameter", "query", "body", "argument", "arg", "request", "user_input":
		return "source"
	case "entry":
		return "entry"
	case "subject", "actor", "principal":
		return "subject"
	case "object", "resource", "protected_field":
		return "object"
	case "propagation", "flow", "transform", "assignment":
		return "propagation"
	case "sink", "dangerous_call":
		return "sink"
	case "defense", "sanitizer", "validation":
		return "defense"
	case "guard", "authorization":
		return "guard"
	case "state_check", "precondition", "invariant_check":
		return "state_check"
	case "effect", "sensitive_effect":
		return "effect"
	case "commit", "persistence":
		return "commit"
	default:
		return "propagation"
	}
}

func findingHasContent(finding FindingInput) bool {
	return strings.TrimSpace(finding.FilePath) != "" ||
		strings.TrimSpace(finding.Title) != "" ||
		strings.TrimSpace(finding.VerificationStatus) != "" ||
		strings.TrimSpace(finding.VerificationReason) != ""
}

// findingVerdictRank orders verification verdicts for duplicate merging:
// confirmed > needs_review > rejected > not_required > unverified/unknown.
func findingVerdictRank(status string) int {
	switch normalizeVerificationStatus(status) {
	case "confirmed":
		return 4
	case "needs_review":
		return 3
	case "rejected":
		return 2
	case "not_required":
		return 1
	default:
		return 0
	}
}

// mergeFindingVerdict merges the verdict of a duplicate finding without
// letting whichever copy arrives last silently overwrite a stronger one.
// The higher-priority verdict wins (with its status, reason and method); a
// confirmed-vs-rejected conflict is downgraded to needs_review so a human
// decides instead of the merge order. Equal ranks keep the previous
// "incoming refines base" behaviour.
func mergeFindingVerdict(base *FindingInput, incoming FindingInput) {
	baseVerdict := normalizeVerificationStatus(base.VerificationStatus)
	incomingVerdict := normalizeVerificationStatus(incoming.VerificationStatus)
	if strings.TrimSpace(incoming.VerificationStatus) == "" {
		// No verdict on the incoming copy: only fill in missing fields.
		if strings.TrimSpace(base.Status) == "" && strings.TrimSpace(incoming.Status) != "" {
			base.Status = incoming.Status
		}
		if strings.TrimSpace(base.VerificationReason) == "" && strings.TrimSpace(incoming.VerificationReason) != "" {
			base.VerificationReason = incoming.VerificationReason
		}
		if strings.TrimSpace(base.VerificationMethod) == "" && strings.TrimSpace(incoming.VerificationMethod) != "" {
			base.VerificationMethod = incoming.VerificationMethod
		}
		return
	}
	if (baseVerdict == "confirmed" && incomingVerdict == "rejected") || (baseVerdict == "rejected" && incomingVerdict == "confirmed") {
		reasons := mergeUniqueFindingStrings([]string{base.VerificationReason, incoming.VerificationReason})
		base.VerificationStatus = "needs_review"
		base.Status = "open"
		base.VerificationReason = "重复发现的验证结论冲突（confirmed 与 rejected），需人工复核。" + strings.Join(reasons, " | ")
		return
	}
	if findingVerdictRank(incoming.VerificationStatus) < findingVerdictRank(base.VerificationStatus) {
		return
	}
	base.VerificationStatus = incoming.VerificationStatus
	if strings.TrimSpace(incoming.Status) != "" {
		base.Status = incoming.Status
	}
	if strings.TrimSpace(incoming.VerificationReason) != "" {
		base.VerificationReason = incoming.VerificationReason
	}
	if strings.TrimSpace(incoming.VerificationMethod) != "" {
		base.VerificationMethod = incoming.VerificationMethod
	}
}

func mergeFindingInput(base, incoming FindingInput) FindingInput {
	protectedToolFinding := isProtectedToolFindingInput(base)
	category, title, description := base.Category, base.Title, base.Description
	suggestion, scanner, toolRuleID, toolFindingType := base.Suggestion, base.Scanner, base.ToolRuleID, base.ToolFindingType
	cwe, cve := base.CWE, base.CVE
	// Keep the first finding's candidate ID so later duplicates cannot
	// re-key a merged finding away from the candidate it was planned under.
	if strings.TrimSpace(base.CandidateID) == "" && strings.TrimSpace(incoming.CandidateID) != "" {
		base.CandidateID = strings.ToLower(strings.TrimSpace(incoming.CandidateID))
	}
	if strings.TrimSpace(incoming.FilePath) != "" {
		base.FilePath = incoming.FilePath
	}
	if incoming.LineNumber > 0 {
		base.LineNumber = incoming.LineNumber
	}
	if incoming.EndLine >= incoming.LineNumber && incoming.EndLine > 0 {
		base.EndLine = incoming.EndLine
	}
	if strings.TrimSpace(incoming.Severity) != "" {
		if strings.TrimSpace(base.Severity) == "" {
			base.Severity = incoming.Severity
		} else {
			incomingRank := findingSeverityRank(incoming.Severity)
			baseRank := findingSeverityRank(base.Severity)
			if isDeterministicScannerFinding(base) && incomingRank < baseRank {
				// keep base deterministic severity when incoming has lower rank
			} else if incomingRank > baseRank {
				base.Severity = incoming.Severity
			}
		}
	}
	if strings.TrimSpace(incoming.Category) != "" {
		base.Category = incoming.Category
	}
	if strings.TrimSpace(incoming.VulnerabilityType) != "" {
		base.VulnerabilityType = incoming.VulnerabilityType
	}
	if strings.TrimSpace(incoming.Title) != "" {
		base.Title = incoming.Title
	}
	if len(strings.TrimSpace(incoming.Description)) > len(strings.TrimSpace(base.Description)) {
		base.Description = incoming.Description
	}
	if len(strings.TrimSpace(incoming.DataFlow)) > len(strings.TrimSpace(base.DataFlow)) {
		base.DataFlow = incoming.DataFlow
	}
	if len(strings.TrimSpace(incoming.Source)) > len(strings.TrimSpace(base.Source)) {
		base.Source = incoming.Source
	}
	if len(strings.TrimSpace(incoming.Sink)) > len(strings.TrimSpace(base.Sink)) {
		base.Sink = incoming.Sink
	}
	if strings.TrimSpace(incoming.SourceVariable) != "" {
		base.SourceVariable = incoming.SourceVariable
	}
	if strings.TrimSpace(incoming.FunctionName) != "" {
		base.FunctionName = incoming.FunctionName
	}
	if strings.TrimSpace(incoming.ClassName) != "" {
		base.ClassName = incoming.ClassName
	}
	if len(strings.TrimSpace(incoming.CodeSnippet)) > len(strings.TrimSpace(base.CodeSnippet)) {
		base.CodeSnippet = incoming.CodeSnippet
	}
	if len(strings.TrimSpace(incoming.CodeContext)) > len(strings.TrimSpace(base.CodeContext)) {
		base.CodeContext = incoming.CodeContext
	}
	if len(strings.TrimSpace(incoming.FunctionCode)) > len(strings.TrimSpace(base.FunctionCode)) {
		base.FunctionCode = incoming.FunctionCode
	}
	if len(strings.TrimSpace(incoming.Suggestion)) > len(strings.TrimSpace(base.Suggestion)) {
		base.Suggestion = incoming.Suggestion
	}
	if len(strings.TrimSpace(incoming.FixCode)) > len(strings.TrimSpace(base.FixCode)) {
		base.FixCode = incoming.FixCode
	}
	if len(strings.TrimSpace(incoming.FixDescription)) > len(strings.TrimSpace(base.FixDescription)) {
		base.FixDescription = incoming.FixDescription
	}
	if len(strings.TrimSpace(incoming.POC)) > len(strings.TrimSpace(base.POC)) {
		base.POC = incoming.POC
	}
	if len(strings.TrimSpace(incoming.POCCode)) > len(strings.TrimSpace(base.POCCode)) {
		base.POCCode = incoming.POCCode
	}
	if len(strings.TrimSpace(incoming.POCDescription)) > len(strings.TrimSpace(base.POCDescription)) {
		base.POCDescription = incoming.POCDescription
	}
	if len(incoming.POCSteps) > len(base.POCSteps) {
		base.POCSteps = incoming.POCSteps
	}
	if strings.TrimSpace(incoming.CWE) != "" {
		base.CWE = incoming.CWE
	}
	if strings.TrimSpace(incoming.CVE) != "" {
		base.CVE = incoming.CVE
	}
	if strings.TrimSpace(incoming.Scanner) != "" {
		base.Scanner = incoming.Scanner
	}
	if strings.TrimSpace(incoming.ToolRuleID) != "" {
		base.ToolRuleID = incoming.ToolRuleID
	}
	if strings.TrimSpace(incoming.ToolFindingType) != "" {
		base.ToolFindingType = incoming.ToolFindingType
	}
	if incoming.Confidence > 0 {
		base.Confidence = incoming.Confidence
	}
	mergeFindingVerdict(&base, incoming)
	if len(strings.TrimSpace(incoming.AIExplanation)) > len(strings.TrimSpace(base.AIExplanation)) {
		base.AIExplanation = incoming.AIExplanation
	}
	if len(incoming.References) > 0 {
		base.References = incoming.References
	}
	if incoming.CVSSScore > 0 {
		base.CVSSScore = incoming.CVSSScore
		base.CVSSVector = incoming.CVSSVector
	}
	if len(incoming.Tags) > 0 {
		// Discovery provenance must survive presentation tags returned by the
		// verifier, otherwise the held-out chain recall attribution is lost.
		var provenance []string
		for _, tag := range base.Tags {
			if tag == "business_chain_audit" || strings.HasPrefix(tag, "chain:") {
				provenance = append(provenance, tag)
			}
		}
		base.Tags = mergeUniqueFindingStrings(provenance, incoming.Tags)
	}
	if len(incoming.MissingEvidence) > 0 || normalizeVerificationStatus(incoming.VerificationStatus) != "needs_review" {
		base.MissingEvidence = append([]string(nil), incoming.MissingEvidence...)
	}
	if len(incoming.ChainNodes) > 0 {
		base.ChainNodes = incoming.ChainNodes
	}
	if strings.TrimSpace(incoming.ExternalControllability) != "" {
		base.ExternalControllability = incoming.ExternalControllability
	}
	if strings.TrimSpace(incoming.VariableConnectivity) != "" {
		base.VariableConnectivity = incoming.VariableConnectivity
	}
	if strings.TrimSpace(incoming.DangerousCall) != "" {
		base.DangerousCall = incoming.DangerousCall
	}
	if strings.TrimSpace(incoming.DefenseEffectiveness) != "" {
		base.DefenseEffectiveness = incoming.DefenseEffectiveness
	}
	if protectedToolFinding {
		base.Category, base.Title, base.Description = category, title, description
		base.Suggestion, base.Scanner, base.ToolRuleID = suggestion, scanner, toolRuleID
		base.ToolFindingType = toolFindingType
		base.CWE, base.CVE = cwe, cve
	}
	return base
}

func isProtectedToolFindingInput(finding FindingInput) bool {
	scanners := append([]string{finding.Scanner}, finding.EvidenceScanners...)
	for _, scanner := range scanners {
		switch strings.ToLower(strings.TrimSpace(scanner)) {
		case "trivy", "osv-scanner", "npm-audit", "pip-audit", "semgrep", "joern", "bandit", "gosec", "gitleaks", "trufflehog":
			return true
		}
	}
	return false
}

func needsIndependentConfirmation(finding FindingInput) bool {
	if strings.EqualFold(strings.TrimSpace(finding.VerificationMethod), "exact_verdict_cache") {
		return false // source + rule contract version already matched by the host
	}
	switch strings.ToLower(strings.TrimSpace(finding.Status)) {
	case "false_positive", "ignored":
		return false
	}
	if isDeterministicDependencyFinding(finding) || isDeterministicTrivyConfigurationFinding(finding) || isDeterministicTrivyLicenseFinding(finding) || isDeterministicSecretFinding(finding) {
		return false
	}
	switch normalizeVerificationStatus(finding.VerificationStatus) {
	case "confirmed":
		return true
	case "", "unverified", "needs_review":
		return isHighRiskFinding(finding) && findingHasIndependentReviewEvidence(finding)
	default:
		return false
	}
}

func findingHasIndependentReviewEvidence(finding FindingInput) bool {
	if strings.TrimSpace(finding.FilePath) == "" || finding.LineNumber < 1 {
		return false
	}
	if strings.TrimSpace(finding.CodeSnippet) == "" && strings.TrimSpace(finding.FunctionCode) == "" {
		return false
	}
	if len(finding.ChainNodes) >= 2 {
		return true
	}
	if strings.TrimSpace(finding.Source) != "" && strings.TrimSpace(finding.Sink) != "" {
		return true
	}
	dataFlow := strings.ToLower(strings.TrimSpace(finding.DataFlow))
	return dataFlow != "" &&
		(strings.Contains(dataFlow, "->") || strings.Contains(dataFlow, "→")) &&
		(strings.Contains(dataFlow, "source") || strings.Contains(dataFlow, "源")) &&
		(strings.Contains(dataFlow, "sink") || strings.Contains(dataFlow, "汇"))
}

func isHighRiskFinding(finding FindingInput) bool {
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical", "high":
		return true
	default:
		return false
	}
}

func normalizeVerificationStatus(status string) string {
	normalized := strings.ToLower(strings.TrimSpace(status))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, " ", "_")
	switch normalized {
	case "confirmed", "true_positive", "vulnerable", "likely_vulnerable", "已确认", "确认", "存在漏洞", "真实漏洞", "true", "yes", "1":
		return "confirmed"
	case "rejected", "false_positive", "safe", "not_vulnerable", "已拒绝", "拒绝", "误报", "不存在漏洞", "安全", "false", "no", "0":
		return "rejected"
	case "needs_review", "needs_manual_review", "review", "uncertain", "unknown", "inconclusive", "待复核", "需复核", "需要人工复核", "不确定", "证据不足":
		return "needs_review"
	case "not_required", "skipped":
		return "not_required"
	case "unverified":
		return "unverified"
	default:
		return ""
	}
}
