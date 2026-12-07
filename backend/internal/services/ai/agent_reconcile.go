package ai

import (
	"crypto/sha256"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

func mergeAgentFindingSets(base, incoming []FindingInput) []FindingInput {
	merged := append([]FindingInput(nil), base...)
	positions := make(map[string]int, len(merged)+len(incoming))
	for i := range merged {
		positions[agentFindingIdentity(merged[i])] = i
	}
	for _, finding := range incoming {
		key := agentFindingIdentity(finding)
		if index, ok := positions[key]; ok {
			merged[index] = mergeFindingInput(merged[index], finding)
			continue
		}
		positions[key] = len(merged)
		merged = append(merged, finding)
	}
	return merged
}

// clusterAnalyzerCandidates collapses scanner/tool descriptions of the same
// code evidence before an expensive Analyzer call. It deliberately requires
// matching file and taxonomy plus overlapping/nearby locations; distinct
// sinks in the same function are never merged merely because their CWE is the
// same.
func clusterAnalyzerCandidates(findings []FindingInput) []FindingInput {
	clusters := make([]FindingInput, 0, len(findings))
	for _, finding := range findings {
		merged := false
		for index := range clusters {
			if !sameAnalyzerEvidenceCluster(clusters[index], finding) {
				continue
			}
			clusters[index] = mergeFindingInput(clusters[index], finding)
			clusters[index].EvidenceScanners = mergeUniqueFindingStrings(
				append([]string{clusters[index].Scanner}, clusters[index].EvidenceScanners...),
				append([]string{finding.Scanner}, finding.EvidenceScanners...),
			)
			merged = true
			break
		}
		if !merged {
			finding.EvidenceScanners = mergeUniqueFindingStrings([]string{finding.Scanner}, finding.EvidenceScanners)
			clusters = append(clusters, finding)
		}
	}
	return clusters
}

func canonicalClusterTaxonomy(finding FindingInput) string {
	cwe := strings.ToUpper(strings.TrimSpace(InferFindingCWE(finding)))
	text := strings.ToLower(strings.Join([]string{
		cwe,
		finding.VulnerabilityType,
		finding.Category,
		finding.Title,
		finding.ToolRuleID,
	}, " "))
	switch {
	case cwe == "CWE-943" || strings.Contains(text, "cwe-943") || strings.Contains(text, "nosql") || strings.Contains(text, "mongodb"):
		return "nosql_injection"
	case cwe == "CWE-89" || cwe == "CWE-564" || strings.Contains(text, "cwe-89") || strings.Contains(text, "sql injection") || strings.Contains(text, "sql 注入") || strings.Contains(text, "sql注入"):
		return "sql_injection"
	case cwe == "CWE-78" || cwe == "CWE-77" || strings.Contains(text, "cwe-78") || strings.Contains(text, "command injection") || strings.Contains(text, "os command") || strings.Contains(text, "命令注入") || strings.Contains(text, "命令执行"):
		return "command_injection"
	case cwe == "CWE-94" || cwe == "CWE-95" || strings.Contains(text, "cwe-94") || strings.Contains(text, "code injection") || strings.Contains(text, "代码注入"):
		return "code_injection"
	case cwe == "CWE-79" || strings.Contains(text, "cwe-79") || strings.Contains(text, "cross-site scripting") || strings.Contains(text, "xss") || strings.Contains(text, "跨站脚本"):
		return "xss"
	case cwe == "CWE-22" || cwe == "CWE-23" || cwe == "CWE-36" || cwe == "CWE-73" || strings.Contains(text, "cwe-22") || strings.Contains(text, "path traversal") || strings.Contains(text, "directory traversal") || strings.Contains(text, "路径遍历") || strings.Contains(text, "路径穿越"):
		return "path_traversal"
	case cwe == "CWE-918" || strings.Contains(text, "cwe-918") || strings.Contains(text, "ssrf") || strings.Contains(text, "server-side request forgery") || strings.Contains(text, "服务端请求伪造"):
		return "ssrf"
	case cwe == "CWE-611" || strings.Contains(text, "cwe-611") || strings.Contains(text, "xxe") || strings.Contains(text, "xml external entity") || strings.Contains(text, "外部实体"):
		return "xxe"
	case cwe == "CWE-502" || strings.Contains(text, "cwe-502") || strings.Contains(text, "deserialization") || strings.Contains(text, "反序列化"):
		return "deserialization"
	case cwe == "CWE-770" || cwe == "CWE-400" || strings.Contains(text, "cwe-770") || strings.Contains(text, "unbounded") || strings.Contains(text, "allocation of resources without limits") || strings.Contains(text, "资源分配无上限") || strings.Contains(text, "分页未限制"):
		return "unbounded_allocation"
	case cwe == "CWE-209" || cwe == "CWE-200" || cwe == "CWE-497" || cwe == "CWE-532" || strings.Contains(text, "cwe-209") || strings.Contains(text, "error exposure") || strings.Contains(text, "错误信息泄露") || strings.Contains(text, "异常信息泄露") || strings.Contains(text, "敏感信息泄露"):
		return "error_info_exposure"
	case cwe == "CWE-915" || strings.Contains(text, "cwe-915") || strings.Contains(text, "mass assignment") || strings.Contains(text, "批量赋值"):
		return "mass_assignment"
	case cwe == "CWE-639" || cwe == "CWE-284" || cwe == "CWE-285" || cwe == "CWE-862" || cwe == "CWE-863" || strings.Contains(text, "cwe-639") || strings.Contains(text, "idor") || strings.Contains(text, "bola") || strings.Contains(text, "broken access control") || strings.Contains(text, "missing authorization") || strings.Contains(text, "越权") || strings.Contains(text, "对象级授权") || strings.Contains(text, "功能级授权") || strings.Contains(text, "访问控制缺陷"):
		return "object_authorization"
	case cwe == "CWE-840" || cwe == "CWE-841" || strings.Contains(text, "cwe-840") || strings.Contains(text, "cwe-841") || strings.Contains(text, "amount_integrity") || strings.Contains(text, "state_transition") || strings.Contains(text, "金额篡改") || strings.Contains(text, "价格篡改") || strings.Contains(text, "状态流转"):
		return "business_workflow"
	case cwe == "CWE-799" || cwe == "CWE-837" || cwe == "CWE-362" || cwe == "CWE-367" || cwe == "CWE-662" || strings.Contains(text, "cwe-799") || strings.Contains(text, "cwe-662") || strings.Contains(text, "idempotency") || strings.Contains(text, "transaction_boundary") || strings.Contains(text, "toctou") || strings.Contains(text, "幂等") || strings.Contains(text, "竞态") || strings.Contains(text, "事务边界"):
		return "idempotency_race"
	case cwe == "CWE-338" || cwe == "CWE-330" || cwe == "CWE-331" || strings.Contains(text, "cwe-338") || strings.Contains(text, "weak random") || strings.Contains(text, "prng") || strings.Contains(text, "伪随机") || strings.Contains(text, "随机数"):
		return "weak_random"
	case cwe == "CWE-798" || cwe == "CWE-259" || cwe == "CWE-321" || strings.Contains(text, "cwe-798") || strings.Contains(text, "hard-coded") || strings.Contains(text, "hardcoded") || strings.Contains(text, "硬编码"):
		return "hardcoded_secret"
	case cwe == "CWE-327" || cwe == "CWE-326" || cwe == "CWE-328" || strings.Contains(text, "cwe-327") || strings.Contains(text, "weak crypt") || strings.Contains(text, "弱加密") || strings.Contains(text, "弱哈希"):
		return "weak_crypto"
	case cwe == "CWE-601" || strings.Contains(text, "cwe-601") || strings.Contains(text, "open redirect") || strings.Contains(text, "开放重定向"):
		return "open_redirect"
	}
	return strings.ToLower(strings.TrimSpace(firstNonEmpty(cwe, finding.VulnerabilityType, finding.Category)))
}

func sameAnalyzerEvidenceCluster(left, right FindingInput) bool {
	leftPath := strings.ToLower(path.Clean(strings.ReplaceAll(left.FilePath, "\\", "/")))
	rightPath := strings.ToLower(path.Clean(strings.ReplaceAll(right.FilePath, "\\", "/")))
	if leftPath == "" || leftPath != rightPath {
		return false
	}
	leftTaxonomy := canonicalClusterTaxonomy(left)
	rightTaxonomy := canonicalClusterTaxonomy(right)
	if leftTaxonomy == "" || leftTaxonomy != rightTaxonomy {
		return false
	}
	leftScope := strings.ToLower(strings.TrimSpace(firstNonEmpty(left.FunctionName, left.ClassName)))
	rightScope := strings.ToLower(strings.TrimSpace(firstNonEmpty(right.FunctionName, right.ClassName)))
	if leftScope != "" && rightScope != "" && leftScope != rightScope {
		return false
	}
	if left.LineNumber < 1 || right.LineNumber < 1 {
		return left.LineNumber == right.LineNumber &&
			strings.EqualFold(strings.TrimSpace(left.Title), strings.TrimSpace(right.Title))
	}
	leftEnd := max(left.LineNumber, left.EndLine)
	rightEnd := max(right.LineNumber, right.EndLine)
	distance := max(0, max(left.LineNumber, right.LineNumber)-min(leftEnd, rightEnd))
	if distance <= 2 {
		return true
	}
	leftSink := analyzerSinkSignature(left)
	rightSink := analyzerSinkSignature(right)
	return distance <= 8 && leftSink != "" && leftSink == rightSink
}

func analyzerSinkSignature(finding FindingInput) string {
	value := strings.TrimSpace(finding.Sink)
	if value == "" {
		for index := len(finding.ChainNodes) - 1; index >= 0; index-- {
			if strings.EqualFold(strings.TrimSpace(finding.ChainNodes[index].Role), "sink") {
				value = firstNonEmpty(finding.ChainNodes[index].Name, finding.ChainNodes[index].Evidence)
				break
			}
		}
	}
	value = strings.ToLower(strings.TrimSpace(value))
	value = regexp.MustCompile(`\s+`).ReplaceAllString(value, " ")
	if len(value) > 160 {
		value = value[:160]
	}
	return value
}

func mergeUniqueFindingStrings(groups ...[]string) []string {
	result := make([]string, 0)
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, value := range group {
			value = strings.TrimSpace(value)
			key := strings.ToLower(value)
			if value == "" || seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, value)
		}
	}
	return result
}

func agentFindingIdentity(finding FindingInput) string {
	taxonomy := firstNonEmpty(finding.CWE, finding.Category, finding.Title)
	filePath := strings.ToLower(path.Clean(strings.ReplaceAll(finding.FilePath, "\\", "/")))
	return fmt.Sprintf("%s|%d|%s", filePath, finding.LineNumber, strings.ToLower(strings.TrimSpace(taxonomy)))
}

func agentFindingCandidateID(finding FindingInput) string {
	identity := strings.Join([]string{
		agentFindingIdentity(finding),
		strconv.Itoa(finding.EndLine),
		strings.ToLower(strings.TrimSpace(finding.Scanner)),
		strings.ToLower(strings.TrimSpace(finding.ToolRuleID)),
		strings.ToLower(strings.TrimSpace(finding.ToolFindingType)),
	}, "|")
	digest := sha256.Sum256([]byte(identity))
	return fmt.Sprintf("aicr-%x", digest[:10])
}

func ensureFindingCandidateIDs(findings []FindingInput) []FindingInput {
	result := append([]FindingInput(nil), findings...)
	// assigned holds every final ID; suffixes keep incrementing until unused
	// so a generated "<id>-2" can never collide with an input that already
	// carried that exact ID.
	assigned := make(map[string]bool, len(result))
	nextSuffix := make(map[string]int, len(result))
	for index := range result {
		candidateID := strings.ToLower(strings.TrimSpace(result[index].CandidateID))
		if candidateID == "" || !strings.HasPrefix(candidateID, "aicr-") || len(candidateID) > 64 {
			candidateID = agentFindingCandidateID(result[index])
		}
		finalID := candidateID
		if assigned[finalID] {
			suffix := nextSuffix[candidateID]
			if suffix < 2 {
				suffix = 2
			}
			for {
				finalID = fmt.Sprintf("%s-%d", candidateID, suffix)
				if !assigned[finalID] {
					break
				}
				suffix++
			}
			nextSuffix[candidateID] = suffix + 1
		}
		assigned[finalID] = true
		result[index].CandidateID = finalID
	}
	return result
}

func agentReportableFindings(findings []FindingInput) []FindingInput {
	reportable := make([]FindingInput, 0, len(findings))
	for _, finding := range findings {
		if normalizeVerificationStatus(finding.VerificationStatus) != "confirmed" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(finding.Status)) {
		case "false_positive", "ignored":
			continue
		}
		reportable = append(reportable, finding)
	}
	return reportable
}

func agentReviewCandidateFindings(findings []FindingInput) []FindingInput {
	candidates := make([]FindingInput, 0, len(findings))
	for _, finding := range findings {
		switch strings.ToLower(strings.TrimSpace(finding.Status)) {
		case "false_positive", "ignored":
			continue
		}
		switch normalizeVerificationStatus(finding.VerificationStatus) {
		case "confirmed", "rejected":
			continue
		}
		candidates = append(candidates, finding)
	}
	return candidates
}

func agentVerificationSummary(findings []FindingInput) string {
	confirmed, rejected, review, other := 0, 0, 0, 0
	for _, finding := range findings {
		switch normalizeVerificationStatus(finding.VerificationStatus) {
		case "confirmed":
			confirmed++
		case "rejected":
			rejected++
		case "needs_review":
			review++
		default:
			other++
		}
	}
	return fmt.Sprintf("已确认=%d，已驳回=%d，待复核=%d，其他=%d", confirmed, rejected, review, other)
}

func formatAgentFailureCategories(categories map[string]int) string {
	parts := make([]string, 0, len(categories))
	for _, category := range []string{"request_error", "truncated", "invalid_decision", "invalid_evidence"} {
		if count := categories[category]; count > 0 {
			label := map[string]string{
				"request_error":    "请求错误",
				"truncated":        "输出截断",
				"invalid_decision": "判定无效",
				"invalid_evidence": "证据无效",
			}[category]
			parts = append(parts, fmt.Sprintf("%s=%d", label, count))
		}
	}
	return strings.Join(parts, ", ")
}

type verificationReconcileResult struct {
	Findings []FindingInput
	Missing  []FindingInput
	Updated  int
}

func reconcileVerificationFindingsDetailed(base, incoming []FindingInput) verificationReconcileResult {
	result := append([]FindingInput(nil), base...)
	updated := make([]bool, len(base))
	for _, candidate := range incoming {
		match := -1
		candidateID := strings.ToLower(strings.TrimSpace(candidate.CandidateID))
		if candidateID != "" {
			for i := range base {
				if !updated[i] && strings.EqualFold(strings.TrimSpace(base[i].CandidateID), candidateID) {
					match = i
					break
				}
			}
		} else {
			for i := range base {
				if !updated[i] && agentFindingIdentity(base[i]) == agentFindingIdentity(candidate) {
					match = i
					break
				}
			}
		}
		if match < 0 && candidateID == "" {
			locationMatch := -1
			for i := range base {
				if updated[i] || !sameAgentFindingLocation(base[i], candidate) {
					continue
				}
				if locationMatch >= 0 {
					locationMatch = -1
					break
				}
				locationMatch = i
			}
			match = locationMatch
		}
		if match < 0 {
			continue
		}
		result[match] = mergeVerificationUpdate(base[match], candidate)
		updated[match] = true
	}
	missing := make([]FindingInput, 0)
	for i := range result {
		if updated[i] {
			continue
		}
		missing = append(missing, base[i])
		status := normalizeVerificationStatus(result[i].VerificationStatus)
		if status != "confirmed" && status != "rejected" {
			result[i].VerificationStatus = "needs_review"
			result[i].Status = "open"
			appendFindingMissingEvidenceKey(&result[i], "analyzer_output_missing")
			if strings.TrimSpace(result[i].VerificationReason) == "" {
				result[i].VerificationReason = "Analyzer 未返回该候选项，或返回了无法使用的验证结果。"
			}
		}
	}
	return verificationReconcileResult{Findings: result, Missing: missing, Updated: len(base) - len(missing)}
}

func reconcileVerificationFindings(base, incoming []FindingInput) []FindingInput {
	return reconcileVerificationFindingsDetailed(base, incoming).Findings
}

func sameAgentFindingLocation(left, right FindingInput) bool {
	leftPath := strings.ToLower(path.Clean(strings.ReplaceAll(left.FilePath, "\\", "/")))
	rightPath := strings.ToLower(path.Clean(strings.ReplaceAll(right.FilePath, "\\", "/")))
	return leftPath != "" && leftPath == rightPath && left.LineNumber > 0 && left.LineNumber == right.LineNumber
}

// Only call for a host-validated single-candidate result, never for raw model
// output. Its source bundle and recovery trace supersede the pre-retry state.
func mergeTrustedVerificationResult(base, incoming FindingInput) FindingInput {
	merged := mergeVerificationUpdate(base, incoming)
	merged.RepositoryEvidence = incoming.RepositoryEvidence
	merged.EvidenceRecovery = incoming.EvidenceRecovery
	merged.MissingEvidence = append([]string(nil), incoming.MissingEvidence...)
	merged.ExternalControllability = incoming.ExternalControllability
	merged.VariableConnectivity = incoming.VariableConnectivity
	merged.DangerousCall = incoming.DangerousCall
	merged.DefenseEffectiveness = incoming.DefenseEffectiveness
	return merged
}

func mergeVerificationUpdate(base, incoming FindingInput) FindingInput {
	candidateID := base.CandidateID
	filePath, lineNumber := base.FilePath, base.LineNumber
	severity, dimension := base.Severity, base.Dimension
	category, title, cwe, cve := base.Category, base.Title, base.CWE, base.CVE
	scanner, toolRuleID, toolFindingType := base.Scanner, base.ToolRuleID, base.ToolFindingType
	description, suggestion := base.Description, base.Suggestion
	merged := mergeFindingInput(base, incoming)
	merged.RepositoryEvidence = base.RepositoryEvidence
	merged.EvidenceRecovery = base.EvidenceRecovery
	merged.CandidateID = candidateID
	merged.FilePath, merged.LineNumber = filePath, lineNumber
	merged.Severity, merged.Dimension = severity, dimension
	merged.Category, merged.Title, merged.CWE = category, title, cwe
	merged.CVE = cve
	merged.Scanner, merged.ToolRuleID = scanner, toolRuleID
	merged.ToolFindingType = toolFindingType
	if isProtectedToolFindingInput(base) {
		merged.Description, merged.Suggestion = description, suggestion
	}
	verification := normalizeVerificationStatus(incoming.VerificationStatus)
	if verification == "" || verification == "unverified" || verification == "not_required" {
		verification = "needs_review"
	}
	merged.VerificationStatus = verification
	// A verification update supersedes the earlier verdict (unlike a
	// duplicate merge), so reason/method follow the incoming update and
	// otherwise fall back to the base, as before.
	merged.VerificationReason, merged.VerificationMethod = base.VerificationReason, base.VerificationMethod
	if strings.TrimSpace(incoming.VerificationReason) != "" {
		merged.VerificationReason = incoming.VerificationReason
	}
	if strings.TrimSpace(incoming.VerificationMethod) != "" {
		merged.VerificationMethod = incoming.VerificationMethod
	}
	switch verification {
	case "confirmed":
		merged.Status = "confirmed"
	case "rejected":
		merged.Status = "false_positive"
	default:
		merged.Status = "open"
		if strings.TrimSpace(merged.VerificationReason) == "" {
			merged.VerificationReason = "Verification evidence is incomplete."
		}
	}
	return merged
}

// Event Agent 事件（用于流式输出）
type Event struct {
	Type      string                 `json:"type"` // agent_start, agent_complete, agent_error, finding
	Agent     string                 `json:"agent"`
	Iter      int                    `json:"iteration"`
	Message   string                 `json:"message"`
	Findings  int                    `json:"findings_count"`
	Partial   bool                   `json:"partial,omitempty"`
	Failed    int                    `json:"failed_batches,omitempty"`
	NextAgent AgentType              `json:"next_agent,omitempty"`
	Snapshot  []FindingInput         `json:"snapshot,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

func agentOutputPartial(output *AgentOutput) (bool, int) {
	if output == nil || output.Metadata == nil {
		return false, 0
	}
	partial, _ := output.Metadata["partial"].(bool)
	failed := 0
	switch value := output.Metadata["failed_batches"].(type) {
	case int:
		failed = value
	case float64:
		failed = int(value)
	}
	if partial && failed < 1 {
		failed = 1
	}
	return partial, failed
}

func agentOutputPartialReasons(output *AgentOutput) []string {
	if output == nil {
		return nil
	}
	reasons := make([]string, 0)
	if output.Metadata != nil {
		switch values := output.Metadata["partial_reasons"].(type) {
		case []string:
			for _, value := range values {
				if value = strings.TrimSpace(value); value != "" {
					reasons = append(reasons, value)
				}
			}
		case []interface{}:
			for _, raw := range values {
				if value, ok := raw.(string); ok {
					if value = strings.TrimSpace(value); value != "" {
						reasons = append(reasons, value)
					}
				}
			}
		}
	}
	if len(reasons) == 0 {
		if partial, _ := agentOutputPartial(output); partial {
			if summary := strings.TrimSpace(output.Summary); summary != "" {
				reasons = append(reasons, summary)
			}
		}
	}
	return reasons
}

func mergedAgentPartialMetadata(outputs ...*AgentOutput) map[string]interface{} {
	failed := 0
	var reasons []string
	for _, output := range outputs {
		if partial, count := agentOutputPartial(output); partial {
			failed += count
			reasons = append(reasons, agentOutputPartialReasons(output)...)
		}
	}
	if failed == 0 {
		return nil
	}
	metadata := map[string]interface{}{"partial": true, "failed_batches": failed}
	if len(reasons) > 0 {
		metadata["partial_reasons"] = reasons
	}
	return metadata
}

func agentPartialSummary(base, agent string, metadata map[string]interface{}) string {
	output := &AgentOutput{Summary: base, Metadata: metadata}
	if partial, _ := agentOutputPartial(output); !partial {
		return base
	}
	reasons := agentOutputPartialReasons(output)
	if len(reasons) == 0 {
		return base
	}
	return base + "；" + summarizeAgentBatchErrors(agent, reasons)
}
