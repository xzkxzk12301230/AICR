package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

var (
	findingFunctionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?m)\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_$][\w$]*)\s*\(`),
		regexp.MustCompile(`(?m)\b(?:def|function|fun|fn)\s+([A-Za-z_$][\w$]*)\s*\(`),
		regexp.MustCompile(`(?m)(?:^|\s)(?:public|private|protected|static|async|final|synchronized|override|\s)*\s*[A-Za-z_$][\w$<>,.?\[\]]*\s+([A-Za-z_$][\w$]*)\s*\(`),
	}
	findingClassPattern   = regexp.MustCompile(`(?m)\b(?:class|struct|interface|record|object)\s+([A-Za-z_$][\w$]*)`)
	sourceVariablePattern = regexp.MustCompile(`(?i)(?:parameter|param|variable|argument|参数|变量)\s*[:：=]?\s*[` + "`" + `'""]?([A-Za-z_$][\w$.-]*)`)
)

// PrepareFindingForDetail turns renew's scanner-oriented Finding into the
// structured audit record consumed by the finding detail API. It is safe to
// call for both new and historical rows.
func PrepareFindingForDetail(finding models.Finding) models.Finding {
	finding = guardCandidateResources(finding)
	finding = RestoreToolFindingPresentation(finding)
	finding = ensureDeterministicWeakRandomCWE(finding)
	finding = normalizeFindingCWEIdentityPresentation(finding)
	finding = normalizeAIFindingIdentityPresentation(finding)
	finding = normalizeSourceFindingIdentityPresentation(finding)
	finding.VulnerabilityType = firstNonEmpty(
		strings.TrimSpace(finding.VulnerabilityType),
		strings.TrimSpace(finding.Category),
		strings.TrimSpace(finding.Title),
		strings.TrimSpace(finding.CWE),
	)
	if genericChainNodeName(finding.Source) {
		finding.Source = ""
	}
	if genericChainNodeName(finding.Sink) {
		finding.Sink = ""
	}
	if genericChainNodeName(finding.SourceVariable) {
		finding.SourceVariable = ""
	}
	if ai.IsBareCWEFindingIdentity(finding.DataFlow) {
		finding.DataFlow = ""
	}
	if genericChainNodeName(finding.FunctionName) {
		finding.FunctionName = ""
	}
	if genericChainNodeName(finding.ClassName) {
		finding.ClassName = ""
	}
	if findingNeedsSourceFlow(finding) {
		finding.FunctionName = firstNonEmpty(strings.TrimSpace(finding.FunctionName), inferFindingFunctionName(finding))
		finding.ClassName = firstNonEmpty(strings.TrimSpace(finding.ClassName), inferFindingClassName(finding))
	}
	finding.CodeContext = firstNonEmpty(strings.TrimSpace(finding.CodeContext), strings.TrimSpace(finding.FunctionCode))

	nodes := modelChainNodesToAgent(firstNonEmpty(finding.DataFlowPath, finding.ChainNodes))
	if len(nodes) == 0 {
		nodes = modelChainNodesToAgent(finding.ChainNodes)
	}
	for i := range nodes {
		if genericChainNodeName(nodes[i].Name) {
			nodes[i].Name = inferredCallName(nodes[i].Evidence)
			if genericChainNodeName(nodes[i].Name) {
				nodes[i].Name = ""
			}
		}
		if ai.IsBareCWEFindingIdentity(nodes[i].Evidence) {
			nodes[i].Evidence = ""
		}
	}
	if len(nodes) > 0 {
		raw, _ := json.Marshal(nodes)
		finding.DataFlowPath = string(raw)
		finding.ChainNodes = string(raw)
	}
	if findingNeedsSourceFlow(finding) {
		finding.Source, finding.Sink, finding.SourceVariable = structuredFlowEndpoints(finding, nodes)
	}

	if strings.TrimSpace(finding.POC) != "" || strings.TrimSpace(finding.POCCode) != "" || strings.TrimSpace(finding.POCDescription) != "" {
		finding.HasPOC = true
	}
	if finding.HasPOC {
		if finding.POCDescription == "" {
			finding.POCDescription = strings.TrimSpace(finding.POC)
		}
		if finding.POCCode == "" && looksLikeFindingCode(finding.POC) {
			finding.POCCode = strings.TrimSpace(finding.POC)
		}
	}
	if strings.TrimSpace(finding.POCSteps) == "" {
		finding.POCSteps = "[]"
	}

	verification := normalizeAgentVerificationStatus(finding.VerificationStatus)
	finding.IsVerified = verification == "confirmed" || finding.Status == "confirmed" || finding.Status == "fixed"
	if finding.IsVerified && finding.VerifiedAt == nil {
		now := time.Now().UTC()
		finding.VerifiedAt = &now
	}
	finding.VerificationMethod = firstNonEmpty(
		strings.TrimSpace(finding.VerificationMethod),
		verificationMethodFromFinding(finding),
	)
	if finding.AIExplanation == "" && isAIGeneratedFinding(finding) {
		finding.AIExplanation = strings.TrimSpace(finding.Description)
	}
	finding.XAIWhat = firstNonEmpty(finding.XAIWhat, finding.Description)
	finding.XAIWhy = firstNonEmpty(finding.XAIWhy, finding.VerificationReason)
	finding.XAIHow = firstNonEmpty(finding.XAIHow, finding.DataFlow)
	if finding.XAIImpact == "" {
		finding.XAIImpact = fmt.Sprintf("在 %s 检测到风险等级为%s的问题。", firstNonEmpty(finding.FilePath, "未知位置"), localizedFindingSeverity(finding.Severity))
	}
	finding.MatchedRuleCode = firstNonEmpty(
		finding.MatchedRuleCode,
		ToolRuleIDFromEvidence(finding.EvidenceJSON),
		matchedRuleFromScanner(finding.Scanner),
	)
	finding.References = ensureFindingReferenceJSON(finding.References, finding.CWE, finding.CVE)
	finding.Tags = ensureFindingTagJSON(finding.Tags, finding)
	finding.Fingerprint = firstNonEmpty(finding.Fingerprint, findingFingerprint(finding))
	finding.VerificationResult = buildFindingVerificationResult(finding)
	finding.FindingMetadata = buildFindingMetadata(finding)
	return finding
}

// normalizeSourceFindingIdentityPresentation applies the same Chinese
// weakness-name contract to deterministic source scanners. External evidence,
// rule IDs and scanner provenance remain untouched; only the user-facing
// identity fields are normalized. Dependency/advisory scanners are excluded so
// CVE, package and vendor-specific vulnerability names retain their exact IDs.
func normalizeSourceFindingIdentityPresentation(finding models.Finding) models.Finding {
	if isAIGeneratedFinding(finding) {
		return finding
	}
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency", "misconfiguration", "license":
		return finding
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	sourceScanner := scanner == "rule" || scanner == "sink_discovery" || scanner == "verified_merged" ||
		scanner == "semgrep" || scanner == "joern" || scanner == "bandit" || scanner == "gosec" ||
		scanner == "gitleaks" || scanner == "trufflehog" || strings.HasPrefix(scanner, "rule:")
	if !sourceScanner {
		return finding
	}
	key, label := findingTaxonomy(finding)
	if !strings.HasPrefix(key, "class:") && !strings.HasPrefix(key, "cwe:") {
		return finding
	}
	identity := localizedTaxonomyLabel(key, label, "zh-CN")
	if specific := specificDeterministicFindingTitle(finding, key); specific != "" {
		finding.Title = specific
		finding.Category = identity
		finding.VulnerabilityType = specific
		return finding
	}
	if strings.TrimSpace(identity) == "" || !containsHan(identity) {
		return finding
	}
	// Keep a more specific Chinese rule name (for example "H2 数据库控制台
	// 未授权暴露") instead of collapsing it to the broader taxonomy label
	// "安全配置不当". English/generic identities still use the canonical
	// localized taxonomy name.
	if containsHan(finding.Title) && ai.IsSpecificFindingIdentity(finding.Title) {
		if !containsHan(finding.Category) || ai.IsGenericFindingIdentity(finding.Category) {
			finding.Category = identity
		}
		finding.VulnerabilityType = firstNonEmpty(finding.VulnerabilityType, finding.Title)
		return finding
	}
	finding.Title = identity
	finding.Category = identity
	finding.VulnerabilityType = identity
	return finding
}

func specificDeterministicFindingTitle(finding models.Finding, key string) string {
	if key != "class:cryptography" || !strings.Contains(strings.ToLower(finding.Scanner), "weak cryptographic primitive") {
		return ""
	}
	code := strings.ToLower(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode, finding.CodeContext, finding.MatchedPattern}, "\n"))
	switch {
	case regexp.MustCompile(`\bmd5\b`).MatchString(code):
		return "使用 MD5 弱哈希算法"
	case strings.Contains(code, "sha1withdsa"):
		return "使用 SHA1withDSA 弱签名算法"
	case regexp.MustCompile(`["']rsa["']`).MatchString(code):
		return "RSA 加密未使用 OAEP 安全填充"
	case strings.Contains(code, "aes/cbc"):
		return "AES-CBC 缺少完整性保护"
	case regexp.MustCompile(`\b(?:des|rc4|ecb)\b`).MatchString(code):
		return "使用不安全的加密算法或分组模式"
	default:
		return ""
	}
}

func normalizeFindingCWEIdentityPresentation(finding models.Finding) models.Finding {
	// Dependency, configuration and license records have tool-authored
	// identities. A stale/merged CWE must not rename an MIT license item to XSS
	// or SQL injection merely because the generic scanner category is repairable.
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency", "misconfiguration", "license":
		return finding
	}
	cwe := strings.TrimSpace(finding.CWE)
	if cwe == "" {
		for _, value := range []string{finding.Title, finding.Category, finding.VulnerabilityType} {
			if ai.IsBareCWEFindingIdentity(value) {
				cwe = strings.TrimSpace(value)
				break
			}
		}
	}
	identity := ai.LocalizedCWEIdentity(cwe, "zh-CN")
	if identity == "" {
		for _, value := range []string{finding.Category, finding.VulnerabilityType} {
			if ai.IsSpecificFindingIdentity(value) {
				identity = strings.TrimSpace(value)
				break
			}
		}
	}
	if identity == "" {
		ruleName := firstNonEmpty(ToolRuleIDFromEvidence(finding.EvidenceJSON), matchedRuleFromScanner(finding.Scanner))
		ruleName = strings.Join(strings.Fields(strings.NewReplacer("_", " ", "-", " ", ".", " ").Replace(ruleName)), " ")
		if !ai.IsGenericFindingIdentity(ruleName) && !ai.IsBareCWEFindingIdentity(ruleName) {
			identity = ruleName
		}
	}
	if identity == "" && (ai.IsBareCWEFindingIdentity(finding.Title) || ai.IsBareCWEFindingIdentity(finding.Category) || ai.IsBareCWEFindingIdentity(finding.VulnerabilityType)) {
		identity = "未识别具体漏洞名称"
	}
	if identity == "" {
		return finding
	}
	if ai.IsBareCWEFindingIdentity(finding.Title) || ai.IsGenericFindingIdentity(finding.Title) {
		finding.Title = identity
	}
	if ai.IsBareCWEFindingIdentity(finding.Category) || ai.IsGenericFindingIdentity(finding.Category) {
		finding.Category = identity
	}
	if ai.IsBareCWEFindingIdentity(finding.VulnerabilityType) || ai.IsGenericFindingIdentity(finding.VulnerabilityType) {
		finding.VulnerabilityType = identity
	}
	return finding
}

func normalizeAIFindingIdentityPresentation(finding models.Finding) models.Finding {
	if !isAIGeneratedFinding(finding) {
		return finding
	}
	if findingHasNegativeIdentity(finding) {
		issue := "可报告的安全漏洞"
		for _, value := range []string{finding.Category, finding.VulnerabilityType} {
			if ai.IsSpecificFindingIdentity(value) {
				issue = strings.TrimSpace(value)
				break
			}
		}
		finding.Title = "误报：未发现“" + issue + "”"
		finding.Status = "false_positive"
		finding.VerificationStatus = "rejected"
		finding.IsVerified = false
		if finding.Confidence > 0.35 {
			finding.Confidence = 0.35
		}
		finding.VerificationReason = appendTextBlock(finding.VerificationReason, "AI 输出在标题中明确判定“无漏洞”，却同时返回了漏洞分类；该自相矛盾候选已按误报处理。")
		finding.Description = "该候选的标题已经明确表示未发现漏洞，不能再根据分类字段反向生成漏洞结论。原始候选已作废，不应据此修改业务代码。"
		finding.Suggestion = "无需根据此候选修改业务代码；如需复核，请重新检查原始代码是否包含真实的硬编码凭据或将敏感值输出到日志、页面、响应等位置。"
		finding.Source = ""
		finding.Sink = ""
		finding.SourceVariable = ""
		finding.DataFlow = ""
		finding.ChainNodes = "[]"
		finding.DataFlowPath = "[]"
		return finding
	}
	key, label := findingTaxonomy(finding)
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	legacyInventedScanner := strings.HasPrefix(scanner, "aicr")
	if legacyInventedScanner {
		finding.Scanner = "ai_llm"
	}
	if isAIGeneratedFinding(finding) {
		if canonical, ok := canonicalizeAIFindingIdentity(finding); ok {
			// Old rows are read through the same Chinese identity contract used by
			// new persistence, so previously stored English AI names are repaired
			// without changing source identifiers or evidence.
			finding = canonical
			key, label = findingTaxonomy(finding)
		}
	}
	identityNeedsRepair := legacyInventedScanner || ai.IsGenericFindingIdentity(finding.Title) || ai.IsGenericFindingIdentity(finding.Category) || ai.IsGenericFindingIdentity(finding.VulnerabilityType)
	if canonical := localizedTaxonomyLabel(key, label, "zh-CN"); identityNeedsRepair && canonical != "" && (strings.HasPrefix(key, "class:") || strings.HasPrefix(key, "cwe:")) {
		// This also repairs historical rows created before scanner provenance was
		// locked down. Scenario sentences and remediation actions are presented as
		// a stable, reviewer-readable weakness name.
		finding.Title = canonical
		finding.Category = canonical
		finding.VulnerabilityType = canonical
	}
	identity := ""
	for _, value := range []string{finding.Category, finding.Title, finding.VulnerabilityType} {
		if ai.IsSpecificFindingIdentity(value) {
			identity = strings.TrimSpace(value)
			break
		}
	}
	if identity == "" {
		key, label := findingTaxonomy(finding)
		identity = localizedTaxonomyLabel(key, label, "zh-CN")
	}
	if identity == "" {
		finding.Title = "误报：未识别具体漏洞类型"
		finding.Category = "无有效漏洞分类"
		finding.VulnerabilityType = "无有效漏洞分类"
		finding.Status = "false_positive"
		finding.VerificationStatus = "rejected"
		finding.IsVerified = false
		if finding.Confidence > 0.35 {
			finding.Confidence = 0.35
		}
		finding.VerificationReason = appendTextBlock(finding.VerificationReason, "AI 仅返回了 general、Security、template、文件类型或编程语言等上下文占位词，没有指出具体漏洞类型，也没有提供可验证的污点源、危险点或传播路径；该候选已按误报处理。")
		finding.Description = "该 AI 候选只包含通用占位词，无法说明代码存在什么漏洞、攻击者如何触发以及会造成什么影响，因此不是可报告的安全问题。"
		finding.Suggestion = "无需根据该候选修改业务代码。请重新扫描；只有识别出具体漏洞类型并提供对应源码证据后，才能生成漏洞和修复建议。"
		finding.Source = ""
		finding.Sink = ""
		finding.SourceVariable = ""
		finding.DataFlow = ""
		finding.ChainNodes = "[]"
		finding.DataFlowPath = "[]"
		return finding
	}
	if !ai.IsSpecificFindingIdentity(finding.Title) {
		finding.Title = identity
	}
	if !ai.IsSpecificFindingIdentity(finding.Category) {
		finding.Category = identity
	}
	if !ai.IsSpecificFindingIdentity(finding.VulnerabilityType) {
		finding.VulnerabilityType = identity
	}
	if strings.Contains(strings.ToUpper(finding.CWE), "CWE-462") {
		description := "关联列表或键值集合允许同一个键重复出现时，后续读取、覆盖或批量写入可能得到不一致结果。当前命中需要结合代码确认输入是否能构造重复键，以及存储层是否已有唯一约束。"
		suggestion := "在写入前按业务键去重并校验冲突；在数据库或数据模型层增加唯一约束作为兜底；对重复输入返回明确错误，并补充重复键、空集合及并发写入测试。"
		if strings.TrimSpace(finding.Description) == "" || predominantlyEnglish(finding.Description) || ai.IsGenericFindingIdentity(finding.Description) {
			finding.Description = description
		} else if !strings.Contains(finding.Description, "重复") {
			finding.Description = appendTextBlock(finding.Description, description)
		}
		if strings.TrimSpace(finding.Suggestion) == "" || predominantlyEnglish(finding.Suggestion) || ai.IsGenericFindingIdentity(finding.Suggestion) {
			finding.Suggestion = suggestion
		} else if !strings.Contains(finding.Suggestion, "去重") && !strings.Contains(finding.Suggestion, "唯一约束") {
			finding.Suggestion = appendTextBlock(finding.Suggestion, suggestion)
		}
	}
	return finding
}

func ApplyFindingEvidenceDecisionMetadata(finding models.Finding, action, reason string, missing []string) models.Finding {
	metadata := parseFindingObject(finding.FindingMetadata)
	metadata["evidence_contract"] = map[string]interface{}{
		"action":         firstNonEmpty(action, "pass"),
		"reason":         strings.TrimSpace(reason),
		"missing":        append([]string(nil), missing...),
		"evidence_grade": strings.TrimSpace(finding.EvidenceGrade),
	}
	finding.FindingMetadata = marshalFindingObject(metadata)
	return finding
}

func ApplyFindingLearningDecisionMetadata(finding models.Finding, verdict string, signal scanLearningSignal) models.Finding {
	metadata := parseFindingObject(finding.FindingMetadata)
	metadata["learning_decision"] = map[string]interface{}{
		"matched":       true,
		"verdict":       strings.TrimSpace(verdict),
		"source":        strings.TrimSpace(signal.Source),
		"signature":     strings.TrimSpace(signal.Signature),
		"title":         strings.TrimSpace(signal.Title),
		"file_path":     strings.TrimSpace(signal.FilePath),
		"line_number":   signal.LineNumber,
		"evidence_text": strings.TrimSpace(signal.Content),
	}
	finding.FindingMetadata = marshalFindingObject(metadata)
	return finding
}

func structuredFlowEndpoints(finding models.Finding, nodes []ai.FindingChainNode) (string, string, string) {
	source := strings.TrimSpace(finding.Source)
	sink := strings.TrimSpace(finding.Sink)
	sourceVariable := strings.TrimSpace(finding.SourceVariable)
	for _, node := range nodes {
		switch strings.ToLower(strings.TrimSpace(node.Role)) {
		case "source":
			name := strings.TrimSpace(node.Name)
			evidence := strings.TrimSpace(node.Evidence)
			if genericChainNodeName(name) {
				name = ""
			}
			if ai.IsGenericFindingIdentity(evidence) {
				evidence = ""
			}
			source = firstNonEmpty(source, evidence, name)
			sourceVariable = firstNonEmpty(sourceVariable, name, extractSourceVariable(evidence))
		case "sink":
			name := strings.TrimSpace(node.Name)
			evidence := strings.TrimSpace(node.Evidence)
			if genericChainNodeName(name) {
				name = ""
			}
			if ai.IsGenericFindingIdentity(evidence) {
				evidence = ""
			}
			if name == "" {
				name = inferredCallName(evidence)
			}
			sink = firstNonEmpty(sink, name, evidence)
		}
	}
	if sourceVariable == "" {
		sourceVariable = extractSourceVariable(strings.Join([]string{source, finding.DataFlow, finding.CodeSnippet}, "\n"))
	}
	return source, sink, sourceVariable
}

func extractSourceVariable(value string) string {
	if match := sourceVariablePattern.FindStringSubmatch(value); len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	return ""
}

func inferFindingFunctionName(finding models.Finding) string {
	for _, pattern := range findingFunctionPatterns {
		if match := pattern.FindStringSubmatch(finding.FunctionCode); len(match) > 1 {
			return strings.TrimSpace(match[1])
		}
	}
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	for i := len(nodes) - 1; i >= 0; i-- {
		if name := strings.TrimSpace(nodes[i].Name); name != "" && !genericChainNodeName(name) {
			return name
		}
	}
	return ""
}

func inferFindingClassName(finding models.Finding) string {
	if match := findingClassPattern.FindStringSubmatch(finding.FunctionCode); len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	return ""
}

func looksLikeFindingCode(value string) bool {
	text := strings.TrimSpace(value)
	if text == "" {
		return false
	}
	return strings.ContainsAny(text, "{}();=") ||
		regexp.MustCompile(`(?i)\b(?:curl|python|bash|http|select|insert|update|delete|function|class|def|func)\b`).MatchString(text)
}

func verificationMethodFromFinding(finding models.Finding) string {
	if findingIsNonTaintToolIssue(finding) {
		switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
		case "dependency":
			return "依赖清单中的组件版本与安全公告静态比对"
		case "misconfiguration":
			return "Trivy 配置规则与命中代码行静态校验"
		case "secret":
			return "专用敏感信息规则与命中内容静态校验"
		case "license":
			return "依赖许可证元数据静态校验"
		}
		return "外部安全工具规则与命中证据静态校验"
	}
	switch normalizeAgentVerificationStatus(finding.VerificationStatus) {
	case "confirmed":
		return firstNonEmpty(finding.Scanner, "AI") + " 证据复核"
	case "rejected":
		return firstNonEmpty(finding.Scanner, "AI") + " 误报复核"
	case "needs_review":
		return "证据契约要求人工复核"
	}
	if finding.HasPOC {
		return "概念验证（POC）测试"
	}
	return ""
}

func localizedFindingSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info":
		return "信息"
	default:
		return "未知"
	}
}

func matchedRuleFromScanner(scanner string) string {
	scanner = strings.TrimSpace(scanner)
	if strings.HasPrefix(strings.ToLower(scanner), "rule:") {
		return strings.TrimSpace(scanner[len("rule:"):])
	}
	return ""
}

func findingFingerprint(finding models.Finding) string {
	taxonomyKey, _ := findingTaxonomy(finding)
	pkgName, _ := toolDependencyIdentityFromEvidence(finding.EvidenceJSON)
	if pkgName == "" && ToolFindingTypeFromEvidence(finding.EvidenceJSON) == "dependency" {
		if separator := strings.Index(finding.Title, "："); separator > 0 {
			candidatePkg := strings.TrimSpace(finding.Title[:separator])
			if candidatePkg != "" && !strings.Contains(candidatePkg, "第三方依赖") && !strings.Contains(candidatePkg, "未知组件") {
				pkgName = candidatePkg
			}
		}
	}
	components := []string{
		normalizeFindingText(finding.VulnerabilityType),
		normalizeRelativePath(finding.FilePath),
		fmt.Sprint(finding.LineNumber),
		normalizeFindingText(finding.FunctionName),
		normalizeSourceText(truncateFindingFingerprintText(finding.CodeSnippet, 200)),
		strings.ToLower(strings.TrimSpace(taxonomyKey)),
		strings.ToUpper(strings.TrimSpace(normalizeCWEValue(finding.CWE))),
		strings.ToUpper(strings.TrimSpace(finding.CVE)),
		strings.ToUpper(strings.TrimSpace(ToolRuleIDFromEvidence(finding.EvidenceJSON))),
		strings.ToLower(strings.TrimSpace(pkgName)),
	}
	sum := sha256.Sum256([]byte(strings.Join(components, "|")))
	return hex.EncodeToString(sum[:])[:16]
}

func truncateFindingFingerprintText(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func buildFindingVerificationResult(finding models.Finding) string {
	result := parseFindingObject(finding.VerificationResult)
	result["status"] = firstNonEmpty(normalizeAgentVerificationStatus(finding.VerificationStatus), "unverified")
	result["reason"] = strings.TrimSpace(finding.VerificationReason)
	result["method"] = strings.TrimSpace(finding.VerificationMethod)
	result["is_verified"] = finding.IsVerified
	result["confidence"] = finding.Confidence
	result["evidence_grade"] = strings.TrimSpace(finding.EvidenceGrade)
	if finding.VerifiedAt != nil {
		result["verified_at"] = finding.VerifiedAt.UTC().Format(time.RFC3339)
	}
	return marshalFindingObject(result)
}

func buildFindingMetadata(finding models.Finding) string {
	metadata := parseFindingObject(finding.FindingMetadata)
	metadata["fingerprint"] = finding.Fingerprint
	metadata["source_variable"] = finding.SourceVariable
	metadata["evidence_grade"] = finding.EvidenceGrade
	metadata["evidence_scanners"] = EvidenceScannersFromJSON(finding.EvidenceJSON)
	locations := findingMetadataLocations(metadata)
	if len(locations) == 0 {
		locations = appendUniqueFindingLocation(locations, finding)
	}
	metadata["merged_locations"] = locations

	contract, _ := metadata["evidence_contract"].(map[string]interface{})
	missing := make([]string, 0, 4)
	if strings.TrimSpace(finding.CodeSnippet) == "" && strings.TrimSpace(finding.FunctionCode) == "" {
		missing = append(missing, "code_snippet")
	}
	if !findingIsNonTaintToolIssue(finding) {
		if strings.TrimSpace(finding.Source) == "" {
			missing = append(missing, "source")
		}
		if strings.TrimSpace(finding.Sink) == "" {
			missing = append(missing, "sink")
		}
		if len(modelChainNodesToAgent(finding.DataFlowPath)) < 2 {
			missing = append(missing, "dataflow_path")
		}
	}
	if contract == nil {
		contract = map[string]interface{}{
			"action":  findingDecisionAction(finding),
			"reason":  strings.TrimSpace(finding.VerificationReason),
			"missing": missing,
		}
		metadata["evidence_contract"] = contract
	}
	metadata["decision_card"] = map[string]interface{}{
		"status":            findingDecisionStatus(finding),
		"verdict":           firstNonEmpty(normalizeAgentVerificationStatus(finding.VerificationStatus), "unverified"),
		"is_verified":       finding.IsVerified,
		"review_only":       normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review",
		"evidence_contract": contract,
		"learning_decision": metadata["learning_decision"],
		"missing_evidence":  missing,
		"evidence_grade":    finding.EvidenceGrade,
		"confidence":        finding.Confidence,
		"final_reason":      finding.VerificationReason,
		"fingerprint":       finding.Fingerprint,
	}
	return marshalFindingObject(metadata)
}

func findingIsNonTaintToolIssue(finding models.Finding) bool {
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency", "misconfiguration", "secret", "license":
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") {
		return false
	}
	ruleID := strings.ToUpper(ToolRuleIDFromEvidence(finding.EvidenceJSON))
	return strings.HasPrefix(ruleID, "DS-") || strings.HasPrefix(ruleID, "AVD-DS-")
}

func findingDecisionAction(finding models.Finding) string {
	if finding.Status == "false_positive" || finding.Status == "ignored" || normalizeAgentVerificationStatus(finding.VerificationStatus) == "rejected" {
		return "false_positive"
	}
	if normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review" {
		return "review"
	}
	return "pass"
}

func findingDecisionStatus(finding models.Finding) string {
	switch {
	case finding.Status == "false_positive":
		return "false_positive"
	case finding.Status == "ignored":
		return "suppressed"
	case normalizeAgentVerificationStatus(finding.VerificationStatus) == "needs_review":
		return "needs_review"
	case finding.IsVerified:
		return "verified"
	default:
		return "candidate"
	}
}

func ensureFindingReferenceJSON(raw, cwe, cve string) string {
	values := parseFindingStringList(raw)
	for _, value := range []string{strings.TrimSpace(cwe), strings.TrimSpace(cve)} {
		if value != "" {
			values = appendUniqueFindingString(values, value)
		}
	}
	return marshalFindingList(values)
}

func ensureFindingTagJSON(raw string, finding models.Finding) string {
	values := parseFindingStringList(raw)
	for _, value := range []string{finding.Dimension, finding.Scanner, finding.EvidenceGrade} {
		if value = strings.TrimSpace(value); value != "" {
			values = appendUniqueFindingString(values, value)
		}
	}
	return marshalFindingList(values)
}

func mergeFindingDetailFields(base, incoming models.Finding) models.Finding {
	base.VulnerabilityType = firstNonEmpty(base.VulnerabilityType, incoming.VulnerabilityType)
	base.FunctionName = firstNonEmpty(base.FunctionName, incoming.FunctionName)
	base.ClassName = firstNonEmpty(base.ClassName, incoming.ClassName)
	base.Source = longerFindingText(base.Source, incoming.Source)
	base.Sink = longerFindingText(base.Sink, incoming.Sink)
	base.SourceVariable = firstNonEmpty(base.SourceVariable, incoming.SourceVariable)
	base.CodeContext = longerFindingText(base.CodeContext, incoming.CodeContext)
	base.FixDescription = longerFindingText(base.FixDescription, incoming.FixDescription)
	base.POCCode = longerFindingText(base.POCCode, incoming.POCCode)
	base.POCDescription = longerFindingText(base.POCDescription, incoming.POCDescription)
	base.POCSteps = mergeFindingStringLists(base.POCSteps, incoming.POCSteps)
	base.HasPOC = base.HasPOC || incoming.HasPOC
	base.VerificationMethod = longerFindingText(base.VerificationMethod, incoming.VerificationMethod)
	base.AIExplanation = longerFindingText(base.AIExplanation, incoming.AIExplanation)
	base.XAIWhat = longerFindingText(base.XAIWhat, incoming.XAIWhat)
	base.XAIWhy = longerFindingText(base.XAIWhy, incoming.XAIWhy)
	base.XAIHow = longerFindingText(base.XAIHow, incoming.XAIHow)
	base.XAIImpact = longerFindingText(base.XAIImpact, incoming.XAIImpact)
	base.MatchedRuleCode = firstNonEmpty(base.MatchedRuleCode, incoming.MatchedRuleCode)
	base.MatchedPattern = longerFindingText(base.MatchedPattern, incoming.MatchedPattern)
	if incoming.CVSSScore > base.CVSSScore {
		base.CVSSScore = incoming.CVSSScore
		base.CVSSVector = incoming.CVSSVector
	}
	base.References = mergeFindingStringLists(base.References, incoming.References)
	base.Tags = mergeFindingStringLists(base.Tags, incoming.Tags)
	base.DataFlowPath = longerFindingJSONList(base.DataFlowPath, incoming.DataFlowPath)

	metadata := parseFindingObject(base.FindingMetadata)
	incomingMetadata := parseFindingObject(incoming.FindingMetadata)
	for key, value := range incomingMetadata {
		if _, exists := metadata[key]; !exists {
			metadata[key] = value
		}
	}
	locations := findingMetadataLocations(metadata)
	for _, location := range findingMetadataLocations(incomingMetadata) {
		locations = appendUniqueFindingLocationRecord(locations, location)
	}
	if len(locations) == 0 {
		locations = appendUniqueFindingLocation(locations, base)
	}
	locations = appendUniqueFindingLocation(locations, incoming)
	metadata["merged_locations"] = locations
	metadata["merged_duplicate_count"] = len(locations)
	metadata["duplicate_judgment"] = map[string]interface{}{
		"verdict": "duplicate",
		"reason":  "same vulnerability taxonomy with matching source evidence or a nearby function location",
	}
	base.FindingMetadata = marshalFindingObject(metadata)
	base.Fingerprint = ""
	return PrepareFindingForDetail(base)
}

func mergeSemanticScanFindings(findings []models.Finding) []models.Finding {
	return mergeSemanticScanFindingsObserved(findings, nil)
}
func mergeSemanticScanFindingsObserved(findings []models.Finding, progress func(int)) []models.Finding {
	result := make([]models.Finding, 0, len(findings))
	views := make([]semanticMergeView, 0, len(findings))
	buckets := map[semanticMergeBucket][]int{}
	for candidateIndex, candidate := range findings {
		candidate = PrepareFindingForDetail(candidate)
		view := newSemanticMergeView(candidate)
		merged := false
		for _, i := range buckets[view.bucket] {
			if !semanticViewsDuplicate(views[i], view) {
				continue
			}
			result[i] = mergeFinding(result[i], candidate)
			old := views[i].bucket
			views[i] = newSemanticMergeView(result[i])
			if old != views[i].bucket {
				indices := buckets[old]
				for j, index := range indices {
					if index == i {
						buckets[old] = append(indices[:j], indices[j+1:]...)
						break
					}
				}
				buckets[views[i].bucket] = append(buckets[views[i].bucket], i)
				sort.Ints(buckets[views[i].bucket]) // preserve original first-match order
			}
			merged = true
			break
		}
		if !merged {
			buckets[view.bucket] = append(buckets[view.bucket], len(result))
			result = append(result, candidate)
			views = append(views, view)
		}
		if progress != nil {
			progress(candidateIndex + 1)
		}
	}
	return clusterSameFunctionBusinessFindings(result)
}

type semanticMergeBucket struct{ file, taxonomy string }
type semanticMergeView struct {
	finding                      models.Finding
	bucket                       semanticMergeBucket
	code, function, source, sink string
}

func newSemanticMergeView(f models.Finding) semanticMergeView {
	key, _ := findingTaxonomy(f)
	return semanticMergeView{f, semanticMergeBucket{normalizeRelativePath(f.FilePath), key}, normalizeSourceText(f.CodeSnippet), normalizeSourceText(f.FunctionCode), normalizeFindingText(f.Source), normalizeFindingText(f.Sink)}
}

func semanticFindingDuplicate(left, right models.Finding) bool {
	return semanticViewsDuplicate(newSemanticMergeView(left), newSemanticMergeView(right))
}
func semanticViewsDuplicate(l, r semanticMergeView) bool {
	left, right := l.finding, r.finding
	leftKey := l.bucket.taxonomy
	if leftKey == "" || l.bucket != r.bucket {
		return false
	}
	if left.CVE != "" && right.CVE != "" && !strings.EqualFold(left.CVE, right.CVE) {
		return false
	}
	// Identical API calls and rule IDs do not identify a vulnerability instance:
	// neighbouring safe/escaped/unsafe methods often contain the same sink text.
	if left.FunctionName != "" && right.FunctionName != "" && !strings.EqualFold(left.FunctionName, right.FunctionName) {
		return false
	}
	if left.LineNumber != right.LineNumber && strings.TrimSpace(left.FunctionCode) != "" &&
		strings.TrimSpace(right.FunctionCode) != "" && l.function != r.function {
		return false
	}
	delta := left.LineNumber - right.LineNumber
	if delta < 0 {
		delta = -delta
	}
	score := 0
	leftCode := l.code
	rightCode := r.code
	if leftCode != "" && leftCode == rightCode {
		score += 5
	}
	leftFunctionCode := l.function
	rightFunctionCode := r.function
	if leftFunctionCode != "" && leftFunctionCode == rightFunctionCode &&
		delta <= 10 && left.Scanner != "" && right.Scanner != "" && !strings.EqualFold(left.Scanner, right.Scanner) {
		// A deterministic rule often anchors on the SQL/algorithm declaration
		// while the Agent anchors on the dangerous call several lines later.
		// Identical enclosing function bodies prove that both representations
		// describe the same root weakness even when their line delta exceeds 5.
		score += 5
	}
	if left.FunctionName != "" && strings.EqualFold(left.FunctionName, right.FunctionName) {
		score += 3
	}
	if left.LineNumber > 0 && right.LineNumber > 0 {
		if delta <= 2 {
			score += 3
		} else if delta <= 5 {
			score++
		}
	}
	if left.Source != "" && right.Source != "" && l.source == r.source {
		score += 2
	}
	if left.Sink != "" && right.Sink != "" && l.sink == r.sink {
		score += 2
		if leftKey == "class:cryptography" {
			// Intrinsic crypto scanners commonly report the algorithm constant and
			// the immediately following JCA call as two locations for one weakness.
			// Matching API sink plus a nearby location is sufficient to collapse
			// the deterministic and LLM representations.
			score += 2
		}
	}
	if left.MatchedRuleCode != "" && strings.EqualFold(left.MatchedRuleCode, right.MatchedRuleCode) {
		score += 3
	}
	return score >= 5
}

func longerFindingText(left, right string) string {
	if len(strings.TrimSpace(right)) > len(strings.TrimSpace(left)) {
		return right
	}
	return left
}

func longerFindingJSONList(left, right string) string {
	if len(parseFindingList(right)) > len(parseFindingList(left)) {
		return right
	}
	return left
}

func parseFindingObject(raw string) map[string]interface{} {
	result := map[string]interface{}{}
	_ = json.Unmarshal([]byte(strings.TrimSpace(raw)), &result)
	return result
}

func parseFindingList(raw string) []interface{} {
	result := []interface{}{}
	_ = json.Unmarshal([]byte(strings.TrimSpace(raw)), &result)
	return result
}

func parseFindingStringList(raw string) []string {
	values := []string{}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &values) == nil {
		return values
	}
	for _, value := range parseFindingList(raw) {
		if text := strings.TrimSpace(fmt.Sprint(value)); text != "" {
			values = appendUniqueFindingString(values, text)
		}
	}
	return values
}

func appendUniqueFindingString(values []string, value string) []string {
	for _, existing := range values {
		if strings.EqualFold(strings.TrimSpace(existing), strings.TrimSpace(value)) {
			return values
		}
	}
	return append(values, value)
}

func mergeFindingStringLists(left, right string) string {
	values := parseFindingStringList(left)
	for _, value := range parseFindingStringList(right) {
		values = appendUniqueFindingString(values, value)
	}
	return marshalFindingList(values)
}

func marshalFindingList(value interface{}) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func marshalFindingObject(value map[string]interface{}) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func findingMetadataLocations(metadata map[string]interface{}) []map[string]interface{} {
	result := make([]map[string]interface{}, 0)
	for _, key := range []string{"merged_locations", "affected_locations"} {
		values, ok := metadata[key].([]interface{})
		if !ok {
			continue
		}
		for _, value := range values {
			record, ok := value.(map[string]interface{})
			if ok {
				result = append(result, record)
			}
		}
	}
	return result
}

func appendUniqueFindingLocation(locations []map[string]interface{}, finding models.Finding) []map[string]interface{} {
	if strings.TrimSpace(finding.FilePath) == "" {
		return locations
	}
	key := fmt.Sprintf("%s:%d:%d", normalizeRelativePath(finding.FilePath), finding.LineNumber, finding.EndLine)
	for _, location := range locations {
		existingKey := fmt.Sprintf(
			"%s:%v:%v",
			normalizeRelativePath(fmt.Sprint(location["file_path"])),
			location["line_start"],
			location["line_end"],
		)
		if existingKey == key {
			return locations
		}
	}
	return append(locations, map[string]interface{}{
		"file_path":  finding.FilePath,
		"line_start": finding.LineNumber,
		"line_end":   finding.EndLine,
	})
}

func appendUniqueFindingLocationRecord(locations []map[string]interface{}, location map[string]interface{}) []map[string]interface{} {
	key := fmt.Sprintf(
		"%s:%v:%v",
		normalizeRelativePath(fmt.Sprint(location["file_path"])),
		location["line_start"],
		location["line_end"],
	)
	for _, existing := range locations {
		existingKey := fmt.Sprintf(
			"%s:%v:%v",
			normalizeRelativePath(fmt.Sprint(existing["file_path"])),
			existing["line_start"],
			existing["line_end"],
		)
		if existingKey == key {
			return locations
		}
	}
	return append(locations, location)
}

func findingEnclosingFunctionKey(finding models.Finding) string {
	if finding.FunctionStartLine > 0 {
		if name := normalizeFindingText(finding.FunctionName); name != "" {
			return fmt.Sprintf("fn:%s@%d", name, finding.FunctionStartLine)
		}
		return fmt.Sprintf("fn_line:%d", finding.FunctionStartLine)
	}
	if code := normalizeSourceText(finding.FunctionCode); code != "" {
		sum := sha256.Sum256([]byte(code))
		if name := normalizeFindingText(finding.FunctionName); name != "" {
			return fmt.Sprintf("fn:%s#%x", name, sum[:6])
		}
		return fmt.Sprintf("fn_body:%x", sum[:6])
	}
	if name := normalizeFindingText(finding.FunctionName); name != "" {
		return "fn:" + name
	}
	return fmt.Sprintf("line:%d", finding.LineNumber)
}

func inferFindingClusterSubFamily(finding models.Finding) string {
	if isConcurrencyAtomicityFinding(finding, false) {
		return "concurrency_atomicity"
	}
	if findingIsBusinessRuleFamily(finding) {
		return "business_rule_review"
	}
	return ""
}

func findingRootCauseClusterID(finding models.Finding, subFamily ...string) string {
	file := normalizeRelativePath(finding.FilePath)
	if file == "" {
		file = "unknown"
	}
	family := ""
	if len(subFamily) > 0 {
		family = strings.TrimSpace(subFamily[0])
	}
	if family == "" {
		family = inferFindingClusterSubFamily(finding)
	}
	if family == "" {
		key, _ := findingTaxonomy(finding)
		family = firstNonEmpty(key, "general")
	}
	return strings.Join([]string{file, findingEnclosingFunctionKey(finding), family}, "|")
}

func sameEnclosingFunctionForCluster(left, right models.Finding) bool {
	leftFile := normalizeRelativePath(left.FilePath)
	rightFile := normalizeRelativePath(right.FilePath)
	if leftFile == "" || leftFile != rightFile {
		return false
	}
	if left.FunctionStartLine > 0 && right.FunctionStartLine > 0 {
		return left.FunctionStartLine == right.FunctionStartLine
	}
	if left.FunctionStartLine > 0 && left.FunctionEndLine >= left.FunctionStartLine && right.FunctionStartLine == 0 &&
		right.LineNumber >= left.FunctionStartLine && right.LineNumber <= left.FunctionEndLine {
		return true
	}
	if right.FunctionStartLine > 0 && right.FunctionEndLine >= right.FunctionStartLine && left.FunctionStartLine == 0 &&
		left.LineNumber >= right.FunctionStartLine && left.LineNumber <= right.FunctionEndLine {
		return true
	}
	if left.LineNumber > 0 && left.LineNumber == right.LineNumber {
		return true
	}
	leftFn := strings.TrimSpace(left.FunctionName)
	rightFn := strings.TrimSpace(right.FunctionName)
	if leftFn != "" && rightFn != "" && !strings.EqualFold(leftFn, rightFn) {
		return false
	}
	lineDelta := absLineDistance(left.LineNumber, right.LineNumber)
	leftCode := normalizeSourceText(left.FunctionCode)
	rightCode := normalizeSourceText(right.FunctionCode)
	if leftCode != "" && rightCode != "" {
		if leftCode == rightCode {
			return true
		}
		if left.LineNumber > 0 && right.LineNumber > 0 && lineDelta <= 5 &&
			(strings.Contains(leftCode, rightCode) || strings.Contains(rightCode, leftCode) ||
				(left.FunctionStartLine == 0 && right.FunctionStartLine == 0 && leftFn == "" && rightFn == "")) {
			return true
		}
		return false
	}
	if leftFn != "" && rightFn != "" {
		if left.LineNumber > 0 && right.LineNumber > 0 {
			return lineDelta <= 25
		}
		return true
	}
	if (left.FunctionStartLine == 0 || right.FunctionStartLine == 0) && left.LineNumber > 0 && right.LineNumber > 0 {
		return lineDelta <= 5
	}
	return false
}

func absLineDistance(a, b int) int {
	if a <= 0 || b <= 0 {
		return 1 << 30
	}
	if a >= b {
		return a - b
	}
	return b - a
}

func findingIsBusinessLogicSibling(finding models.Finding) bool {
	if findingHasExactCWE(finding, "840", "841", "837") {
		return true
	}
	if strings.TrimSpace(finding.CWE) != "" {
		return false
	}
	key, _ := findingTaxonomy(finding)
	switch key {
	case "class:business_logic", "class:price_tampering", "class:workflow", "class:single_use":
		return true
	default:
		return false
	}
}

func isConcurrencyAtomicityFinding(finding models.Finding, hasSiblingConcurrencyInFn bool) bool {
	if findingHasExactCWE(finding, "362", "367", "662") {
		return true
	}
	key, _ := findingTaxonomy(finding)
	if key == "class:race_condition" || key == "class:concurrency_sync" {
		return true
	}
	if findingHasExactCWE(finding, "837") && normalizeAgentVerificationStatus(finding.VerificationStatus) == "confirmed" {
		if hasSiblingConcurrencyInFn {
			return true
		}
		text := strings.ToLower(strings.Join([]string{
			finding.Title, finding.Description, finding.VerificationReason,
			finding.CodeSnippet, finding.FunctionCode, finding.Sink, finding.DataFlow,
		}, " "))
		return textContainsAny(text,
			"并发", "竞态", "原子", "事务", "扣减", "回退", "重复扣", "双花",
			"race", "concurrent", "atomic", "transaction", "double", "$inc", "findoneandupdate", "updateone",
		)
	}
	return false
}

func findingIsBusinessRuleFamily(finding models.Finding) bool {
	if findingHasExactCWE(finding, "840", "841", "837", "799") {
		return true
	}
	key, _ := findingTaxonomy(finding)
	switch key {
	case "class:business_logic", "class:price_tampering", "class:workflow", "class:single_use", "class:interaction_frequency":
		return true
	default:
		return false
	}
}

func findingHasBusinessRuleOrExternalBoundary(finding models.Finding) bool {
	if isExternalOrRuleBoundaryOnly(finding, recoveryTraceFromMetadata(finding.FindingMetadata)) {
		return true
	}
	for _, raw := range parseFindingStringList(finding.MissingEvidence) {
		normalized := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(raw)))
		if strings.HasPrefix(normalized, "business_rule:") || normalized == "business_rule" {
			return true
		}
	}
	return false
}

func clusterSameFunctionBusinessFindings(findings []models.Finding) []models.Finding {
	if len(findings) <= 1 {
		return findings
	}
	n := len(findings)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		if ra < rb {
			parent[rb] = ra
		} else {
			parent[ra] = rb
		}
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			if sameEnclosingFunctionForCluster(findings[i], findings[j]) {
				union(i, j)
			}
		}
	}

	groupOrder := make([]int, 0, n)
	groups := make(map[int][]int, n)
	for i := 0; i < n; i++ {
		r := find(i)
		if _, exists := groups[r]; !exists {
			groupOrder = append(groupOrder, r)
		}
		groups[r] = append(groups[r], i)
	}

	consumed := make([]bool, n)
	replacementAt := make(map[int]models.Finding)

	for _, root := range groupOrder {
		members := groups[root]
		if len(members) < 2 {
			continue
		}
		// (a) concurrency_atomicity sub-family
		hasCoreConcurrency := false
		for _, idx := range members {
			if isConcurrencyAtomicityFinding(findings[idx], false) {
				hasCoreConcurrency = true
				break
			}
		}
		var atomicityIndices []int
		for _, idx := range members {
			if isConcurrencyAtomicityFinding(findings[idx], hasCoreConcurrency) {
				atomicityIndices = append(atomicityIndices, idx)
			}
		}
		if len(atomicityIndices) >= 2 {
			merged := mergeConcurrencyAtomicityCluster(findings, atomicityIndices)
			anchor := atomicityIndices[0]
			replacementAt[anchor] = merged
			for _, idx := range atomicityIndices[1:] {
				consumed[idx] = true
			}
		}

		// (b1) business_logic_sibling absorption across CWE-840/841/837 in the same function (or ±5 lines):
		// when a confirmed CWE-840/841/837 finding coexists with needs_review sibling(s), absorb the
		// needs_review sibling(s) into the closest confirmed finding while keeping distinct confirmed
		// vulnerabilities at separate lines unmerged.
		var confirmedBizSiblings []int
		var reviewBizSiblings []int
		for _, idx := range members {
			if consumed[idx] {
				continue
			}
			if _, replaced := replacementAt[idx]; replaced {
				continue
			}
			f := findings[idx]
			if !findingIsBusinessLogicSibling(f) {
				continue
			}
			vStatus := normalizeAgentVerificationStatus(f.VerificationStatus)
			status := strings.ToLower(strings.TrimSpace(f.Status))
			if vStatus == "rejected" || status == "false_positive" || status == "ignored" {
				continue
			}
			switch vStatus {
			case "confirmed":
				confirmedBizSiblings = append(confirmedBizSiblings, idx)
			case "needs_review":
				reviewBizSiblings = append(reviewBizSiblings, idx)
			}
		}
		if len(confirmedBizSiblings) >= 1 && len(reviewBizSiblings) >= 1 {
			assigned := make(map[int][]int, len(confirmedBizSiblings))
			for _, cIdx := range confirmedBizSiblings {
				assigned[cIdx] = []int{cIdx}
			}
			for _, rIdx := range reviewBizSiblings {
				bestC := confirmedBizSiblings[0]
				bestDist := absLineDistance(findings[rIdx].LineNumber, findings[bestC].LineNumber)
				for _, cIdx := range confirmedBizSiblings[1:] {
					if d := absLineDistance(findings[rIdx].LineNumber, findings[cIdx].LineNumber); d < bestDist {
						bestC = cIdx
						bestDist = d
					}
				}
				assigned[bestC] = append(assigned[bestC], rIdx)
			}
			for _, cIdx := range confirmedBizSiblings {
				clusterIdxs := assigned[cIdx]
				if len(clusterIdxs) < 2 {
					continue
				}
				merged := mergeBusinessLogicSiblingCluster(findings, cIdx, clusterIdxs)
				replacementAt[cIdx] = merged
				for _, idx := range clusterIdxs {
					if idx != cIdx {
						consumed[idx] = true
					}
				}
			}
		}

		// (b) business_rule_review sub-family across remaining CWE-840/841/837/799 findings
		var activeBizRuleIndices []int
		allEligibleNeedsReview := true
		for _, idx := range members {
			if consumed[idx] {
				continue
			}
			if _, replaced := replacementAt[idx]; replaced {
				continue
			}
			f := findings[idx]
			if !findingIsBusinessRuleFamily(f) {
				continue
			}
			vStatus := normalizeAgentVerificationStatus(f.VerificationStatus)
			status := strings.ToLower(strings.TrimSpace(f.Status))
			if vStatus == "rejected" || status == "false_positive" || status == "ignored" {
				continue
			}
			if vStatus != "needs_review" || !findingHasBusinessRuleOrExternalBoundary(f) {
				allEligibleNeedsReview = false
				break
			}
			activeBizRuleIndices = append(activeBizRuleIndices, idx)
		}
		if allEligibleNeedsReview && len(activeBizRuleIndices) >= 2 {
			merged := mergeBusinessRuleReviewCluster(findings, activeBizRuleIndices)
			anchor := activeBizRuleIndices[0]
			replacementAt[anchor] = merged
			for _, idx := range activeBizRuleIndices[1:] {
				consumed[idx] = true
			}
		}
	}

	out := make([]models.Finding, 0, n)
	for i := 0; i < n; i++ {
		if consumed[i] {
			continue
		}
		if rep, ok := replacementAt[i]; ok {
			out = append(out, rep)
			continue
		}
		out = append(out, findings[i])
	}
	return out
}

func concurrencyVerdictPriority(f models.Finding) (int, int, int, float64) {
	vStatus := normalizeAgentVerificationStatus(f.VerificationStatus)
	tier := verificationEvidenceTier(f)
	sev := scanSeverityRank(f.Severity)
	switch {
	case vStatus == "confirmed" && tier >= 2:
		return 4, tier, sev, f.Confidence
	case vStatus == "needs_review":
		return 3, tier, sev, f.Confidence
	case vStatus == "confirmed":
		return 2, tier, sev, f.Confidence
	case vStatus == "unverified" || vStatus == "":
		return 1, tier, sev, f.Confidence
	default:
		return 0, tier, sev, f.Confidence
	}
}

func mergeConcurrencyAtomicityCluster(all []models.Finding, indices []int) models.Finding {
	winnerIdx := indices[0]
	for _, idx := range indices[1:] {
		pCur, tCur, sCur, cCur := concurrencyVerdictPriority(all[idx])
		pWin, tWin, sWin, cWin := concurrencyVerdictPriority(all[winnerIdx])
		if pCur != pWin {
			if pCur > pWin {
				winnerIdx = idx
			}
			continue
		}
		if tCur != tWin {
			if tCur > tWin {
				winnerIdx = idx
			}
			continue
		}
		if sCur != sWin {
			if sCur > sWin {
				winnerIdx = idx
			}
			continue
		}
		if cCur > cWin {
			winnerIdx = idx
		}
	}

	rep := all[winnerIdx]
	winVerdict := normalizeAgentVerificationStatus(rep.VerificationStatus)
	winStatus := statusWithVerification(rep.Status, winVerdict)
	winReason := rep.VerificationReason
	winMethod := rep.VerificationMethod
	winMissing := rep.MissingEvidence
	if winVerdict == "confirmed" || winVerdict == "rejected" {
		winMissing = "[]"
	}

	locations := findingMetadataLocations(parseFindingObject(rep.FindingMetadata))
	locations = appendUniqueFindingLocation(locations, rep)
	cweSet := map[string]bool{}
	scanners := map[string]bool{}
	addCWEs := func(raw string) {
		for _, match := range findingCWEIDPattern.FindAllStringSubmatch(raw, -1) {
			if len(match) > 1 {
				cweSet["CWE-"+match[1]] = true
			}
		}
	}
	addCWEs(rep.CWE)
	if strings.TrimSpace(rep.Scanner) != "" {
		scanners[strings.TrimSpace(rep.Scanner)] = true
	}

	mergedNodes := modelChainNodesToAgent(firstNonEmpty(rep.ChainNodes, rep.DataFlowPath))
	seenNodes := map[string]bool{}
	for _, node := range mergedNodes {
		seenNodes[strings.ToLower(node.Role)+"|"+normalizeRelativePath(node.FilePath)+"|"+fmt.Sprint(node.Line)+"|"+normalizeSourceText(node.Evidence)] = true
	}

	for _, idx := range indices {
		if idx == winnerIdx {
			continue
		}
		other := all[idx]
		if scanSeverityRank(other.Severity) > scanSeverityRank(rep.Severity) {
			rep.Severity = other.Severity
		}
		if other.Confidence > rep.Confidence && winVerdict != "rejected" {
			rep.Confidence = other.Confidence
		}
		rep.FunctionName = firstNonEmpty(rep.FunctionName, other.FunctionName)
		if rep.FunctionStartLine == 0 && other.FunctionStartLine > 0 {
			rep.FunctionStartLine = other.FunctionStartLine
			rep.FunctionEndLine = other.FunctionEndLine
		}
		rep.FunctionCode = longerFindingText(rep.FunctionCode, other.FunctionCode)
		rep.CodeContext = longerFindingText(rep.CodeContext, other.CodeContext)
		if winVerdict != "rejected" {
			rep.Suggestion = longerFindingText(rep.Suggestion, other.Suggestion)
			rep.FixCode = longerFindingText(rep.FixCode, other.FixCode)
			rep.POC = longerFindingText(rep.POC, other.POC)
		}
		rep.References = mergeFindingStringLists(rep.References, other.References)
		rep.Tags = mergeFindingStringLists(rep.Tags, other.Tags)
		rep.EvidenceJSON = mergeEvidenceJSON(rep.EvidenceJSON, other.EvidenceJSON)
		for _, loc := range findingMetadataLocations(parseFindingObject(other.FindingMetadata)) {
			locations = appendUniqueFindingLocationRecord(locations, loc)
		}
		locations = appendUniqueFindingLocation(locations, other)
		addCWEs(other.CWE)
		if strings.TrimSpace(other.Scanner) != "" {
			scanners[strings.TrimSpace(other.Scanner)] = true
		}
		for _, node := range modelChainNodesToAgent(firstNonEmpty(other.ChainNodes, other.DataFlowPath)) {
			sig := strings.ToLower(node.Role) + "|" + normalizeRelativePath(node.FilePath) + "|" + fmt.Sprint(node.Line) + "|" + normalizeSourceText(node.Evidence)
			if !seenNodes[sig] {
				seenNodes[sig] = true
				mergedNodes = append(mergedNodes, node)
			}
		}
	}

	if len(mergedNodes) > 0 {
		if raw, err := json.Marshal(mergedNodes); err == nil {
			rep.ChainNodes = string(raw)
			rep.DataFlowPath = string(raw)
		}
	}
	rep.VerificationStatus = winVerdict
	rep.Status = winStatus
	rep.VerificationReason = winReason
	rep.VerificationMethod = winMethod
	rep.MissingEvidence = winMissing
	rep.EvidenceJSON = withEvidenceScanners(rep.EvidenceJSON, sortedMapKeys(scanners, 0))

	clusterID := findingRootCauseClusterID(rep, "concurrency_atomicity")
	mergedCWEs := sortedMapKeys(cweSet, 0)
	for _, cwe := range mergedCWEs {
		rep.References = ensureFindingReferenceJSON(rep.References, cwe, "")
	}

	meta := parseFindingObject(rep.FindingMetadata)
	meta["root_cause_cluster_id"] = clusterID
	meta["root_cause_sub_family"] = "concurrency_atomicity"
	meta["merged_locations"] = locations
	meta["merged_cwes"] = mergedCWEs
	meta["merged_count"] = len(locations)
	meta["merged_duplicate_count"] = len(locations)
	rep.FindingMetadata = marshalFindingObject(meta)
	rep.Fingerprint = ""
	rep = PrepareFindingForDetail(rep)

	meta = parseFindingObject(rep.FindingMetadata)
	meta["root_cause_cluster_id"] = clusterID
	meta["root_cause_sub_family"] = "concurrency_atomicity"
	meta["merged_locations"] = locations
	meta["merged_cwes"] = mergedCWEs
	meta["merged_count"] = len(locations)
	meta["merged_duplicate_count"] = len(locations)
	rep.FindingMetadata = marshalFindingObject(meta)
	return rep
}

func mergeBusinessRuleReviewCluster(all []models.Finding, indices []int) models.Finding {
	rep := all[indices[0]]
	locations := findingMetadataLocations(parseFindingObject(rep.FindingMetadata))
	locations = appendUniqueFindingLocation(locations, rep)
	missing := parseFindingStringList(rep.MissingEvidence)
	cweOrder := make([]string, 0, len(indices))
	cweSeen := map[string]bool{}
	scanners := map[string]bool{}
	addCWEs := func(raw string) {
		for _, match := range findingCWEIDPattern.FindAllStringSubmatch(raw, -1) {
			if len(match) > 1 {
				cwe := "CWE-" + match[1]
				if !cweSeen[cwe] {
					cweSeen[cwe] = true
					cweOrder = append(cweOrder, cwe)
				}
			}
		}
	}
	addCWEs(rep.CWE)
	if strings.TrimSpace(rep.Scanner) != "" {
		scanners[strings.TrimSpace(rep.Scanner)] = true
	}

	mergedNodes := modelChainNodesToAgent(firstNonEmpty(rep.ChainNodes, rep.DataFlowPath))
	seenNodes := map[string]bool{}
	for _, node := range mergedNodes {
		seenNodes[strings.ToLower(node.Role)+"|"+normalizeRelativePath(node.FilePath)+"|"+fmt.Sprint(node.Line)+"|"+normalizeSourceText(node.Evidence)] = true
	}

	for _, idx := range indices[1:] {
		other := all[idx]
		if scanSeverityRank(other.Severity) > scanSeverityRank(rep.Severity) {
			rep.Severity = other.Severity
		}
		if other.Confidence > rep.Confidence {
			rep.Confidence = other.Confidence
		}
		if other.LineNumber > 0 && (rep.LineNumber == 0 || other.LineNumber < rep.LineNumber) {
			rep.LineNumber = other.LineNumber
		}
		if other.EndLine > rep.EndLine {
			rep.EndLine = other.EndLine
		}
		rep.FunctionName = firstNonEmpty(rep.FunctionName, other.FunctionName)
		if rep.FunctionStartLine == 0 && other.FunctionStartLine > 0 {
			rep.FunctionStartLine = other.FunctionStartLine
			rep.FunctionEndLine = other.FunctionEndLine
		}
		rep.FunctionCode = longerFindingText(rep.FunctionCode, other.FunctionCode)
		rep.CodeContext = longerFindingText(rep.CodeContext, other.CodeContext)
		rep.Description = appendTextBlock(rep.Description, other.Description)
		rep.VerificationReason = appendTextBlock(rep.VerificationReason, other.VerificationReason)
		rep.Suggestion = longerFindingText(rep.Suggestion, other.Suggestion)
		rep.References = mergeFindingStringLists(rep.References, other.References)
		rep.Tags = mergeFindingStringLists(rep.Tags, other.Tags)
		rep.EvidenceJSON = mergeEvidenceJSON(rep.EvidenceJSON, other.EvidenceJSON)
		for _, item := range parseFindingStringList(other.MissingEvidence) {
			if strings.TrimSpace(item) != "" {
				missing = appendUniqueFindingString(missing, item)
			}
		}
		for _, loc := range findingMetadataLocations(parseFindingObject(other.FindingMetadata)) {
			locations = appendUniqueFindingLocationRecord(locations, loc)
		}
		locations = appendUniqueFindingLocation(locations, other)
		addCWEs(other.CWE)
		if strings.TrimSpace(other.Scanner) != "" {
			scanners[strings.TrimSpace(other.Scanner)] = true
		}
		for _, node := range modelChainNodesToAgent(firstNonEmpty(other.ChainNodes, other.DataFlowPath)) {
			sig := strings.ToLower(node.Role) + "|" + normalizeRelativePath(node.FilePath) + "|" + fmt.Sprint(node.Line) + "|" + normalizeSourceText(node.Evidence)
			if !seenNodes[sig] {
				seenNodes[sig] = true
				mergedNodes = append(mergedNodes, node)
			}
		}
	}

	if len(cweOrder) > 0 {
		rep.CWE = strings.Join(cweOrder, ", ")
	}
	for _, cwe := range cweOrder {
		rep.References = ensureFindingReferenceJSON(rep.References, cwe, "")
	}
	if len(mergedNodes) > 0 {
		if raw, err := json.Marshal(mergedNodes); err == nil {
			rep.ChainNodes = string(raw)
			rep.DataFlowPath = string(raw)
		}
	}
	rep.VerificationStatus = "needs_review"
	rep.Status = "open"
	rep.MissingEvidence = marshalFindingList(missing)
	rep.EvidenceJSON = withEvidenceScanners(rep.EvidenceJSON, sortedMapKeys(scanners, 0))

	clusterID := findingRootCauseClusterID(rep, "business_rule_review")
	meta := parseFindingObject(rep.FindingMetadata)
	meta["root_cause_cluster_id"] = clusterID
	meta["root_cause_sub_family"] = "business_rule_review"
	meta["merged_locations"] = locations
	meta["merged_cwes"] = cweOrder
	meta["merged_count"] = len(locations)
	meta["merged_duplicate_count"] = len(locations)
	rep.FindingMetadata = marshalFindingObject(meta)
	rep.Fingerprint = ""
	rep = PrepareFindingForDetail(rep)

	meta = parseFindingObject(rep.FindingMetadata)
	meta["root_cause_cluster_id"] = clusterID
	meta["root_cause_sub_family"] = "business_rule_review"
	meta["merged_locations"] = locations
	meta["merged_cwes"] = cweOrder
	meta["merged_count"] = len(locations)
	meta["merged_duplicate_count"] = len(locations)
	rep.FindingMetadata = marshalFindingObject(meta)
	return rep
}

func mergeBusinessLogicSiblingCluster(all []models.Finding, winnerIdx int, indices []int) models.Finding {
	rep := all[winnerIdx]
	winCWE := strings.TrimSpace(rep.CWE)
	winVerdict := normalizeAgentVerificationStatus(rep.VerificationStatus)
	winStatus := statusWithVerification(rep.Status, winVerdict)
	winReason := rep.VerificationReason
	winMethod := rep.VerificationMethod
	winMissing := "[]"

	locations := findingMetadataLocations(parseFindingObject(rep.FindingMetadata))
	locations = appendUniqueFindingLocation(locations, rep)
	cweOrder := make([]string, 0, len(indices))
	cweSeen := map[string]bool{}
	scanners := map[string]bool{}
	addCWEs := func(raw string) {
		for _, match := range findingCWEIDPattern.FindAllStringSubmatch(raw, -1) {
			if len(match) > 1 {
				cwe := "CWE-" + match[1]
				if !cweSeen[cwe] {
					cweSeen[cwe] = true
					cweOrder = append(cweOrder, cwe)
				}
			}
		}
	}
	addCWEs(rep.CWE)
	if strings.TrimSpace(rep.Scanner) != "" {
		scanners[strings.TrimSpace(rep.Scanner)] = true
	}

	mergedNodes := modelChainNodesToAgent(firstNonEmpty(rep.ChainNodes, rep.DataFlowPath))
	seenNodes := map[string]bool{}
	for _, node := range mergedNodes {
		seenNodes[strings.ToLower(node.Role)+"|"+normalizeRelativePath(node.FilePath)+"|"+fmt.Sprint(node.Line)+"|"+normalizeSourceText(node.Evidence)] = true
	}

	for _, idx := range indices {
		if idx == winnerIdx {
			continue
		}
		other := all[idx]
		if scanSeverityRank(other.Severity) > scanSeverityRank(rep.Severity) {
			rep.Severity = other.Severity
		}
		if other.Confidence > rep.Confidence {
			rep.Confidence = other.Confidence
		}
		rep.FunctionName = firstNonEmpty(rep.FunctionName, other.FunctionName)
		if rep.FunctionStartLine == 0 && other.FunctionStartLine > 0 {
			rep.FunctionStartLine = other.FunctionStartLine
			rep.FunctionEndLine = other.FunctionEndLine
		}
		rep.FunctionCode = longerFindingText(rep.FunctionCode, other.FunctionCode)
		rep.CodeContext = longerFindingText(rep.CodeContext, other.CodeContext)
		rep.Suggestion = longerFindingText(rep.Suggestion, other.Suggestion)
		rep.FixCode = longerFindingText(rep.FixCode, other.FixCode)
		rep.POC = longerFindingText(rep.POC, other.POC)
		rep.References = mergeFindingStringLists(rep.References, other.References)
		rep.Tags = mergeFindingStringLists(rep.Tags, other.Tags)
		rep.EvidenceJSON = mergeEvidenceJSON(rep.EvidenceJSON, other.EvidenceJSON)
		for _, loc := range findingMetadataLocations(parseFindingObject(other.FindingMetadata)) {
			locations = appendUniqueFindingLocationRecord(locations, loc)
		}
		locations = appendUniqueFindingLocation(locations, other)
		addCWEs(other.CWE)
		if strings.TrimSpace(other.Scanner) != "" {
			scanners[strings.TrimSpace(other.Scanner)] = true
		}
		for _, node := range modelChainNodesToAgent(firstNonEmpty(other.ChainNodes, other.DataFlowPath)) {
			sig := strings.ToLower(node.Role) + "|" + normalizeRelativePath(node.FilePath) + "|" + fmt.Sprint(node.Line) + "|" + normalizeSourceText(node.Evidence)
			if !seenNodes[sig] {
				seenNodes[sig] = true
				mergedNodes = append(mergedNodes, node)
			}
		}
	}

	if winCWE != "" {
		rep.CWE = winCWE
	} else if len(cweOrder) > 0 {
		rep.CWE = cweOrder[0]
	}
	for _, cwe := range cweOrder {
		rep.References = ensureFindingReferenceJSON(rep.References, cwe, "")
	}
	if len(mergedNodes) > 0 {
		if raw, err := json.Marshal(mergedNodes); err == nil {
			rep.ChainNodes = string(raw)
			rep.DataFlowPath = string(raw)
		}
	}
	rep.VerificationStatus = winVerdict
	rep.Status = winStatus
	rep.VerificationReason = winReason
	rep.VerificationMethod = winMethod
	rep.MissingEvidence = winMissing
	rep.EvidenceJSON = withEvidenceScanners(rep.EvidenceJSON, sortedMapKeys(scanners, 0))

	mergedCount := max(len(locations), len(indices))
	clusterID := findingRootCauseClusterID(rep, "business_logic_sibling")
	meta := parseFindingObject(rep.FindingMetadata)
	meta["root_cause_cluster_id"] = clusterID
	meta["root_cause_sub_family"] = "business_logic_sibling"
	meta["merged_locations"] = locations
	meta["merged_cwes"] = cweOrder
	meta["merged_count"] = mergedCount
	meta["merged_duplicate_count"] = mergedCount
	rep.FindingMetadata = marshalFindingObject(meta)
	rep.Fingerprint = ""
	rep = PrepareFindingForDetail(rep)
	if winCWE != "" {
		rep.CWE = winCWE
	}

	meta = parseFindingObject(rep.FindingMetadata)
	meta["root_cause_cluster_id"] = clusterID
	meta["root_cause_sub_family"] = "business_logic_sibling"
	meta["merged_locations"] = locations
	meta["merged_cwes"] = cweOrder
	meta["merged_count"] = mergedCount
	meta["merged_duplicate_count"] = mergedCount
	rep.FindingMetadata = marshalFindingObject(meta)
	return rep
}
