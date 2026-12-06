package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func init() {
	inferredSinkCallPattern = regexp.MustCompile(
		inferredSinkCallPattern.String() +
			`|(?i)(?:mongo(?:Template|Client|Collection)|\b(?:findOne|findById|findOneAndUpdate|findOneAndDelete|findOneAndRemove|countDocuments|estimatedDocumentCount|updateOne|updateMany|replaceOne|deleteOne|deleteMany|bulkWrite)\s*\(|\.find\s*\(|\.aggregate\s*\(|\.where\s*\(|\.equals\s*\(|\$where|\$regex|multer\s*\(|diskStorage\s*\(|memoryStorage\s*\(|\.single\s*\(|\.array\s*\(|\.fields\s*\(|\bmv\s*\(|createWriteStream\s*\(|writeFile\s*\()`,
	)
}

func findingRequiresTaintEvidence(key string) bool {
	switch key {
	case "class:sql_injection", "class:xss", "class:ssrf", "class:path_traversal", "class:command_injection", "class:open_redirect",
		"class:template_injection", "class:nosql_injection", "class:ldap_injection", "class:xpath_injection", "class:code_injection",
		"class:response_splitting", "class:log_injection", "class:file_upload", "class:deserialization":
		return true
	default:
		return false
	}
}

func findingRequiresLogicEvidence(key string, finding models.Finding) bool {
	// Weak randomness and direct local lifecycle/enumeration/null-deref defects
	// are intrinsic or direct-snippet findings, whichever detector raised them:
	// on 2026-10-14 a logic-scanner CWE-330 reset-token finding (shortid) was held
	// to the business-chain contract, which it can never satisfy.
	if key == "class:weak_random" || key == "class:improper_exception_handling" ||
		key == "class:credential_lifecycle" || key == "class:user_enumeration" ||
		findingHasExactCWE(finding, "601", "330", "331", "338", "476", "204", "620") {
		return false
	}
	if findingIsDirectSecurityConfigurationWeakness(finding) {
		return false
	}
	switch key {
	case "class:authorization", "class:object_authorization", "class:function_authorization", "class:mass_assignment",
		"class:race_condition", "class:workflow", "class:single_use", "class:price_tampering", "class:role_escalation",
		"class:business_logic", "class:concurrency_sync", "class:interaction_frequency", "class:client_controlled_parameter":
		return true
	}
	text := strings.ToLower(strings.Join([]string{finding.Scanner, finding.Tags, finding.CWE}, " "))
	return strings.EqualFold(strings.TrimSpace(finding.Scanner), "logic_semantic") ||
		textContainsAny(text, "business_logic", "logic:", "cwe-840", "cwe-841", "cwe-837", "cwe-799", "cwe-662", "cwe-472", "cwe-602")
}

func findingIsDirectSecurityConfigurationWeakness(finding models.Finding) bool {
	identity := strings.ToLower(strings.Join([]string{finding.Title, finding.Category, finding.VulnerabilityType}, " "))
	code := strings.ToLower(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode, finding.CodeContext, finding.DataFlow}, "\n"))
	return strings.Contains(identity, "h2") && ai.H2ConsoleExposed(code)
}

func findingHasVerifiedLogicChain(finding models.Finding, key string) bool {
	roles := make(map[string]bool)
	for _, node := range modelChainNodesToAgent(finding.ChainNodes) {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) || nonExecutableEvidenceLine(evidence) {
			continue
		}
		roles[role] = true
	}
	agentFinding := ai.FindingInput{
		FilePath:          finding.FilePath,
		LineNumber:        finding.LineNumber,
		Dimension:         finding.Dimension,
		Category:          finding.Category,
		VulnerabilityType: finding.VulnerabilityType,
		Title:             finding.Title,
		CWE:               finding.CWE,
		Scanner:           finding.Scanner,
		Tags:              parseFindingStringList(finding.Tags),
	}
	return ai.LogicRolesSatisfyChain(key, agentFinding, roles)
}

func findingHasBlindReviewedLogicChain(finding models.Finding) bool {
	key, _ := findingTaxonomy(finding)
	if findingHasVerifiedLogicChain(finding, key) || findingHasVerifiedLogicChain(finding, "") {
		return true
	}
	nodes := modelChainNodesToAgent(firstNonEmpty(finding.ChainNodes, finding.DataFlowPath))
	if len(nodes) < 2 {
		return false
	}
	hasEntryOrSource := false
	hasEffectOrSink := false
	matched := 0
	for _, node := range nodes {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) || nonExecutableEvidenceLine(evidence) {
			continue
		}
		matched++
		switch role {
		case "entry", "source":
			hasEntryOrSource = true
		case "effect", "commit", "sink":
			hasEffectOrSink = true
		}
	}
	return matched >= 2 && hasEntryOrSource && hasEffectOrSink
}

func findingLogicCounterexamplesInspected(finding models.Finding) bool {
	if normalizeAgentVerificationStatus(finding.VerificationStatus) != "confirmed" {
		return false
	}
	method := strings.TrimSpace(finding.VerificationMethod)
	passedBlindReview := strings.EqualFold(method, "independent_blind_review") ||
		strings.Contains(strings.ToLower(method), "independent_blind_review") ||
		strings.Contains(strings.ToLower(finding.FindingMetadata), "independent_blind_review") ||
		strings.Contains(strings.ToLower(finding.EvidenceJSON), "independent_blind_review") ||
		strings.Contains(method, "盲审")
	if passedBlindReview && findingHasBlindReviewedLogicChain(finding) {
		return true
	}
	text := strings.ToLower(strings.Join([]string{
		finding.VerificationReason, finding.AIExplanation, finding.DataFlow, finding.Description,
	}, " "))
	return textContainsAny(text,
		"middleware", "aop", "global", "tenant", "owner", "policy", "plugin", "database constraint", "unique constraint", "transaction", "lock", "version",
		"schema", "joi", "zod", "yup", "validator", "validate", "validation", "whitelist", "allowlist", "idempot",
		"中间件", "全局", "租户", "归属", "策略", "插件", "数据库约束", "唯一约束", "事务", "行锁", "版本号", "反例",
		"校验", "验证", "白名单", "上下限", "最小", "最大", "负数", "负值", "状态", "幂等",
	)
}

func findingHasFlowEvidence(finding models.Finding) bool {
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	hasSource, hasSink := false, false
	for _, node := range nodes {
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if strings.TrimSpace(node.Evidence) == "" || !flowEvidenceMatchesSource(node.Evidence, code) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(node.Role)) {
		case "source":
			hasSource = true
		case "sink":
			hasSink = !nonExecutableEvidenceLine(node.Evidence) && inferredSinkCallPattern.MatchString(node.Evidence)
		}
	}
	return hasSource && hasSink
}

func findingHasVerifiedTaintFlow(finding models.Finding, key string) bool {
	state := findingTaintEvidenceStateFor(finding, key)
	return state.HasSource && state.HasSink && state.Connected
}

type findingTaintEvidenceState struct {
	HasSource     bool
	HasSink       bool
	Connected     bool
	Defended      bool
	DefenseReason string
}

func findingTaintEvidenceStateFor(finding models.Finding, key string) findingTaintEvidenceState {
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	state := findingTaintEvidenceState{}
	tainted := map[string]bool{}
	connectedSinks := make([]ai.FindingChainNode, 0, 2)
	for _, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "source") {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		name := strings.TrimSpace(node.Name)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) || nonExecutableEvidenceLine(evidence) ||
			name == "" || invalidSourceNodeName(name) || !sourceNameMatchesEvidence(name, evidence) ||
			!taintSourceEvidenceMatches(key, evidence) {
			continue
		}
		state.HasSource = true
		for _, identifier := range taintIdentifiers(name) {
			tainted[identifier] = true
		}
		if single := singleCharSourceIdentifier(name); single != "" {
			tainted[single] = true
		}
		for _, lhs := range assignedIdentifiers(evidence) {
			tainted[strings.ToLower(lhs)] = true
		}
		// Keep expression sources (for example request.getParameter) so a
		// direct source call inside the sink is also recognized.
		normalized := strings.ToLower(normalizeSourceText(name))
		if normalized != "" {
			tainted[normalized] = true
		}
	}

	for nodeIndex, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "propagation") {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) {
			continue
		}
		if !evidenceUsesTaint(evidence, tainted) {
			for _, parameter := range taintedIndexedCallParameters(finding, node, nodes[:nodeIndex], tainted) {
				tainted[strings.ToLower(parameter)] = true
			}
			for _, parameter := range taintedParametersAcrossCallBoundary(nodes[:nodeIndex], evidence, tainted) {
				tainted[strings.ToLower(parameter)] = true
			}
		}
		if !evidenceUsesTaint(evidence, tainted) {
			continue
		}
		for _, assigned := range assignedIdentifiers(evidence) {
			tainted[strings.ToLower(assigned)] = true
		}
		for _, parameter := range inferredParameterNames(evidence) {
			tainted[strings.ToLower(parameter)] = true
		}
		if name := strings.TrimSpace(node.Name); name != "" && !genericChainNodeName(name) && sourceNameMatchesEvidence(name, evidence) {
			for _, identifier := range taintIdentifiers(name) {
				tainted[identifier] = true
			}
		}
	}

	for _, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "sink") {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) {
			continue
		}
		sinkWindow := expandedSinkCallEvidence(code, node)
		filePath := firstNonEmpty(node.FilePath, finding.FilePath)
		if !taintSinkEvidenceMatches(key, evidence, filePath) && !taintSinkEvidenceMatches(key, sinkWindow, filePath) {
			continue
		}
		state.HasSink = true
		if evidenceUsesTaint(evidence, tainted) || (sinkWindow != "" && evidenceUsesTaint(sinkWindow, tainted)) {
			state.Connected = true
			connectedSinks = append(connectedSinks, node)
		}
	}
	if state.Connected {
		// Every connected sink must be protected. A safe query/output does not
		// disprove an unsafe sibling operation in this same candidate.
		state.Defended = true
		for _, sink := range connectedSinks {
			// Source-owned exact proofs do not depend on whether the LLM
			// remembered to label the actual binding/encoder as a defense node.
			reason, defended := exactSourceSinkDefense(key, sink, finding, tainted)
			if !defended && key == "class:nosql_injection" {
				reason, defended = findingDefenseAppliesToSink(key, sink, sink, finding, tainted)
			}
			if defended {
				state.DefenseReason = reason
				continue
			}
			for _, defense := range nodes {
				if !strings.EqualFold(strings.TrimSpace(defense.Role), "defense") {
					continue
				}
				if reason, ok := findingDefenseAppliesToSink(key, defense, sink, finding, tainted); ok {
					defended = true
					state.DefenseReason = reason
					break
				}
			}
			if !defended {
				state.Defended = false
				state.DefenseReason = ""
				break
			}
		}
	}
	return state
}

// taintedParametersAcrossCallBoundary maps tainted caller arguments to the
// corresponding callee parameters. Code-SAG can build an inter-file chain such
// as controller.simpleQuery(customer.getName()) -> simpleQuery(String name),
// but identifier-only propagation cannot otherwise know that name is tainted.
func taintedParametersAcrossCallBoundary(prior []ai.FindingChainNode, declaration string, tainted map[string]bool) []string {
	if !looksLikeFunctionDeclaration(declaration) {
		return nil
	}
	callee := inferredCallName(declaration)
	parameters := inferredParameterNames(declaration)
	if callee == "" || len(parameters) == 0 {
		return nil
	}
	callee = callee[strings.LastIndex(callee, ".")+1:]
	result := make([]string, 0, len(parameters))
	for _, node := range prior {
		if strings.EqualFold(strings.TrimSpace(node.Role), "sink") || looksLikeFunctionDeclaration(node.Evidence) {
			continue
		}
		arguments := callArgumentsForName(node.Evidence, callee)
		for index, argument := range arguments {
			if index >= len(parameters) {
				break
			}
			if evidenceUsesTaint(argument, tainted) && !containsString(result, parameters[index]) {
				result = append(result, parameters[index])
			}
		}
	}
	return result
}

func looksLikeFunctionDeclaration(evidence string) bool {
	trimmed := strings.TrimSpace(evidence)
	if trimmed == "" {
		return false
	}
	close := strings.LastIndex(trimmed, ")")
	if close < 0 {
		return false
	}
	tail := strings.TrimSpace(trimmed[close+1:])
	return strings.HasPrefix(tail, "{") || strings.HasPrefix(strings.ToLower(tail), "throws ")
}

func callArgumentsForName(evidence, functionName string) []string {
	if strings.TrimSpace(evidence) == "" || strings.TrimSpace(functionName) == "" {
		return nil
	}
	pattern := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(functionName) + `\s*\(`)
	location := pattern.FindStringIndex(evidence)
	if len(location) != 2 {
		return nil
	}
	open := location[1] - 1
	depth, quote, escaped := 0, rune(0), false
	for index, char := range evidence[open:] {
		absolute := open + index
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' || char == '`' {
			quote = char
			continue
		}
		switch char {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return splitTopLevelArguments(evidence[open+1 : absolute])
			}
		}
	}
	return nil
}

func splitTopLevelArguments(value string) []string {
	result := []string{}
	start, depth, quote, escaped := 0, 0, rune(0), false
	for index, char := range value {
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' || char == '`' {
			quote = char
			continue
		}
		switch char {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				result = append(result, strings.TrimSpace(value[start:index]))
				start = index + 1
			}
		}
	}
	if tail := strings.TrimSpace(value[start:]); tail != "" {
		result = append(result, tail)
	}
	return result
}

func findingDefenseAppliesToSink(key string, defense, sink ai.FindingChainNode, finding models.Finding, tainted map[string]bool) (string, bool) {
	if key == "class:nosql_injection" {
		if reason, ok := expressReqParamsScalarNoSQLDefense(defense, sink, finding); ok {
			return reason, true
		}
	}
	evidence := strings.TrimSpace(defense.Evidence)
	code := firstNonEmpty(defense.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
	if evidence == "" || code == "" || nonExecutableEvidenceLine(evidence) || !flowEvidenceMatchesSource(evidence, code) {
		return "", false
	}
	defensePath := normalizeRelativePath(firstNonEmpty(defense.FilePath, finding.FilePath))
	sinkPath := normalizeRelativePath(firstNonEmpty(sink.FilePath, finding.FilePath))
	if defensePath == "" || sinkPath == "" || defensePath != sinkPath {
		return "", false
	}
	// A defense is path-bound only when it executes before the connected sink
	// in the same source file and close enough to belong to the same local flow.
	if defense.Line > 0 && sink.Line > 0 && (defense.Line > sink.Line || sink.Line-defense.Line > 500) {
		return "", false
	}
	code, start, end, local := localDefenseSource(defense, sink, finding)
	if !local {
		return "", false
	}
	if localFrameworkOverride(finding, defense, sink, code) {
		return "", false
	}

	switch key {
	case "class:xss":
		if contextualXSSDefense(code, start, end, defense, sink, tainted) {
			return "当前输出的 HTML 文本位置使用匹配的转义，且使用的是同一路径上未被覆盖的转义结果", true
		}
	case "class:sql_injection":
		localDefense, localSink := defense, sink
		localDefense.FunctionCode, localSink.FunctionCode = code, code
		if jdbcTemplateBoundSQLDefense(localDefense, localSink) || exactPreparedSQLDefense(code, sink.Evidence) {
			return "当前执行器使用固定 SQL 占位符和独立参数绑定，未混用相邻方法或其他执行器的防护", true
		}
	case "class:path_traversal":
		if exactPathBoundaryDefense(code, start, end, defense, sink) {
			return "同一 Path 对象解析为真实路径后经过目录边界拒绝检查，且未被重新赋值后进入读取操作", true
		}
	}
	// Other framework/custom guards are reviewed with their actual source by
	// the independent model. Names, CSP and nearby return/throw keywords alone
	// must not override that review with a deterministic false-positive verdict.
	return "", false
}

func taintSourceEvidenceMatches(key, evidence string) bool {
	if key != "class:deserialization" {
		return true
	}
	// A fixed local file passed to ObjectInputStream is not evidence of an
	// exploitable deserialization vulnerability. For this category the source
	// must show an external/request-controlled origin.
	return defaultFlowSourcePattern.MatchString(evidence) || textContainsAny(strings.ToLower(evidence),
		"multipartfile", "fileupload", "inputstream request", "socket.getinputstream", "message.getbody", "@message", "@payload",
	)
}

func taintIdentifiers(value string) []string {
	ignored := map[string]bool{
		"request": true, "req": true, "getparameter": true, "query": true, "body": true,
		"params": true, "headers": true, "cookies": true, "string": true, "object": true,
	}
	result := make([]string, 0, 4)
	for _, identifier := range regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`).FindAllString(strings.ToLower(value), -1) {
		if len(identifier) < 2 || ignored[identifier] || containsString(result, identifier) {
			continue
		}
		result = append(result, identifier)
	}
	return result
}

func evidenceUsesTaint(evidence string, tainted map[string]bool) bool {
	normalized := strings.ToLower(normalizeSourceText(evidence))
	compact := canonicalizeJSComputedAndChainedExpr(normalized)
	for name := range tainted {
		if name == "" {
			continue
		}
		target := canonicalizeJSComputedAndChainedExpr(strings.ToLower(name))
		if strings.Contains(name, ".") || strings.Contains(name, "(") || strings.Contains(name, "[") {
			if strings.Contains(normalized, name) || (target != "" && strings.Contains(compact, target)) {
				return true
			}
			continue
		}
		re := regexp.MustCompile(`(?:\b|\[\s*)` + regexp.QuoteMeta(name) + `(?:\b|\s*\])`)
		if re.MatchString(normalized) || re.MatchString(compact) {
			return true
		}
	}
	return false
}

func canonicalizeJSComputedAndChainedExpr(value string) string {
	value = regexp.MustCompile(`\[\s+`).ReplaceAllString(value, "[")
	value = regexp.MustCompile(`\s+\]`).ReplaceAllString(value, "]")
	value = regexp.MustCompile(`\(\s+`).ReplaceAllString(value, "(")
	value = regexp.MustCompile(`\s+\)`).ReplaceAllString(value, ")")
	value = regexp.MustCompile(`\s*\.\s*`).ReplaceAllString(value, ".")
	return value
}

func singleCharSourceIdentifier(name string) string {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	if len(trimmed) == 1 && trimmed[0] >= 'a' && trimmed[0] <= 'z' {
		return trimmed
	}
	if dot := strings.LastIndex(trimmed, "."); dot >= 0 && len(trimmed[dot+1:]) == 1 {
		last := trimmed[dot+1:]
		if last[0] >= 'a' && last[0] <= 'z' {
			return last
		}
	}
	return ""
}

func assignedIdentifier(evidence string) string {
	ids := assignedIdentifiers(evidence)
	if len(ids) > 0 {
		return ids[0]
	}
	return ""
}

var (
	jsDestructureAssignPattern = regexp.MustCompile(`(?:^|\b(?:const|let|var)\s+)([\{\[][^\}\]=]+[\}\]])\s*=`)
	jsComputedAssignPattern    = regexp.MustCompile(`(?:^|[\s;({])([A-Za-z_$][A-Za-z0-9_$]*)\s*\[[^\]]+\]\s*=`)
	jsReceiverMutationPattern  = regexp.MustCompile(`(?:^|[\s;({])([A-Za-z_$][A-Za-z0-9_$]*)(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\.(?:push|append|set|where|equals)\s*\(`)
	jsForOfLoopPattern         = regexp.MustCompile(`\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+of\b`)
	expressReqParamsOnlySource = regexp.MustCompile(`(?i)\breq\.params(?:\.[A-Za-z_$][A-Za-z0-9_$]*|\[\s*['"][^'"]+['"]\s*\]|\b)`)
	nonScalarRequestSource     = regexp.MustCompile(`(?i)\b(?:req\.(?:body|query|headers|cookies|files)|request\.(?:getParameter|getHeader|getCookies|getInputStream|getReader))\b`)
	nosqlEvalOrRegexOperator   = regexp.MustCompile(`(?i)(\$where|\$regex|\bnew\s+RegExp\s*\(|\bRegExp\s*\(|\beval\s*\(|\bFunction\s*\()`)
)

func assignedIdentifiers(evidence string) []string {
	var result []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		switch strings.ToLower(id) {
		case "const", "let", "var", "return", "await", "async", "new", "true", "false", "null", "undefined", "function":
			return
		}
		if !containsString(result, id) {
			result = append(result, id)
		}
	}
	if match := regexp.MustCompile(`(?:^|\s)([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=[^=])`).FindStringSubmatch(evidence); len(match) > 1 {
		add(match[1])
	}
	if match := jsDestructureAssignPattern.FindStringSubmatch(evidence); len(match) > 1 {
		lhs := strings.Trim(match[1], "{}[]")
		for _, part := range strings.Split(lhs, ",") {
			part = strings.TrimSpace(part)
			if idx := strings.Index(part, "="); idx >= 0 {
				part = strings.TrimSpace(part[:idx])
			}
			if idx := strings.Index(part, ":"); idx >= 0 {
				part = strings.TrimSpace(part[idx+1:])
			}
			part = strings.TrimPrefix(part, "...")
			if regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`).MatchString(part) {
				add(part)
			}
		}
	}
	if match := jsComputedAssignPattern.FindStringSubmatch(evidence); len(match) > 1 {
		add(match[1])
	}
	if match := jsReceiverMutationPattern.FindStringSubmatch(evidence); len(match) > 1 {
		add(match[1])
	}
	if match := jsForOfLoopPattern.FindStringSubmatch(evidence); len(match) > 1 {
		add(match[1])
	}
	return result
}

func expandedSinkCallEvidence(code string, sink ai.FindingChainNode) string {
	evidence := strings.TrimSpace(sink.Evidence)
	if evidence == "" || strings.TrimSpace(code) == "" {
		return evidence
	}
	lines := strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n")
	normTarget := normalizeSourceText(evidence)
	startIdx := -1
	for idx, line := range lines {
		if srcLine := normalizeSourceText(line); srcLine != "" && strings.Contains(srcLine, normTarget) {
			startIdx = idx
			break
		}
	}
	if startIdx < 0 {
		return evidence
	}
	parenDepth := strings.Count(lines[startIdx], "(") - strings.Count(lines[startIdx], ")")
	collected := []string{strings.TrimSpace(lines[startIdx])}
	for idx := startIdx + 1; idx < len(lines) && idx <= startIdx+12; idx++ {
		trimmed := strings.TrimSpace(lines[idx])
		if parenDepth > 0 {
			collected = append(collected, trimmed)
			parenDepth += strings.Count(lines[idx], "(") - strings.Count(lines[idx], ")")
			continue
		}
		if strings.HasPrefix(trimmed, ".") {
			collected = append(collected, trimmed)
			parenDepth += strings.Count(lines[idx], "(") - strings.Count(lines[idx], ")")
			continue
		}
		break
	}
	return strings.Join(collected, " ")
}

func expressReqParamsScalarNoSQLDefense(defense, sink ai.FindingChainNode, finding models.Finding) (string, bool) {
	sinkEvidence := strings.TrimSpace(sink.Evidence)
	sinkCode := firstNonEmpty(sink.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
	if sinkEvidence == "" || sinkCode == "" || nonExecutableEvidenceLine(sinkEvidence) || !flowEvidenceMatchesSource(sinkEvidence, sinkCode) {
		return "", false
	}
	sinkWindow := expandedSinkCallEvidence(sinkCode, sink)
	if nosqlEvalOrRegexOperator.MatchString(sinkEvidence) || nosqlEvalOrRegexOperator.MatchString(sinkWindow) {
		return "", false
	}
	if nonScalarRequestSource.MatchString(sinkEvidence) || nonScalarRequestSource.MatchString(sinkWindow) {
		return "", false
	}

	nodes := modelChainNodesToAgent(finding.ChainNodes)
	sawReqParamsSource := false
	for _, node := range nodes {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		nodeText := strings.Join([]string{node.Name, node.Evidence}, " ")
		if nonScalarRequestSource.MatchString(nodeText) {
			return "", false
		}
		if role == "propagation" && nosqlEvalOrRegexOperator.MatchString(node.Evidence) {
			return "", false
		}
		if role != "source" {
			continue
		}
		if !expressReqParamsOnlySource.MatchString(nodeText) {
			return "", false
		}
		sawReqParamsSource = true
	}
	if !sawReqParamsSource {
		defText := strings.Join([]string{defense.Name, defense.Evidence}, " ")
		if nonScalarRequestSource.MatchString(defText) || nosqlEvalOrRegexOperator.MatchString(defense.Evidence) {
			return "", false
		}
		if expressReqParamsOnlySource.MatchString(defText) || expressReqParamsOnlySource.MatchString(sinkEvidence) || expressReqParamsOnlySource.MatchString(sinkWindow) {
			sawReqParamsSource = true
		}
	}
	if !sawReqParamsSource {
		return "", false
	}
	return "Express req.params 路由路径参数恒为标量字符串，无法注入 Mongo 查询操作符对象", true
}

func findingHasCategorySinkEvidence(finding models.Finding, key string) bool {
	code := firstNonEmpty(finding.FunctionCode, finding.CodeSnippet)
	for _, line := range strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n") {
		if taintSinkEvidenceMatches(key, line, finding.FilePath) {
			return true
		}
	}
	return false
}

func taintSinkEvidenceMatches(key, evidence string, filePaths ...string) bool {
	if nonExecutableEvidenceLine(evidence) {
		return false
	}
	if key == "class:path_traversal" && len(filePaths) > 0 && isJavaScriptSource(filePaths[0]) {
		// A generated source/sink node cannot turn a browser dialog into a
		// filesystem operation. Preserve other real calls on the same line.
		masked := []byte(evidence)
		for _, loc := range filesystemOpenCall.FindAllStringIndex(evidence, -1) {
			if nonFilesystemOpen(filePaths[0], evidence, loc[0]) {
				copy(masked[loc[0]:loc[1]], blankSourceRegion(evidence[loc[0]:loc[1]]))
			}
		}
		evidence = string(masked)
	}
	patterns := map[string]*regexp.Regexp{
		"class:sql_injection":      regexp.MustCompile(`(?i)\b(queryForList|queryForObject|jdbcTemplate\.(?:query|update|execute|batchUpdate)|executeQuery|executeUpdate|createStatement|db\.(?:Query|QueryContext|Exec|ExecContext)|cursor\.execute|connection\.execute)\b`),
		"class:xss":                regexp.MustCompile(`(?i)(<%=\s*(?:request\s*\.\s*)?getParameter\s*\(|response\.(?:getWriter|write)|\.print(?:ln)?\s*\(|\.write\s*\(|render\s*\(|innerHTML|dangerouslySetInnerHTML|v-html\s*=|(?:v-bind:|:)href\s*=|th:u?text\s*=)`),
		"class:ssrf":               regexp.MustCompile(`(?i)(openConnection|httpClient\.(?:send|execute)|fetch\s*\(|requests\.(?:get|post|request)|http\.(?:Get|Post)|RestTemplate)`),
		"class:path_traversal":     regexp.MustCompile(`(?i)\b(FileInputStream|FileOutputStream|Files\.(?:read|write|delete|move)|open\s*\(|readFile|writeFile)`),
		"class:command_injection":  regexp.MustCompile(`(?i)(Runtime\.getRuntime|exec\.Command|ProcessBuilder|system\s*\(|popen\s*\()`),
		"class:open_redirect":      regexp.MustCompile(`(?i)(sendRedirect|redirect\s*\()`),
		"class:template_injection": regexp.MustCompile(`(?i)(render_template_string|Template\s*\(|FreeMarker|Velocity|Thymeleaf|SpEL|OGNL|eval\s*\(|Function\s*\()`),
		"class:nosql_injection":    regexp.MustCompile(`(?i)(mongo(?:Template|Client|Collection)|\b(?:findOne|findById|findOneAndUpdate|findOneAndDelete|findOneAndRemove|countDocuments|estimatedDocumentCount|updateOne|updateMany|replaceOne|deleteOne|deleteMany|bulkWrite)\s*\(|\.find\s*\(|\.aggregate\s*\(|\.where\s*\(|\.equals\s*\(|\$where|\$regex)`),
		"class:ldap_injection":     regexp.MustCompile(`(?i)(DirContext\.search|LdapTemplate\.search|ldap_search|\.search\s*\()`),
		"class:xpath_injection":    regexp.MustCompile(`(?i)(XPathExpression|XPathFactory|xpath\.evaluate|selectNodes?\s*\()`),
		"class:code_injection":     regexp.MustCompile(`(?i)(eval\s*\(|exec\s*\(|Function\s*\(|ScriptEngine|GroovyShell|compile\s*\()`),
		"class:response_splitting": regexp.MustCompile(`(?i)(setHeader\s*\(|addHeader\s*\(|Header\s*\(|writeHead\s*\()`),
		"class:log_injection":      regexp.MustCompile(`(?i)((?:logger|log)\.(?:trace|debug|info|warn|warning|error|fatal|print|printf|println|log)\s*\()`),
		"class:file_upload":        regexp.MustCompile(`(?i)(MultipartFile|transferTo\s*\(|Files\.(?:write|copy)|FileOutputStream|writeFile\s*\(|move\s*\(|multer\s*\(|diskStorage\s*\(|memoryStorage\s*\(|\.single\s*\(|\.array\s*\(|\.fields\s*\(|\bmv\s*\(|createWriteStream\s*\()`),
		"class:deserialization":    regexp.MustCompile(`(?i)(ObjectInputStream|\.readObject\s*\(|pickle\.loads?\s*\(|yaml\.load\s*\(|BinaryFormatter|DeserializeObject\s*\(|JSON\.parseObject\s*\()`),
	}
	pattern := patterns[key]
	return pattern != nil && pattern.MatchString(evidence)
}

func sourceLineCount(source string) int {
	if source == "" {
		return 0
	}
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return len(lines)
}

func findingHasToolEvidence(finding models.Finding) bool {
	text := strings.ToLower(strings.Join([]string{finding.Scanner, finding.Description, finding.DataFlow, finding.Category}, " "))
	return textContainsAny(text,
		"semgrep", "joern", "bandit", "gitleaks", "trufflehog", "trivy", "osv-scanner", "npm-audit", "pip-audit", "gosec",
		"govulncheck", "snyk", "rule:", "cve-", "ghsa-", "osv-",
	)
}

func findingHasStableDependencyToolEvidence(finding models.Finding) bool {
	text := strings.ToLower(strings.Join([]string{finding.Scanner, finding.Description, finding.DataFlow, finding.Category}, " "))
	return textContainsAny(text,
		"trivy", "osv-scanner", "npm-audit", "npm audit", "pip-audit", "pip audit", "safety", "govulncheck", "snyk",
	)
}

func findingLooksDependencyIssue(finding models.Finding, text string) bool {
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency":
		return true
	case "misconfiguration", "secret", "license":
		return false
	}
	if strings.TrimSpace(finding.CVE) != "" || strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-") || strings.Contains(text, "osv-") {
		return true
	}
	// A manifest is only a location. Treating every issue in pom.xml as an SCA
	// result caused plugin passwords and configuration weaknesses to be rejected
	// merely because they did not have a CVE.
	semanticText := strings.ToLower(strings.Join([]string{
		finding.Title, finding.Category, finding.VulnerabilityType,
		finding.Description, finding.DataFlow, finding.Scanner,
	}, " "))
	if findingHasStableDependencyToolEvidence(finding) && findingHasDependencyManifestEvidence(finding, text) {
		return true
	}
	return textContainsAny(semanticText,
		"dependency vulnerability", "vulnerable dependency", "known vulnerable package", "affected package",
		"npm audit", "osv-scanner", "govulncheck",
		"依赖漏洞", "组件漏洞",
	)
}

func findingHasDependencyManifestEvidence(finding models.Finding, text string) bool {
	path := strings.ToLower(filepath.ToSlash(strings.TrimSpace(finding.FilePath)))
	if textContainsAny(path,
		"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
		"go.mod", "go.sum", "pom.xml", "build.gradle", "gradle.lockfile",
		"requirements.txt", "poetry.lock", "pipfile.lock", "composer.lock", "gemfile.lock",
	) {
		return true
	}
	return textContainsAny(text,
		"manifest", "lockfile", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
		"go.mod", "go.sum", "pom.xml", "build.gradle", "gradle.lockfile",
		"requirements.txt", "poetry.lock", "pipfile.lock", "composer.lock", "gemfile.lock",
	)
}

func findingSecretLooksPlaceholder(finding models.Finding) bool {
	if hasLiteralPasswordHashInput(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode}, "\n")) {
		// A default password actually fed to a password hash is not neutralized
		// by a filename/description saying "sample" or "demo".
		return false
	}
	// Filenames, POCs and words elsewhere in the function cannot neutralize
	// an actual credential. Default passwords such as changeme remain findings.
	values := credentialLiteralAssignments(strings.Join([]string{finding.CodeSnippet, finding.FunctionCode}, "\n"))
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		if !explicitCredentialPlaceholder(value[2]) {
			return false
		}
	}
	return true
}

var (
	findingYAMLCredentialPattern    = regexp.MustCompile(`(?im)^\s*(?:password|passwd|credential|keystore[_-]?pass(?:word)?)\s*:\s*[A-Za-z0-9._@!#%+\-/]{1,128}\s*(?:#.*)?$`)
	findingXMLCredentialPattern     = regexp.MustCompile(`(?is)<(?:password|passwd|credential|keystorepass(?:word)?)>\s*[^<$][^<]{0,127}\s*</(?:password|passwd|credential|keystorepass(?:word)?)>`)
	findingCredentialBuilderPattern = regexp.MustCompile(`(?i)\.(?:password|setPassword|withPassword)\s*\([^;\r\n]*["'][^"'\r\n]+["'][^;\r\n]*\)`)
	findingPrivateSaltPattern       = regexp.MustCompile(`(?i)\b(?:private[_-]?salt|pepper)[A-Za-z0-9_]*\b\s*(?::|=)[^;\r\n]*(?:\{\s*\d|["'][^"'\r\n]+["'])`)
	findingSecretExposureSink       = regexp.MustCompile(`(?i)\b(?:console\.log|(?:logger|log)\.(?:trace|debug|info|warn|warning|error|fatal|log)|print|printf|document\.write|innerhtml|res\.(?:json|send|write)|response\.write)\s*\(`)
)

func findingSecretHasConcreteExposureEvidence(finding models.Finding) bool {
	code := strings.Join([]string{finding.CodeSnippet, finding.FunctionCode, finding.CodeContext}, "\n")
	if hasLiteralPasswordHashInput(code) {
		return true
	}
	if hasConcreteCredentialAssignment(code) ||
		findingYAMLCredentialPattern.MatchString(code) || findingXMLCredentialPattern.MatchString(code) ||
		findingCredentialBuilderPattern.MatchString(code) || findingPrivateSaltPattern.MatchString(code) ||
		strings.Contains(strings.ToUpper(code), "BEGIN PRIVATE KEY") {
		return true
	}
	if sensitiveArgumentExposure(code, finding.FilePath) {
		return true
	}
	for _, node := range modelChainNodesToAgent(firstNonEmpty(finding.DataFlowPath, finding.ChainNodes)) {
		if strings.EqualFold(strings.TrimSpace(node.Role), "sink") &&
			sensitiveArgumentExposure(node.Evidence, firstNonEmpty(node.FilePath, finding.FilePath)) {
			return true
		}
	}
	return false
}

func findingContextMarkedWeak(text string) bool {
	return textContainsAny(text,
		"evidence incomplete", "context unsupported", "context check found incomplete",
		"context support missing", "上下文特征不足", "上下文证据不足", "建议人工复核",
	)
}

func findingEvidenceContractNote(decision findingEvidenceDecision) string {
	parts := []string{}
	if strings.TrimSpace(decision.Reason) != "" {
		parts = append(parts, decision.Reason)
	}
	if len(decision.Missing) > 0 {
		parts = append(parts, "缺少："+strings.Join(decision.Missing, "、"))
	}
	if len(parts) == 0 {
		parts = append(parts, "证据需要分析人员复核")
	}
	label := "人工复核"
	if decision.Action == "false_positive" {
		label = "误报"
	}
	return fmt.Sprintf("证据合同：%s；判定：%s。", strings.Join(parts, "; "), label)
}

func textContainsAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if needle != "" && strings.Contains(text, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}
