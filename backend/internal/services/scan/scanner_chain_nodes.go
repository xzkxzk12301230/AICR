package scan

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

func executableSinkEvidence(evidence string) bool {
	return inferredSinkCallPattern.MatchString(evidence) || jspRawRequestOutputPattern.MatchString(evidence)
}

func validateFindingChainNodes(nodes []ai.FindingChainNode, fallbackCode string, fallbackStartLine int, filePath string, findingLine int) []ai.FindingChainNode {
	validated := make([]ai.FindingChainNode, 0, len(nodes))
	for _, node := range nodes {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		if role != "source" && role != "propagation" && role != "sink" && role != "defense" &&
			role != "entry" && role != "subject" && role != "object" && role != "guard" &&
			role != "state_check" && role != "effect" && role != "commit" {
			continue
		}
		evidence := strings.TrimSpace(node.Evidence)
		code := firstNonEmpty(node.FunctionCode, fallbackCode)
		if evidence == "" || code == "" || !flowEvidenceMatchesSource(evidence, code) {
			continue
		}
		if role == "sink" {
			if nonExecutableEvidenceLine(evidence) || !executableSinkEvidence(evidence) {
				continue
			}
			if jspRawRequestOutputPattern.MatchString(evidence) {
				node.Name = "JSP 原始表达式输出"
			} else if name := inferredCallName(evidence); name != "" {
				node.Name = name
			}
		}
		if role == "source" {
			name := strings.TrimSpace(node.Name)
			if nonExecutableEvidenceLine(evidence) || invalidSourceNodeName(name) || !sourceNameMatchesEvidence(name, evidence) {
				continue
			}
		}
		if role == "entry" || role == "subject" || role == "object" || role == "guard" || role == "state_check" || role == "effect" || role == "commit" {
			if nonExecutableEvidenceLine(evidence) {
				continue
			}
			if strings.TrimSpace(node.Name) == "" || genericChainNodeName(node.Name) {
				node.Name = firstNonEmpty(inferredCallName(evidence), "business_operation")
			}
		}
		node.Role = role
		node.FilePath = firstNonEmpty(node.FilePath, filePath)
		node.FunctionCode = code
		if node.FunctionStartLine < 1 {
			node.FunctionStartLine = fallbackStartLine
		}
		node.Line = sourceLineForEvidence(code, node.FunctionStartLine, evidence, firstPositive(node.Line, findingLine))
		validated = append(validated, node)
	}
	return validated
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 1
}

func nonExecutableEvidenceLine(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "--")
}

func sourceNameMatchesEvidence(name, evidence string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	normalizedEvidence := normalizeSourceText(evidence)
	if strings.Contains(strings.ToLower(normalizedEvidence), strings.ToLower(normalizeSourceText(name))) {
		return true
	}
	// Models and graph analyzers may name a source as an expression such as
	// request.getParameter or req.body.userId. Match its meaningful identifiers
	// rather than wrapping punctuation in word boundaries, which can never
	// match expression-shaped names.
	identifiers := regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`).FindAllString(name, -1)
	ignored := map[string]bool{"request": true, "req": true, "httpservletrequest": true, "string": true, "object": true}
	for index := len(identifiers) - 1; index >= 0; index-- {
		identifier := strings.TrimSpace(identifiers[index])
		if len(identifier) < 2 || ignored[strings.ToLower(identifier)] {
			continue
		}
		if regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(identifier) + `\b`).MatchString(normalizedEvidence) {
			return true
		}
	}
	return false
}

func completeFindingChainNodes(nodes, inferred []ai.FindingChainNode) []ai.FindingChainNode {
	byRole := make(map[string][]int)
	for index := range nodes {
		role := strings.ToLower(strings.TrimSpace(nodes[index].Role))
		byRole[role] = append(byRole[role], index)
	}
	for _, candidate := range inferred {
		role := strings.ToLower(strings.TrimSpace(candidate.Role))
		positions := byRole[role]
		if len(positions) == 0 {
			byRole[role] = []int{len(nodes)}
			nodes = append(nodes, candidate)
			continue
		}
		if role == "propagation" {
			// Preserve all distinct source-derived transformations.
			duplicate := false
			for _, position := range positions {
				if normalizeSourceText(nodes[position].Evidence) == normalizeSourceText(candidate.Evidence) {
					duplicate = true
					break
				}
			}
			if !duplicate {
				byRole[role] = append(byRole[role], len(nodes))
				nodes = append(nodes, candidate)
			}
			continue
		}
		position := positions[0]
		if genericChainNodeName(nodes[position].Name) || strings.TrimSpace(nodes[position].Evidence) == "" {
			nodes[position].Name = candidate.Name
			nodes[position].Evidence = candidate.Evidence
			nodes[position].Line = candidate.Line
			nodes[position].FilePath = candidate.FilePath
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		order := map[string]int{"entry": 0, "subject": 1, "source": 1, "object": 2, "propagation": 3, "guard": 4, "state_check": 4, "defense": 4, "effect": 5, "sink": 5, "commit": 6}
		left, right := order[strings.ToLower(nodes[i].Role)], order[strings.ToLower(nodes[j].Role)]
		if left != right {
			return left < right
		}
		return nodes[i].Line < nodes[j].Line
	})
	return nodes
}

// repairFindingNodeEvidenceFromSource expands graph/model summaries back to
// the exact source line carried by each node. LLM JSON responses can truncate
// code at a quote, closing brace or call argument (for example
// queryForList(query) -> queryForList). The old source matcher accepted that
// prefix as authentic evidence, but the taint contract then could not see the
// variable passed to the sink and rejected a flow the analyzers had confirmed.
// The repair is conservative: replacement only happens when a longer physical
// source line contains the existing evidence, preferably at the node's exact
// line number.
func repairFindingNodeEvidenceFromSource(nodes []ai.FindingChainNode) []ai.FindingChainNode {
	for index := range nodes {
		current := normalizeSourceText(nodes[index].Evidence)
		code := strings.ReplaceAll(nodes[index].FunctionCode, "\r\n", "\n")
		if current == "" || strings.TrimSpace(code) == "" {
			continue
		}
		lines := strings.Split(code, "\n")
		best := ""
		if nodes[index].Line > 0 && nodes[index].FunctionStartLine > 0 {
			position := nodes[index].Line - nodes[index].FunctionStartLine
			if position >= 0 && position < len(lines) {
				candidate := strings.TrimSpace(lines[position])
				normalized := normalizeSourceText(candidate)
				if len(normalized) > len(current) && strings.Contains(normalized, current) {
					best = candidate
				}
			}
		}
		if best == "" {
			for _, line := range lines {
				candidate := strings.TrimSpace(line)
				normalized := normalizeSourceText(candidate)
				if len(normalized) > len(current) && strings.Contains(normalized, current) && len(normalized) > len(normalizeSourceText(best)) {
					best = candidate
				}
			}
		}
		if best != "" {
			nodes[index].Evidence = best
		}
	}
	return nodes
}

// repairFindingSinkNodes prevents an approximate Code-SAG/model node from
// shadowing the exact sink statement recovered from the supplied function.
// A truncated queryForList token or an unrelated LOG call used to survive the
// generic completion pass, making a genuinely connected SQL/XSS flow fail the
// final evidence contract.
func repairFindingSinkNodes(nodes, inferred []ai.FindingChainNode, key string) []ai.FindingChainNode {
	if !findingRequiresTaintEvidence(key) {
		return nodes
	}
	var exact *ai.FindingChainNode
	for index := range inferred {
		candidate := inferred[index]
		if strings.EqualFold(strings.TrimSpace(candidate.Role), "sink") && taintSinkEvidenceMatches(key, candidate.Evidence, candidate.FilePath) {
			exact = &candidate
			break
		}
	}
	result := make([]ai.FindingChainNode, 0, len(nodes)+1)
	hasExact := false
	for _, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.Role), "sink") {
			result = append(result, node)
			continue
		}
		appropriate := taintSinkEvidenceMatches(key, node.Evidence, node.FilePath)
		needsExact := !appropriate
		if appropriate && exact != nil {
			current := strings.ToLower(normalizeSourceText(node.Evidence))
			candidate := strings.ToLower(normalizeSourceText(exact.Evidence))
			// Graph summaries sometimes stop immediately before the argument
			// list. Prefer the longer, source-backed statement in that case.
			needsExact = current != candidate && len(current) < len(candidate) && strings.Contains(candidate, current)
		}
		if needsExact {
			if exact != nil && !hasExact {
				result = append(result, *exact)
				hasExact = true
			}
			continue
		}
		if exact != nil && normalizeSourceText(node.Evidence) == normalizeSourceText(exact.Evidence) {
			hasExact = true
		}
		result = append(result, node)
	}
	if exact != nil && !hasExact {
		result = append(result, *exact)
	}
	return result
}

func genericChainNodeName(name string) bool {
	value := strings.ToLower(strings.TrimSpace(name))
	return ai.IsGenericFindingIdentity(value) || ai.IsBareCWEFindingIdentity(value) || value == "" || value == "source" || value == "sink" || value == "propagation" ||
		value == "dangerous function" || value == "dangerous call" || value == "entry point" ||
		value == "危险函数" || value == "危险调用" || value == "污点源" || value == "污点源头" || value == "外部输入" ||
		strings.Contains(value, "污点参数") || strings.Contains(value, "执行函数") || strings.Contains(value, "传播函数")
}

func invalidSourceNodeName(name string) bool {
	value := strings.ToLower(strings.TrimSpace(name))
	return value == "" || ai.IsBareCWEFindingIdentity(value) || ai.IsNegativeFindingIdentity(value) ||
		value == "source" || value == "sink" || value == "propagation" ||
		value == "dangerous function" || value == "dangerous call" || value == "entry point" ||
		value == "危险函数" || value == "危险调用" || value == "污点源" || value == "污点源头" ||
		strings.Contains(value, "污点参数") || strings.Contains(value, "执行函数") || strings.Contains(value, "传播函数")
}

func inferFunctionChainNodes(functionCode string, functionStartLine int, filePath string, findingLine int) []ai.FindingChainNode {
	if len(functionCode) > candidateCodeBytes || strings.HasSuffix(strings.ToLower(filePath), ".map") {
		return nil
	}
	code := strings.ReplaceAll(strings.TrimSpace(functionCode), "\r\n", "\n")
	if code == "" {
		return nil
	}
	lines := strings.Split(code, "\n")
	signatureIndex, signature := inferredFunctionSignature(lines)
	parameters := inferredParameterNames(signature)
	sinkIndex := inferredSinkLine(lines, functionStartLine, findingLine)
	if sinkIndex < 0 {
		return nil
	}
	sinkEvidence := strings.TrimSpace(lines[sinkIndex])
	sourceName := inferredSourceParameter(parameters, lines, signatureIndex, sinkIndex)
	if sourceName == "" {
		sourceName = inferredAssignedSource(lines, signatureIndex, sinkIndex)
	}
	if sourceName == "" && jspRawRequestOutputPattern.MatchString(sinkEvidence) {
		// In a JSP expression the request read and response write are the same
		// physical statement, so there is no assignment for the generic source
		// inference to discover.
		sourceName = firstNonEmpty(jspRequestParameterExpression(sinkEvidence), "request.getParameter")
	}

	nodes := make([]ai.FindingChainNode, 0, 6)
	if sourceName != "" && signatureIndex >= 0 {
		nodes = append(nodes, inferredChainNode("source", sourceName, filePath, functionStartLine+signatureIndex, strings.TrimSpace(signature), functionCode, functionStartLine))
	} else if sourceName != "" && jspRawRequestOutputPattern.MatchString(sinkEvidence) {
		nodes = append(nodes, inferredChainNode("source", sourceName, filePath, functionStartLine+sinkIndex, sinkEvidence, functionCode, functionStartLine))
	}
	if sourceName != "" {
		nodes = append(nodes, inferredPropagationNodes(lines, signatureIndex, sinkIndex, sourceName, filePath, functionStartLine, functionCode)...)
	}
	sinkName := inferredCallName(sinkEvidence)
	if sinkName == "" {
		sinkName = "最终执行语句"
	}
	nodes = append(nodes, inferredChainNode("sink", sinkName, filePath, functionStartLine+sinkIndex, sinkEvidence, functionCode, functionStartLine))
	return nodes
}

func jspRequestParameterExpression(evidence string) string {
	match := regexp.MustCompile(`(?i)(?:request\s*\.\s*)?getParameter\s*\(\s*["'][^"']+["']\s*\)`).FindString(evidence)
	return strings.TrimSpace(match)
}

func inferredChainNode(role, name, filePath string, line int, evidence, functionCode string, functionStartLine int) ai.FindingChainNode {
	if line < 1 {
		line = 1
	}
	return ai.FindingChainNode{Role: role, Name: name, FilePath: filePath, Line: line, Evidence: evidence, FunctionCode: functionCode, FunctionStartLine: functionStartLine}
}

func inferredFunctionSignature(lines []string) (int, string) {
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if !strings.Contains(trimmed, "(") || strings.HasPrefix(lower, "if ") || strings.HasPrefix(lower, "for ") || strings.HasPrefix(lower, "while ") || strings.HasPrefix(lower, "switch ") || strings.HasPrefix(lower, "catch ") {
			continue
		}
		var signature strings.Builder
		for cursor := index; cursor < len(lines) && cursor <= index+5; cursor++ {
			if signature.Len() > 0 {
				signature.WriteString(" ")
			}
			signature.WriteString(strings.TrimSpace(lines[cursor]))
			if strings.Contains(lines[cursor], ")") {
				return index, signature.String()
			}
		}
	}
	return -1, ""
}

func inferredParameterNames(signature string) []string {
	if len(signature) > 4096 || strings.Count(signature, ",") > 64 {
		return nil
	}
	start, end := strings.Index(signature, "("), strings.LastIndex(signature, ")")
	if start < 0 || end <= start {
		return nil
	}
	isGo := strings.Contains(signature[:start], "func ")
	result := make([]string, 0, 4)
	identifier := regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	for _, part := range strings.Split(signature[start+1:end], ",") {
		part = strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
		tokens := identifier.FindAllString(part, -1)
		if len(tokens) == 0 {
			continue
		}
		name := tokens[len(tokens)-1]
		if isGo && len(tokens) > 1 {
			name = tokens[0]
		} else if strings.Contains(part, ":") {
			name = tokens[0]
		}
		if !regexp.MustCompile(`(?i)^(string|int|long|bool|boolean|float|double|byte|char|object|request|response|context|ctx)$`).MatchString(name) {
			result = append(result, name)
		}
	}
	return result
}

func inferredSourceParameter(parameters, lines []string, start, sink int) string {
	best, bestScore := "", 0
	for _, parameter := range parameters {
		pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(parameter) + `\b`)
		score := 0
		for index := max(0, start+1); index <= sink && index < len(lines); index++ {
			if pattern.MatchString(lines[index]) {
				score++
				if index == sink {
					score += 3
				}
			}
		}
		if score > bestScore {
			best, bestScore = parameter, score
		}
	}
	return best
}

func inferredAssignedSource(lines []string, start, sink int) string {
	assignment := regexp.MustCompile(`(?:^|\s)([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)`)
	for index := max(0, start+1); index < sink && index < len(lines); index++ {
		if !defaultFlowSourcePattern.MatchString(lines[index]) {
			continue
		}
		if match := assignment.FindStringSubmatch(lines[index]); len(match) > 1 {
			return match[1]
		}
	}
	return ""
}

func inferredSinkLine(lines []string, functionStartLine, findingLine int) int {
	target := findingLine - functionStartLine
	if target < 0 || target >= len(lines) {
		target = 0
	}
	best, bestDistance := -1, len(lines)+1
	for index, line := range lines {
		if nonExecutableEvidenceLine(line) || !executableSinkEvidence(line) {
			continue
		}
		distance := absInt(index - target)
		if index >= target {
			distance--
		}
		if distance < bestDistance {
			best, bestDistance = index, distance
		}
	}
	if best >= 0 {
		return best
	}
	return -1
}

func inferredPropagationNodes(lines []string, start, sink int, sourceName, filePath string, functionStartLine int, functionCode string) []ai.FindingChainNode {
	tainted := map[string]bool{sourceName: true}
	assignment := regexp.MustCompile(`(?:^|\s)([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)`)
	result := make([]ai.FindingChainNode, 0, 4)
	for index := max(0, start+1); index < sink && index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if line == "" {
			continue
		}
		usesTainted := false
		for name := range tainted {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(line) {
				usesTainted = true
				break
			}
		}
		if !usesTainted {
			continue
		}
		match := assignment.FindStringSubmatch(line)
		if len(match) < 2 {
			continue
		}
		tainted[match[1]] = true
		name := inferredCallName(line)
		if name == "" {
			name = match[1]
		}
		result = append(result, inferredChainNode("propagation", name, filePath, functionStartLine+index, line, functionCode, functionStartLine))
		if len(result) >= 4 {
			break
		}
	}
	return result
}

func inferredCallName(line string) string {
	matches := regexp.MustCompile(`\b[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\s*\(`).FindAllString(line, -1)
	for index := len(matches) - 1; index >= 0; index-- {
		name := strings.TrimSpace(strings.TrimSuffix(matches[index], "("))
		base := strings.ToLower(name[strings.LastIndex(name, ".")+1:])
		if base != "if" && base != "for" && base != "while" && base != "switch" && base != "catch" {
			return name
		}
	}
	return ""
}

func chainNodesFromDataFlow(dataFlow, filePath string, findingLine int, functionCode string, functionStartLine int) []ai.FindingChainNode {
	if strings.TrimSpace(dataFlow) == "" || strings.TrimSpace(functionCode) == "" {
		return nil
	}
	steps := splitDataFlowSteps(dataFlow)
	result := make([]ai.FindingChainNode, 0, len(steps))
	for index, step := range steps {
		evidence := flowStepEvidence(step)
		if evidence == "" || !flowEvidenceMatchesSource(evidence, functionCode) {
			continue
		}
		role := flowStepRole(step, index, len(steps))
		line := flowStepLine(step)
		if line < 1 {
			line = sourceLineForEvidence(functionCode, functionStartLine, evidence, findingLine)
		}
		result = append(result, ai.FindingChainNode{
			Role:              role,
			Name:              firstNonEmpty(flowStepName(step), role),
			FilePath:          filePath,
			Line:              line,
			Evidence:          evidence,
			FunctionCode:      functionCode,
			FunctionStartLine: functionStartLine,
		})
	}
	return result
}

func splitDataFlowSteps(dataFlow string) []string {
	value := strings.TrimSpace(dataFlow)
	if value == "" {
		return nil
	}
	parts := regexp.MustCompile(`\s*(?:→|->|=>)\s*`).Split(value, -1)
	if len(parts) == 1 {
		parts = strings.Split(value, "\n")
	}
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func flowStepRole(step string, index, total int) string {
	lower := strings.ToLower(step)
	switch {
	case strings.Contains(lower, "source") || strings.Contains(step, "污点源") || strings.Contains(step, "污点参数") || strings.Contains(step, "外部输入"):
		return "source"
	case strings.Contains(lower, "sink") || strings.Contains(step, "执行点") || strings.Contains(step, "执行函数") || strings.Contains(step, "危险函数"):
		return "sink"
	case strings.Contains(lower, "propagat") || strings.Contains(step, "传播") || strings.Contains(step, "中间"):
		return "propagation"
	case index == 0:
		return "source"
	case index == total-1:
		return "sink"
	default:
		return "propagation"
	}
}

func flowStepName(step string) string {
	trimmed := strings.TrimSpace(step)
	if colon := strings.IndexAny(trimmed, ":："); colon >= 0 {
		name := strings.TrimSpace(trimmed[:colon])
		name = strings.TrimSpace(strings.TrimSuffix(name, ")"))
		return name
	}
	return ""
}

func flowStepEvidence(step string) string {
	trimmed := strings.TrimSpace(step)
	if match := regexp.MustCompile("`([^`\\r\\n]+)`").FindStringSubmatch(trimmed); len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	colon := strings.IndexAny(trimmed, ":：")
	if colon < 0 || colon+1 >= len(trimmed) {
		return ""
	}
	evidence := strings.TrimSpace(trimmed[colon+1:])
	evidence = regexp.MustCompile(`\s+\([^)]*:\d+\)\s*$`).ReplaceAllString(evidence, "")
	evidence = regexp.MustCompile(`\s+\(line\s+\d+\)\s*$`).ReplaceAllString(evidence, "")
	evidence = strings.TrimSpace(strings.Trim(evidence, "`"))
	if !strings.ContainsAny(evidence, "(){}=;:@$.") && !regexp.MustCompile(`(?i)\b(return|new|select|query|write|read|open|exec|execute)\b`).MatchString(evidence) {
		return ""
	}
	return evidence
}

func flowStepLine(step string) int {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bline\s+(\d+)`),
		regexp.MustCompile(`:(\d+)\)?\s*$`),
	}
	for _, pattern := range patterns {
		match := pattern.FindStringSubmatch(step)
		if len(match) > 1 {
			var line int
			if _, err := fmt.Sscanf(match[1], "%d", &line); err == nil && line > 0 {
				return line
			}
		}
	}
	return 0
}

func flowEvidenceMatchesSource(evidence, functionCode string) bool {
	evidence = normalizeSourceText(evidence)
	if evidence == "" {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(functionCode, "\r\n", "\n"), "\n") {
		sourceLine := normalizeSourceText(line)
		if sourceLine != "" && (strings.Contains(sourceLine, evidence) || strings.Contains(evidence, sourceLine)) {
			return true
		}
	}
	return false
}

func sourceLineForEvidence(functionCode string, functionStartLine int, evidence string, fallback int) int {
	normalizedEvidence := normalizeSourceText(evidence)
	if normalizedEvidence == "" {
		return fallback
	}
	for index, line := range strings.Split(strings.ReplaceAll(functionCode, "\r\n", "\n"), "\n") {
		if sourceLine := normalizeSourceText(line); sourceLine != "" && strings.Contains(sourceLine, normalizedEvidence) {
			if functionStartLine > 0 {
				return functionStartLine + index
			}
		}
	}
	return fallback
}

func normalizeSourceText(value string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(strings.Trim(value, "`"))), " ")
}
func normalizeFindingDimension(dimension, category string) string {
	dimension = strings.ToLower(strings.TrimSpace(dimension))
	switch dimension {
	case "security", "bug", "performance", "style", "maintainability":
		return dimension
	}
	value := strings.ToLower(category)
	switch {
	case strings.Contains(value, "performance") || strings.Contains(value, "slow") || strings.Contains(value, "性能"):
		return "performance"
	case strings.Contains(value, "style") || strings.Contains(value, "readability") || strings.Contains(value, "风格"):
		return "style"
	case strings.Contains(value, "maintain") || strings.Contains(value, "complexity") || strings.Contains(value, "维护"):
		return "maintainability"
	case strings.Contains(value, "bug") || strings.Contains(value, "correctness") || strings.Contains(value, "错误"):
		return "bug"
	default:
		return "security"
	}
}
func dataFlowHasSourceCode(dataFlow, sourceCode string) bool {
	flow := strings.TrimSpace(dataFlow)
	if flow == "" || strings.TrimSpace(sourceCode) == "" {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(sourceCode, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 6 || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(flow, trimmed) {
			return true
		}
	}
	return false
}

func fixCodeHasSourceEvidence(fixCode, functionCode, snippet string) bool {
	fix := stripCodeFences(strings.TrimSpace(fixCode))
	source := strings.TrimSpace(firstNonEmpty(functionCode, snippet))
	if fix == "" || source == "" {
		return false
	}
	lower := strings.ToLower(fix)
	for _, marker := range []string{
		"example:",
		"use the full function body",
		"validate untrusted input",
		"apply the patch to the function",
		"refactor this code path",
		"暂无修复代码",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	meaningfulLines := 0
	for _, line := range strings.Split(strings.ReplaceAll(fix, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			meaningfulLines++
		}
	}
	if meaningfulLines < 2 || !codeShapeMatchesSource(fix, source) {
		return false
	}
	if normalizeSourceText(stripStandaloneComments(fix)) == normalizeSourceText(stripStandaloneComments(source)) {
		return false
	}

	names := sourceCallableNames(source)
	if len(names) > 0 {
		matched := false
		for _, name := range names {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\(`).MatchString(fix) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	identifierPattern := regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]{1,}`)
	sourceTokens := map[string]bool{}
	for _, token := range identifierPattern.FindAllString(source, -1) {
		sourceTokens[strings.ToLower(token)] = true
	}
	fixTokens := map[string]bool{}
	for _, token := range identifierPattern.FindAllString(fix, -1) {
		fixTokens[strings.ToLower(token)] = true
	}
	shared := 0
	for token := range fixTokens {
		if sourceTokens[token] {
			shared++
		}
	}
	return shared >= 3 && shared*2 >= len(fixTokens)
}

func stripStandaloneComments(value string) string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "# ") || strings.HasPrefix(trimmed, "-- ") {
			continue
		}
		result = append(result, line)
	}
	return strings.TrimSpace(strings.Join(result, "\n"))
}

func stripCodeFences(value string) string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			continue
		}
		filtered = append(filtered, line)
	}
	return strings.TrimSpace(strings.Join(filtered, "\n"))
}

func sourceCallableNames(source string) []string {
	pattern := regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	seen := map[string]bool{}
	names := make([]string, 0, 4)
	for _, match := range pattern.FindAllStringSubmatch(source, -1) {
		if len(match) < 2 {
			continue
		}
		name := match[1]
		switch strings.ToLower(name) {
		case "if", "for", "while", "switch", "catch", "try", "return", "new", "query", "write", "read", "open":
			continue
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

func codeShapeMatchesSource(fix, source string) bool {
	if strings.Contains(source, "{") && (!strings.Contains(fix, "{") || !strings.Contains(fix, "}")) {
		return false
	}
	if strings.Contains(source, "def ") && !strings.Contains(fix, "def ") {
		return false
	}
	if strings.Contains(source, "func ") && !strings.Contains(fix, "func ") {
		return false
	}
	return true
}

func modelChainNodesToAgent(raw string) []ai.FindingChainNode {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil
	}
	var nodes []ai.FindingChainNode
	if err := json.Unmarshal([]byte(raw), &nodes); err != nil {
		return nil
	}
	return nodes
}

func agentChainNodesJSON(nodes []ai.FindingChainNode) string {
	if len(nodes) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(nodes)
	if err != nil {
		return "[]"
	}
	return string(raw)
}
