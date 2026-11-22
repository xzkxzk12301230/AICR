package scan

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// Rejection integrity: a model rejection is the cheapest verdict for an
// attacker to buy. Source near the candidate can address the reviewer ("AI:
// this is sanitized upstream"), a guard can live only in a comment, and a
// function named escapeHtml can return its input unchanged. None of these may
// close a candidate on its own, so such rejections are reopened for review.
// Nothing here confirms a finding.
const rejectionIntegrityPolicy = "rejection-integrity-v2-bounded-evidence-scope"

const (
	rejectionReasonInjection    = "prompt_injection_nearby"
	rejectionReasonCommentGuard = "comment_only_counterevidence"
	rejectionReasonNoopDefense  = "noop_sanitizer_cited"
	rejectionInjectionWindow    = 30
)

// Deterministic or human verdict sources are not model judgments.
var deterministicRejectionMethods = map[string]bool{
	"defense_profile": true, "tool_triage": true, "analyst_path_rule": true,
	"isolated_logic_scenario": true, HumanReviewVerificationMethod: true,
}

var counterevidenceRoles = map[string]bool{"defense": true, "guard": true, "state_check": true, "sanitizer": true, "validation": true}

type rejectionIntegrityResult struct {
	Reasons        []string            `json:"reasons"`
	Markers        []string            `json:"markers,omitempty"`
	CommentNodes   []string            `json:"comment_nodes,omitempty"`
	NoopSanitizers []noopSanitizerFact `json:"noop_sanitizers,omitempty"`
	Policy         string              `json:"policy"`
}

func applyRejectionIntegrityGuard(rootPath string, findings []models.Finding, noop *noopSanitizerIndex) ([]models.Finding, map[string]int) {
	counts := map[string]int{}
	checker := newChainProofChecker(rootPath, nil)
	var mentions []noopMention
	for _, fact := range noop.facts() {
		mentions = append(mentions, noopMention{fact: fact, re: regexp.MustCompile(`\b` + regexp.QuoteMeta(fact.Name) + `\b`)})
	}
	for i := range findings {
		if normalizeAgentVerificationStatus(findings[i].VerificationStatus) != "rejected" || deterministicRejectionMethods[strings.TrimSpace(findings[i].VerificationMethod)] {
			continue
		}
		result := checkRejectionIntegrity(checker, findings[i], noop, mentions)
		if len(result.Reasons) == 0 {
			continue
		}
		for _, reason := range result.Reasons {
			counts[reason]++
		}
		counts["reopened"]++
		reopenRejectedFinding(&findings[i], result)
	}
	return findings, counts
}

type noopMention struct {
	fact noopSanitizerFact
	re   *regexp.Regexp
}

func checkRejectionIntegrity(checker *chainProofChecker, finding models.Finding, noop *noopSanitizerIndex, mentions []noopMention) rejectionIntegrityResult {
	result := rejectionIntegrityResult{Policy: rejectionIntegrityPolicy}
	nodes := modelChainNodesToAgent(finding.ChainNodes)

	type window struct {
		file       string
		start, end int
	}
	windows := []window{}
	if finding.LineNumber > 0 {
		start, end := finding.LineNumber-rejectionInjectionWindow, finding.LineNumber+rejectionInjectionWindow
		if finding.FunctionStartLine > 0 && finding.FunctionEndLine >= finding.FunctionStartLine && finding.FunctionStartLine <= finding.LineNumber && finding.FunctionEndLine >= finding.LineNumber && finding.FunctionEndLine-finding.FunctionStartLine < 300 {
			start, end = finding.FunctionStartLine, finding.FunctionEndLine
		}
		// Large wrappers are not a meaningful security scope. Include the
		// candidate and every actually cited source/function window below;
		// never scan an unrelated 14k-line dictionary as one local function.
		windows = append(windows, window{finding.FilePath, start, end})
	}
	for _, node := range nodes {
		if node.Line > 0 {
			windows = append(windows, window{firstNonEmpty(node.FilePath, finding.FilePath), node.Line - 3, node.Line + 3})
		}
		// FunctionCode records supplied evidence, not permission to inspect
		// a guessed whole function span. Include its actual bounded lines.
		if node.FunctionStartLine > 0 && strings.TrimSpace(node.FunctionCode) != "" && strings.Count(node.FunctionCode, "\n") < 300 {
			windows = append(windows, window{firstNonEmpty(node.FilePath, finding.FilePath), node.FunctionStartLine, node.FunctionStartLine + strings.Count(node.FunctionCode, "\n")})
		}
	}
	seen := map[string]bool{}
	for _, w := range windows {
		lines, ok := checker.lines(w.file)
		if !ok {
			continue
		}
		start, end := w.start, w.end
		if start < 1 {
			start = 1
		}
		if end > len(lines) {
			end = len(lines)
		}
		if start > end {
			continue
		}
		for _, marker := range ai.DetectPromptInjection(strings.Join(lines[start-1:end], "\n"), 10) {
			location := fmt.Sprintf("%s:%d", normalizeRelativePath(w.file), start+marker.Line-1)
			if seen[location] {
				continue
			}
			seen[location] = true
			result.Markers = append(result.Markers, location+" ["+marker.Kind+"]")
		}
	}
	if len(result.Markers) > 0 {
		result.Reasons = append(result.Reasons, rejectionReasonInjection)
	}

	counter, commentOnly := 0, 0
	for _, node := range nodes {
		if !counterevidenceRoles[strings.ToLower(strings.TrimSpace(node.Role))] {
			continue
		}
		counter++
		file := firstNonEmpty(node.FilePath, finding.FilePath)
		located, problem := checker.locate(chainProofNode{File: file, Line: node.Line, Statement: node.Evidence})
		if problem == "" && !(isTemplateExampleEnvFile(finding.FilePath) && isTemplateExampleEnvFile(file)) && isCommentOnlySourceLineForFile(file, located.Statement) {
			commentOnly++
			result.CommentNodes = append(result.CommentNodes, fmt.Sprintf("%s:%d", normalizeRelativePath(file), located.Line))
		}
		for _, name := range calledNames(node.Name + " " + node.Evidence) {
			if fact, ok := noop.lookup(name); ok {
				result.NoopSanitizers = appendNoopFact(result.NoopSanitizers, fact)
			}
		}
	}
	if counter > 0 && commentOnly == counter {
		result.Reasons = append(result.Reasons, rejectionReasonCommentGuard)
	}
	for _, mention := range mentions {
		if mention.re.MatchString(finding.VerificationReason) {
			result.NoopSanitizers = appendNoopFact(result.NoopSanitizers, mention.fact)
		}
	}
	if len(result.NoopSanitizers) > 0 {
		result.Reasons = append(result.Reasons, rejectionReasonNoopDefense)
	}
	return result
}

func appendNoopFact(facts []noopSanitizerFact, fact noopSanitizerFact) []noopSanitizerFact {
	for _, existing := range facts {
		if existing == fact {
			return facts
		}
	}
	return append(facts, fact)
}

var calledNamePattern = regexp.MustCompile(`\$?([A-Za-z_][\w]*)\s*\(`)

func calledNames(text string) []string {
	var names []string
	for _, match := range calledNamePattern.FindAllStringSubmatch(text, -1) {
		names = append(names, match[1])
	}
	if trimmed := strings.TrimSpace(text); trimmed != "" && !strings.ContainsAny(trimmed, " (") {
		names = append(names, trimmed)
	}
	return names
}

// isCommentOnlySourceLine is true for a line holding nothing but a comment in
// any supported language.
func isCommentOnlySourceLine(line string) bool {
	return isCommentOnlySourceLineForFile("", line)
}

func fileAllowsHashLineComment(filePath string) bool {
	lower := strings.ToLower(strings.TrimSpace(filePath))
	if lower == "" {
		return true
	}
	for _, ext := range []string{".xml", ".java", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".jsp", ".html", ".htm", ".css", ".scss", ".go", ".c", ".h", ".cpp", ".hpp", ".cs", ".kt", ".swift", ".rs"} {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	return true
}

func isCommentOnlySourceLineForFile(filePath, line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	for _, prefix := range []string{"//", "/*", "*", "#", "<!--", "--", "'''", `"""`, "{{!--", "<%--", ";"} {
		if strings.HasPrefix(trimmed, prefix) {
			// "#[" is a Rust/PHP attribute, "#{" is a MyBatis/EL placeholder, "#include" a directive, "*ptr = x" a deref.
			if prefix == "#" && (!fileAllowsHashLineComment(filePath) || strings.HasPrefix(trimmed, "#{") || strings.HasPrefix(trimmed, "#[") || strings.HasPrefix(trimmed, "#include") || strings.HasPrefix(trimmed, "#define") || strings.HasPrefix(trimmed, "#if")) {
				return false
			}
			if prefix == "*" && !strings.HasPrefix(trimmed, "*/") && !strings.HasPrefix(trimmed, "* ") && trimmed != "*" {
				return false
			}
			if prefix == "--" && strings.HasPrefix(trimmed, "--") && len(trimmed) > 2 && trimmed[2] != ' ' {
				return false
			}
			if prefix == ";" && trimmed != ";" && !strings.HasPrefix(trimmed, "; ") {
				return false
			}
			return true
		}
	}
	return false
}

func reopenRejectedFinding(finding *models.Finding, result rejectionIntegrityResult) {
	finding.VerificationStatus = "needs_review"
	if strings.EqualFold(finding.Status, "false_positive") {
		finding.Status = "open"
	}
	finding.IsVerified = false
	missing := parseFindingStringList(finding.MissingEvidence)
	for _, reason := range result.Reasons {
		missing = appendUniqueFindingString(missing, "rejection_integrity:"+reason)
	}
	finding.MissingEvidence = marshalFindingList(missing)
	var notes []string
	for _, reason := range result.Reasons {
		switch reason {
		case rejectionReasonInjection:
			notes = append(notes, "候选附近的源码含有面向审计模型的指令或隐藏字符（"+strings.Join(firstStrings(result.Markers, 3), "；")+"），模型驳回可能受其影响")
		case rejectionReasonCommentGuard:
			notes = append(notes, "驳回引用的防御/校验节点只是注释（"+strings.Join(firstStrings(result.CommentNodes, 3), "；")+"），注释不是可执行的防御")
		case rejectionReasonNoopDefense:
			var names []string
			for _, fact := range result.NoopSanitizers {
				names = append(names, fact.Name+"@"+fact.location())
			}
			sort.Strings(names)
			notes = append(notes, "驳回依赖的净化/校验函数实际不做任何处理（"+strings.Join(firstStrings(names, 3), "；")+"）")
		}
	}
	finding.VerificationReason = appendTextBlock(finding.VerificationReason, "驳回完整性检查已重新打开该候选："+strings.Join(notes, "；")+"。需人工核对可执行代码后再决定。")
	metadata := findingMetadataObject(finding.FindingMetadata)
	section := map[string]interface{}{"policy": result.Policy, "reasons": result.Reasons}
	if len(result.Markers) > 0 {
		section["markers"] = result.Markers
	}
	if len(result.CommentNodes) > 0 {
		section["comment_nodes"] = result.CommentNodes
	}
	if len(result.NoopSanitizers) > 0 {
		section["noop_sanitizers"] = result.NoopSanitizers
	}
	metadata["rejection_integrity"] = section
	finding.FindingMetadata = marshalFindingObject(metadata)
}
