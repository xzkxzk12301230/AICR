package scan

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func exactSourceSinkDefense(key string, sink ai.FindingChainNode, finding models.Finding, tainted map[string]bool) (string, bool) {
	if key != "class:sql_injection" && key != "class:xss" {
		return "", false
	}
	if reason, ok := findingDefenseAppliesToSink(key, sink, sink, finding, tainted); ok {
		return reason, true
	}
	if key != "class:sql_injection" {
		return "", false
	}
	code := firstNonEmpty(sink.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
	for _, line := range strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n") {
		if !jdbcConstantSQLAssignment.MatchString(line) {
			continue
		}
		defense := sink
		defense.Evidence, defense.Line = strings.TrimSpace(line), 0
		if reason, ok := findingDefenseAppliesToSink(key, defense, sink, finding, tainted); ok {
			return reason, true
		}
	}
	return "", false
}

// A locally implemented method/type with a familiar framework name is not
// that framework's contract. Retain the implementation for the model rather
// than overruling it with a library-name heuristic.
func localFrameworkOverride(f models.Finding, defense, sink ai.FindingChainNode, code string) bool {
	sources := []string{code}
	if evidence := repositoryEvidenceFromMetadata(f.FindingMetadata); evidence != nil {
		for _, ref := range evidence.References {
			sources = append(sources, ref.Code)
		}
		for _, call := range evidence.Calls {
			if normalizeRelativePath(call.FilePath) != normalizeRelativePath(firstNonEmpty(sink.FilePath, f.FilePath)) || strings.TrimSpace(call.Call) == "" {
				continue
			}
			if !strings.Contains(defense.Evidence, call.Call) && !strings.Contains(sink.Evidence, call.Call) {
				continue
			}
			for _, ref := range evidence.References {
				if call.Callee != "" && ref.Symbol == call.Callee && strings.TrimSpace(ref.Code) != "" {
					return true
				}
			}
		}
	}
	for _, source := range sources {
		tokens, _ := lexSemanticSource(source)
		for i, token := range tokens {
			if (token.text != "class" && token.text != "interface") || i+1 >= len(tokens) {
				continue
			}
			switch tokens[i+1].text {
			case "JdbcTemplate", "PreparedStatement", "Encode", "HtmlUtils", "StringEscapeUtils", "Path", "Paths", "Files":
				return true
			}
		}
	}
	return false
}

// These are deliberately narrow proofs, not keyword-based sanitizer guesses.
// Unhandled framework/custom guards remain available to the independent judge.
// In particular, another method/branch or a different receiver cannot defend a
// sink, even when both excerpts happen to contain the same variable name.
func localDefenseSource(defense, sink ai.FindingChainNode, finding models.Finding) (string, int, int, bool) {
	code := firstNonEmpty(sink.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
	other := firstNonEmpty(defense.FunctionCode, finding.FunctionCode, finding.CodeSnippet)
	if code == "" || normalizeSourceText(code) != normalizeSourceText(other) {
		return "", 0, 0, false
	}
	code = strings.ReplaceAll(code, "\r\n", "\n")
	start, end := uniqueGuardStatement(code, defense.Evidence), uniqueGuardStatement(code, sink.Evidence)
	if start < 0 || end < start || !sameGuardBlock(code, start, end) {
		return "", 0, 0, false
	}
	return code, start, end, true
}

func uniqueGuardStatement(code, evidence string) int {
	evidence = strings.TrimSpace(strings.ReplaceAll(evidence, "\r\n", "\n"))
	if evidence == "" || strings.Count(code, evidence) != 1 {
		return -1
	}
	i := strings.Index(code, evidence)
	// A quotation inside a comment/string is not an executable statement.
	tokens, _ := lexSemanticSource(code)
	for _, token := range tokens {
		if token.start == i {
			if token.kind == "literal" {
				return -1
			}
			return i
		}
	}
	return -1
}

func sameGuardBlock(code string, a, b int) bool {
	tokens, gaps := lexSemanticSource(code)
	if len(gaps) != 0 {
		return false
	}
	for _, token := range tokens {
		if token.text != "{" || token.pair < 0 {
			continue
		}
		end := tokens[token.pair].end
		if (token.start < a && a < end) != (token.start < b && b < end) {
			return false
		}
	}
	// Unbraced conditions can otherwise appear to dominate the next statement.
	for i, token := range tokens {
		if token.start >= b {
			break
		}
		if token.text != "if" && token.text != "for" && token.text != "while" {
			continue
		}
		if i+1 >= len(tokens) || tokens[i+1].text != "(" || tokens[i+1].pair < 0 {
			return false
		}
		next := tokens[i+1].pair + 1
		if next < len(tokens) && tokens[next].text != "{" {
			for j := next; j < len(tokens); j++ {
				if tokens[j].text == ";" {
					if (tokens[next].start <= a && a < tokens[j].end) != (tokens[next].start <= b && b < tokens[j].end) {
						return false
					}
					break
				}
			}
		}
	}
	return true
}

// Nothing between a sanitizer/guard and its consumer may reuse (and possibly
// overwrite/escape) the protected local. This declines complex aliases rather
// than assuming they are safe. Comments/string labels are not uses.
func guardValueUntouched(code string, start, end int, names ...string) bool {
	if start > end {
		return false
	}
	tokens, _ := lexSemanticSource(code[start:end])
	for _, token := range tokens {
		if token.kind != "identifier" {
			continue
		}
		for _, name := range names {
			if token.text == name {
				return false
			}
		}
	}
	return true
}

var preparedSinkCall = regexp.MustCompile(`^(?:return\s+|(?:(?:ResultSet|int|boolean|long|var)\s+)?[A-Za-z_$][\w$]*\s*=\s*)?([A-Za-z_$][\w$]*)\.(?:executeQuery|executeUpdate|execute)\s*\(\s*\)\s*;$`)
var preparedAssignment = regexp.MustCompile(`\b(?:PreparedStatement|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$.]*\.prepareStatement\s*\(\s*("(?:\\.|[^"\\])*")\s*\)\s*;`)

func exactPreparedSQLDefense(code, sinkEvidence string) bool {
	call := preparedSinkCall.FindStringSubmatch(strings.TrimSpace(sinkEvidence))
	end := uniqueGuardStatement(code, sinkEvidence)
	if len(call) != 2 || end < 0 {
		return false
	}
	for _, span := range preparedAssignment.FindAllStringSubmatchIndex(code, -1) {
		name := code[span[2]:span[3]]
		if name != call[1] || span[1] > end || !sameGuardBlock(code, span[0], end) {
			continue
		}
		sql, err := strconv.Unquote(code[span[4]:span[5]])
		if err != nil || !strings.Contains(sql, "?") || uniqueGuardStatement(code, code[span[0]:span[1]]) < 0 {
			continue
		}
		middle := code[span[1]:end]
		// The only allowed intervening use of this receiver is a setter on it.
		// Any reassign, alias, clearParameters, helper call or alternate SQL is unknown.
		setter := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\.(?:setString|setInt|setLong|setObject|setDate|setBoolean|setDouble|setFloat|setBigDecimal|setNull)\s*\(`)
		bound := false
		valid := true
		tokens, _ := lexSemanticSource(middle)
		for i, token := range tokens {
			if token.kind != "identifier" || token.text != name {
				continue
			}
			loc := setter.FindStringIndex(middle[token.start:])
			if len(loc) == 0 || loc[0] != 0 || i+3 >= len(tokens) || tokens[i+3].text != "(" || tokens[i+3].pair < 0 || !sameGuardBlock(code, span[0], span[1]+token.start) {
				valid = false
				break
			}
			bound = true
		}
		if valid && bound {
			return true
		}
	}
	return false
}

var htmlTextEncoder = regexp.MustCompile(`\b(?:Encode\.forHtml(?:Content)?|StringEscapeUtils\.escapeHtml[34]?|HtmlUtils\.htmlEscape|htmlspecialchars)\s*\(`)

func contextualXSSDefense(code string, start, end int, defense, sink ai.FindingChainNode, tainted map[string]bool) bool {
	// Only a complete HTML element's TEXT position is inferred locally. An
	// arbitrary writer may already be inside JS/URL/CSS/attributes in the response.
	// Such contexts must be inspected by the independent reviewer, not guessed.
	s := strings.TrimSpace(sink.Evidence)
	if regexp.MustCompile(`(?i)<(?:script|style)\b|\b(?:href|src|on\w+|style)\s*=`).MatchString(s) {
		return false
	}
	if strings.TrimSpace(defense.Evidence) == s && evidenceUsesTaint(s, tainted) {
		if regexp.MustCompile(`^<c:out\s+value="\$\{[A-Za-z_$][\w$.]*\}"(?:\s+escapeXml="true")?\s*/>$`).MatchString(s) || regexp.MustCompile(`^<(?:span|p|div)\s+th:text="\$\{[A-Za-z_$][\w$.]*\}"></(?:span|p|div)>$`).MatchString(s) {
			// A safe primitive inside a script/attribute remains context-unsafe.
			lower := strings.ToLower(code[:end])
			return strings.LastIndex(lower, "<script") <= strings.LastIndex(lower, "</script>") && strings.LastIndex(lower, "<style") <= strings.LastIndex(lower, "</style>")
		}
	}
	call := regexp.MustCompile(`^(?:out\.print(?:ln)?|response\.getWriter\(\)\.print(?:ln)?)\s*\(\s*"<(?:p|div|span)>"\s*\+\s*(.+?)\s*\+\s*"</(?:p|div|span)>"\s*\)\s*;$`).FindStringSubmatch(s)
	if len(call) != 2 {
		return false
	}
	value := strings.TrimSpace(call[1])
	if start == end {
		return exactHTMLTextEncoding(value, tainted)
	}
	assignment := regexp.MustCompile(`^(?:final\s+)?(?:String|const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+);$`).FindStringSubmatch(strings.TrimSpace(defense.Evidence))
	return len(assignment) == 3 && value == assignment[1] && exactHTMLTextEncoding(assignment[2], tainted) && guardValueUntouched(code, start+len(strings.TrimSpace(defense.Evidence)), end, assignment[1])
}

func exactHTMLTextEncoding(expression string, tainted map[string]bool) bool {
	loc := htmlTextEncoder.FindStringIndex(expression)
	if len(loc) != 2 || loc[0] != 0 {
		return false
	}
	tokens, gaps := lexSemanticSource(expression)
	if len(gaps) != 0 {
		return false
	}
	for i, token := range tokens {
		if token.text == "(" {
			if token.pair != len(tokens)-1 || i+1 >= token.pair {
				return false
			}
			arg := strings.TrimSpace(expression[token.end:tokens[token.pair].start])
			return regexp.MustCompile(`^[A-Za-z_$][\w$]*$`).MatchString(arg) && evidenceUsesTaint(arg, tainted)
		}
	}
	return false
}

// Recognize the specific Path containment check, not String.startsWith or an
// arbitrary method with a reassuring name. Reversed/conditional rejection and
// validation of a different path are not defenses.
func exactPathBoundaryDefense(code string, start, end int, defense, sink ai.FindingChainNode) bool {
	m := regexp.MustCompile(`^if\s*\(\s*!([A-Za-z_$][\w$]*)\.startsWith\(([A-Za-z_$][\w$]*)\)\s*\)\s*\{\s*throw\s+new\s+(?:SecurityException|IllegalArgumentException)\([^;]*\);\s*\}$`).FindStringSubmatch(strings.TrimSpace(defense.Evidence))
	if len(m) != 3 {
		return false
	}
	decl := regexp.MustCompile(`\bPath\s+` + regexp.QuoteMeta(m[1]) + `\s*=\s*` + regexp.QuoteMeta(m[2]) + `\.resolve\([^;]+\)\.(?:normalize\(\)\.)?toRealPath\(\)\s*;`).FindStringIndex(code[:start])
	root := regexp.MustCompile(`\bPath\s+` + regexp.QuoteMeta(m[2]) + `\s*=\s*Paths\.get\("[^"\r\n]+"\)\.toRealPath\(\)\s*;`).FindStringIndex(code[:start])
	if len(decl) != 2 || len(root) != 2 || root[1] > decl[0] || !sameGuardBlock(code, root[0], end) || !sameGuardBlock(code, decl[0], end) {
		return false
	}
	if uniqueGuardStatement(code, code[root[0]:root[1]]) < 0 || uniqueGuardStatement(code, code[decl[0]:decl[1]]) < 0 {
		return false
	}
	if !guardValueUntouched(code, root[1], decl[0], m[2]) || !guardValueUntouched(code, decl[1], start, m[1], m[2]) || !guardValueUntouched(code, start+len(strings.TrimSpace(defense.Evidence)), end, m[1], m[2]) {
		return false
	}
	return regexp.MustCompile(`\bFiles\.(?:readAllBytes|readString|newInputStream)\(\s*` + regexp.QuoteMeta(m[1]) + `\s*\)`).MatchString(sink.Evidence)
}
