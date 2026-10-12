package scan

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

var jdbcConstantSQLAssignment = regexp.MustCompile(`^\s*(?:final\s+)?String\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*("(?:\\.|[^"\\])*")\s*;\s*$`)
var jdbcBoundQueryCall = regexp.MustCompile(`^(?:return\s+|(?:[A-Za-z_$][\w$<>?, .\[\]]*\s+)?[A-Za-z_$][\w$]*\s*=\s*)?jdbcTemplate\.(queryForList|queryForObject|update)\s*\(`)

// Recognize only a constant SQL local passed to this exact JdbcTemplate sink.
// Another prepared query somewhere in the function cannot defend this call.
func jdbcTemplateBoundSQLDefense(defense, sink ai.FindingChainNode) bool {
	if defense.FunctionCode == "" || normalizeSourceText(defense.FunctionCode) != normalizeSourceText(sink.FunctionCode) {
		return false
	}
	assignment := jdbcConstantSQLAssignment.FindStringSubmatch(defense.Evidence)
	call := jdbcBoundQueryCall.FindStringSubmatch(strings.TrimSpace(sink.Evidence))
	if len(assignment) != 3 || len(call) != 2 {
		return false
	}
	sql, err := strconv.Unquote(assignment[2])
	if err != nil || !strings.Contains(sql, "?") {
		return false
	}
	args := callArgumentsForName(sink.Evidence, call[1])
	if len(args) < 2 || strings.TrimSpace(args[0]) != assignment[1] {
		return false
	}
	// One source line may contain both safe and unsafe calls. Only accept a
	// complete direct call, with simple values (not other executable queries)
	// in the binding positions. Complex wrappers remain for source review.
	tokens, _ := lexSemanticSource(strings.TrimSpace(sink.Evidence))
	for _, token := range tokens {
		if token.text == "(" {
			if token.pair != len(tokens)-2 || tokens[len(tokens)-1].text != ";" {
				return false
			}
			break
		}
	}
	for _, arg := range args[1:] {
		parts, _ := lexSemanticSource(arg)
		for _, token := range parts {
			if token.text == "(" || token.text == "=" || token.text == ";" {
				return false
			}
		}
	}
	// Require unique source lines in the same function and no intervening use
	// of the SQL local. This intentionally declines complex transformations.
	lines := strings.Split(strings.ReplaceAll(sink.FunctionCode, "\r\n", "\n"), "\n")
	start, end := -1, -1
	for i, line := range lines {
		if normalizeSourceText(line) == normalizeSourceText(defense.Evidence) {
			if start >= 0 {
				return false
			}
			start = i
		}
		if normalizeSourceText(line) == normalizeSourceText(sink.Evidence) {
			if end >= 0 {
				return false
			}
			end = i
		}
	}
	if start < 0 || end <= start {
		return false
	}
	tokens, _ = lexSemanticSource(strings.Join(lines[start+1:end], "\n"))
	for _, token := range tokens {
		if token.text == assignment[1] {
			return false
		}
	}
	return true
}
