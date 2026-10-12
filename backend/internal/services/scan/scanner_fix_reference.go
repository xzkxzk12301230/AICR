package scan

import (
	"regexp"
	"strings"
)

var javaJdbcTemplateConcatPattern = regexp.MustCompile(`(?s)(jdbcTemplate\.(?:query|queryForList|queryForObject|update)\s*\(\s*)("(?:\\.|[^"\\])*"(?:\s*\+\s*(?:[A-Za-z_$][A-Za-z0-9_.$]*(?:\(\))?|"(?:\\.|[^"\\])*"))+)`)
var javaParameterExpressionPattern = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_.$]*(?:\(\))?$`)

// sourceDerivedFixCode only emits a full, source-derived function when a
// conservative transformation can materially remove the matched sink. It
// intentionally returns an empty string for unsupported cases instead of
// presenting advice or unchanged vulnerable code as a copyable patch.
func sourceDerivedFixCode(taxonomy, functionCode string) string {
	source := stripCodeFences(strings.TrimSpace(functionCode))
	if source == "" {
		return ""
	}

	lower := strings.ToLower(taxonomy)
	fixed := ""
	switch {
	case strings.Contains(lower, "cwe-79") || strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site") || strings.Contains(lower, "跨站"):
		fixed = fixJavaReflectedXSS(source)
	case strings.Contains(lower, "cwe-89") || strings.Contains(lower, "sql"):
		fixed = parameterizeJavaJdbcTemplate(source)
	}
	if fixed == "" || !fixCodeHasSourceEvidence(fixed, source, "") {
		return ""
	}
	return fixed
}

func parameterizeJavaJdbcTemplate(source string) string {
	fixed := source
	searchFrom := 0
	for replacements := 0; replacements < 12 && searchFrom < len(fixed); replacements++ {
		loc := javaJdbcTemplateConcatPattern.FindStringSubmatchIndex(fixed[searchFrom:])
		if len(loc) < 6 {
			break
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += searchFrom
			}
		}
		prefixStart, expressionStart, expressionEnd := loc[2], loc[4], loc[5]
		openRelative := strings.LastIndex(fixed[prefixStart:expressionStart], "(")
		if openRelative < 0 {
			searchFrom = expressionEnd
			continue
		}
		openIndex := prefixStart + openRelative
		closeIndex := matchingJavaParen(fixed, openIndex)
		if closeIndex < expressionEnd {
			searchFrom = expressionEnd
			continue
		}

		sqlLiteral, parameters, ok := parameterizedJavaSQL(fixed[expressionStart:expressionEnd])
		if !ok {
			searchFrom = expressionEnd
			continue
		}
		beforeClose := fixed[expressionEnd:closeIndex]
		replacement := sqlLiteral + beforeClose + ", " + strings.Join(parameters, ", ")
		fixed = fixed[:expressionStart] + replacement + fixed[closeIndex:]
		searchFrom = expressionStart + len(replacement) + 1
	}
	if normalizeSourceText(fixed) == normalizeSourceText(source) {
		return ""
	}
	return fixed
}

func parameterizedJavaSQL(expression string) (string, []string, bool) {
	parts, ok := splitJavaConcatenation(expression)
	if !ok || len(parts) < 2 {
		return "", nil, false
	}

	var sql strings.Builder
	parameters := make([]string, 0, len(parts)/2)
	trimLeadingQuote := false
	for index, part := range parts {
		part = strings.TrimSpace(part)
		if len(part) >= 2 && part[0] == '"' && part[len(part)-1] == '"' {
			literal := part[1 : len(part)-1]
			if trimLeadingQuote && strings.HasPrefix(literal, "'") {
				literal = strings.TrimPrefix(literal, "'")
			}
			trimLeadingQuote = false
			sql.WriteString(literal)
			continue
		}
		if !javaParameterExpressionPattern.MatchString(part) {
			return "", nil, false
		}
		if strings.HasSuffix(sql.String(), "%") || (index+1 < len(parts) && strings.HasPrefix(strings.Trim(strings.TrimSpace(parts[index+1]), `"`), "%")) {
			// LIKE wildcards require changing the bound value too; leave that case
			// to the LLM remediation pass instead of changing query semantics.
			return "", nil, false
		}
		current := sql.String()
		if strings.HasSuffix(current, "'") && index+1 < len(parts) {
			next := strings.TrimSpace(parts[index+1])
			if len(next) >= 3 && next[0] == '"' && next[1] == '\'' {
				sql.Reset()
				sql.WriteString(strings.TrimSuffix(current, "'"))
				trimLeadingQuote = true
			}
		}
		sql.WriteString("?")
		parameters = append(parameters, part)
	}

	statement := strings.ToLower(strings.ReplaceAll(sql.String(), `\"`, `"`))
	if len(parameters) == 0 || !regexp.MustCompile(`\b(select|insert|update|delete)\b`).MatchString(statement) {
		return "", nil, false
	}
	return `"` + sql.String() + `"`, parameters, true
}

func splitJavaConcatenation(expression string) ([]string, bool) {
	parts := make([]string, 0, 5)
	start := 0
	inString, escaped := false, false
	for index, r := range expression {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if r == '"' {
				inString = false
			}
			continue
		}
		switch r {
		case '"':
			inString = true
		case '+':
			part := strings.TrimSpace(expression[start:index])
			if part == "" {
				return nil, false
			}
			parts = append(parts, part)
			start = index + 1
		}
	}
	if inString {
		return nil, false
	}
	last := strings.TrimSpace(expression[start:])
	if last == "" {
		return nil, false
	}
	parts = append(parts, last)
	return parts, true
}

func matchingJavaParen(source string, openIndex int) int {
	if openIndex < 0 || openIndex >= len(source) || source[openIndex] != '(' {
		return -1
	}
	depth := 0
	inString, inChar, escaped := false, false, false
	for index := openIndex; index < len(source); index++ {
		ch := source[index]
		if inString || inChar {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if inString && ch == '"' {
				inString = false
			} else if inChar && ch == '\'' {
				inChar = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '\'':
			inChar = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func fixJavaReflectedXSS(source string) string {
	flows := javaReflectedXSSFlows(source)
	if len(flows) == 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	changed := false
	for _, flow := range flows {
		index := flow.SinkLine - 1
		if index < 0 || index >= len(lines) || flow.SinkVariable == "" {
			continue
		}
		replacement := "org.owasp.encoder.Encode.forHtml(" + flow.SinkVariable + ")"
		updated := replaceJavaIdentifier(lines[index], flow.SinkVariable, replacement)
		if updated != lines[index] {
			lines[index] = updated
			changed = true
		}
	}
	if !changed {
		return ""
	}
	return strings.Join(lines, "\n")
}

func replaceJavaIdentifier(line, identifier, replacement string) string {
	pattern := regexp.MustCompile(`(^|[^A-Za-z0-9_$])` + regexp.QuoteMeta(identifier) + `([^A-Za-z0-9_$]|$)`)
	return pattern.ReplaceAllStringFunc(line, func(match string) string {
		start := strings.Index(match, identifier)
		if start < 0 {
			return match
		}
		return match[:start] + replacement + match[start+len(identifier):]
	})
}
