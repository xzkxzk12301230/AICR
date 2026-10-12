package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Extract assignments and returns inside ONE method. These expressions are
// source facts, not flow-sensitive alias analysis or cross-object taint edges.
func semanticValueTransfers(m *semanticMethod) []ai.RepositoryValueTransfer {
	if m.body < 0 || m.class.source.tokens[m.body].text != "{" {
		return nil
	}
	s := m.class.source
	t := s.tokens
	var result []ai.RepositoryValueTransfer
	for i := m.body + 1; i < m.end; i++ {
		if end := semanticNestedBodyEnd(m, i); end > i {
			i = end
			continue
		}
		isReturn := t[i].text == "return"
		if !isReturn && t[i].text != "=" && t[i].text != "+=" && t[i].text != ".=" {
			continue
		}
		target := "return"
		if !isReturn {
			start := i - 1
			// Keep exact field/index notation rather than folding all fields
			// with the same name into a shared variable.
			if start >= 0 && t[start].text == "]" && t[start].pair >= 1 {
				start = t[start].pair - 1
			}
			for start >= m.body+3 && (t[start-1].text == "." || t[start-1].text == "->" || t[start-1].text == "::") {
				start -= 2
			}
			if start <= m.body || t[start].kind != "identifier" {
				continue
			}
			target = s.span(start, i-1)
		}
		end := i + 1
		for end < m.end {
			if t[end].text == ";" || t[end].text == "}" || t[end].text == "," || t[end].text == ")" {
				break
			}
			if (t[end].text == "(" || t[end].text == "[") && t[end].pair > end {
				end = t[end].pair
			}
			end++
		}
		if end <= i+1 {
			continue
		}
		expression := s.span(i+1, end-1)
		if t[i].text == "+=" || t[i].text == ".=" {
			expression = target + " " + strings.TrimSuffix(t[i].text, "=") + " (" + expression + ")"
		}
		inputs := []string{}
		for k := i + 1; k < end; k++ {
			if t[k].kind != "identifier" || t[k].text == "new" || t[k].text == "null" || t[k].text == "true" || t[k].text == "false" || (t[k].text[0] >= '0' && t[k].text[0] <= '9') {
				continue
			}
			last := k
			for last+2 < end && (t[last+1].text == "." || t[last+1].text == "->" || t[last+1].text == "::") && t[last+2].kind == "identifier" {
				last += 2
			}
			// Invocation names are not variables. Arguments are still visited.
			if last+1 >= end || t[last+1].text != "(" {
				inputs = appendUniqueString(inputs, s.span(k, last))
			}
			k = last
		}
		if t[i].text != "=" && !isReturn {
			inputs = appendUniqueString(inputs, target)
		}
		result = append(result, ai.RepositoryValueTransfer{Method: m.id, FilePath: s.path, Line: t[i].line, Target: target, Expression: expression, Inputs: inputs, Scope: "method-local expression only; verify branches, aliases and object identity in source"})
	}
	return result
}
