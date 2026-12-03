package ai

import (
	"encoding/json"
	"fmt"
	"strings"
)

// repairMalformedJSONStrings performs deterministic, zero-token lexical repair
// on complete JSON objects/arrays whose string values contain unescaped inner
// quotes (including comma-separated quoted arguments like foo("a", "b")),
// invalid backslash escape sequences copied from source code (e.g. \d, \$),
// or raw control characters (\n, \r, \t).
//
// Safety invariant: it NEVER completes truncated/unclosed JSON envelopes or
// fabricates missing keys/values, and returns ok=true ONLY when the repaired
// output passes standard json.Valid.
func repairMalformedJSONStrings(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 {
		return raw, false
	}
	first, last := trimmed[0], trimmed[len(trimmed)-1]
	if !((first == '{' && last == '}') || (first == '[' && last == ']')) {
		return raw, false
	}
	if json.Valid([]byte(trimmed)) {
		return trimmed, false
	}

	cleaned := sanitizeJSONTrailingCommas(trimmed)
	if json.Valid([]byte(cleaned)) {
		return cleaned, true
	}

	repaired := lexicalEscapeJSONStrings(trimmed)
	repaired = sanitizeJSONTrailingCommas(repaired)
	if json.Valid([]byte(repaired)) {
		return repaired, true
	}
	return raw, false
}

type jsonContainerKind uint8

const (
	jsonContainerObject jsonContainerKind = iota + 1
	jsonContainerArray
)

func lexicalEscapeJSONStrings(s string) string {
	runes := []rune(s)
	var sb strings.Builder
	sb.Grow(len(s) + 32)

	var stack []jsonContainerKind
	expectObjectKey := false
	inString := false
	stringIsKey := false

	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if !inString {
			switch r {
			case '{':
				stack = append(stack, jsonContainerObject)
				expectObjectKey = true
			case '[':
				stack = append(stack, jsonContainerArray)
				expectObjectKey = false
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				expectObjectKey = len(stack) > 0 && stack[len(stack)-1] == jsonContainerObject
			case ':':
				expectObjectKey = false
			case ',':
				expectObjectKey = len(stack) > 0 && stack[len(stack)-1] == jsonContainerObject
			case '"':
				inString = true
				stringIsKey = len(stack) > 0 && stack[len(stack)-1] == jsonContainerObject && expectObjectKey
			}
			sb.WriteRune(r)
			continue
		}

		// Inside a JSON string literal.
		if r == '\\' {
			if i+1 >= len(runes) {
				sb.WriteString(`\\`)
				continue
			}
			next := runes[i+1]
			switch next {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				sb.WriteRune('\\')
				sb.WriteRune(next)
				i++
				continue
			case 'u':
				if i+5 < len(runes) && isHexQuad(runes[i+2:i+6]) {
					sb.WriteString(string(runes[i : i+6]))
					i += 5
					continue
				}
				sb.WriteString(`\\`)
				continue
			default:
				// Invalid escape copied from source code (e.g. \d, \s, \$).
				sb.WriteString(`\\`)
				continue
			}
		}

		if r < 0x20 {
			switch r {
			case '\n':
				sb.WriteString(`\n`)
			case '\r':
				sb.WriteString(`\r`)
			case '\t':
				sb.WriteString(`\t`)
			default:
				sb.WriteString(fmt.Sprintf(`\u%04x`, r))
			}
			continue
		}

		if r == '"' {
			container := jsonContainerKind(0)
			if len(stack) > 0 {
				container = stack[len(stack)-1]
			}
			if isClosingJSONQuote(runes, i+1, container, stringIsKey) {
				inString = false
				if stringIsKey {
					expectObjectKey = false
				}
				sb.WriteRune('"')
			} else {
				sb.WriteString(`\"`)
			}
			continue
		}

		sb.WriteRune(r)
	}
	return sb.String()
}

func isHexQuad(rs []rune) bool {
	if len(rs) != 4 {
		return false
	}
	for _, r := range rs {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func skipJSONSpaces(runes []rune, idx int) int {
	for idx < len(runes) && (runes[idx] == ' ' || runes[idx] == '\t' || runes[idx] == '\r' || runes[idx] == '\n') {
		idx++
	}
	return idx
}

func isClosingJSONQuote(runes []rune, afterQuote int, container jsonContainerKind, isKey bool) bool {
	j := skipJSONSpaces(runes, afterQuote)
	if j >= len(runes) {
		return true
	}
	next := runes[j]
	if isKey {
		return next == ':'
	}
	switch container {
	case jsonContainerObject:
		if next == '}' {
			return true
		}
		if next != ',' {
			return false
		}
		k := skipJSONSpaces(runes, j+1)
		if k < len(runes) && runes[k] == '}' {
			return true // trailing comma before '}'
		}
		return looksLikeJSONObjectKeyAt(runes, k)
	case jsonContainerArray:
		if next == ']' {
			return true
		}
		if next != ',' {
			return false
		}
		k := skipJSONSpaces(runes, j+1)
		if k >= len(runes) {
			return false
		}
		switch runes[k] {
		case ']', '{', '[', '"', '-', 't', 'f', 'n':
			return true
		default:
			return runes[k] >= '0' && runes[k] <= '9'
		}
	default:
		return false
	}
}

// looksLikeJSONObjectKeyAt checks whether runes[idx:] begins with a plausible
// JSON object key `"keyName":` (no raw newlines, bounded identifier-like key).
func looksLikeJSONObjectKeyAt(runes []rune, idx int) bool {
	if idx >= len(runes) || runes[idx] != '"' {
		return false
	}
	limit := min(len(runes), idx+128)
	escaped := false
	for i := idx + 1; i < limit; i++ {
		r := runes[i]
		if r == '\n' || r == '\r' {
			return false
		}
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '"' {
			afterKey := skipJSONSpaces(runes, i+1)
			return afterKey < len(runes) && runes[afterKey] == ':'
		}
	}
	return false
}
