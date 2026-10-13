package ai

import (
	"encoding/json"
	"strings"
)

// extractJSON 从文本中提取 JSON
func extractJSON(s string) string {
	if object, ok := recoverBracelessJSONObject(s); ok {
		return object
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "\ufeff")
	if strings.HasPrefix(s, "```") {
		lines := strings.Split(s, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
			if strings.TrimSpace(lines[len(lines)-1]) == "```" {
				lines = lines[:len(lines)-1]
			}
			s = strings.TrimSpace(strings.Join(lines, "\n"))
		}
	}
	arrayStart := strings.Index(s, "[")
	objectStart := strings.Index(s, "{")
	start := -1
	switch {
	case arrayStart >= 0 && objectStart >= 0:
		start = min(arrayStart, objectStart)
	case arrayStart >= 0:
		start = arrayStart
	case objectStart >= 0:
		start = objectStart
	}
	if start < 0 {
		return ""
	}
	open := s[start]
	close := byte('}')
	if open == '[' {
		close = ']'
	}
	depth := 0
	inString := false
	escaped := false
	for index := start; index < len(s); index++ {
		char := s[index]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == '"' {
				inString = false
			}
			continue
		}
		if char == '"' {
			inString = true
			continue
		}
		if char == open {
			depth++
			continue
		}
		if char == close {
			depth--
			if depth == 0 {
				return s[start : index+1]
			}
		}
	}
	return ""
}

func extractJSONCandidates(value string) []string {
	value = strings.TrimSpace(strings.TrimPrefix(value, "\ufeff"))
	candidates := make([]string, 0, 2)
	seen := map[string]bool{}
	for index := 0; index < len(value); index++ {
		if value[index] != '{' && value[index] != '[' {
			continue
		}
		decoder := json.NewDecoder(strings.NewReader(value[index:]))
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			continue
		}
		candidate := strings.TrimSpace(string(raw))
		if candidate == "" || seen[candidate] {
			continue
		}
		seen[candidate] = true
		candidates = append(candidates, candidate)
		if consumed := int(decoder.InputOffset()); consumed > 0 {
			index += consumed - 1
		}
	}
	return candidates
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func extractJSONObject(value string) string {
	value = strings.TrimSpace(strings.TrimPrefix(value, "\ufeff"))
	if strings.HasPrefix(value, "```") {
		lines := strings.Split(value, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
			if strings.TrimSpace(lines[len(lines)-1]) == "```" {
				lines = lines[:len(lines)-1]
			}
			value = strings.TrimSpace(strings.Join(lines, "\n"))
		}
	}
	start, depth := -1, 0
	inString, escaped := false, false
	for index := 0; index < len(value); index++ {
		char := value[index]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if char == '\\' {
				escaped = true
				continue
			}
			if char == '"' {
				inString = false
			}
			continue
		}
		if char == '"' {
			inString = true
			continue
		}
		switch char {
		case '{':
			if depth == 0 {
				start = index
			}
			depth++
		case '}':
			if depth == 0 {
				continue
			}
			depth--
			if depth == 0 && start >= 0 {
				return value[start : index+1]
			}
		}
	}
	return ""
}
