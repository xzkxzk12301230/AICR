package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

func decisionKey(key string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(key)))
}

func extractFencedJSONBlocks(raw string) []string {
	var blocks []string
	lines := strings.Split(raw, "\n")
	var inFence bool
	var sb strings.Builder
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if !inFence {
				tag := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
				if tag == "" || tag == "json" || tag == "jsonc" {
					inFence = true
					sb.Reset()
				}
			} else {
				inFence = false
				content := strings.TrimSpace(sb.String())
				if content != "" && (strings.HasPrefix(content, "{") || strings.HasPrefix(content, "[")) {
					blocks = append(blocks, content)
				}
				sb.Reset()
			}
			continue
		}
		if inFence {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
	}
	return blocks
}

// Some JSON-mode gateways return the members of the requested object without
// its enclosing braces ("key": value, ...). Every array member then looked like
// an independent root and the whole answer was discarded. Restore the braces
// only when the complete reply (optionally one json fence) then forms exactly
// one valid object; partial text, prose or several values are never wrapped.
func recoverBracelessJSONObject(raw string) (string, bool) {
	text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff"))
	if lines := strings.Split(text, "\n"); len(lines) >= 3 && strings.HasPrefix(lines[0], "```") && strings.TrimSpace(lines[len(lines)-1]) == "```" {
		if tag := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(lines[0], "```"))); tag == "" || tag == "json" || tag == "jsonc" {
			text = strings.TrimSpace(strings.Join(lines[1:len(lines)-1], "\n"))
		}
	}
	if !strings.HasPrefix(text, `"`) {
		return "", false
	}
	for _, candidate := range []string{"{" + text + "}", "{" + text} {
		normalized := sanitizeJSONTrailingCommas(candidate)
		if !json.Valid([]byte(normalized)) {
			continue
		}
		if value, ok := decodeVerificationJSONValue(normalized); ok {
			if _, isObject := value.(map[string]interface{}); isObject {
				return normalized, true
			}
		}
	}
	return "", false
}

func verificationJSONCandidates(raw string) []string {
	if object, ok := recoverBracelessJSONObject(raw); ok {
		return []string{object}
	}
	var result []string
	for i := 0; i < len(raw); i++ {
		if raw[i] != '{' && raw[i] != '[' {
			continue
		}
		decoder := json.NewDecoder(strings.NewReader(raw[i:]))
		var data json.RawMessage
		if decoder.Decode(&data) != nil {
			// Never salvage an inner facet or partial candidate as the verdict
			// of a truncated/invalid enclosing document.
			block := extractJSON(raw[i:])
			if block == "" {
				break
			}
			// A trailing comma is a serialization error, not a different
			// verdict. Normalize the complete root only; never salvage one
			// of its nested facets or candidates.
			normalized := sanitizeJSONTrailingCommas(block)
			if normalized != block && json.Valid([]byte(normalized)) {
				result = append(result, normalized)
			}
			i += len(block) - 1
			continue
		}
		result = append(result, string(data))
		i += int(decoder.InputOffset()) - 1
	}
	return result
}

var verificationWrapperKeys = []string{"decision", "finding", "decisions", "findings", "verification", "result", "analysis", "output", "data", "response"}

// Serialization names for the same verification statuses. A value is accepted
// only when it normalizes to an explicit status; free text is never mined.
var verificationExplicitStatusKeys = []string{"verificationstatus", "verificationresult", "验证状态", "verdict"}
var verificationGenericStatusKeys = []string{"status", "classification", "conclusion", "result", "decision", "结论", "判定", "判定结果", "验证结论", "验证结果", "审计结论"}

func verificationKeyIn(key string, keys []string) bool {
	for _, k := range keys {
		if key == k {
			return true
		}
	}
	return false
}

// Some templates serialize prose fields as lists of statements. Keep every
// item verbatim instead of discarding the whole decision for a field type.
func verificationTextValue(value interface{}) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case []interface{}:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if text, ok := item.(string); ok {
				if strings.TrimSpace(text) != "" {
					parts = append(parts, strings.TrimSpace(text))
				}
				continue
			}
			data, err := json.Marshal(item)
			if err != nil {
				return "", false
			}
			parts = append(parts, string(data))
		}
		return strings.Join(parts, "\n"), true
	case map[string]interface{}:
		data, err := json.Marshal(v)
		return string(data), err == nil
	}
	return "", false
}

// Distinguish unrelated JSON metadata from an invalid verdict. An invalid
// competing verdict must not disappear merely because another root parses.
func verificationContainsDecision(value interface{}, depth int) bool {
	if depth > 4 {
		return false
	}
	if list, ok := value.([]interface{}); ok {
		for _, item := range list {
			if verificationContainsDecision(item, depth+1) {
				return true
			}
		}
		return false
	}
	object, ok := value.(map[string]interface{})
	if !ok {
		return false
	}
	for key, v := range object {
		k := decisionKey(key)
		if verificationKeyIn(k, verificationExplicitStatusKeys) || k == "vulnerable" || k == "isvulnerable" || k == "validvulnerability" {
			return true
		}
		if verificationKeyIn(k, verificationGenericStatusKeys) {
			if s, ok := v.(string); ok {
				switch normalizeVerificationStatus(s) {
				case "confirmed", "rejected", "needs_review":
					return true
				}
			}
		}
		for _, wrapper := range verificationWrapperKeys {
			if k == wrapper && verificationContainsDecision(v, depth+1) {
				return true
			}
		}
	}
	return false
}

// Unlike unmarshalling into a map, token decoding retains conflicting duplicate
// keys long enough to reject them. Also require EOF rather than accepting the
// first object of a concatenated response.
func decodeVerificationJSONValue(raw string) (interface{}, bool) {
	decoder := json.NewDecoder(strings.NewReader(sanitizeJSONTrailingCommas(raw)))
	decoder.UseNumber()
	var read func(int) (interface{}, error)
	read = func(depth int) (interface{}, error) {
		if depth > 64 {
			return nil, fmt.Errorf("verification JSON nesting limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		delim, container := token.(json.Delim)
		if !container {
			return token, nil
		}
		switch delim {
		case '{':
			object := map[string]interface{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("verification JSON object key")
				}
				value, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				if old, exists := object[key]; exists && !reflect.DeepEqual(old, value) {
					return nil, fmt.Errorf("conflicting verification JSON keys")
				}
				object[key] = value
			}
			if _, err := decoder.Token(); err != nil {
				return nil, err
			}
			return object, nil
		case '[':
			list := []interface{}{}
			for decoder.More() {
				value, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				list = append(list, value)
			}
			if _, err := decoder.Token(); err != nil {
				return nil, err
			}
			return list, nil
		default:
			return nil, fmt.Errorf("verification JSON unexpected delimiter")
		}
	}
	value, err := read(0)
	if err != nil {
		return nil, false
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, false
	}
	return value, true
}

// Accept serialization differences, never infer a verdict from a facet or
// choose one candidate from a multi-candidate response. Evidence still passes
// the normal source-backed validation and final reporting gates.
func decodeVerificationDecision(value interface{}, depth int) (findingVerificationDecision, bool) {
	if depth > 4 {
		return findingVerificationDecision{}, false
	}
	if list, ok := value.([]interface{}); ok {
		if len(list) != 1 {
			return findingVerificationDecision{}, false
		}
		return decodeVerificationDecision(list[0], depth+1)
	}
	object, ok := value.(map[string]interface{})
	if !ok {
		return findingVerificationDecision{}, false
	}
	m := make(map[string]interface{}, len(object))
	for key, v := range object {
		k := decisionKey(key)
		if old, exists := m[k]; exists && !reflect.DeepEqual(old, v) {
			return findingVerificationDecision{}, false
		}
		m[k] = v
	}
	status := ""
	statusKeys := append(append(append([]string(nil), verificationExplicitStatusKeys...), verificationGenericStatusKeys...), "vulnerable", "isvulnerable", "validvulnerability")
	for _, key := range statusKeys {
		var candidate string
		if s, ok := m[key].(string); ok {
			candidate = normalizeVerificationStatus(s)
			if key == "status" {
				switch strings.ToLower(strings.TrimSpace(s)) {
				case "open", "unverified", "candidate":
					continue // finding workflow state is not a verification verdict
				case "needs_review":
					if status != "" {
						continue
					}
				}
			}
		} else if flag, ok := m[key].(bool); ok && (key == "vulnerable" || key == "isvulnerable" || key == "validvulnerability") {
			candidate = "rejected"
			if flag {
				candidate = "confirmed"
			}
		}
		if candidate == "" {
			continue
		}
		if status != "" && status != candidate {
			if candidate == "needs_review" && (status == "confirmed" || status == "rejected") {
				continue // do not let weak review status downgrade explicit verdict
			}
			if status == "needs_review" && (candidate == "confirmed" || candidate == "rejected") {
				status = candidate
				continue
			}
			return findingVerificationDecision{}, false
		}
		status = candidate
	}
	var nested *findingVerificationDecision
	for _, key := range verificationWrapperKeys {
		v, exists := m[key]
		if !exists || v == nil {
			continue
		}
		if _, scalar := v.(string); scalar {
			continue
		}
		child, valid := decodeVerificationDecision(v, depth+1)
		if !valid {
			if verificationContainsDecision(v, depth+1) {
				return findingVerificationDecision{}, false
			}
			continue
		}
		if nested != nil || status != "" {
			return findingVerificationDecision{}, false
		}
		nested = &child
	}
	if nested != nil {
		return *nested, true
	}
	if status == "" {
		return findingVerificationDecision{}, false
	}

	canonical := map[string]interface{}{"verification_status": status}
	typ := reflect.TypeOf(findingVerificationDecision{})
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if name == "verification_status" {
			continue
		}
		if v, exists := m[decisionKey(name)]; exists && v != nil {
			canonical[name] = v
		}
	}
	if _, exists := canonical["finding_id"]; !exists {
		canonical["finding_id"] = m["candidateid"]
	}
	if id, ok := canonical["finding_id"].(json.Number); ok {
		canonical["finding_id"] = id.String()
	}
	if _, exists := canonical["verification_reason"]; !exists {
		for _, key := range []string{"reason", "rationale", "explanation", "analysis", "aiexplanation", "description", "理由", "原因", "依据", "判定依据", "判定理由"} {
			if s, ok := verificationTextValue(m[key]); ok && strings.TrimSpace(s) != "" {
				canonical["verification_reason"] = s
				break
			}
		}
	}
	for _, key := range []string{"verification_reason", "data_flow", "suggestion", "fix_code", "poc"} {
		if v, exists := canonical[key]; exists {
			if _, isString := v.(string); !isString {
				text, ok := verificationTextValue(v)
				if !ok {
					return findingVerificationDecision{}, false
				}
				canonical[key] = text
			}
		}
	}
	for _, key := range []string{"external_controllability", "variable_connectivity", "dangerous_call", "defense_effectiveness"} {
		if flag, ok := canonical[key].(bool); ok {
			// A boolean answers the facet itself. false never establishes
			// whether a defense is absent or merely bypassable.
			switch {
			case key == "defense_effectiveness" && flag:
				canonical[key] = "effective"
			case key == "defense_effectiveness":
				canonical[key] = "unknown"
			case flag:
				canonical[key] = "proven"
			default:
				canonical[key] = "disproven"
			}
		}
		if facet, ok := canonical[key].(map[string]interface{}); ok {
			var selected string
			for k, v := range facet {
				if n := decisionKey(k); n != "status" && n != "verdict" && n != "value" && n != "result" {
					continue
				}
				if s, ok := v.(string); ok {
					s = normalizeVerificationFacet(s, key == "defense_effectiveness")
					if selected != "" && selected != s {
						return findingVerificationDecision{}, false
					}
					selected = s
				}
			}
			if selected == "" {
				selected = "unknown"
			}
			canonical[key] = selected
		}
	}
	if s, ok := canonical["missing_evidence"].(string); ok {
		canonical["missing_evidence"] = []string{}
		if strings.TrimSpace(s) != "" {
			canonical["missing_evidence"] = []string{s}
		}
	} else if list, ok := canonical["missing_evidence"].([]interface{}); ok {
		var normList []string
		for _, item := range list {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				normList = append(normList, strings.TrimSpace(str))
			} else if obj, ok := item.(map[string]interface{}); ok {
				for _, k := range []string{"evidence", "gap", "description", "item", "reason"} {
					if str, ok := obj[k].(string); ok && strings.TrimSpace(str) != "" {
						normList = append(normList, strings.TrimSpace(str))
						break
					}
				}
			}
		}
		canonical["missing_evidence"] = normList
	}
	if s, ok := canonical["confidence"].(string); ok {
		if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
			canonical["confidence"] = f
		} else {
			delete(canonical, "confidence")
		}
	} else if _, numeric := canonical["confidence"].(json.Number); !numeric {
		delete(canonical, "confidence") // optional score; never invalidates a verdict
	}
	for _, key := range []string{"chain_nodes", "evidence_requests"} {
		if s, ok := canonical[key].(string); ok {
			canonical[key] = []interface{}{}
			if strings.HasPrefix(strings.TrimSpace(s), "[") {
				var parsed []interface{}
				if json.Unmarshal([]byte(s), &parsed) == nil {
					canonical[key] = parsed
				}
			}
		}
		if single, ok := canonical[key].(map[string]interface{}); ok {
			canonical[key] = []interface{}{single}
		}
		if list, ok := canonical[key].([]interface{}); ok {
			for index, value := range list {
				if node, ok := value.(map[string]interface{}); ok {
					// Normalize serialization only, including nested path/line
					// fields. Dropping filePath silently creates unresolvable local
					// requests. Conflicting aliases remain invalid, never guessed.
					normalized := map[string]interface{}{}
					for field, v := range node {
						name := field
						switch decisionKey(field) {
						case "filepath", "path":
							name = "file_path"
						case "linenumber", "line":
							name = "line"
						case "endline":
							name = "end_line"
						case "functionstartline":
							name = "function_start_line"
						case "kind", "symbol", "role", "name", "evidence":
							name = decisionKey(field)
						}
						if old, exists := normalized[name]; exists && !reflect.DeepEqual(old, v) {
							if fmt.Sprint(old) != fmt.Sprint(v) {
								return findingVerificationDecision{}, false
							}
						}
						normalized[name] = v
					}
					node = normalized
					list[index] = node
					for _, field := range []string{"line", "end_line", "function_start_line"} {
						if s, ok := node[field].(string); ok {
							if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n >= 0 {
								node[field] = n
							}
						}
					}
				}
			}
		}
	}
	data, err := json.Marshal(canonical)
	if err != nil {
		return findingVerificationDecision{}, false
	}
	var d findingVerificationDecision
	if json.Unmarshal(data, &d) != nil {
		return findingVerificationDecision{}, false
	}
	return usableFindingVerificationDecision(d)
}

// Log structure, not model text: source, credentials and customer data must
// not be copied into backend logs merely to diagnose a response shape.
func verificationResponseShape(raw string) string {
	var value interface{}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &value) != nil {
		if strings.TrimSpace(raw) == "" {
			return "empty"
		}
		if object, ok := recoverBracelessJSONObject(raw); ok {
			return "braceless_object:" + verificationResponseShape(object)
		}
		if normalized := sanitizeJSONTrailingCommas(raw); normalized != raw && json.Valid([]byte(normalized)) {
			return "trailing_comma:" + verificationResponseShape(normalized)
		}
		candidates := verificationJSONCandidates(raw)
		if len(candidates) == 1 {
			return "wrapped:" + verificationResponseShape(candidates[0])
		}
		if len(candidates) > 1 {
			decisionRoots, invalidRoots := 0, 0
			for _, root := range candidates {
				parsed, ok := decodeVerificationJSONValue(root)
				if !ok {
					invalidRoots++
				} else if verificationContainsDecision(parsed, 0) {
					decisionRoots++
				}
			}
			return fmt.Sprintf("multiple_json_roots[%d],verification_roots=%d,invalid_roots=%d", len(candidates), decisionRoots, invalidRoots)
		}
		if start := strings.IndexAny(raw, "{["); start >= 0 {
			var object interface{}
			if err := json.Unmarshal([]byte(raw[start:]), &object); err != nil {
				if syntax, ok := err.(*json.SyntaxError); ok {
					return fmt.Sprintf("invalid_json:offset=%d", syntax.Offset)
				}
			}
		}
		return "text_without_json_decision"
	}
	if object, ok := value.(map[string]interface{}); ok {
		var fields []string
		allowed := map[string]bool{}
		for _, key := range []string{"verification_status", "verification_reason", "result", "decision", "decisions", "findings", "output", "data", "response", "chain_nodes", "evidence_requests", "external_controllability", "variable_connectivity", "dangerous_call", "defense_effectiveness", "status", "verdict", "job_id", "checks", "audit_checks", "dimensions", "chain_checks"} {
			allowed[decisionKey(key)] = true
		}
		for key, v := range object {
			if allowed[decisionKey(key)] {
				fields = append(fields, decisionKey(key)+":"+fmt.Sprintf("%T", v))
			}
		}
		sort.Strings(fields)
		return "object[" + strings.Join(fields, ",") + "]"
	}
	if list, ok := value.([]interface{}); ok {
		return fmt.Sprintf("array[%d]", len(list))
	}
	return fmt.Sprintf("%T", value)
}

func logInvalidVerificationResponse(ctx context.Context, attempt string, raw string) {
	meta := llmRequestMetadata(ctx)
	sum := sha256.Sum256([]byte(raw))
	log.Printf("[AI verification] stage=%s unit=%s attempt=%s chars=%d sha256=%x shape=%s invalid_decision", meta.Stage, meta.UnitID, attempt, len(raw), sum[:8], verificationResponseShape(raw))
}
