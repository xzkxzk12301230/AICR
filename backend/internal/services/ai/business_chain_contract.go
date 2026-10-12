package ai

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type businessChainDecision struct {
	JobID                     string               `json:"job_id"`
	Checks                    []BusinessChainCheck `json:"checks"`
	Findings                  []FindingInput       `json:"findings"`
	Requests                  []EvidenceRequest    `json:"evidence_requests"`
	AdditionalContextRequests []EvidenceRequest    `json:"additional_context_requests,omitempty"`
}

func sanitizeJSONTrailingCommas(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	inString := false
	escaped := false
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if inString {
			sb.WriteRune(r)
			if escaped {
				escaped = false
			} else if r == '\\' {
				escaped = true
			} else if r == '"' {
				inString = false
			}
			continue
		}
		if r == '"' {
			inString = true
			sb.WriteRune(r)
			continue
		}
		if r == ',' {
			j := i + 1
			for j < len(runes) && (runes[j] == ' ' || runes[j] == '\t' || runes[j] == '\r' || runes[j] == '\n') {
				j++
			}
			if j < len(runes) && (runes[j] == '}' || runes[j] == ']') {
				continue
			}
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// Canonicalize serialization before unmarshalling into typed values. The typed
// fast path used to accept job_id alone and silently lose camelCase evidence,
// preventing the field repair below from ever running. Conflicting aliases are
// invalid rather than an arbitrary choice made while iterating a Go map.
func businessChainFields(object map[string]interface{}, schema interface{}, aliases map[string]string) (map[string]interface{}, bool) {
	fields := map[string]string{}
	typ := reflect.TypeOf(schema)
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			fields[decisionKey(name)] = name
		}
	}
	for alias, canonical := range aliases {
		fields[decisionKey(alias)] = canonical
	}
	m := make(map[string]interface{}, len(object))
	for key, value := range object {
		canonical, known := fields[decisionKey(key)]
		if !known {
			canonical = key
		}
		if old, exists := m[canonical]; exists && !reflect.DeepEqual(old, value) {
			return nil, false
		}
		m[canonical] = value
	}
	return m, true
}

func businessChainNode(value interface{}) (map[string]interface{}, bool) {
	object, ok := value.(map[string]interface{})
	if !ok {
		return nil, false
	}
	node, ok := businessChainFields(object, FindingChainNode{}, map[string]string{"path": "file_path", "line_number": "line"})
	if !ok {
		return nil, false
	}
	for _, field := range []string{"line", "function_start_line"} {
		if s, ok := node[field].(string); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				node[field] = n
			}
		}
	}
	return node, true
}

func businessChainNodes(value interface{}) ([]interface{}, bool) {
	if value == nil {
		return []interface{}{}, true
	}
	if s, ok := value.(string); ok {
		if strings.TrimSpace(s) == "" {
			return []interface{}{}, true
		}
		return []interface{}{map[string]interface{}{"evidence": s}}, true
	}
	if object, ok := value.(map[string]interface{}); ok {
		value = []interface{}{object}
	}
	list, ok := value.([]interface{})
	if !ok {
		return nil, false
	}
	nodes := make([]interface{}, 0, len(list))
	for _, value := range list {
		if s, ok := value.(string); ok {
			nodes = append(nodes, map[string]interface{}{"evidence": s})
			continue
		}
		node, ok := businessChainNode(value)
		if !ok {
			return nil, false
		}
		nodes = append(nodes, node)
	}
	return nodes, true
}

func parseBusinessChainDecisionFromRaw(value json.RawMessage, targetJobID string) (businessChainDecision, bool) {
	var d businessChainDecision
	decoded, valid := decodeVerificationJSONValue(string(value))
	object, isObject := decoded.(map[string]interface{})
	if !valid || !isObject {
		return businessChainDecision{}, false
	}
	m, valid := businessChainFields(object, businessChainDecision{}, map[string]string{"id": "job_id", "job": "job_id", "audit_checks": "checks", "dimensions": "checks", "results": "checks", "chain_checks": "checks", "optional_evidence_requests": "additional_context_requests"})
	if !valid || m["checks"] == nil {
		return businessChainDecision{}, false
	}
	job, jobIsString := m["job_id"].(string)
	if m["job_id"] != nil && !jobIsString {
		return businessChainDecision{}, false
	}
	job = strings.TrimSpace(job)
	if job == "" {
		job = targetJobID // only one host-bound job is present in this request
	}
	m["job_id"] = job
	if checksMap, ok := m["checks"].(map[string]interface{}); ok {
		var list []interface{}
		var dimensions []string
		for dim := range checksMap {
			dimensions = append(dimensions, dim)
		}
		sort.Strings(dimensions)
		for _, dim := range dimensions {
			itemMap, ok := checksMap[dim].(map[string]interface{})
			if !ok {
				return businessChainDecision{}, false
			}
			itemMap, ok = businessChainFields(itemMap, BusinessChainCheck{}, nil)
			if !ok {
				return businessChainDecision{}, false
			}
			if supplied, hasDim := itemMap["dimension"]; hasDim {
				if text, ok := supplied.(string); !ok || normalizeBusinessChainDimension(text) != normalizeBusinessChainDimension(dim) {
					return businessChainDecision{}, false
				}
			} else {
				itemMap["dimension"] = dim
			}
			list = append(list, itemMap)
		}
		m["checks"] = list
	}
	if checks, ok := m["checks"].([]interface{}); ok {
		for i, c := range checks {
			object, ok := c.(map[string]interface{})
			if !ok {
				return businessChainDecision{}, false
			}
			cm, ok := businessChainFields(object, BusinessChainCheck{}, nil)
			if !ok {
				return businessChainDecision{}, false
			}
			cm["evidence"], ok = businessChainNodes(cm["evidence"])
			if !ok {
				return businessChainDecision{}, false
			}
			checks[i] = cm
		}
		m["checks"] = checks
	}
	if findings, ok := m["findings"].([]interface{}); ok {
		for i, f := range findings {
			object, ok := f.(map[string]interface{})
			if !ok {
				return businessChainDecision{}, false
			}
			fm, ok := businessChainFields(object, FindingInput{}, map[string]string{"path": "file_path", "line": "line_number", "end_line": "line_end"})
			if !ok {
				return businessChainDecision{}, false
			}
			for _, field := range []string{"line_number", "line_end"} {
				if s, ok := fm[field].(string); ok {
					if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
						fm[field] = n
					}
				}
			}
			if cnRaw, hasCN := fm["chain_nodes"]; hasCN {
				fm["chain_nodes"], ok = businessChainNodes(cnRaw)
				if !ok {
					return businessChainDecision{}, false
				}
			}
			findings[i] = fm
		}
		m["findings"] = findings
	}
	for _, requestField := range []string{"evidence_requests", "additional_context_requests"} {
		if request, ok := m[requestField].(map[string]interface{}); ok {
			m[requestField] = []interface{}{request}
		}
		if requests, ok := m[requestField].([]interface{}); ok {
			for i, r := range requests {
				object, ok := r.(map[string]interface{})
				if !ok {
					return businessChainDecision{}, false
				}
				rm, ok := businessChainFields(object, EvidenceRequest{}, map[string]string{"path": "file_path", "line_number": "line"})
				if !ok {
					return businessChainDecision{}, false
				}
				for _, field := range []string{"line", "end_line"} {
					if s, ok := rm[field].(string); ok {
						if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
							rm[field] = n
						}
					}
				}
				requests[i] = rm
			}
		}
	}
	data, err := json.Marshal(m)
	if err == nil && json.Unmarshal(data, &d) == nil {
		return d, true
	}
	return businessChainDecision{}, false
}

// Accept a single fenced object or singleton wrapper, not one arbitrarily
// selected job from multiple answers. Wrong-job results must be re-evaluated.
// Explanatory prose may quote small JSON-like snippets ([1, 2] or {"role":
// "admin"}); those are not answers. Any other root that names a job, carries
// checks or is itself a decision still makes the response ambiguous.
func decodeBusinessChainDecision(raw, jobID string) (businessChainDecision, bool) {
	targetJob := strings.TrimSpace(jobID)
	var selected *businessChainDecision
	for _, root := range verificationJSONCandidates(raw) {
		if d, ok := decodeBusinessChainRoot(root, targetJob); ok {
			if selected != nil {
				return businessChainDecision{}, false
			}
			selected = &d
			continue
		}
		value, valid := decodeVerificationJSONValue(root)
		if !valid || businessChainRootCompetes(value, 0) {
			return businessChainDecision{}, false
		}
	}
	if selected == nil {
		return businessChainDecision{}, false
	}
	return *selected, true
}

func decodeBusinessChainRoot(root, targetJob string) (businessChainDecision, bool) {
	value := json.RawMessage(root)
	for depth := 0; depth < 4; depth++ {
		decoded, valid := decodeVerificationJSONValue(string(value))
		if !valid {
			break
		}
		if d, ok := parseBusinessChainDecisionFromRaw(value, targetJob); ok {
			if object, ok := decoded.(map[string]interface{}); ok {
				for key, v := range object {
					switch decisionKey(key) {
					case "result", "data", "response", "decision":
						if _, isObject := v.(map[string]interface{}); isObject {
							return businessChainDecision{}, false
						}
						if _, isList := v.([]interface{}); isList {
							return businessChainDecision{}, false
						}
					}
				}
			}
			return d, strings.TrimSpace(d.JobID) == targetJob
		}
		if list, ok := decoded.([]interface{}); ok {
			if len(list) != 1 {
				break
			}
			value, _ = json.Marshal(list[0])
			continue
		}
		object, ok := decoded.(map[string]interface{})
		if !ok {
			break
		}
		// Wrapper metadata may echo an ID, but must not conceal a different
		// job or multiple competing result objects.
		var next interface{}
		wrappers := 0
		for key, v := range object {
			switch decisionKey(key) {
			case "jobid", "job", "id":
				if id, ok := v.(string); !ok || strings.TrimSpace(id) != targetJob {
					return businessChainDecision{}, false
				}
			case "result", "data", "response", "decision":
				next = v
				wrappers++
			}
		}
		if wrappers != 1 || next == nil {
			break
		}
		value, _ = json.Marshal(next)
	}
	return businessChainDecision{}, false
}

// A root competes with the selected answer when it identifies a job, carries
// check results, or wraps such an object. Plain data snippets do not.
func businessChainRootCompetes(value interface{}, depth int) bool {
	if depth > 4 {
		return false
	}
	switch v := value.(type) {
	case []interface{}:
		for _, item := range v {
			if businessChainRootCompetes(item, depth+1) {
				return true
			}
		}
	case map[string]interface{}:
		for key, item := range v {
			switch decisionKey(key) {
			case "jobid", "job", "checks", "auditchecks", "chainchecks", "dimensions", "dimension":
				return true
			}
			if businessChainRootCompetes(item, depth+1) {
				return true
			}
		}
	}
	return false
}

func normalizeBusinessChainDimension(dim string) string {
	dim = strings.ToLower(strings.TrimSpace(dim))
	dim = strings.ReplaceAll(dim, "-", "_")
	if dim == "" {
		return ""
	}
	switch dim {
	case "object_ownership", "ownership", "object_owner", "authz", "idor":
		return "object_ownership"
	case "tenant_isolation", "tenant", "tenancy", "multi_tenant", "tenant_isolate":
		return "tenant_isolation"
	case "amount_integrity", "amount", "money", "price", "amount_check", "balance":
		return "amount_integrity"
	case "state_transition", "state", "status_transition", "state_machine", "workflow":
		return "state_transition"
	case "idempotency", "idempotent", "replay", "idempotent_operation":
		return "idempotency"
	case "transaction_boundary", "transaction", "tx_boundary", "transactional", "atomicity":
		return "transaction_boundary"
	default:
		for _, d := range businessChainDimensions {
			if strings.Contains(dim, d) || strings.Contains(d, dim) {
				return d
			}
		}
		return dim
	}
}

func findingToBusinessChainDimension(f FindingInput) string {
	for _, text := range []string{f.Dimension, f.Category, f.Title, f.Description} {
		dim := normalizeBusinessChainDimension(text)
		if containsChainString(businessChainDimensions, dim) {
			return dim
		}
	}
	return ""
}

func businessDimensionCWE(dimension string) string {
	switch dimension {
	case "object_ownership":
		return "CWE-639"
	case "tenant_isolation":
		return "CWE-284"
	case "amount_integrity":
		return "CWE-840"
	case "state_transition":
		return "CWE-362"
	case "idempotency":
		return "CWE-799"
	case "transaction_boundary":
		return "CWE-662"
	default:
		return "CWE-840"
	}
}

func businessDimensionCategory(dimension string) string {
	switch dimension {
	case "object_ownership", "tenant_isolation":
		return "authorization"
	case "amount_integrity", "state_transition", "idempotency", "transaction_boundary":
		return "business_logic"
	default:
		return "business_logic"
	}
}

func normalizeBusinessChainDecision(d *businessChainDecision, refs []RepositorySourceReference) {
	for i := range d.Checks {
		d.Checks[i].Dimension = normalizeBusinessChainDimension(d.Checks[i].Dimension)
		status := strings.ToLower(strings.TrimSpace(d.Checks[i].Status))
		switch status {
		case "pass", "safe", "secure", "ok", "valid":
			status = "no_issue_observed"
		case "vuln", "vulnerable", "risk", "issue", "finding":
			status = "candidate"
		case "na", "n/a", "not-applicable", "notapplicable":
			status = "not_applicable"
		}
		d.Checks[i].Status = status
		for j := range d.Checks[i].Evidence {
			node := &d.Checks[i].Evidence[j]
			node.Evidence = cleanChainSourceQuote(node.FilePath, node.Line, node.Evidence, refs)
		}
	}
	for i := range d.Findings {
		finding := &d.Findings[i]
		finding.CodeSnippet = cleanChainSourceQuote(finding.FilePath, finding.LineNumber, finding.CodeSnippet, refs)
	}

	hasCandidate := false
	for _, check := range d.Checks {
		hasCandidate = hasCandidate || check.Status == "candidate"
	}
	if hasCandidate && len(d.Findings) == 0 {
		for _, check := range d.Checks {
			if check.Status == "candidate" && len(check.Evidence) > 0 {
				ev := check.Evidence[0]
				d.Findings = append(d.Findings, FindingInput{
					Title:       fmt.Sprintf("业务链安全风险: %s", check.Dimension),
					Description: check.Reason,
					FilePath:    ev.FilePath,
					LineNumber:  ev.Line,
					CodeSnippet: ev.Evidence,
					CWE:         businessDimensionCWE(check.Dimension),
					Category:    businessDimensionCategory(check.Dimension),
				})
			}
		}
	} else if !hasCandidate && len(d.Findings) > 0 {
		for _, f := range d.Findings {
			targetDim := findingToBusinessChainDimension(f)
			found := false
			for i := range d.Checks {
				if d.Checks[i].Dimension == targetDim || (targetDim == "" && d.Checks[i].Status == "unknown") {
					d.Checks[i].Status = "candidate"
					found = true
					break
				}
			}
			if !found && len(d.Checks) > 0 {
				d.Checks[0].Status = "candidate"
			}
		}
	}
}

func businessChainContractErrors(d businessChainDecision, refs []RepositorySourceReference) []string {
	var errors []string
	seen := map[string]bool{}
	for _, check := range d.Checks {
		dim := normalizeBusinessChainDimension(check.Dimension)
		if !containsChainString(businessChainDimensions, dim) || seen[dim] {
			errors = append(errors, "checks: unknown or duplicate dimension "+check.Dimension)
		}
		seen[dim] = true
		if strings.TrimSpace(check.Reason) == "" {
			errors = append(errors, check.Dimension+": missing reason")
		}
		switch check.Status {
		case "unknown":
			continue
		case "candidate", "no_issue_observed", "not_applicable":
		default:
			errors = append(errors, check.Dimension+": invalid status")
			continue
		}
		if len(check.Evidence) == 0 {
			errors = append(errors, check.Dimension+": non-unknown check requires quoted source, including not_applicable; cite the actual operation that bounds applicability or use unknown")
		}
		for _, node := range check.Evidence {
			if !chainSourceQuote(node.FilePath, node.Line, node.Evidence, refs) {
				errors = append(errors, fmt.Sprintf("%s: source mismatch at %s:%d; use ORIGINAL_LINE and exact source without numeric prefix", check.Dimension, node.FilePath, node.Line))
			}
		}
	}
	for _, dimension := range businessChainDimensions {
		if !seen[dimension] {
			errors = append(errors, "checks: missing "+dimension)
		}
	}
	hasCandidate := false
	for _, check := range d.Checks {
		hasCandidate = hasCandidate || check.Status == "candidate"
	}
	if hasCandidate != (len(d.Findings) > 0) {
		errors = append(errors, "candidate_check_findings_mismatch: concrete candidate checks require corresponding source-backed findings; no fake safe/unknown findings")
	}
	for _, f := range d.Findings {
		if strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.Description) == "" || !chainSourceQuote(f.FilePath, f.LineNumber, f.CodeSnippet, refs) {
			errors = append(errors, fmt.Sprintf("finding_source_mismatch at %s:%d: include title, description and one exact supplied source line", f.FilePath, f.LineNumber))
		}
	}
	return errors
}

func businessChainMessages(job BusinessChainJob, packet BusinessChainPacket, feedback []string, continuations []EvidenceRequest, repair []string, budget int, finalRound ...bool) []Message {
	return businessChainMessagesWithLookupReview(job, packet, feedback, continuations, repair, budget, nil, finalRound...)
}

func businessChainMessagesWithLookupReview(job BusinessChainJob, packet BusinessChainPacket, feedback []string, continuations []EvidenceRequest, repair []string, budget int, review *BusinessChainLookupReview, finalRound ...bool) []Message {
	makeMessages := func(view BusinessChainPacket) []Message {
		payload := map[string]interface{}{"job_id": job.ID, "entry": job.Entry.ID, "packet": view}
		if len(feedback) > 0 {
			payload["inventory_feedback"] = feedback
		}
		if len(continuations) > 0 {
			payload["source_continuations"] = continuations
		}
		instruction := businessChainInstruction
		if review != nil {
			payload["source_lookup_review"] = review
			if review.Reconcile {
				instruction += "\nFINAL SOURCE RECONCILIATION: the explicitly requested declarations were already supplied and are listed in source_lookup_review.current_source. Read the actual source in packet.source_references now. Reconcile every remaining request: keep it in evidence_requests only if the current check or candidate proof still depends on missing source; name the actual missing caller/model/policy rather than repeating a supplied declaration. Optional background investigation goes in additional_context_requests. This is one bounded reconciliation, not permission to invent safety or move a required source into optional context. Required unknown facts and unfinished source_continuations must remain unknown/incomplete."
			}
		}
		if len(finalRound) > 0 && finalRound[0] {
			instruction += "\nFINAL AUDIT ROUND: This is the final opportunity to audit this business chain from the supplied source. Keep unresolved local evidence_requests as remaining retrieval targets for diagnostics even though no further lookup is available. Keep any check with unresolved source or deployment facts unknown and explain the missing fact; do not turn an unresolved check into a safe observation merely to complete this job."
		}
		if len(repair) > 0 {
			payload["repair_errors"] = repair
			instruction += "\nSOURCE-BOUND CONTRACT REPAIR: address the host checks or missing retrieval plan listed in repair_errors. Reevaluate the original source below and return exactly one complete job result. Do not invent quotes or change unknown to safe to satisfy validation. Keep missing-source checks unknown and return exact local evidence_requests, including remaining diagnostic targets on the final round."
		}
		// Some company gateways consume the first user message as their input.
		// Keep the full contract next to its source in that message as well as
		// in system, including on a repair. The template supplies schema only;
		// its unknown placeholders are never a host-generated audit verdict.
		payload["audit_instruction"] = instruction + "\noutput_contract is a serialization template, not an audit conclusion. Reevaluate each dimension from the supplied source and fill its reason and exact source evidence. Return the job result itself, not this input payload or only findings/evidence_requests."
		checks := make([]BusinessChainCheck, 0, len(businessChainDimensions))
		for _, dimension := range businessChainDimensions {
			checks = append(checks, BusinessChainCheck{Dimension: dimension, Status: "unknown", Evidence: []FindingChainNode{}})
		}
		payload["output_contract"] = businessChainDecision{JobID: job.ID, Checks: checks, Findings: []FindingInput{}, Requests: []EvidenceRequest{}, AdditionalContextRequests: []EvidenceRequest{}}
		raw, _ := json.Marshal(payload)
		return []Message{{Role: "system", Content: instruction}, {Role: "user", Content: string(raw)}}
	}
	view := packet
	view.References = numberedSourceReferences(packet.References)
	messages := makeMessages(view)
	if EstimateMessageTokens(messages) > budget {
		messages = makeMessages(packet) // preserve source before presentation
	}
	return messages
}
