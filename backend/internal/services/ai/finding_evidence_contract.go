package ai

import "strings"

// One host-owned classification for prompts, validation, tightening and repair.
// Explicit weakness identity wins over scanner provenance and free-form labels.
// This selects a proof obligation, never a verdict.
func findingEvidenceContract(f FindingInput) string {
	switch strings.ToLower(strings.TrimSpace(f.Dimension)) {
	case "bug", "performance", "maintainability", "style":
		return "intrinsic"
	}
	// Preserve source-backed configuration identification even when labeled CWE-200.
	if strings.Contains(strings.ToLower(f.Title+" "+f.Category), "h2") && legacyIntrinsicEvidence(f) {
		return "intrinsic"
	}
	switch strings.ToUpper(strings.TrimSpace(f.CWE)) {
	case "CWE-89":
		return "sql"
	case "CWE-200", "CWE-209", "CWE-215", "CWE-532", "CWE-598":
		return "disclosure"
	case "CWE-639", "CWE-862", "CWE-863", "CWE-306", "CWE-285", "CWE-284":
		return "authorization"
	case "CWE-840", "CWE-841", "CWE-837", "CWE-799", "CWE-662", "CWE-472", "CWE-915", "CWE-362", "CWE-367":
		return "business_state"
	case "CWE-16", "CWE-256", "CWE-295", "CWE-312", "CWE-319", "CWE-321", "CWE-325", "CWE-326", "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331", "CWE-338", "CWE-347", "CWE-476", "CWE-489", "CWE-614", "CWE-759", "CWE-760", "CWE-780", "CWE-798", "CWE-916", "CWE-1004", "CWE-1104", "CWE-1395":
		return "intrinsic"
	case "CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-74", "CWE-77", "CWE-78", "CWE-79", "CWE-90", "CWE-91", "CWE-93", "CWE-94", "CWE-95", "CWE-98", "CWE-113", "CWE-117", "CWE-434", "CWE-502", "CWE-601", "CWE-611", "CWE-643", "CWE-918", "CWE-943", "CWE-1336":
		return "taint"
	}
	if isDependencyWeaknessFinding(f) {
		return "intrinsic"
	}
	text := strings.ToLower(strings.Join([]string{f.CWE, f.Title, f.Category, f.VulnerabilityType}, " "))
	if textContainsAnyAgent(text, "nosql", "nosql注入", "nosql 注入") {
		return "taint"
	}
	if textContainsAnyAgent(text, "sql injection", "sql注入", "sql 注入") {
		return "sql"
	}
	if legacyIntrinsicEvidence(f) {
		return "intrinsic"
	}
	if textContainsAnyAgent(text, "敏感信息泄露", "会话 id 泄露", "session id disclosure") {
		return "disclosure"
	}
	if textContainsAnyAgent(text, "越权", "授权", "访问控制", "idor", "authorization", "access control", "missing authentication") {
		return "authorization"
	}
	if legacyLogicEvidence(f) {
		return "business_state"
	}
	return "taint"
}

func findingUsesLogicEvidence(f FindingInput) bool {
	c := findingEvidenceContract(f)
	return c == "authorization" || c == "business_state"
}

// LogicClassRequiresObjectRoleOnly reports whether a logic weakness class is an
// access-control, authorization, or protected-field binding defect whose chain
// contract requires an explicit "object" role rather than "state_check".
func LogicClassRequiresObjectRoleOnly(classKey string, finding FindingInput) bool {
	switch strings.ToLower(strings.TrimSpace(classKey)) {
	case "class:authorization", "class:object_authorization", "class:function_authorization",
		"class:role_escalation", "class:mass_assignment", "class:authentication":
		return true
	case "":
		// Fall back to FindingInput identity when no scanner taxonomy key is supplied.
	default:
		return false
	}
	if findingEvidenceContract(finding) == "authorization" {
		return true
	}
	switch strings.ToUpper(strings.TrimSpace(finding.CWE)) {
	case "CWE-915", "CWE-287", "CWE-269":
		return true
	}
	text := strings.ToLower(strings.Join([]string{
		finding.Title, finding.Category, finding.VulnerabilityType, strings.Join(finding.Tags, " "),
	}, " "))
	return textContainsAnyAgent(text,
		"mass_assignment", "mass assignment", "批量赋值",
		"object_authorization", "function_authorization", "role_escalation",
	)
}

// LogicRolesSatisfySubjectMatter evaluates the shared subject-matter role
// contract ("object" vs "state_check") across AI validation and post-scan gates.
// Non-authorization classes promoted into logic verification (such as CWE-20
// "class:input_validation", workflow, single-use, or amount integrity) accept
// either "object" or "state_check", while true authorization/access-control
// classes require "object".
func LogicRolesSatisfySubjectMatter(classKey string, finding FindingInput, roles map[string]bool) bool {
	if strings.EqualFold(strings.TrimSpace(classKey), "class:race_condition") {
		return roles["state_check"]
	}
	if LogicClassRequiresObjectRoleOnly(classKey, finding) {
		return roles["object"]
	}
	return roles["object"] || roles["state_check"]
}

// LogicRolesSatisfyChain evaluates the complete logic chain role obligation
// (entry, subject-matter role, and sensitive effect/commit) shared by AI and scan.
func LogicRolesSatisfyChain(classKey string, finding FindingInput, roles map[string]bool) bool {
	if !roles["entry"] {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(classKey), "class:race_condition") {
		return roles["state_check"] && roles["commit"]
	}
	if !LogicRolesSatisfySubjectMatter(classKey, finding, roles) {
		return false
	}
	return roles["effect"] || roles["commit"]
}

func findingUsesIntrinsicEvidence(f FindingInput) bool {
	contract := findingEvidenceContract(f)
	// Logging a server-owned secret (CWE-532) or placing a server-issued secret/token
	// in a URL query/path (CWE-598) is a disclosure that does not require the attacker
	// to control that secret. Keep intrinsic facet applicability while the disclosure
	// contract still requires source and sink.
	cwe := strings.ToUpper(strings.TrimSpace(f.CWE))
	return contract == "intrinsic" || isDependencyWeaknessFinding(f) || (contract == "disclosure" && (cwe == "CWE-532" || cwe == "CWE-598"))
}
