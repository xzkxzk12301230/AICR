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
	case "CWE-16", "CWE-256", "CWE-295", "CWE-312", "CWE-319", "CWE-321", "CWE-325", "CWE-326", "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331", "CWE-338", "CWE-347", "CWE-489", "CWE-614", "CWE-759", "CWE-760", "CWE-780", "CWE-798", "CWE-916", "CWE-1004", "CWE-1104", "CWE-1395":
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
func findingUsesIntrinsicEvidence(f FindingInput) bool {
	contract := findingEvidenceContract(f)
	// Logging a server-owned secret (CWE-532) or placing a server-issued secret/token
	// in a URL query/path (CWE-598) is a disclosure that does not require the attacker
	// to control that secret. Keep intrinsic facet applicability while the disclosure
	// contract still requires source and sink.
	cwe := strings.ToUpper(strings.TrimSpace(f.CWE))
	return contract == "intrinsic" || isDependencyWeaknessFinding(f) || (contract == "disclosure" && (cwe == "CWE-532" || cwe == "CWE-598"))
}
