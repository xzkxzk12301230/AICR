package ai

import (
	"sort"
	"strings"
)

type securityKnowledgeEntry struct {
	id        string
	keywords  []string
	content   string
	admission AuditKnowledgeAdmission
}

var builtinSecurityKnowledge = []securityKnowledgeEntry{
	approvedSecurityKnowledge("sql-injection", []string{"sql", "cwe-89", "gorm", "database"}, "SQL injection (CWE-89): trace HTTP/RPC input into query construction. Parameterized placeholders are a defense; string concatenation, format strings, raw query fragments, dynamic identifiers and unsafe ORM expressions require evidence-based review."),
	approvedSecurityKnowledge("command-injection", []string{"command", "exec", "shell", "cwe-78"}, "OS command injection (CWE-78): distinguish direct argv execution from shell interpretation. Track controllable input into shell commands, interpreters, process launchers and option injection; allowlists and fixed argv are stronger defenses than escaping."),
	approvedSecurityKnowledge("xss", []string{"xss", "template", "html", "cwe-79", "react", "vue"}, "Cross-site scripting (CWE-79): verify the output context and framework auto-escaping. Raw HTML APIs, unsafe template directives, URL/event contexts and stored data flows need context-specific encoding or sanitization."),
	approvedSecurityKnowledge("path-traversal", []string{"path", "file", "traversal", "cwe-22"}, "Path traversal (CWE-22): normalize and resolve the candidate path, then enforce containment under an allowed root. Basename checks and substring checks are insufficient; also review archive extraction and symlink traversal."),
	approvedSecurityKnowledge("ssrf", []string{"ssrf", "url", "http", "cwe-918"}, "SSRF (CWE-918): trace controllable URLs, hosts, redirects and proxy settings into outbound requests. Validate scheme and resolved IP on every redirect, block private/link-local ranges, and avoid user-controlled proxy/DNS rebinding paths."),
	approvedSecurityKnowledge("deserialization", []string{"deserialize", "pickle", "yaml", "cwe-502"}, "Unsafe deserialization (CWE-502): identify attacker-controlled serialized objects reaching native object loaders. Prefer data-only formats and safe loaders; signing does not help if the verification key or algorithm choice is attacker-controlled."),
	approvedSecurityKnowledge("credential-exposure", []string{"secret", "credential", "token", "password", "cwe-798"}, "Credential exposure (CWE-798): inspect current files and Git history for live keys, passwords and tokens. Separate examples/tests from deployable secrets and verify rotation, secret-manager use and log redaction."),
	approvedSecurityKnowledge("cryptography", []string{"crypto", "hash", "random", "jwt", "cwe-327"}, "Cryptography: flag obsolete primitives only in security-sensitive use. Passwords need a password KDF; tokens need a CSPRNG; JWT verification must pin acceptable algorithms and enforce issuer, audience and expiry."),
	approvedSecurityKnowledge("authorization", []string{"auth", "authorization", "idor", "access", "cwe-862"}, "Authorization: authentication alone is not object-level authorization. Trace resource identifiers to data access and verify tenant/owner/role checks occur before every read or mutation, including bulk and nested endpoints."),
	approvedSecurityKnowledge("business-workflow", []string{"business", "workflow", "state", "order", "payment", "coupon", "cwe-841", "cwe-837"}, "Business workflow security (CWE-841/CWE-837): reconstruct actors, valid states, required step order, single-use operations, and sensitive effects. Verify previous-state checks, server-side transition policy, idempotency, uniqueness, and sibling endpoints; a missing local check is not proof until global controls are inspected."),
	approvedSecurityKnowledge("business-value-integrity", []string{"price", "amount", "balance", "discount", "stock", "race", "toctou", "cwe-367", "cwe-915"}, "Business value integrity: price, amount, discount, balance, role, permission, status, owner and tenant fields are protected server-side values. Review explicit field mapping, trusted recalculation, read-check-write atomicity, row/version locks, conditional updates, and database constraints."),
	approvedSecurityKnowledge("csrf", []string{"csrf", "cookie", "cwe-352"}, "CSRF (CWE-352): state-changing cookie-authenticated requests need an effective anti-CSRF control. Check SameSite behavior, token binding and origin validation; JSON content type alone is not always sufficient."),
	approvedSecurityKnowledge("file-upload", []string{"upload", "archive", "zip", "cwe-434"}, "File upload (CWE-434): validate size and actual content, generate server-side names, store outside executable/web roots, and safely unpack archives with traversal, symlink and decompression-bomb limits."),
	approvedSecurityKnowledge("supply-chain", []string{"dependency", "cve", "osv", "package", "supply"}, "Supply chain: correlate lockfile-resolved package versions with OSV/CVE data, reachable use where possible, fixed versions and compensating controls. Also inspect install scripts, provenance, licenses and IaC/container configuration."),
}

func approvedSecurityKnowledge(id string, keywords []string, content string) securityKnowledgeEntry {
	return securityKnowledgeEntry{id: id, keywords: keywords, content: content, admission: builtinKnowledgeAdmission}
}

func securityKnowledgeAdmitted(entry securityKnowledgeEntry) bool {
	return strings.TrimSpace(entry.id) != "" && strings.TrimSpace(entry.content) != "" &&
		entry.admission.Status == KnowledgeAdmissionApproved && strings.TrimSpace(entry.admission.ReviewedBy) != "" &&
		strings.TrimSpace(entry.admission.ReviewedAt) != "" && strings.TrimSpace(entry.admission.Provenance) != ""
}

// BuiltinSecurityContext supplies a small, version-independent audit baseline.
// It complements project-scoped vector retrieval and remains available when an
// embedding provider is not configured.
func BuiltinSecurityContext(query string, limit int) string {
	if limit <= 0 {
		limit = 6
	}
	terms := strings.Fields(strings.ToLower(query))
	type ranked struct {
		index int
		score int
	}
	rankedEntries := make([]ranked, 0, len(builtinSecurityKnowledge))
	for index, entry := range builtinSecurityKnowledge {
		if !securityKnowledgeAdmitted(entry) {
			continue
		}
		score := 0
		for _, keyword := range entry.keywords {
			for _, term := range terms {
				if strings.Contains(term, keyword) || strings.Contains(keyword, term) {
					score++
				}
			}
		}
		if score > 0 {
			rankedEntries = append(rankedEntries, ranked{index: index, score: score})
		}
	}
	sort.SliceStable(rankedEntries, func(i, j int) bool { return rankedEntries[i].score > rankedEntries[j].score })
	if len(rankedEntries) > limit {
		rankedEntries = rankedEntries[:limit]
	}
	lines := []string{"Built-in security audit knowledge (apply only when supported by project evidence):"}
	for _, item := range rankedEntries {
		lines = append(lines, "- "+builtinSecurityKnowledge[item.index].content)
	}
	return strings.Join(lines, "\n")
}
