package ai

import (
	"context"
	"encoding/json"
	"strings"
)

// RepositoryEvidence is produced by the local source index, not by a model.
// Links describe call bindings, NOT proof of taint, route reachability or a
// missing defense. References carry their actual original source line spans.
type RepositoryEvidence struct {
	DependencyFacts []RepositoryDependencyFact  `json:"dependency_facts,omitempty"`
	Version         string                      `json:"version"`
	Complete        bool                        `json:"complete"`
	References      []RepositorySourceReference `json:"references,omitempty"`
	Calls           []RepositoryCallBinding     `json:"calls,omitempty"`
	Transfers       []RepositoryValueTransfer   `json:"value_transfers,omitempty"`
	Gaps            []string                    `json:"gaps,omitempty"`
}

type RepositorySourceReference struct {
	EvidenceID    string `json:"evidence_id,omitempty"`
	Kind          string `json:"kind"`
	Symbol        string `json:"symbol"`
	FilePath      string `json:"file_path"`
	Line          int    `json:"line"`
	EndLine       int    `json:"end_line"`
	FocusLine     int    `json:"focus_line,omitempty"`
	Code          string `json:"code"`
	Applicability string `json:"applicability,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`
}

type RepositoryCallBinding struct {
	Caller     string `json:"caller"`
	Callee     string `json:"callee"`
	FilePath   string `json:"file_path"`
	Line       int    `json:"line"`
	Call       string `json:"call"`
	Binding    string `json:"binding"`
	Resolution string `json:"resolution"`
}

// A local expression fact, not SSA or proof of taint. Branches, aliases and
// object identity still need to be checked against the referenced method.
type RepositoryValueTransfer struct {
	Method     string   `json:"method"`
	FilePath   string   `json:"file_path"`
	Line       int      `json:"line"`
	Target     string   `json:"target"`
	Expression string   `json:"expression"`
	Inputs     []string `json:"inputs,omitempty"`
	Scope      string   `json:"scope"`
}

func prepareRepositoryFindingEvidence(ctx context.Context, input AgentInput) AgentInput {
	needsCWEInference := false
	for _, f := range input.Findings {
		if strings.TrimSpace(f.CWE) == "" && InferFindingCWE(f) != "" {
			needsCWEInference = true
			break
		}
	}
	if input.PrepareFindingEvidence == nil && !needsCWEInference {
		return input
	}
	// Deterministic results stay in the output, but do not need a repository
	// call graph. Never bypass heuristic tools, including mixed provenance.
	result := append([]FindingInput(nil), input.Findings...)
	for i := range result {
		if strings.TrimSpace(result[i].CWE) == "" {
			result[i].CWE = InferFindingCWE(result[i])
		}
	}
	if input.PrepareFindingEvidence == nil {
		input.Findings = result
		return input
	}
	var pending []FindingInput
	var positions []int
	for i, finding := range result {
		if !requiresRepositoryEvidence(finding) {
			continue
		}
		pending = append(pending, finding)
		positions = append(positions, i)
	}
	if len(pending) > 0 {
		prepared := input.PrepareFindingEvidence(ctx, pending)
		// A malformed callback must not silently drop or misalign candidates.
		if len(prepared) == len(positions) {
			for i, position := range positions {
				if strings.TrimSpace(prepared[i].CWE) == "" {
					prepared[i].CWE = InferFindingCWE(prepared[i])
				}
				result[position] = prepared[i]
			}
		}
	}
	input.Findings = result
	// Recursive batching must not rebuild/enrich the same immutable evidence.
	input.PrepareFindingEvidence = nil
	return input
}

func requiresMandatorySourceReview(f FindingInput) bool {
	if isHeuristicStaticToolFinding(f) || strings.EqualFold(f.Scanner, "logic_semantic") {
		return true
	}
	for _, scanner := range f.EvidenceScanners {
		if strings.EqualFold(scanner, "logic_semantic") {
			return true
		}
	}
	return false
}

func requiresRepositoryEvidence(f FindingInput) bool {
	if requiresMandatorySourceReview(f) {
		return true
	}
	return !isDeterministicDependencyFinding(f) && !isDeterministicTrivyConfigurationFinding(f) &&
		!isDeterministicTrivyLicenseFinding(f) && !isDeterministicSecretFinding(f)
}

func compactRepositoryEvidence(source *RepositoryEvidence, budget int) *RepositoryEvidence {
	if source == nil {
		return nil
	}
	result := *source
	result.References = append([]RepositorySourceReference(nil), source.References...)
	result.Calls = append([]RepositoryCallBinding(nil), source.Calls...)
	result.Transfers = append([]RepositoryValueTransfer(nil), source.Transfers...)
	for i := range result.Transfers {
		result.Transfers[i].Inputs = append([]string(nil), source.Transfers[i].Inputs...)
	}
	result.Gaps = append([]string(nil), source.Gaps...)
	tokens := func() int { raw, _ := json.Marshal(result); return EstimateTextTokens(string(raw)) }
	if tokens() <= budget {
		return &result
	}
	result.Complete = false
	result.Gaps = append(result.Gaps, "repository_evidence_prompt_budget")
	for i := range result.References {
		ref := &result.References[i]
		limit := max(48, budget/max(4, len(result.References)*2))
		if EstimateTextTokens(ref.Code) > limit {
			compactRepositoryReference(ref, limit)
			ref.Truncated = true
		}
	}
	for tokens() > budget && len(result.References) > 1 {
		result.References = result.References[:len(result.References)-1]
	}
	for tokens() > budget && len(result.Calls) > 0 {
		result.Calls = result.Calls[:len(result.Calls)-1]
	}
	for tokens() > budget && len(result.Transfers) > 0 {
		result.Transfers = result.Transfers[:len(result.Transfers)-1]
	}
	if tokens() > budget {
		result.References = nil
		result.Gaps = []string{"repository_evidence_prompt_budget"}
	}
	return &result
}

// Keep the finding/call site, not the method or file header, when a prompt
// cannot hold the whole method. The excerpt remains a contiguous original span.
func compactRepositoryReference(ref *RepositorySourceReference, budget int) {
	lines := strings.Split(ref.Code, "\n")
	anchor := max(0, min(len(lines)-1, ref.FocusLine-ref.Line))
	start, end := anchor, anchor+1
	code := PrefixTextToTokens(lines[anchor], budget)
	if code == lines[anchor] {
		for start > 0 || end < len(lines) {
			changed := false
			if start > 0 {
				candidate := strings.Join(lines[start-1:end], "\n")
				if EstimateTextTokens(candidate) <= budget {
					start--
					code = candidate
					changed = true
				}
			}
			if end < len(lines) {
				candidate := strings.Join(lines[start:end+1], "\n")
				if EstimateTextTokens(candidate) <= budget {
					end++
					code = candidate
					changed = true
				}
			}
			if !changed {
				break
			}
		}
	}
	ref.Code = code
	ref.Line += start
	ref.EndLine = ref.Line + strings.Count(ref.Code, "\n")
}

func repositoryReviewBaseInstruction() string {
	return evidenceRecoveryInstruction + "\n\n" + `Repository evidence contract (overrides earlier extension-only rejection rules):
Determine execution role from code/framework, never a file extension. Mapper XML, mixed templates and configuration may execute SQL or affect commands/authorization. Intrinsic weaknesses and business invariants do not require an invented taint chain.
repository_evidence contains locally indexed source, positional call-argument/formal-parameter bindings, return assignments and framework registrations. These are evidence to inspect, not vulnerability verdicts. Do not treat a resolved call as proof that every argument is tainted. Trace the particular argument/field/return through the actual assignments and branches. Do not mix sibling methods, same-named classes, overloaded methods or different implementations. Ambiguous/declaration-only links and partial excerpts are unresolved, not safe or proven reachable. Policy/Gate/middleware or sanitizers merely existing somewhere is not a defense: prove activation on this route and protection of this subject/object/argument/output context. Registration, authentication and object authorization are different facts. List exact gaps if evidence is insufficient. Never claim full coverage when complete=false or references are truncated.` +
		"\nScope each requested counterexample to this weakness. For injection, authentication/URL permissions are access prerequisites, not parameter binding, escaping or identifier allowlisting. If a concrete permitted actor controls the dangerous argument and the source-backed sink chain is established, state that actor as a prerequisite; do not require proof that anonymous or every ordinary user can reach it. Conversely, an intentional administrator SQL console is not automatically injection: establish an unintended trust-boundary crossing. For any candidate, first test whether the alleged operation/invariant exists; a scheduler callback is not a payment callback. Reject a source-disproven hypothesis with explicit disproven facets instead of turning it into a different vulnerability or demanding unrelated safeguards. Unknown reachability or missing source remains unknown."
}

func repositoryReviewCategoryAddenda(findings []FindingInput) string {
	joined := ""
	for _, f := range findings {
		joined += " " + strings.ToLower(strings.Join([]string{f.CWE, f.Category, f.Title, f.VulnerabilityType}, " "))
	}
	type check struct {
		needles     []string
		instruction string
	}
	checks := []check{
		{[]string{"89", "78", "943", "90", "917", "sql", "ldap", "command", "注入"}, "Injection: follow parameter position, aliases, wrapper return values and query construction across layers. Check SQL/NoSQL operators, LDAP escaping and expression/command interpreter context. Bound values do not protect dynamic identifiers/SQL fragments. An execute/query method name alone proves nothing."},
		{[]string{"79", "1336", "xss", "模板", "跨站"}, "XSS/template: follow write-to-storage and later read-to-render paths only with a matching model/object/field; similar property names alone do not connect them. Distinguish HTML text, attribute, JavaScript, URL and template-code contexts. Verify escaping at the final output, raw/unsafe helpers and attacker/reader roles."},
		{[]string{"918", "22", "434", "ssrf", "上传", "路径"}, "URL/path/upload: trace URL components, redirects, DNS/private-network checks, canonical directory containment and symlinks; for upload verify content/extension policy, storage location, serving headers and execution conditions. Normalization or a suffix check alone is not a complete defense."},
		{[]string{"639", "862", "863", "306", "915", "越权", "授权", "批量"}, "Authorization/mass assignment: reconstruct authenticated user/tenant -> protected object -> operation -> guard. Include route groups, exclusions, inherited class/method authorization, Policy/Gate invocation, scoped model queries and fillable/guarded versus forceFill/unguard. Authentication alone does not prove ownership. A Policy declaration alone does not prove invocation."},
		{[]string{"840", "841", "362", "367", "logic", "支付", "退款", "库存", "验证码", "逻辑"}, "Business state: identify the exact state transition and server-side invariant; inspect amount/currency/order/payee binding, signature verification, one-time consumption, idempotency, transactions/locks and affected-row checks. Follow queued Jobs separately from the request; do not assume shared authentication or atomicity. State required runtime/database evidence explicitly."},
		{[]string{"327", "326", "330", "338", "798", "321", "922", "614", "1004", "1275", "crypto", "random", "prng", "shortid", "密钥", "加密", "随机", "会话", "配置"}, "Intrinsic weaknesses: inspect actual algorithms/modes, key origin and storage, randomness purpose, cookie/session flags and active configuration. Public keys, hashes used as non-security identifiers, test-only data and inactive configurations are not automatically vulnerabilities. Prove the unsafe statement and impact prerequisites without manufacturing a taint chain."},
		{[]string{"cve-", "dependency", "依赖"}, "Dependency findings: separately state affected installed version, patched version from supplied advisory, feature use, reachable path and exploit prerequisites. Missing reachability evidence is unknown, not proof of safety or exploitation; do not invent versions."},
	}
	var out []string
	for _, c := range checks {
		for _, n := range c.needles {
			if strings.Contains(joined, n) {
				out = append(out, c.instruction)
				break
			}
		}
	}
	return strings.Join(out, "\n")
}

func repositoryReviewInstruction(input AgentInput) string {
	text := evidenceRecoveryInstruction + "\n\n" + `Repository evidence contract (overrides earlier extension-only rejection rules):
Determine execution role from code/framework, never a file extension. Mapper XML, mixed templates and configuration may execute SQL or affect commands/authorization. Intrinsic weaknesses and business invariants do not require an invented taint chain.
repository_evidence contains locally indexed source, positional call-argument/formal-parameter bindings, return assignments and framework registrations. These are evidence to inspect, not vulnerability verdicts. Do not treat a resolved call as proof that every argument is tainted. Trace the particular argument/field/return through the actual assignments and branches. Do not mix sibling methods, same-named classes, overloaded methods or different implementations. Ambiguous/declaration-only links and partial excerpts are unresolved, not safe or proven reachable. Policy/Gate/middleware or sanitizers merely existing somewhere is not a defense: prove activation on this route and protection of this subject/object/argument/output context. Registration, authentication and object authorization are different facts. List exact gaps if evidence is insufficient. Never claim full coverage when complete=false or references are truncated.`
	if addenda := repositoryReviewCategoryAddenda(input.Findings); addenda != "" {
		text += "\n" + addenda
	}
	text += "\nScope each requested counterexample to this weakness. For injection, authentication/URL permissions are access prerequisites, not parameter binding, escaping or identifier allowlisting. If a concrete permitted actor controls the dangerous argument and the source-backed sink chain is established, state that actor as a prerequisite; do not require proof that anonymous or every ordinary user can reach it. Conversely, an intentional administrator SQL console is not automatically injection: establish an unintended trust-boundary crossing. For any candidate, first test whether the alleged operation/invariant exists; a scheduler callback is not a payment callback. Reject a source-disproven hypothesis with explicit disproven facets instead of turning it into a different vulnerability or demanding unrelated safeguards. Unknown reachability or missing source remains unknown."
	if factsBlock := renderRepositoryFactsInstruction(input.RepositoryFacts); factsBlock != "" {
		text += "\n" + factsBlock
	}
	return text + "\n" + frameworkDefenseInstruction(input.Findings) + "\n" + dependencyNavigationForInput(input)
}

func renderRepositoryFactsInstruction(facts []string) string {
	var lines []string
	for _, fact := range facts {
		fact = strings.TrimSpace(fact)
		if fact != "" {
			lines = append(lines, "- "+fact)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "Host architecture inventory from readable selected source. Pattern matches are navigation hints. A missing match does not establish absence from the repository or deployment, and a listed file does not establish runtime protection.\n" + strings.Join(lines, "\n")
}

func deterministicDependencySecurityFacts(facts []RepositoryDependencyFact) string {
	if len(facts) == 0 {
		return ""
	}
	seen := map[string]bool{}
	var lines []string
	for _, fact := range facts {
		pkg := strings.ToLower(strings.TrimSpace(fact.Package))
		if pkg == "" || seen[pkg] {
			continue
		}
		switch pkg {
		case "shortid":
			seen[pkg] = true
			lines = append(lines, "- shortid: deprecated package using Math.random() internally (NOT a CSPRNG; predictable output, CWE-338 when used for reset tokens/credentials — do not treat shortid implementation entropy as an external/cross_repository unknown).")
		case "nanoid":
			seen[pkg] = true
			lines = append(lines, "- nanoid: v4/default random generator uses OS CSPRNG (crypto); only nanoid/non-secure uses Math.random().")
		case "uuid":
			seen[pkg] = true
			lines = append(lines, "- uuid: v4/default random generator uses OS CSPRNG (crypto).")
		case "bcryptjs":
			seen[pkg] = true
			lines = append(lines, "- bcryptjs: adaptive salted password hashing.")
		case "bcrypt":
			seen[pkg] = true
			lines = append(lines, "- bcrypt: adaptive salted password hashing.")
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "Deterministic security primitive facts for manifest packages present in scope:\n" + strings.Join(lines, "\n")
}
