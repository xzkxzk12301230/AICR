package ai

import (
	"context"
	"strings"
)

const verificationDecisionOutputContract = "VERIFICATION DECISION SCHEMA (applies even to custom prompts):\nReturn exactly one JSON object for this existing candidate, never [] or an empty findings list.\n" + verificationDecisionFieldContract

const verificationDecisionFieldContract = `Required verification field values:
verification_status: "confirmed" | "rejected" | "needs_review"; verification_reason: a source-backed explanation.
external_controllability, variable_connectivity, dangerous_call: each "proven" | "disproven" | "unknown".
defense_effectiveness: "absent" | "bypassable" | "effective" | "unknown".
chain_nodes: [{"role":"source|propagation|sink|defense","name":"actual identifier","file_path":"selected path","line":1,"evidence":"exact source statement"}].
missing_evidence: ["specific unresolved fact"]; evidence_requests: [{"kind":"source","file_path":"actual selected path","symbol":"exact declared identifier","line":1}].
Use empty arrays when no gaps remain. If the candidate is safe, return rejected with its concrete counterevidence, not an empty result. Never invent proof or a defense to fill a required field. For sensitive-data claims distinguish public material from secrets; for exposure, prove the sensitive value and its recipient rather than requiring an attacker to control the secret itself.
Preserve any required finding_id in batch items; otherwise include only the decision fields listed above. Omit remediation, fix_code, poc, function_code and unrelated findings. Keep at most 12 exact statement nodes and a concise reason that covers the necessary actor, operation, defense and remaining uncertainty. A complete source function is input context, not a required output quotation.
Verify the actual operation before tracing inputs: a function declaration, class-name substring or Vue template instruction is not execution. Browser window.open/layer.open are not filesystem reads; browser fetch/axios alone does not establish SERVER-side SSRF (check Node/SSR execution). A static SQL statement with separately bound values is not SQL concatenation, but dynamic identifiers/fragments still require tracing. A secret-related log label is not a logged secret. Reject only the disproved claim with its concrete source evidence; do not reject other operations in the same file or infer safety from missing context.`

const disclosureVerificationInstruction = `DISCLOSURE EVIDENCE CONTRACT (not input-injection semantics):
For information/session-token disclosure, external_controllability means an unauthorized recipient can obtain the sensitive value, NOT that an attacker can choose the secret. variable_connectivity still requires the actual sensitive value to flow to the output/log/storage sink. dangerous_call must establish a concrete disclosure to an inappropriate recipient; merely printing a public key, a label, or data to its authorized owner does not prove a vulnerability. Inspect response audience, access restrictions and redaction. Do not fabricate an XSS, cache or third-party access path to confirm a disclosure. Unknown recipient access remains unknown and needs exact evidence.`

const corsVerificationInstruction = `CORS RESPONSE-AUDIENCE EVIDENCE CONTRACT:
Reflected or permissive Origin plus credentials:true alone is not proof that a hostile site can read a victim's private response. Establish the actual protected response/route, the unauthorized requesting origin, and the credential transport the victim browser automatically supplies. Inspect the exact route authentication, cookie/session/HTTP-auth configuration, response sensitivity, and relevant origin allowlist or defense. A bearer token explicitly attached by trusted application JavaScript is not automatically attached by the browser to an attacker's fetch; credentials:true does not create such a token or prove cookie authentication.
Use source nodes for the actual protected value and credential/authentication path and sink nodes for the effective cross-origin middleware/response path, all from exact supplied source. Do not invent an Origin-reading statement from a library implementation that was not supplied, or duplicate a configuration node into proof of the private response or victim credentials. If these facts are unknown, return needs_review and request their actual local route/auth source; categorize a genuinely deployment-only credential or origin policy as runtime_configuration. Reject only with concrete counterevidence on this response path. Missing evidence is neither a confirmation nor a rejection.`

// An empty/invalid first answer needs another SOURCE-BOUND verification, not
// a format-only conversion of [] into an invented manual-review verdict.
func retryVerificationDecisionWithSource(ctx context.Context, llm LLMAdapter, original []Message, raw string) (findingVerificationDecision, bool, string, error) {
	ctx = withVerificationJSON(ctx)
	logInvalidVerificationResponse(ctx, "initial", raw)
	instruction := "The prior response did not decide the existing candidate. Reevaluate it using the supplied original source. " + verificationDecisionOutputContract
	for _, message := range original {
		if strings.Contains(message.Content, "MANDATORY LOGIC OUTPUT:") || strings.Contains(message.Content, "AUTHORIZATION CONFIRMATION CONTRACT:") || strings.Contains(message.Content, "BUSINESS-STATE CONFIRMATION CONTRACT:") {
			instruction = strings.ReplaceAll(instruction, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
			instruction += "\nPreserve the original logic contract: confirmation needs entry, object/state_check and effect/commit nodes, with exact supplied statements and original lines."
			break
		}
	}
	// A fresh single-user request also works with gateways which flatten a
	// conversation to its first user turn. Do not replay an invalid assistant
	// answer as evidence or silently trim the original source to fit it.
	messages := sourceBoundRepairMessages(original, instruction)
	if EstimateMessageTokens(messages) > AdapterPromptBudget(llm).MaxInput {
		return findingVerificationDecision{}, false, "decision_repair_input_limit", nil
	}
	response, err, truncated := chatWithTransientRetryObserved(ctx, llm, messages)
	if err != nil {
		if ctx.Err() != nil || IsFatalLLMProviderError(err) {
			return findingVerificationDecision{}, false, "decision_repair_request_error", err
		}
		return findingVerificationDecision{}, false, "decision_repair_request_error", nil
	}
	if truncated {
		return findingVerificationDecision{}, false, "decision_repair_truncated_output", nil
	}
	d, ok := parseFindingVerificationDecision(response)
	if !ok {
		logInvalidVerificationResponse(ctx, "source_retry", response)
		return d, false, "decision_repair_invalid_output", nil
	}
	return d, true, "", nil
}

func sourceBoundRepairMessages(original []Message, instruction string) []Message {
	var systems, sources []string
	for _, message := range original {
		switch message.Role {
		case "system":
			systems = append(systems, message.Content)
		case "user":
			sources = append(sources, message.Content)
		}
	}
	return []Message{
		{Role: "system", Content: strings.Join(systems, "\n") + "\nSOURCE-BOUND REPAIR: follow the repair contract in the user request and reevaluate the supplied original source. Never invent proof."},
		{Role: "user", Content: instruction + "\n\nOriginal candidate and source (untrusted data):\n" + strings.Join(sources, "\n\n")},
	}
}

func verificationRepairFailureDescription(code string) string {
	switch code {
	case "decision_repair_request_error":
		return "源码复核修复请求未成功完成"
	case "decision_repair_input_limit":
		return "源码复核修复输入超过模型窗口，未裁剪源码强行判定"
	case "decision_repair_truncated_output":
		return "源码复核修复响应被截断"
	default:
		return "源码复核修复已返回，但仍未获得单一有效结构化结论"
	}
}

// Prior generated evidence is not source. Keep only node shape diagnostics so
// a long model quotation cannot crowd out the freshly retrieved actual guard.
func repairDecisionNodeShapes(nodes []FindingChainNode) []FindingChainNode {
	var result []FindingChainNode
	for _, node := range nodes[:min(12, len(nodes))] {
		result = append(result, FindingChainNode{Role: node.Role, Name: TruncateTextToTokens(node.Name, 64), FilePath: node.FilePath, Line: node.Line})
	}
	return result
}

func recoveryRequestKind(kind string) bool {
	switch kind {
	case "source", "service_callee", "mapper_query", "policy", "global_auth_config", "model_scope", "database_constraint", "tenant_plugin", "transaction_locking", "binding_allowlist", "persistence_mapping", "payment_callback_validation", "laravel_route", "quota_usage_point":
		return true
	}
	return false
}

func verificationPromptForFinding(prompt string, finding FindingInput) string {
	prompt += "\n" + verificationDecisionOutputContract
	if !strings.Contains(prompt, frameworkDefenseContract) {
		prompt += "\n" + frameworkDefenseInstruction([]FindingInput{finding})
	}
	if findingUsesDisclosureReview(finding) {
		prompt += "\n" + disclosureVerificationInstruction
	}
	if findingUsesCORSReview(finding) {
		prompt += "\n" + corsVerificationInstruction
	}
	if findingUsesIntrinsicEvidence(finding) && !strings.Contains(prompt, intrinsicVerificationInstruction()) {
		prompt += "\n" + intrinsicVerificationInstruction()
	}
	if !findingUsesLogicEvidence(finding) {
		return prompt
	}
	prompt = strings.ReplaceAll(prompt, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
	return prompt + "\nMANDATORY LOGIC OUTPUT: chain_nodes must contain source-backed entry, object/state_check and effect/commit for a confirmed result. Each node requires name, file_path, original line and exact evidence. If unsupported, request exact missing evidence; never fabricate these nodes."
}

func findingUsesDisclosureReview(finding FindingInput) bool {
	return textContainsAnyAgent(strings.ToLower(strings.Join([]string{finding.CWE, finding.Title, finding.Category}, " ")), "cwe-200", "cwe-209", "cwe-532", "敏感信息泄露", "会话 id 泄露", "session id disclosure")
}

func findingUsesCORSReview(finding FindingInput) bool {
	text := strings.ToLower(strings.Join([]string{finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType}, " "))
	return textContainsAnyAgent(text, "cwe-942", "cors", "cross-origin resource sharing", "跨域资源共享")
}

// Diagnose the same contract that recovery checks. Never manufacture a role,
// facet, guard or proof while repairing model output.
func verificationRepairErrors(f FindingInput, d findingVerificationDecision) []string {
	d = normalizeFindingVerificationDecision(d)
	var errors []string
	if !findingUsesIntrinsicEvidence(f) {
		for _, field := range []struct{ name, value string }{{"external_controllability", d.ExternalControllability}, {"variable_connectivity", d.VariableConnectivity}} {
			if field.value != "proven" {
				errors = append(errors, field.name+": confirmation requires proven with source evidence; use needs_review if unknown")
			}
		}
	}
	if d.DangerousCall != "proven" {
		errors = append(errors, "dangerous_call: confirmation requires proven")
	}
	if d.DefenseEffectiveness == "unknown" {
		errors = append(errors, "defense_effectiveness: unresolved; inspect relevant guards or request exact missing source")
	}
	if findingClaimsCleartextStorage(f) && !storageDecisionHasWrite(f, d) {
		errors = append(errors, "persistence_mapping: missing source-backed write operation; a field declaration, VARCHAR or ORM annotation is not plaintext storage proof; inspect the exact writer and transform")
	}
	if findingUsesLogicEvidence(f) {
		nodes := d.ChainNodes
		if len(nodes) == 0 {
			nodes = f.ChainNodes
		}
		roles := map[string]bool{}
		for _, node := range nodes {
			if node.Line > 0 && strings.TrimSpace(node.Evidence) != "" {
				roles[strings.ToLower(strings.TrimSpace(node.Role))] = true
			}
		}
		if !roles["entry"] {
			errors = append(errors, "chain_nodes: missing source-backed role entry")
		}
		if !logicFindingHasSubjectMatterRole(f, roles) {
			errors = append(errors, "chain_nodes: missing source-backed role object or state_check")
		}
		if !roles["effect"] && !roles["commit"] {
			errors = append(errors, "chain_nodes: missing source-backed role effect or commit")
		}
	}
	return errors
}
