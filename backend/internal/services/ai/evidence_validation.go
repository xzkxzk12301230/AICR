package ai

import (
	"context"
	"strings"
)

var verificationDecisionOutputContract = "VERIFICATION DECISION SCHEMA (applies even to custom prompts):\nReturn exactly one JSON object for this existing candidate, never [] or an empty findings list.\n" + verificationDecisionFieldContract

var verificationDecisionFieldContract = promptText("verification_decision_fields.md")

var disclosureVerificationInstruction = promptText("disclosure_verification.md")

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
	case "search_files", "search_declarations", "search_schema", "callers", "source", "service_callee", "mapper_query", "policy", "global_auth_config", "model_scope", "database_constraint", "tenant_plugin", "transaction_locking", "binding_allowlist", "persistence_mapping", "payment_callback_validation", "laravel_route", "thinkphp_route", "quota_usage_point":
		return true
	}
	return false
}

const standardFrameworkPrimitiveGuardrail = "STANDARD FRAMEWORK API GUARDRAIL: Never mark well-known deterministic standard framework/library API semantics (such as Laravel Eloquent find/findOrFail/update, Migrator, Vue $emit/v-html, or React Hooks lifecycle) as cross_repository: or runtime_configuration:."

const backgroundScheduleRaceInstruction = "BACKGROUND SCHEDULE/QUEUE CONCURRENCY CONTRACT: For CWE-362/CWE-662 scheduled or queued background concurrency races with verified schedule/job entry source (e.g. Schedule::job, Cron, @Scheduled, or queued Job handlers without HTTP request input), external_controllability may be \"not_applicable\" alongside source-backed variable_connectivity=\"proven\", dangerous_call=\"proven\", and entry + object/state_check + effect/commit chain_nodes."

func verificationPromptForFinding(prompt string, finding FindingInput) string {
	prompt += "\n" + verificationDecisionOutputContract + "\n" + evidenceIDInstruction + structuredLookupInstruction + "\nHOST EVIDENCE CONTRACT: " + findingEvidenceContract(finding) + ". This determines which proof roles and facets apply, regardless of scanner provenance or prose labels.\n" + categoryConfirmationInstruction(finding)
	if !strings.Contains(prompt, "Laravel Eloquent find/findOrFail/update") {
		prompt += "\n" + standardFrameworkPrimitiveGuardrail
	}
	if !strings.Contains(prompt, frameworkDefenseContract) {
		prompt += "\n" + frameworkDefenseInstruction([]FindingInput{finding})
	}
	if findingUsesDisclosureReview(finding) {
		prompt += "\n" + disclosureVerificationInstruction
	}
	if findingUsesCORSReview(finding) {
		prompt += "\n" + corsVerificationInstruction
	}
	if findingIsConcurrencyRace(finding) {
		prompt += "\n" + backgroundScheduleRaceInstruction
	}
	if findingUsesIntrinsicEvidence(finding) && !strings.Contains(prompt, intrinsicVerificationInstruction()) {
		prompt += "\n" + intrinsicVerificationInstruction()
	}
	if !findingUsesLogicEvidence(finding) {
		return prompt
	}
	prompt = strings.ReplaceAll(prompt, `"role":"source|propagation|sink|defense"`, `"role":"entry|subject|object|guard|state_check|effect|commit"`)
	return prompt + "\nMANDATORY LOGIC OUTPUT: chain_nodes must contain source-backed entry, object/state_check and effect/commit for a confirmed result. Bind each node using host evidence_id and evidence_line (ORIGINAL_LINE), or file_path, original line and exact evidence when no ID is available. If unsupported, request exact missing evidence; never fabricate these nodes."
}

func findingUsesDisclosureReview(f FindingInput) bool {
	return findingEvidenceContract(f) == "disclosure"
}

func findingUsesCORSReview(finding FindingInput) bool {
	text := strings.ToLower(strings.Join([]string{finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType}, " "))
	return textContainsAnyAgent(text, "cwe-942", "cors", "cross-origin resource sharing", "跨域资源共享")
}

// Diagnose the same contract that recovery checks. Never manufacture a role,
// facet, guard or proof while repairing model output.
func verificationRepairErrors(f FindingInput, d findingVerificationDecision) []string {
	resolved := resolveVerificationEvidenceIDs(f, d)
	if containsChainString(resolved.MissingEvidence, "invalid_evidence_id") {
		return []string{"source: invalid or conflicting evidence_id"}
	}
	d = resolved
	d = normalizeFindingVerificationDecision(d)
	var errors []string
	if !findingUsesIntrinsicEvidence(f) {
		for _, field := range []struct{ name, value string }{{"external_controllability", d.ExternalControllability}, {"variable_connectivity", d.VariableConnectivity}} {
			if field.name == "external_controllability" && field.value == "not_applicable" && findingAllowsBackgroundScheduleExternalNA(f, d) {
				continue
			}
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
		errors = append(errors, `persistence_mapping: missing source-backed write operation; a field declaration, VARCHAR or ORM annotation is not plaintext storage proof; include a chain_node with role="sink" (or "effect"/"commit", NOT "propagation") quoting the exact supplied persistence write call (e.g. insert/save/update/setItem) or request the writer`)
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

func findingIsConcurrencyRace(f FindingInput) bool {
	for _, token := range strings.FieldsFunc(strings.ToUpper(strings.TrimSpace(f.CWE)), func(r rune) bool {
		return r == ',' || r == ';' || r == '/' || r == ' ' || r == '\t'
	}) {
		if token == "CWE-362" || token == "CWE-662" {
			return true
		}
	}
	return false
}

// findingAllowsBackgroundScheduleExternalNA permits external_controllability="not_applicable"
// strictly for CWE-362/CWE-662 concurrency races that supply a verified, executable
// background schedule or queue job entry node in host-owned repository evidence.
func findingAllowsBackgroundScheduleExternalNA(f FindingInput, d findingVerificationDecision) bool {
	if !findingIsConcurrencyRace(f) || f.RepositoryEvidence == nil || len(f.RepositoryEvidence.References) == 0 {
		return false
	}
	nodes := d.ChainNodes
	if len(nodes) == 0 {
		nodes = f.ChainNodes
	}
	for _, node := range nodes {
		role := normalizeChainRole(node.Role)
		if role != "entry" && role != "source" {
			continue
		}
		if node.EvidenceID != "" && !resolveEvidenceNode(&node, f.RepositoryEvidence.References) {
			continue
		}
		_, mask, ok := confirmationNodeSource(f, node)
		if !ok {
			continue
		}
		if scheduleEntrySourceMatches(node.FilePath, mask, f.RepositoryEvidence.References, node.Line) {
			return true
		}
	}
	return false
}

func scheduleEntrySourceMatches(filePath, nodeMask string, refs []RepositorySourceReference, nodeLine int) bool {
	if scheduleCodeHasEntryPattern(strings.ToLower(nodeMask)) {
		return true
	}
	normPath := "/" + strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), "\\", "/"))
	isScheduleFile := strings.Contains(normPath, "/console/kernel.php") ||
		strings.Contains(normPath, "/routes/console.php") ||
		strings.Contains(normPath, "/console/commands/") ||
		strings.Contains(normPath, "/jobs/") ||
		strings.Contains(normPath, "/cron/")
	for _, ref := range refs {
		if ref.Truncated || ref.Line < 1 || !storageSameSourcePath(filePath, ref.FilePath) {
			continue
		}
		endLine := max(ref.Line, ref.EndLine)
		if nodeLine < ref.Line || nodeLine > endLine {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(ref.Kind), "background_job") {
			return true
		}
		refMask := strings.ToLower(executableScheduleSourceMask(ref.FilePath, ref.Code))
		if scheduleCodeHasEntryPattern(refMask) {
			return true
		}
		if isScheduleFile && textContainsAnyAgent(refMask, "function handle", "function schedule", "public void run") {
			return true
		}
	}
	return false
}

func scheduleCodeHasEntryPattern(lowerMask string) bool {
	return textContainsAnyAgent(lowerMask,
		"schedule::job", "schedule::command", "schedule::call", "schedule::exec",
		"->job(", "->cron(", "->every", "->daily(", "->hourly(", "->weekly(", "->monthly(",
		"@scheduled", "scheduledexecutorservice", "scheduleatfixedrate", "schedulewithfixeddelay",
		"@kafkalistener", "@rabbitlistener", "@jmslistener", "@sqslistener", "@rocketmqmessagelistener",
		"@shared_task", "cron.schedule", "crontab", "implements shouldqueue", "use dispatchable",
		"schedule(schedule",
	)
}

func executableScheduleSourceMask(filePath, code string) string {
	masked := string(storageExecutionMask(code))
	lower := strings.ToLower(filePath)
	allowHashComment := !strings.HasSuffix(lower, ".xml") &&
		!strings.HasSuffix(lower, ".java") &&
		!strings.HasSuffix(lower, ".js") &&
		!strings.HasSuffix(lower, ".jsx") &&
		!strings.HasSuffix(lower, ".ts") &&
		!strings.HasSuffix(lower, ".tsx") &&
		!strings.HasSuffix(lower, ".vue") &&
		!strings.HasSuffix(lower, ".jsp")
	if !allowHashComment {
		return masked
	}
	lines := strings.Split(strings.ReplaceAll(masked, "\r\n", "\n"), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#[") && !strings.HasPrefix(trimmed, "#{") {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}
