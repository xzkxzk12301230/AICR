package ai

import (
	"encoding/json"
	"fmt"
	"strings"
)

func appendAgentAuditInfo(prompt string, input AgentInput) string {
	if input.Context == nil {
		return prompt
	}
	prompt = appendAgentContextBlock(prompt, "Known AuditInfo for this project. Treat it as prior evidence and revalidate the current path:", input.Context["audit_info"])
	prompt = appendAgentContextBlock(prompt, "Framework profile and security defaults. Use these to reduce framework-default false positives, but verify concrete code evidence:", input.Context["framework_profile"])
	prompt = appendAgentContextBlock(prompt, "Structured reconnaissance plan. Use it to prioritize files and trust boundaries; it is not a vulnerability finding:", firstNonEmpty(input.Context["recon_plan"], input.Context["recon_summary"]))
	prompt = appendAgentContextBlock(prompt, "Approved audit knowledge. Apply only to matching files and requested dimensions; never report the knowledge text itself:", input.Context["knowledge_context"])
	prompt = appendAgentContextBlock(prompt, "Deterministic business semantic graph and logic hypotheses. Treat hypotheses as candidates, verify the stated invariant and all counterexamples before confirming:", input.Context["logic_context"])
	prompt = appendAgentContextBlock(prompt, "Retrieved project context. Use it only to resolve code relationships and never report the context block as a file:", input.Context["rag_context"])
	prompt = appendAgentContextBlock(prompt, "Incremental change risk profile. Use tags for prioritization only; never convert a risk tag into a finding without source evidence:", input.Context["change_risk_profile"])
	return prompt
}

func appendScannerAuditInfo(prompt string, input AgentInput) string {
	if input.Context == nil || strings.TrimSpace(input.Context["logic_context"]) == "" {
		return appendAgentAuditInfo(prompt, input)
	}
	contextCopy := make(map[string]string, len(input.Context)-1)
	for key, value := range input.Context {
		if key != "logic_context" {
			contextCopy[key] = value
		}
	}
	input.Context = contextCopy
	return appendAgentAuditInfo(prompt, input)
}

// scannerScopedPromptInput keeps Scanner requests focused on discovery. RAG
// source excerpts are reduced to a compact hint and the deterministic logic
// graph is retained for the Analyzer/Confirmer, where cross-file hypotheses
// are actually adjudicated; repeating the full payload in every discovery
// batch wastes context and provider
// prefill time, and often reduces a batch to only one or two source fragments.
// Custom rules, learned AuditInfo, framework defaults, recon priorities and
// approved knowledge remain present under a dedicated stage budget.
func scannerScopedPromptInput(llm LLMAdapter, input AgentInput) AgentInput {
	if input.Context == nil {
		return input
	}
	scoped := input
	scoped.Context = cloneAgentContext(input.Context)
	scoped.Context["logic_context"] = ""
	if strings.TrimSpace(scoped.Context["recon_plan"]) != "" {
		scoped.Context["recon_summary"] = ""
	}
	totalBudget := max(768, AdapterPromptBudget(llm).MaxInput/8)
	remaining := totalBudget
	allocations := []struct {
		key     string
		percent int
	}{
		{"custom_rules", 28},
		{"audit_info", 18},
		{"framework_profile", 10},
		{"recon_plan", 18},
		{"knowledge_context", 14},
		{"change_risk_profile", 5},
		{"rag_context", 7},
	}
	for _, allocation := range allocations {
		value := strings.TrimSpace(scoped.Context[allocation.key])
		if value == "" {
			continue
		}
		limit := min(remaining, max(64, totalBudget*allocation.percent/100))
		scoped.Context[allocation.key] = TruncateTextToTokens(value, limit)
		remaining = max(0, remaining-EstimateTextTokens(scoped.Context[allocation.key]))
	}
	return scoped
}

// ScannerPromptContextTokenCounts returns the repeatable project-context cost
// before and after Scanner stage scoping. Source batch tokens are deliberately
// excluded so callers can measure prompt overhead without reading source text.
func ScannerPromptContextTokenCounts(llm LLMAdapter, input AgentInput) (original, scoped int) {
	scopedInput := scannerScopedPromptInput(llm, input)
	keys := []string{"custom_rules", "audit_info", "framework_profile", "recon_plan", "recon_summary", "knowledge_context", "rag_context", "change_risk_profile"}
	for _, key := range keys {
		original += EstimateTextTokens(input.Context[key])
		scoped += EstimateTextTokens(scopedInput.Context[key])
	}
	return original, scoped
}

func scannerBatchPathText(batch []string) string {
	paths := make([]string, 0, len(batch))
	seen := make(map[string]bool, len(batch))
	for _, source := range batch {
		firstLine := source
		if index := strings.IndexByte(firstLine, '\n'); index >= 0 {
			firstLine = firstLine[:index]
		}
		filePath := scannerInputPrimaryPath(firstLine)
		if filePath == "" || seen[filePath] {
			continue
		}
		seen[filePath] = true
		paths = append(paths, filePath)
	}
	return strings.Join(paths, "\n")
}

// scannerInputPrimaryPath returns the file a Scanner input is about: the
// "File:" header of a chunk, or the handler file of an entry slice.
func scannerInputPrimaryPath(firstLine string) string {
	firstLine = strings.TrimSpace(firstLine)
	if strings.HasPrefix(firstLine, "Entry slice:") {
		if index := strings.LastIndex(firstLine, "handler at "); index >= 0 {
			location := strings.TrimSpace(firstLine[index+len("handler at "):])
			if colon := strings.LastIndex(location, ":"); colon > 0 {
				location = location[:colon]
			}
			return location
		}
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(firstLine, "File:"))
}

// ScannerInputFingerprint identifies a Scanner input in batch checkpoints.
func ScannerInputFingerprint(value string) string { return scannerInputFingerprint(value) }

func scannerBatchPathList(batch []string) []string {
	paths := make([]string, 0, len(batch))
	seen := make(map[string]bool, len(batch))
	for _, source := range batch {
		firstLine := source
		if index := strings.IndexByte(firstLine, '\n'); index >= 0 {
			firstLine = firstLine[:index]
		}
		filePath := scannerInputPrimaryPath(firstLine)
		if filePath == "" || seen[filePath] {
			continue
		}
		seen[filePath] = true
		paths = append(paths, filePath)
	}
	return paths
}

func uniqueStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	result := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		result = append(result, item)
	}
	return result
}

func detectBatchSpecializedAuditInstructions(batch []string) string {
	joined := strings.ToLower(strings.Join(batch, "\n"))
	var sections []string

	// 1. 数据库/SQL 与持久化操作专项
	hasSQL := strings.Contains(joined, "select ") || strings.Contains(joined, "insert ") ||
		strings.Contains(joined, "update ") || strings.Contains(joined, "delete ") ||
		strings.Contains(joined, "db.") || strings.Contains(joined, "query") ||
		strings.Contains(joined, "sql") || strings.Contains(joined, "jdbctemplate") ||
		strings.Contains(joined, "mybatis") || strings.Contains(joined, "whereraw") ||
		strings.Contains(joined, "findby") || strings.Contains(joined, "gorm")
	if hasSQL {
		sections = append(sections, "【SQL 注入与 ORM 专项审计】\n"+
			"- 重点排查：字符串拼接 SQL、未参数化的动态条件（如 ORDER BY/GROUP BY/表名列名动态拼接）、MyBatis ${} 符号使用、Hibernate/JPA 原生 SQL 执行。\n"+
			"- 识别防御：检查是否使用了 PreparedStatement、参数化绑定（如 ?、#{param}）、ORM 强类型条件构造器；如已使用参数化绑定，严禁误报为 SQL 注入。")
	}

	// 2. 外部 HTTP/网络请求专项 (SSRF)
	hasNet := strings.Contains(joined, "http.") || strings.Contains(joined, "url") ||
		strings.Contains(joined, "fetch(") || strings.Contains(joined, "axios") ||
		strings.Contains(joined, "curl") || strings.Contains(joined, "requests.") ||
		strings.Contains(joined, "resttemplate") || strings.Contains(joined, "webclient") ||
		strings.Contains(joined, "httpclient") || strings.Contains(joined, "getforobject")
	if hasNet {
		sections = append(sections, "【SSRF 与外部请求专项审计】\n"+
			"- 重点排查：用户传入的 URL/IP/域名直接作为外部 HTTP 请求的目标；检查重定向时是否二次校验目标地址。\n"+
			"- 识别防御：检查是否存在内网私有地址（127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local）阻断、严格的合法协议/域名白名单或安全反向代理。")
	}

	// 3. 系统命令与文件操作专项 (RCE & Path Traversal)
	hasExec := strings.Contains(joined, "exec") || strings.Contains(joined, "command") ||
		strings.Contains(joined, "process") || strings.Contains(joined, "system(") ||
		strings.Contains(joined, "popen") || strings.Contains(joined, "child_process") ||
		strings.Contains(joined, "runtime.getruntime")
	hasFile := strings.Contains(joined, "open(") || strings.Contains(joined, "readfile") ||
		strings.Contains(joined, "writefile") || strings.Contains(joined, "fileinputstream") ||
		strings.Contains(joined, "filepath") || strings.Contains(joined, "path.join")
	if hasExec || hasFile {
		sections = append(sections, "【命令执行与路径穿越专项审计】\n"+
			"- 命令执行重点：用户输入是否流入 bash -c/sh -c/cmd.exe，或参数未做分割直接拼接；固定可执行程序且参数列表形式传参（argv array）为安全实现。\n"+
			"- 路径穿越重点：文件读写/下载/解压时，是否使用用户可控路径；校验是否对规范化路径（clean/resolve）强制限制在根目录白名单内，单纯的 basename/前缀判断不足以防御。")
	}

	// 4. API 路由与业务逻辑/越权专项 (BOLA / IDOR / 业务状态机)
	hasLogic := strings.Contains(joined, "controller") || strings.Contains(joined, "service") ||
		strings.Contains(joined, "requestmapping") || strings.Contains(joined, "getmapping") ||
		strings.Contains(joined, "postmapping") || strings.Contains(joined, "router") ||
		strings.Contains(joined, "order") || strings.Contains(joined, "pay") ||
		strings.Contains(joined, "user") || strings.Contains(joined, "role") ||
		strings.Contains(joined, "token") || strings.Contains(joined, "auth")
	if hasLogic {
		sections = append(sections, "【对象级授权（IDOR/BOLA）与业务逻辑专项审计】\n"+
			"- 水平/垂直越权：增删改查资源时，资源 ID 是否直接信任客户端传参，是否在数据库查询或切面中强制绑定当前登录用户上下文（如 userId/tenantId）。\n"+
			"- 关键业务状态：支付/退款/状态迁移是否严格依赖服务端当前状态校验和幂等锁，禁止前端驱动敏感状态跃迁；金额与折扣必须由服务端闭环计算。")
	}

	if len(sections) == 0 {
		return ""
	}
	return "本批次代码命中特定安全特征，请重点执行以下专项审计：\n" + strings.Join(sections, "\n\n")
}

func buildDynamicDefenseInventoryPrompt(context map[string]string, batch []string) string {
	if context == nil {
		return ""
	}
	reconRaw := firstNonEmpty(context["recon_plan"], context["recon_summary"])
	if strings.TrimSpace(reconRaw) == "" {
		return ""
	}
	var plan ReconPlan
	if err := json.Unmarshal([]byte(reconRaw), &plan); err != nil {
		return ""
	}
	var b strings.Builder
	// 1. 全局防御基线事实
	if len(plan.SecurityControls) > 0 || len(plan.TrustBoundaries) > 0 || len(plan.Frameworks) > 0 {
		b.WriteString("【全局防御基线清单（由前期侦查确认，作为分析事实先验）】\n")
		if len(plan.Frameworks) > 0 {
			b.WriteString(fmt.Sprintf("- 识别框架体系: %s\n", strings.Join(plan.Frameworks, ", ")))
		}
		if len(plan.SecurityControls) > 0 {
			b.WriteString(fmt.Sprintf("- 已识别全局安全机制/过滤器: %s\n", strings.Join(plan.SecurityControls, "; ")))
		}
		if len(plan.TrustBoundaries) > 0 {
			b.WriteString(fmt.Sprintf("- 信任边界与隔离策略: %s\n", strings.Join(plan.TrustBoundaries, "; ")))
		}
		b.WriteString("审计提示：若上述机制已全局覆盖本批次路由或操作，请优先核实防护有效性，勿盲目报告基础注入漏洞；仅在发现明确绕过点或配置排除分支时上报。\n")
	}

	// 2. 检查本批次是否命中对外入口（Entrypoint）
	batchPaths := scannerBatchPathList(batch)
	var matchedEntrypoints []string
	for _, path := range batchPaths {
		lowerPath := strings.ToLower(path)
		for _, ep := range plan.EntryPoints {
			if strings.Contains(lowerPath, strings.ToLower(ep)) || strings.Contains(strings.ToLower(ep), lowerPath) {
				matchedEntrypoints = append(matchedEntrypoints, ep)
			}
		}
		if strings.Contains(lowerPath, "controller") || strings.Contains(lowerPath, "router") || strings.Contains(lowerPath, "api") || strings.Contains(lowerPath, "handler") {
			matchedEntrypoints = append(matchedEntrypoints, path)
		}
	}
	if len(matchedEntrypoints) > 0 {
		matchedEntrypoints = uniqueStrings(matchedEntrypoints)
		if len(matchedEntrypoints) > 5 {
			matchedEntrypoints = matchedEntrypoints[:5]
		}
		b.WriteString(fmt.Sprintf("\n【对外入口端点定位（Source 追踪起点）】\n本批次代码包含工程对外交互入口：%s\n请将该入口接收的外部入参作为污点源（Source），主动向内追踪数据流，排查输入验证与权限边界。\n", strings.Join(matchedEntrypoints, ", ")))
	}

	return strings.TrimSpace(b.String())
}

func appendAgentReportContext(prompt string, input AgentInput) string {
	if input.Context == nil {
		return prompt
	}
	prompt = appendAgentContextBlock(prompt, "Structured reconnaissance plan for report scope:", firstNonEmpty(input.Context["recon_plan"], input.Context["recon_summary"]))
	prompt = appendAgentContextBlock(prompt, "Incremental change risk profile for report prioritization only:", input.Context["change_risk_profile"])
	return prompt
}

func appendReconPlanningContext(prompt string, input AgentInput) string {
	if input.Context == nil {
		return prompt
	}
	prompt = appendAgentContextBlock(prompt, "Detected framework profile:", input.Context["framework_profile"])
	prompt = appendAgentContextBlock(prompt, "Incremental change risk profile:", input.Context["change_risk_profile"])
	prompt = appendAgentContextBlock(prompt, "Knowledge packs already admitted for this scan. Return relevant IDs in knowledge_pack_hints:", input.Context["knowledge_pack_ids"])
	return prompt
}

func appendAgentContextBlock(prompt, heading, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(prompt, value) {
		return prompt
	}
	return strings.TrimSpace(prompt) + "\n\n" + heading + "\n" + value + "\n"
}

func renderAgentPrompt(input AgentInput, key, fallback string, values map[string]string) string {
	prompt := fallback
	if input.Context != nil {
		if template := strings.TrimSpace(input.Context[key]); template != "" {
			prompt = renderPromptTemplate(template, values)
		}
	}
	if key == "prompt.analyzer" || key == "prompt.confirmer" {
		for _, field := range []string{"finding_json", "findings_json"} {
			if value := values[field]; value != "" && !strings.Contains(prompt, value) {
				prompt += "\n\nImmutable candidate and repository evidence:\n" + value
			}
		}
	}
	return appendAgentOutputContract(prompt, key, input)
}

func findingLanguageInstruction(input AgentInput) string {
	if outputLanguage(input) == "en-US" {
		return "Write the vulnerability title, category, description, remediation suggestion, verification method, and verification reason in English. Keep code, identifiers, paths, CWE/CVE IDs, and API names unchanged."
	}
	return "漏洞名称、分类、漏洞描述、修复建议、验证方式和验证结论的说明文字必须使用简体中文。JSON 字段名和枚举值（如 verification_status、confirmed、rejected、needs_review、proven、effective）严格遵守输出契约，不翻译。代码、变量名、函数名、路径以及 CWE/CVE 编号保持原样。"
}

func strictTaintVerificationInstruction() string {
	return `AICR strict traditional-taint verification rules (mandatory):
- These four-field Source/Propagation/Sink rules apply to traditional taint candidates, including CWE-601 redirects even when discovered by logic_semantic. For actual business-logic candidates follow the BUSINESS-LOGIC EVIDENCE CONTRACT and do not force a synthetic taint chain. A URL prefix bypass requires a concrete destination that satisfies the supplied check but changes the effective origin; an arbitrary external URL is not a valid counterexample to startsWith(origin).
- Intrinsic weaknesses such as weak/broken cryptography, hard-coded credentials or keys, cleartext keyset/storage, sensitive logging, disabled certificate/cookie/security flags, and other directly visible unsafe configuration do not require attacker-controlled input or variable propagation. For those candidates, prove or disprove the exact unsafe primitive/configuration and any effective defense; external_controllability and variable_connectivity may be unknown without preventing confirmation.
- Code-SAG data is a candidate graph slice, not proof of a vulnerability.
- For plaintext-at-rest claims inspect the exact Eloquent model encrypted casts, Attribute::make set callback and setXAttribute mutators (request persistence_mapping evidence if missing). Passing a plaintext field into Model::create is not itself proof of plaintext storage; hidden is not encryption, a matching encrypt() setter is a defense, and raw writes may bypass it.
- Keep source evidence scoped to the exact method: a neighbouring JDBC parameterized method or encoder cannot protect a different concatenating method. Demo/test intent and a method named protected do not neutralize an executable flaw; report deployment preconditions separately.
- Merely finding both a Source and a Sink does not prove that the source variable reaches the sink.
- Answer the four fields independently: external_controllability, variable_connectivity, dangerous_call, and defense_effectiveness. Each answer must be supported by exact supplied statements.
- confirmed requires external_controllability=proven, variable_connectivity=proven, dangerous_call=proven, and defense_effectiveness=absent or bypassable.
- rejected is required when any of the first three points is disproven, when defense_effectiveness=effective, or when complete local repository evidence still does not establish propagation.
- needs_review is required when material LOCAL source/configuration is still missing or the selected source was not fully covered. Supply evidence_requests with the exact caller, callee, mapper, policy, configuration or source path/line to inspect. A failed or incomplete lookup is unknown, not proof of safety.
- Use cross_repository, external_service, reflection_target, or runtime_configuration in missing_evidence only for a concrete boundary genuinely outside the selected repository. A local caller or local configuration class is never cross_repository or runtime_configuration merely because it was absent from one excerpt.
- Do not use generic reasons such as "cannot confirm", "insufficient evidence", or "manual review required". Name the exact local request or concrete external gap; reject only when supplied source-backed evidence disproves the path or defense.`
}

func appendAgentOutputContract(prompt, key string, input AgentInput) string {
	prompt = strings.TrimSpace(prompt)
	language := findingLanguageInstruction(input)
	switch key {
	case "prompt.scanner":
		return prompt + "\n\n" + scannerSourceRoleInstruction + `

AICR scanner discovery output contract (mandatory and higher priority than earlier formatting examples):
- ` + language + `
- This stage only discovers evidence-backed candidates. Prioritize exact file_path, original line_number, concrete vulnerability identity, description, data_flow, function_code, CWE, confidence, scanner, and tool_rule_id.
- Keep suggestion concise. Leave fix_code, poc, poc_code, poc_description, and poc_steps empty in scanner output; the analyzer and confirmer generate remediation and verification material only after the candidate survives chain validation.
- Never use none, null, nil, unknown, undefined, N/A, General, Generic, Security, Security issue, Security vulnerability, No vulnerability, 无漏洞, 不存在漏洞, 通用问题, 安全漏洞, 安全风险, or similar placeholders as title, category, description, source, or sink. If code is safe, return no candidate.
- title/category must contain a human-readable weakness name; a bare CWE ID is metadata, not a vulnerability name.
- title, category, and vulnerability_type must use the standardized Simplified Chinese weakness name even when the surrounding task language is English. Keep technical acronyms such as SQL, XSS, SSRF, XXE, NoSQL, and LDAP, but pair them with a Chinese weakness term.
- title/category must name the weakness itself (for example SQL 注入、访问控制缺陷、敏感信息泄露). Never use a remediation action such as 修复授权/add validation, a scanner name, or a long scenario sentence as the vulnerability name. The scanner field is provenance supplied by AICR and must not be invented or renamed.
- For traditional taint candidates, chain_nodes must identify only concrete source, propagation, and sink statements present in the supplied code. Intrinsic weak-cryptography, hard-coded-secret, cleartext-storage, cookie/security-flag, and directly visible configuration candidates instead require the exact unsafe statement in code_snippet/function_code and must not invent a source/sink chain. Node names must be real variables or callable functions, never Security/source/sink placeholders. Do not invent a source, sink, repair, or proof.`
	case "prompt.analyzer":
		return prompt + `

AICR finding output contract (mandatory and higher priority than earlier formatting examples):
- ` + language + `
- Never use none, null, nil, unknown, undefined, N/A, General, Generic, Security, Security issue, Security vulnerability, No vulnerability, 无漏洞, 不存在漏洞, 通用问题, 安全漏洞, 安全风险, or similar placeholders as title, category, description, source, or sink. A safe-code conclusion must be returned as rejected verification, never as a finding title.
- title/category must contain a human-readable weakness name in the requested language; a bare CWE ID is metadata, not a vulnerability name.
- Regardless of the surrounding response language, title, category, and vulnerability_type must use the standardized Simplified Chinese weakness name. Technical acronyms may remain only as part of a Chinese name, for example SQL 注入 or 跨站脚本（XSS）.
- Preserve the supplied scanner provenance. Never invent scanner labels such as AICR_Scan. Keep title/category as the weakness name itself, not a remediation action or a narrative scenario.
- Return the structured detail fields when evidence exists: vulnerability_type, source, sink, source_variable, function_name, class_name, code_snippet, code_context, verification_method, ai_explanation, poc_code, poc_description, poc_steps, references, cvss_score, cvss_vector, and tags. Preserve identifiers exactly and leave unsupported optional fields empty instead of inventing them.
- For traditional taint findings, chain_nodes must identify the concrete source variable (role=source), each real propagation/transform function (role=propagation), and the final dangerous execution function (role=sink). For intrinsic weak-cryptography, hard-coded-secret, cleartext-storage, cookie/security-flag, and directly visible configuration findings, prove the exact unsafe statement in code_snippet/function_code and do not manufacture a source/sink chain. For logic_semantic/business-logic candidates, use the logic contract roles entry, subject, object, guard, state_check, effect, commit; do not force an artificial source/sink chain. Every returned node needs its real variable/function name, file_path, line, and source statement in evidence. Never use Security/source/sink as a node name and do not invent a source, sink, guard, or effect.
- poc is a safe and reproducible verification method for developers and security reviewers, not merely an exploit script. Include prerequisites, exact request/input or test call, a normal safe-control input, the expected vulnerable observation, and the expected observation after the fix. An executable fenced block is optional. Do not perform destructive operations or access external networks.
- fix_code must be based on function_code and contain the complete fixed function/method/configuration block. It must materially change the vulnerable statement, preserve the original signature and surrounding behavior, and be directly copyable. Return code only: never repeat the original source with an AICR comment, never return pseudocode, and never provide only advice.` + "\n\n" + strictTaintVerificationInstruction() + "\n\n" + repositoryReviewInstruction(input)
	case "prompt.confirmer":
		return prompt + `

AICR confirmation output contract (mandatory and higher priority than earlier formatting examples):
- ` + language + `
- Return exactly one concise JSON object containing only verification_status, verification_reason, missing_evidence, evidence_requests, external_controllability, variable_connectivity, dangerous_call, defense_effectiveness, and chain_nodes.
- Do not echo or rewrite the original finding, source code, data_flow, fix_code, poc, title, description, file_path, or line_number.
- verification_status must be confirmed, rejected, or needs_review. verification_reason must state the concrete supplied evidence or the exact missing evidence.
- Traditional taint chain_nodes may only identify supplied source, propagation, sink, defense statements. Logic candidates may only use supplied entry, subject, object, guard, state_check, effect, commit statements. Keep at most 12 nodes and never invent code.` + "\n\n" + strictTaintVerificationInstruction() + "\n\n" + repositoryReviewInstruction(input)
	case "prompt.reporter", "prompt.recon":
		return prompt + "\n\nOutput language requirement: " + language
	default:
		return prompt
	}
}

func renderPromptTemplate(template string, values map[string]string) string {
	rendered := template
	for key, value := range values {
		rendered = strings.ReplaceAll(rendered, "{{"+key+"}}", value)
		rendered = strings.ReplaceAll(rendered, "{"+key+"}", value)
	}
	return rendered
}
