package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
)

// PerspectiveUnitPrefix marks progress of the category-perspective re-audit.
// It reports through the Scanner agent but has its own request count, so the
// host must not show it as source-chunk progress.
const PerspectiveUnitPrefix = "perspective/"

// Perspective passes re-audit high-value inputs with category-specific
// prompts. The scan service decides deterministically which inputs deserve
// them (entry slices, sources whose sink model matched a category) and puts
// that plan in the agent context; the Scanner runs one focused request per
// (input, vulnerability family, sample) at a moderate temperature and unions
// the results with the primary pass. Every perspective finding still goes
// through the Analyzer, blind Confirmer and deterministic gates: the extra
// recall costs verification work, not precision.

// ScannerPerspectivePlanContextKey carries the JSON ScannerPerspectivePlan.
const ScannerPerspectivePlanContextKey = "scanner_perspective_plan"

const (
	TagPerspectivePrefix = "perspective:"
	// TagPerspectiveOnly marks candidates the generalist pass did not produce.
	TagPerspectiveOnly = "perspective_only"
)

type ScannerPerspectivePlan struct {
	Samples     int     `json:"samples"`
	Temperature float64 `json:"temperature"`
	MaxRequests int     `json:"max_requests"`
	// Inputs maps a scanner input fingerprint to the vulnerability categories
	// deterministic signals found in it, in priority order.
	Inputs []ScannerPerspectiveInput `json:"inputs"`
}

type ScannerPerspectiveInput struct {
	Fingerprint string   `json:"fingerprint"`
	Categories  []string `json:"categories"`
	Reason      string   `json:"reason,omitempty"` // entry_slice | sink_model
}

type scannerPerspective struct {
	ID         string
	Title      string
	CWEs       string
	Categories []string
	Checklist  string
}

// Families group the security-model categories so one request covers sinks
// that share a defense (all query languages are neutralized by binding, all
// file APIs by canonical-root checks, ...).
var scannerPerspectives = []scannerPerspective{
	{ID: "query_injection", Title: "查询注入（SQL/NoSQL/LDAP/XPath）", CWEs: "CWE-89, CWE-943, CWE-90, CWE-643",
		Categories: []string{"sql_injection", "nosql_injection", "ldap_injection", "xpath_injection"},
		Checklist: "- 字符串拼接/格式化进入查询；ORDER BY、表名、列名、LIMIT 等无法参数化的位置；MyBatis ${}、JPA/Hibernate 原生查询、Laravel whereRaw/DB::raw、Sequelize literal、Mongo $where/聚合管道中的用户对象。\n" +
			"- 已使用 ?/#{}/命名参数绑定或强类型条件构造器的位置是安全的，不要报告；白名单映射后的排序字段是安全的。"},
	{ID: "code_execution", Title: "命令与代码执行（命令注入/代码注入/模板注入/表达式注入）", CWEs: "CWE-78, CWE-94, CWE-1336, CWE-917",
		Categories: []string{"command_injection", "code_injection", "template_injection", "expression_injection"},
		Checklist: "- 外部输入进入 sh -c/cmd /c、Runtime.exec(String)、ProcessBuilder 的 shell 包装、child_process.exec、os.system/subprocess(shell=True)、eval/new Function/vm、SpEL/OGNL/MVEL/EL、模板引擎的模板字符串本身。\n" +
			"- 固定可执行文件 + argv 数组传参且参数不以 - 开头可控时通常安全；注意参数注入（如 git/tar/curl 的选项注入）。"},
	{ID: "file_access", Title: "文件访问（路径遍历/任意文件读写/压缩包穿越/不安全上传）", CWEs: "CWE-22, CWE-23, CWE-73, CWE-434",
		Categories: []string{"path_traversal", "file_upload", "zip_slip", "arbitrary_file"},
		Checklist: "- 用户可控的文件名/路径进入 File/Paths/open/readFile/sendFile/download/解压条目名/存储对象键。\n" +
			"- 只有规范化（canonical/realpath/Clean）后再校验仍位于根目录内才是有效防御；仅 basename、仅替换 ../、仅前缀字符串判断、先校验后规范化都不充分。上传需检查类型/魔数/大小/存储位置是否可执行。"},
	{ID: "outbound_request", Title: "服务端请求（SSRF/开放重定向）", CWEs: "CWE-918, CWE-601",
		Categories: []string{"ssrf", "open_redirect"},
		Checklist: "- 用户可控的 URL/主机/端口/协议进入 HTTP 客户端、URL.openStream、图片/文件抓取、Webhook、redirect/Location。\n" +
			"- 有效防御：协议+主机白名单，或解析后的 IP 拒绝内网/回环/链路本地/元数据地址且对重定向逐跳校验；startsWith/contains 主机判断、仅校验首次解析（DNS rebinding）都不充分。"},
	{ID: "output_injection", Title: "输出注入（XSS/响应拆分/日志注入）", CWEs: "CWE-79, CWE-113, CWE-117",
		Categories: []string{"xss", "response_splitting", "log_injection"},
		Checklist: "- 外部或持久化数据进入 innerHTML/v-html/dangerouslySetInnerHTML/|safe/{!! !!}/th:utext/<%- %>、拼接 HTML 字符串的响应、href/src/style/事件属性、内联脚本、响应头。\n" +
			"- 自动转义模板中的普通插值是安全的；但 URL 协议（javascript:）、属性上下文、脚本上下文不受 HTML 转义保护。JSON 响应（application/json）本身不是 XSS。"},
	{ID: "parser_trust", Title: "不可信数据解析（反序列化/XXE）", CWEs: "CWE-502, CWE-611",
		Categories: []string{"deserialization", "xxe"},
		Checklist: "- 外部字节进入 ObjectInputStream.readObject、XMLDecoder、Hessian/Kryo、fastjson autoType/Jackson 默认类型、pickle/yaml.load/unserialize/Marshal.load。\n" +
			"- XML 解析器（DocumentBuilder/SAXParser/XMLInputFactory/TransformerFactory/lxml）未禁用 DTD 与外部实体时接收外部 XML。已设置 disallow-doctype-decl 或 FEATURE_SECURE_PROCESSING 等不要报告。"},
	{ID: "access_control", Title: "访问控制（越权/IDOR/缺失授权）", CWEs: "CWE-639, CWE-862, CWE-863, CWE-285",
		Categories: []string{"authorization", "object_authorization", "authentication"},
		Checklist: "- 按客户端传入的 ID 读写/删除对象时，查询或后续校验是否绑定当前用户/租户/角色；管理接口是否有功能级授权；批量接口与导出接口是否复用了单对象校验。\n" +
			"- 只有在本单元能看到入口与数据访问而看不到任何绑定或授权判断时才报告；若授权可能在全局拦截器/切面中，写明缺失证据并降低 confidence。"},
}

var scannerPerspectiveVariants = []string{
	"自 Source 正向追踪：从本单元每个外部输入（请求参数、请求体、路径变量、请求头、消息体、文件内容）出发，逐条跟随赋值、字段写入、函数调用与返回值，直到到达本类危险操作或被有效净化。",
	"自 Sink 逆向回溯：先列出本单元所有本类危险操作，再对每个危险参数逐步向上回溯其来源，判断是否可由外部控制、中途是否经过有效防御。",
	"绕过视角：假设已有校验存在，重点寻找校验不完整、仅部分分支校验、校验与使用不是同一变量、先校验后转换（解码/规范化/类型转换）、框架默认值导致的绕过。",
}

func perspectiveForCategory(category string) (scannerPerspective, bool) {
	category = strings.ToLower(strings.TrimSpace(category))
	for _, perspective := range scannerPerspectives {
		for _, member := range perspective.Categories {
			if member == category {
				return perspective, true
			}
		}
	}
	return scannerPerspective{}, false
}

// perspectiveMatchesFinding keeps a focused pass on topic: a query-injection
// pass that also reports a hard-coded key adds noise the generalist pass owns.
func perspectiveMatchesFinding(perspective scannerPerspective, finding FindingInput) bool {
	text := strings.ToLower(strings.Join([]string{finding.CWE, finding.Category, finding.VulnerabilityType, finding.Title}, " "))
	for _, cwe := range strings.Split(perspective.CWEs, ",") {
		cwe = strings.ToLower(strings.TrimSpace(cwe))
		if cwe != "" && containsCWEToken(text, cwe) {
			return true
		}
	}
	keywords := map[string][]string{
		"query_injection":  {"sql", "nosql", "ldap", "xpath", "查询注入"},
		"code_execution":   {"command", "命令", "code injection", "代码注入", "template injection", "模板注入", "ssti", "expression", "表达式", "rce"},
		"file_access":      {"path traversal", "路径", "directory traversal", "zip slip", "upload", "上传", "arbitrary file", "任意文件"},
		"outbound_request": {"ssrf", "服务端请求", "redirect", "重定向"},
		"output_injection": {"xss", "跨站脚本", "response splitting", "响应拆分", "crlf", "log injection", "日志注入"},
		"parser_trust":     {"deserializ", "反序列化", "xxe", "外部实体"},
		"access_control":   {"idor", "bola", "越权", "authorization", "授权", "access control", "访问控制"},
	}
	return textContainsAnyAgent(text, keywords[perspective.ID]...)
}

// containsCWEToken matches "cwe-89" without matching "cwe-893".
func containsCWEToken(text, cwe string) bool {
	for offset := 0; ; {
		index := strings.Index(text[offset:], cwe)
		if index < 0 {
			return false
		}
		end := offset + index + len(cwe)
		if end >= len(text) || text[end] < '0' || text[end] > '9' {
			return true
		}
		offset = end
	}
}

func scannerPerspectivePlanFromInput(input AgentInput) (ScannerPerspectivePlan, bool) {
	if input.Context == nil {
		return ScannerPerspectivePlan{}, false
	}
	raw := strings.TrimSpace(input.Context[ScannerPerspectivePlanContextKey])
	if raw == "" {
		return ScannerPerspectivePlan{}, false
	}
	var plan ScannerPerspectivePlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil || len(plan.Inputs) == 0 {
		return ScannerPerspectivePlan{}, false
	}
	plan.Samples = min(len(scannerPerspectiveVariants), max(1, plan.Samples))
	if plan.MaxRequests <= 0 {
		plan.MaxRequests = 200
	}
	if plan.Temperature < 0 || plan.Temperature > 1 {
		plan.Temperature = 0.4
	}
	return plan, true
}

type perspectivePassContextKey struct{}

func perspectivePassWrapped(ctx context.Context) bool {
	wrapped, _ := ctx.Value(perspectivePassContextKey{}).(bool)
	return wrapped
}

type scannerPerspectiveUnit struct {
	input            string
	inputFingerprint string
	perspective      scannerPerspective
	sample           int
	fingerprint      string
}

func perspectiveGroupKey(unit scannerPerspectiveUnit) string {
	inFP := strings.TrimSpace(unit.inputFingerprint)
	if inFP == "" {
		inFP = scannerInputFingerprint(unit.input)
	}
	return unit.perspective.ID + "|" + inFP
}

func isPerspectiveTransientFailure(err error) bool {
	if err == nil {
		return false
	}
	if isTransientLLMError(err) || isTransientStreamTransportError(err) || IsRetryableGatewayError(err) || isProviderRequestTimeout(err) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "perspective response truncated")
}

// perspectiveUnitFingerprint identifies a completed perspective request in
// scanner checkpoints. It never collides with a primary input fingerprint.
func perspectiveUnitFingerprint(inputFingerprint, perspectiveID string, sample int) string {
	return scannerInputFingerprint(fmt.Sprintf("perspective-v1|%s|%s|%d", inputFingerprint, perspectiveID, sample))
}

func planScannerPerspectiveUnits(input AgentInput, plan ScannerPerspectivePlan) ([]scannerPerspectiveUnit, int) {
	byFingerprint := make(map[string]string, len(input.Files))
	for _, fileInput := range input.Files {
		byFingerprint[scannerInputFingerprint(fileInput)] = fileInput
	}
	units := make([]scannerPerspectiveUnit, 0)
	dropped := 0
	// Sample-major order: under a request cap every planned (input, family)
	// gets its first sample before any gets a second one.
	for sample := 0; sample < plan.Samples; sample++ {
		for _, planned := range plan.Inputs {
			fileInput, ok := byFingerprint[planned.Fingerprint]
			if !ok {
				continue
			}
			seen := map[string]bool{}
			for _, category := range planned.Categories {
				perspective, ok := perspectiveForCategory(category)
				if !ok || seen[perspective.ID] {
					continue
				}
				seen[perspective.ID] = true
				if len(units) >= plan.MaxRequests {
					dropped++
					continue
				}
				units = append(units, scannerPerspectiveUnit{
					input: fileInput, inputFingerprint: planned.Fingerprint, perspective: perspective, sample: sample,
					fingerprint: perspectiveUnitFingerprint(planned.Fingerprint, perspective.ID, sample),
				})
			}
		}
	}
	return units, dropped
}

const scannerPerspectiveOutputContract = `输入代码每行带有 Line N | 或 Line 文件:N | 前缀；file_path 与 line_number 必须使用该前缀中的原始文件与行号。
请以 JSON 数组（或 {"findings": [...]} JSON 对象）返回，每项包含: file_path, line_number, severity, dimension, category, title, description, data_flow, function_code, suggestion, cwe, confidence, chain_nodes, missing_evidence。没有问题时返回 [] 或 {"findings": []}。
data_flow 必须写成 "Source: <实际代码> in <函数> (line N) → Propagation: <实际代码> (line N) → Sink: <实际代码> (line N)"，每步包含源码中的实际语句。
confidence 取 0 到 1；证据完整取 0.7 以上，链路可疑但缺少调用方/全局配置等证据时取 0.3-0.5 并在 missing_evidence 中写明缺什么。
不要生成 fix_code、poc 等字段。`

func buildCompactScannerPerspectivePrompt(input AgentInput, unit scannerPerspectiveUnit, samples int) string {
	if dimensions := strings.TrimSpace(input.Context["dimensions"]); dimensions != "" && !strings.Contains(dimensions, "security") {
		return ""
	}
	var prompt strings.Builder
	fmt.Fprintf(&prompt, "你是专注于%s的代码安全审计专家。本次只审计这一类问题（%s）；其他类型已由通用扫描覆盖，不要报告。\n\n", unit.perspective.Title, unit.perspective.CWEs)
	fmt.Fprintf(&prompt, "审计方法（第 %d/%d 视角）：%s\n\n", unit.sample+1, max(1, samples), scannerPerspectiveVariants[unit.sample%len(scannerPerspectiveVariants)])
	prompt.WriteString("本类检查要点：\n" + unit.perspective.Checklist + "\n\n")
	prompt.WriteString("规则：只报告本单元中有具体代码证据的问题；存在有效防御时不要报告；不要因函数名或变量名臆测。请保持 description 与 suggestion 精炼，直接输出完整闭合的 JSON（无问题返回 [] 或 {\"findings\": []}）。\n\n")
	prompt.WriteString(scannerPerspectiveOutputContract)
	return appendAgentContextBlock(prompt.String(), "Source unit to audit:", unit.input)
}

func normalizeEmptyPerspectiveJSONResponse(raw string) string {
	trimmed := strings.TrimSpace(extractJSON(raw))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return raw
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(trimmed), &obj) != nil || len(obj) != 1 {
		return raw
	}
	findingsRaw, ok := obj["findings"]
	if !ok {
		return raw
	}
	var items []json.RawMessage
	if json.Unmarshal(findingsRaw, &items) == nil && items != nil && len(items) == 0 {
		return "[]"
	}
	return raw
}

func buildScannerPerspectivePrompt(input AgentInput, unit scannerPerspectiveUnit, samples int) string {
	if dimensions := strings.TrimSpace(input.Context["dimensions"]); dimensions != "" && !strings.Contains(dimensions, "security") {
		// Perspectives are security-only; the scan service does not plan them
		// for other dimensions, this guards custom contexts.
		return ""
	}
	var prompt strings.Builder
	fmt.Fprintf(&prompt, "你是专注于%s的代码安全审计专家。本次只审计这一类问题（%s）；其他类型已由通用扫描覆盖，不要报告。\n\n", unit.perspective.Title, unit.perspective.CWEs)
	fmt.Fprintf(&prompt, "审计方法（第 %d/%d 视角）：%s\n\n", unit.sample+1, samples, scannerPerspectiveVariants[unit.sample%len(scannerPerspectiveVariants)])
	prompt.WriteString("本类检查要点：\n" + unit.perspective.Checklist + "\n\n")
	prompt.WriteString("规则：只报告本单元中有具体代码证据的问题；存在有效防御时不要报告；不要因函数名或变量名臆测。\n\n")
	prompt.WriteString(scannerPerspectiveOutputContract)
	text := prompt.String()
	if profile, ok := ParseDefenseProfile(input.Context["defense_profile_json"]); ok {
		if rendered := profile.Render(unit.perspective.Categories, 16); rendered != "" {
			text = appendAgentContextBlock(text, "Project defense profile for this vulnerability family:", defenseProfileInstruction+"\n"+rendered)
		}
	}
	if inventory := buildDynamicDefenseInventoryPrompt(input.Context, []string{unit.input}); inventory != "" {
		text = appendAgentContextBlock(text, "Project global defense inventory & entrypoint mapping (项目全局防御基线与入口定位):", inventory)
	}
	return appendAgentContextBlock(text, "Source unit to audit:", unit.input)
}

type scannerPerspectiveResult struct {
	unit     scannerPerspectiveUnit
	findings []FindingInput
	err      error
	skipped  string
}

// executeWithPerspectives runs the primary pass, then the planned perspective
// requests, and returns the union.
func (a *ScannerAgent) executeWithPerspectives(ctx context.Context, input AgentInput, plan ScannerPerspectivePlan) (*AgentOutput, error) {
	ctx = context.WithValue(ctx, perspectivePassContextKey{}, true)
	output, err := a.Execute(ctx, input)
	if err != nil || output == nil {
		return output, err
	}
	units, dropped := planScannerPerspectiveUnits(input, plan)
	pending := make([]scannerPerspectiveUnit, 0, len(units))
	groupSucceeded := make(map[string]int, len(units))
	resumed := 0
	for _, unit := range units {
		if input.ScannerCompletedInputs[unit.fingerprint] {
			resumed++
			groupSucceeded[perspectiveGroupKey(unit)]++
			continue
		}
		pending = append(pending, unit)
	}
	stats := map[string]interface{}{
		"policy": "scanner-perspectives-v1", "samples": plan.Samples, "temperature": plan.Temperature,
		"planned_requests": len(units), "dropped_by_request_cap": dropped, "resumed_requests": resumed,
	}
	if output.Metadata == nil {
		output.Metadata = map[string]interface{}{}
	}
	if len(pending) == 0 {
		output.Metadata["perspective_passes"] = stats
		return output, nil
	}

	primary := make(map[string]bool, len(output.Findings))
	for _, finding := range output.Findings {
		primary[agentFindingIdentity(finding)] = true
	}
	results := make([]scannerPerspectiveResult, len(pending))
	workers := min(max(1, input.WorkerLimit), len(pending))
	jobs := make(chan int)
	var progressMu sync.Mutex
	completed, failed := 0, 0
	var wait sync.WaitGroup
	wait.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer wait.Done()
			for index := range jobs {
				result := a.runPerspectiveUnit(ctx, input, pending[index], plan)
				for i := range result.findings {
					identity := agentFindingIdentity(result.findings[i])
					result.findings[i].Tags = mergeUniqueFindingStrings(result.findings[i].Tags, []string{TagPerspectivePrefix + pending[index].perspective.ID})
					if !primary[identity] {
						result.findings[i].Tags = mergeUniqueFindingStrings(result.findings[i].Tags, []string{TagPerspectiveOnly})
					}
				}
				results[index] = result
				progressMu.Lock()
				status := "completed"
				message := "scanner perspective pass completed"
				if result.err != nil {
					failed++
					status, message = "failed", "scanner perspective pass failed: "+result.err.Error()
				} else {
					completed++
				}
				// Only completed units are checkpointed (with their findings) so a
				// resumed scan neither repeats nor loses them.
				emitAgentProgress(input, AgentProgress{
					Agent: AgentScanner, UnitID: fmt.Sprintf(PerspectiveUnitPrefix+"%s/%d/%03d", pending[index].perspective.ID, pending[index].sample+1, index+1),
					UnitIndex: index + 1, UnitTotal: len(pending), Status: status,
					InputFingerprints: []string{pending[index].fingerprint}, Findings: append([]FindingInput(nil), result.findings...),
					PlannedInputs: len(pending), CompletedInputs: completed, FailedInputs: failed, Message: message,
				})
				progressMu.Unlock()
			}
		}()
	}
	for index := range pending {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			wait.Wait()
			return nil, ctx.Err()
		}
	}
	close(jobs)
	wait.Wait()

	newCandidates := map[string]string{} // identity -> first family that found it
	votes := map[string]map[int]bool{}
	var errorsSample []string
	failedGroups := make(map[string]bool)
	allFailuresTransient := true
	for _, result := range results {
		if result.err != nil {
			if IsFatalLLMProviderError(result.err) {
				return nil, fmt.Errorf("扫描 Agent 专项视角检测到 LLM 认证或授权失败，已终止扫描：%w", result.err)
			}
			failedGroups[perspectiveGroupKey(result.unit)] = true
			if !isPerspectiveTransientFailure(result.err) {
				allFailuresTransient = false
			}
			if len(errorsSample) < 5 {
				errorsSample = append(errorsSample, fmt.Sprintf("%s#%d：%v", result.unit.perspective.ID, result.unit.sample+1, result.err))
			}
			continue
		}
		groupSucceeded[perspectiveGroupKey(result.unit)]++
		for _, finding := range result.findings {
			identity := agentFindingIdentity(finding)
			if votes[identity] == nil {
				votes[identity] = map[int]bool{}
			}
			votes[identity][result.unit.sample] = true
			if _, seen := newCandidates[identity]; !primary[identity] && !seen {
				newCandidates[identity] = result.unit.perspective.ID
			}
		}
		output.Findings = mergeAgentFindingSets(output.Findings, result.findings)
	}
	familyCounts := map[string]int{}
	for _, family := range newCandidates {
		familyCounts[family]++
	}
	agreed := 0
	for _, sampled := range votes {
		if len(sampled) > 1 {
			agreed++
		}
	}
	added := len(newCandidates)
	stats["completed_requests"] = completed
	stats["failed_requests"] = failed
	stats["new_candidates"] = added
	stats["new_candidates_by_family"] = familyCounts
	stats["multi_sample_agreement"] = agreed
	if len(errorsSample) > 0 {
		sort.Strings(errorsSample)
		stats["error_sample"] = errorsSample
	}
	output.Metadata["perspective_passes"] = stats
	if failed > 0 {
		priorPartial, prior := agentOutputPartial(output)
		primaryComplete := !priorPartial
		if cov, ok := output.Metadata["coverage_complete"].(bool); ok && !cov {
			primaryComplete = false
		}
		everyFailedGroupCovered := len(failedGroups) > 0
		for groupKey := range failedGroups {
			if groupSucceeded[groupKey] <= 0 {
				everyFailedGroupCovered = false
				break
			}
		}
		if primaryComplete && plan.Samples >= 2 && allFailuresTransient && everyFailedGroupCovered {
			stats["degraded_redundant_samples"] = failed
			output.Summary += fmt.Sprintf("；专项视角补扫 %d/%d 个请求（冗余采样瞬态降级 %d），新增候选 %d", completed, len(pending), failed, added)
		} else {
			reasons := agentOutputPartialReasons(output)
			output.Metadata["partial"] = true
			output.Metadata["failed_batches"] = prior + failed
			reason := fmt.Sprintf("专项视角补扫 %d/%d 个请求失败", failed, len(pending))
			if len(errorsSample) > 0 {
				reason += "（" + strings.Join(errorsSample, "；") + "）"
			}
			output.Metadata["partial_reasons"] = append(reasons, reason)
			output.Summary += fmt.Sprintf("；专项视角补扫 %d/%d 个请求（失败 %d），新增候选 %d", completed, len(pending), failed, added)
		}
	} else {
		output.Summary += fmt.Sprintf("；专项视角补扫 %d/%d 个请求，新增候选 %d", completed, len(pending), added)
	}
	if dropped > 0 {
		log.Printf("[Scanner] perspective request cap reached: planned=%d dropped=%d", len(units), dropped)
	}
	return output, nil
}

func (a *ScannerAgent) runPerspectiveUnit(ctx context.Context, input AgentInput, unit scannerPerspectiveUnit, plan ScannerPerspectivePlan) scannerPerspectiveResult {
	result := scannerPerspectiveResult{unit: unit}
	prompt := buildScannerPerspectivePrompt(input, unit, plan.Samples)
	if prompt == "" {
		result.skipped = "non_security_task"
		return result
	}
	messages := []Message{
		{Role: "system", Content: "你是 AICR 安全审计系统的专项扫描 Agent。只返回 JSON 格式结果。"},
		{Role: "user", Content: prompt},
	}
	if EstimateMessageTokens(messages) > AdapterPromptBudget(a.llm).MaxInput {
		result.skipped = "prompt_budget"
		return result
	}
	unitSuffix := unit.fingerprint
	if len(unitSuffix) > 8 {
		unitSuffix = unitSuffix[:8]
	}
	unitID := fmt.Sprintf("%s%s/%d", PerspectiveUnitPrefix, unit.perspective.ID, unit.sample+1)
	if unitSuffix != "" {
		unitID += "/" + unitSuffix
	}
	requestCtx := withVerificationJSON(WithLLMRequestMetadata(WithSamplingTemperature(ctx, plan.Temperature), LLMRequestMetadata{
		Stage: string(AgentScanner), UnitID: unitID, InputCount: 1,
		SourceTokens: EstimateTextTokens(unit.input),
	}))
	resp, err, truncated := chatWithTransientRetryObserved(requestCtx, a.llm, messages)
	if err != nil {
		result.err = err
		return result
	}
	if truncated && !thinkingDisabledRequested(requestCtx) {
		if compactPrompt := buildCompactScannerPerspectivePrompt(input, unit, plan.Samples); compactPrompt != "" {
			fallbackMessages := []Message{
				{Role: "system", Content: "你是 AICR 安全审计系统的专项扫描 Agent。只返回简洁完整的 JSON 格式结果。"},
				{Role: "user", Content: compactPrompt},
			}
			if EstimateMessageTokens(fallbackMessages) <= AdapterPromptBudget(a.llm).MaxInput {
				log.Printf("[Scanner] perspective=%s sample=%d event=truncated_dead_letter_retry", unit.perspective.ID, unit.sample+1)
				retryResp, retryErr, retryTruncated := chatWithTransientRetryObserved(withThinkingDisabled(requestCtx), a.llm, fallbackMessages)
				if retryErr == nil && !retryTruncated {
					resp, err, truncated = retryResp, nil, false
					messages = fallbackMessages
				} else if retryErr != nil && (ctx.Err() != nil || IsFatalLLMProviderError(retryErr)) {
					result.err = retryErr
					return result
				}
			}
		}
	}
	if truncated {
		// A truncated array is an arbitrary prefix; perspectives are additive,
		// so drop it rather than accept a nondeterministic subset.
		result.err = fmt.Errorf("perspective response truncated")
		return result
	}
	resp = normalizeEmptyPerspectiveJSONResponse(resp)
	batchInput := input
	batchInput.Files = []string{unit.input}
	for _, finding := range parseValidatedFindings(requestCtx, a.llm, messages, resp, batchInput) {
		if perspectiveMatchesFinding(unit.perspective, finding) {
			result.findings = append(result.findings, finding)
		}
	}
	return result
}

// scannerBatchSpecializedAudit chooses the primary pass's focus block. With a
// perspective plan, the families come from deterministic sink matches in the
// batch's own inputs; keyword heuristics ("user", "order", "query") matched
// almost every business file and diluted the prompt.
func scannerBatchSpecializedAudit(input AgentInput, batch []string) string {
	plan, ok := scannerPerspectivePlanFromInput(input)
	if !ok {
		return detectBatchSpecializedAuditInstructions(batch)
	}
	planned := make(map[string][]string, len(plan.Inputs))
	for _, item := range plan.Inputs {
		planned[item.Fingerprint] = item.Categories
	}
	seen := map[string]bool{}
	var sections []string
	for _, fileInput := range batch {
		for _, category := range planned[scannerInputFingerprint(fileInput)] {
			perspective, ok := perspectiveForCategory(category)
			if !ok || seen[perspective.ID] {
				continue
			}
			seen[perspective.ID] = true
			sections = append(sections, "【"+perspective.Title+"】\n"+perspective.Checklist)
		}
	}
	if len(sections) == 0 {
		return ""
	}
	return "本批次源码中确定性地匹配到以下危险操作类别，请逐一核查：\n" + strings.Join(sections, "\n\n")
}
