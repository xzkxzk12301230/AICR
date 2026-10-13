package ai

import (
	"fmt"
	"regexp"
	"strings"
)

func findingsUseLogicEvidence(findings []FindingInput) bool {
	for _, finding := range findings {
		if findingUsesLogicEvidence(finding) {
			return true
		}
	}
	return false
}

func findingsUseIntrinsicEvidence(findings []FindingInput) bool {
	for _, finding := range findings {
		if findingUsesIntrinsicEvidence(finding) {
			return true
		}
	}
	return false
}

func findingUsesLogicEvidence(finding FindingInput) bool {
	// Candidate provenance is not an evidence type. The PHP trust-boundary
	// detector also emits redirects, which require source/URL/sink evidence.
	if strings.EqualFold(strings.TrimSpace(finding.CWE), "CWE-601") {
		return false
	}
	// Structured intrinsic weaknesses (for example CWE-798 hard-coded
	// credentials described in an access-control file) must not inherit the
	// business-logic contract merely because the model also mentioned access
	// control in its prose.
	if findingUsesIntrinsicEvidence(finding) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "logic_semantic") {
		return true
	}
	text := strings.ToLower(strings.Join([]string{
		finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType,
		strings.Join(finding.Tags, " "),
	}, " "))
	return textContainsAnyAgent(text,
		"cwe-639", "cwe-841", "cwe-837", "cwe-862", "cwe-863", "cwe-915", "cwe-362", "cwe-367",
		"business_logic", "logic:", "idor", "bola", "workflow", "mass assignment", "toctou",
		"对象级授权", "业务流程", "单次业务", "金额或价格篡改", "批量赋值", "竞态条件", "权限字段越权",
	)
}

func findingUsesIntrinsicEvidence(finding FindingInput) bool {
	text := strings.ToLower(strings.Join([]string{
		finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType,
	}, " "))
	evidence := strings.ToLower(strings.Join([]string{
		finding.CodeSnippet, finding.FunctionCode, finding.CodeContext, finding.DataFlow,
	}, "\n"))
	if strings.Contains(text, "h2") && strings.Contains(evidence, "h2-console") && strings.Contains(evidence, "permitall") {
		return true
	}
	if textContainsAnyAgent(text, "salt", "私有盐", "固定盐", "硬编码盐", "硬编码私有盐") && strings.Contains(evidence, "private_salt") {
		return true
	}
	return textContainsAnyAgent(text,
		"cwe-16", "cwe-295", "cwe-312", "cwe-319", "cwe-321", "cwe-325", "cwe-326", "cwe-327", "cwe-328", "cwe-329",
		"cwe-330", "cwe-331", "cwe-338", "cwe-347", "cwe-532", "cwe-614", "cwe-759", "cwe-760", "cwe-780", "cwe-798", "cwe-1004",
		"weak crypt", "insecure crypt", "broken crypt", "weak hash", "hard-coded cryptographic key", "hardcoded cryptographic key",
		"aes", "rsa", "dsa", "pbkdf2", "cipher", "initialization vector", "cryptographic padding", "signature algorithm",
		"cleartext keyset", "cleartext storage", "cleartext transmission", "hard-coded credential", "hardcoded credential",
		"missing httponly", "missing secure flag", "security misconfiguration",
		"弱加密", "不安全的加密", "弱哈希", "硬编码加密密钥", "加密实现", "初始化向量", "签名算法", "迭代次数过低", "明文存储", "明文传输",
		"硬编码凭据", "日志中写入敏感信息", "cookie 安全属性", "安全配置不当",
	)
}

func intrinsicVerificationInstruction() string {
	return `INTRINSIC-WEAKNESS EVIDENCE CONTRACT (overrides external-taint requirements for directly visible primitives/configuration):
- Weak cryptography, cleartext keyset persistence, hard-coded credentials/private salts, insecure cookie flags, and explicit security configuration such as an H2 console protected by permitAll are proven or disproven by the exact local statement and its effective defense.
- Do not reject these candidates merely because external_controllability or variable_connectivity is not applicable. Set dangerous_call to proven when the unsafe primitive/configuration is present, and defense_effectiveness to absent/bypassable/effective from the supplied code.
- Confirm when the exact unsafe statement is present and no effective local defense neutralizes it; reject only when the primitive/configuration is absent or an effective defense is shown.` + "\n" + storageVerificationInstruction
}

func textContainsAnyAgent(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

func logicFindingHasSubjectMatterRole(finding FindingInput, roles map[string]bool) bool {
	if roles["object"] || roles["state_check"] {
		return true
	}
	text := strings.ToLower(strings.Join([]string{finding.CWE, finding.Title, finding.Category}, " "))
	if strings.Contains(text, "cwe-367") || strings.Contains(text, "竞态") || strings.Contains(text, "toctou") {
		return roles["state_check"]
	}
	return false
}

func businessLogicVerificationInstruction() string {
	return `BUSINESS-LOGIC EVIDENCE CONTRACT (overrides the source-to-sink triad for logic candidates):
- Reconstruct: actor/subject -> concrete entry -> controlled object/state/protected field -> required business invariant -> actual guard/state check -> sensitive effect/commit.
- Inspect relevant counterexamples on this operation's actual path: shared middleware/policy and caller/service checks for authorization, ORM scopes for object access, and uniqueness/atomicity for replay or race. This is not a requirement to locate every framework or control on this list for every finding. Do not demand Shiro, MyBatis, tenant plugins, locks or database constraints unless actual source/manifest/invariant makes them relevant.
- Absence of a check in one function is not proof. Request material missing local evidence using evidence_requests with exact kind, declared symbol and selected path. missing_evidence summarizes gaps only; do not use it to invent filenames or declarations. When a guessed class/path does not exist, use the host's real registration/declaration inventory rather than repeating the guess. A completed lookup does not prove safety or absence of runtime defenses.
- Keep distinct trust boundaries distinct: authenticated user/object ownership does not prove API token write scope or mailbox ownership. For Laravel resource actions compare middleware only/except names with the actual destroy method; follow verification tokens from issuance through comparison and verified_at mutation. URL startsWith(origin) is not an exact host check. For external storage follow client UUID/size/CDN metadata through persistence, quota accounting, link rendering and privileged deletion; verify remote ownership and server-side metadata, not merely local row ownership.
- Before confirming plaintext secret storage, inspect the referenced model's encrypted casts, Attribute::make setter and legacy setXAttribute mutator, plus any custom cast. A service passing plaintext to Model::create is not proof of plaintext at rest. Request persistence_mapping evidence when the model is absent; hidden is serialization only, whereas a matching encrypt() setter is relevant protection.
- Do not reject executable teaching/demo vulnerabilities solely because of repository purpose, method names such as protected, or security headers. Trace each Java method independently: @ModelAttribute input, concatenated SQL and JDBC calls must not inherit parameter binding from a neighbouring method. A fixed local deserialization file is not by itself proof of remote RCE. Host-header, dependency and deployment claims need their actual configuration/advisory and reachability preconditions; do not infer confirmed exploitation from absent configuration alone.
- Authorization candidates require a real object or protected function plus a sensitive effect. Workflow candidates require the current/previous state and the resulting state change. Replay/race candidates require the check and commit operations and evidence that uniqueness, idempotency, locking, or atomic conditional update is absent/bypassable.
- Authentication, tenant membership, function permission and object ownership are separate controls. A Redis/session filter that only identifies the user does not establish permission to reset another account or edit roles. Conversely, do not invent a multi-tenant/owner-isolation requirement for an owner-only ERP: identify the actual forbidden actor/object/action. For administrator-entered invoices/payments, accepting an amount is not alone price tampering; identify the violated balance, authorized price or state invariant and inspect server-side limits.
- For Express inspect the actual app.use mount and router-local middleware in order, including exported/imported handlers. A protected /api mount does not protect a sibling /download mount. Filename proximity or importing an auth module is not proof that it runs on this route. Request service_callee/global_auth_config with an exact import binding or relative file when available.
- For defaults follow a literal password through hashing and account persistence: hashing a fixed password does not remove a default-credential weakness. Do not claim the deployed account still uses it without evidence; distinguish bootstrap defaults from production exposure. For reset tokens inspect entropy, expiry, account/purpose binding, consumption and attempt limits. For uploads inspect the actual fileFilter implementation: trusting client MIME or renaming files does not prove content safety, while a stored SVG is not automatically executable without a serving/rendering path.
- chain_nodes for logic candidates use only exact supplied statements with roles: entry, subject, object, guard, state_check, effect, commit. A confirmed logic verdict requires entry + (object or state_check) + (effect or commit), each with name, file_path, original line and exact evidence. Do not use source/propagation/sink for logic nodes; do not invent a missing guard. Keep at most 12 nodes.`
}

func buildFindingRepairPrompt(validationErrors []string, input AgentInput) string {
	allowedPaths := sortedAllowedAgentPaths(input)
	if len(allowedPaths) > 40 {
		allowedPaths = allowedPaths[:40]
	}
	return fmt.Sprintf(`The previous JSON output failed validation.

Validation errors:
- %s

Return JSON only. Keep only real findings. Use file_path values from this allowed list when possible:
%s

Required fields: file_path, line_number, severity, dimension, category, title, description, data_flow, suggestion, cwe, confidence, status, verification_status, verification_reason, chain_nodes. line_number must be the original source line shown by the Line N prefix.
When scanner and tool_rule_id are present, preserve them exactly. Do not rewrite an external tool's title, description, or suggestion; only refine verification fields.
Also return function_code, fix_code, and poc. For traditional taint findings, chain_nodes must identify the concrete source variable, propagation functions, and final execution function. For logic_semantic/business-logic findings, chain_nodes must instead identify exact entry, subject/object/state, guard when present, sensitive effect, and commit statements using roles entry, subject, object, guard, state_check, effect, commit.
fix_code must be the complete, materially changed function that a developer can copy over the vulnerable function; never repeat the original function with a comment.
poc is a safe verification guide for developers/security reviewers. Include prerequisites, exact input/request, a normal control, vulnerable observation, and fixed observation. Executable code is optional.
Do not use none, null, unknown, N/A, "General", "Generic", "Security", "Security vulnerability", "Security issue", "No vulnerability", "无漏洞", "不存在漏洞", "通用问题", "安全漏洞", "安全风险", or similar generic/negative placeholders for title/category/description/source/sink. File formats, languages, layers, and context labels such as template, JSON, configuration, Java, frontend, backend, file, function, module, or component are not vulnerability names. If the code is safe or a concrete weakness class cannot be named, omit the candidate entirely.
title and category must name a concrete, human-readable vulnerability class (for example SQL injection, missing authorization, SSRF). A bare CWE ID is not a vulnerability name: include its human-readable weakness name. If the evidence cannot support a concrete class, omit that candidate from the returned array.
%s`,
		strings.Join(validationErrors, "\n- "),
		strings.Join(allowedPaths, "\n"),
		findingLanguageInstruction(input),
	)
}

func isFindingPlaceholder(value string) bool {
	normalized := strings.ToLower(strings.Trim(strings.TrimSpace(value), "-_/.,;:()[]{}<>`'\""))
	switch normalized {
	case "", "none", "null", "nil", "n/a", "na", "unknown", "undefined", "not provided", "未提供", "未知", "无":
		return true
	default:
		return false
	}
}

// IsNegativeFindingIdentity reports labels which explicitly conclude that the
// supplied code is safe. Such a response is a rejection verdict and must never
// be repaired into a positive finding from a contradictory category field.
func IsNegativeFindingIdentity(value string) bool {
	normalized := strings.ToLower(strings.Join(strings.Fields(strings.Trim(strings.TrimSpace(value), "-_/.,;:：()（）[]{}<>`'\"")), " "))
	switch normalized {
	case "no vulnerability", "no vulnerabilities", "not vulnerable", "not a vulnerability",
		"no security issue", "no security issues", "no security risk", "no risk", "no issue",
		"safe", "safe code", "code is safe", "secure", "false positive",
		"无漏洞", "没有漏洞", "不存在漏洞", "未发现漏洞", "非漏洞", "不是漏洞",
		"无安全问题", "无安全风险", "不存在安全风险", "未发现安全风险", "无风险",
		"安全代码", "代码安全", "确认安全", "误报":
		return true
	default:
		return false
	}
}

// IsGenericFindingIdentity reports labels which do not tell a reviewer what
// the issue actually is. It is exported so the scan persistence boundary can
// enforce the same contract even for candidates created outside Agent parsing.
func IsGenericFindingIdentity(value string) bool {
	if isFindingPlaceholder(value) {
		return true
	}
	normalized := strings.ToLower(strings.Join(strings.Fields(strings.Trim(strings.TrimSpace(value), "-_/.,;:：()（）[]{}<>`'\"")), " "))
	switch normalized {
	case "security", "security risk", "security finding", "security flaw", "security vulnerability",
		"security issue", "potential security issue", "generic security issue", "general", "generic",
		"general issue", "generic issue", "general security issue", "unknown vulnerability", "potential vulnerability",
		"unknown issue", "unidentified issue", "issue", "risk",
		"ai agent", "ai agent finding", "finding", "vulnerability",
		"安全", "安全漏洞", "安全风险", "潜在安全风险", "安全问题", "安全发现", "漏洞", "风险",
		"通用", "一般", "通用问题", "一般问题", "通用安全问题",
		"unidentified vulnerability name", "未识别具体漏洞名称",
		"ai candidate invalid: unidentified vulnerability type", "ai 候选无效：未识别具体漏洞类型":
		return true
	}
	if isContextOnlyFindingIdentity(normalized) {
		return true
	}
	// A remediation instruction is not a vulnerability name. Models sometimes
	// return labels such as "修复授权" or "add validation" in the title field;
	// publishing those leaves the reviewer unable to tell which weakness was
	// detected. Keep concrete names such as "使用不安全的加密算法" because they
	// contain an actual weakness marker rather than only an action and a domain.
	if isRemediationOnlyFindingIdentity(normalized) {
		return true
	}
	for _, prefix := range []string{"security", "安全漏洞", "安全风险", "安全问题", "安全发现"} {
		if !strings.HasPrefix(normalized, prefix) {
			continue
		}
		remainder := strings.Trim(strings.TrimSpace(normalized[len(prefix):]), "-_/.,;:：()（）[]{}<> ")
		if remainder == "" || bareCWEFindingIdentityPattern.MatchString(remainder) {
			return true
		}
	}
	return false
}

func isRemediationOnlyFindingIdentity(normalized string) bool {
	if normalized == "" {
		return false
	}
	remediationPrefix := false
	for _, prefix := range []string{
		"fix ", "repair ", "add ", "implement ", "use ", "ensure ", "validate ", "sanitize ",
		"upgrade ", "update ", "remove ", "restrict ", "prevent ", "avoid ",
		"修复", "改进", "增强", "添加", "增加", "实现", "使用", "确保", "校验", "验证",
		"升级", "更新", "移除", "限制", "防止", "避免", "处理",
	} {
		if strings.HasPrefix(normalized, prefix) {
			remediationPrefix = true
			break
		}
	}
	if !remediationPrefix {
		return false
	}
	for _, marker := range []string{
		"injection", "xss", "cross-site", "traversal", "ssrf", "csrf", "xxe", "deserial",
		"exposure", "leak", "hard-coded", "hardcoded", "broken access", "missing authorization",
		"improper authorization", "open redirect", "unsafe upload", "weak crypt", "insecure crypt",
		"注入", "跨站", "遍历", "穿越", "伪造", "反序列化", "泄露", "硬编码", "越权",
		"缺少授权", "授权检查错误", "开放重定向", "文件上传", "弱加密", "不安全的加密",
	} {
		if strings.Contains(normalized, marker) {
			return false
		}
	}
	return true
}

var genericFindingContextLabels = map[string]bool{
	// File formats and source kinds describe where a finding was produced, not
	// what weakness exists. Exact labels such as "template" must not become a
	// vulnerability card; concrete names such as "template injection" remain
	// valid because "injection" is not a generic suffix.
	"template": true, "templating": true, "configuration": true, "config": true,
	"json": true, "yaml": true, "yml": true, "xml": true, "html": true, "css": true,
	"javascript": true, "typescript": true, "java": true, "python": true, "golang": true, "go": true,
	"source": true, "source code": true, "code": true, "script": true, "style": true, "page": true,
	"frontend": true, "backend": true, "client": true, "server": true, "application": true, "app": true,
	"api": true, "endpoint": true, "route": true, "controller": true, "service": true,
	"function": true, "method": true, "class": true, "module": true, "package": true,
	"file": true, "directory": true, "dependency": true, "library": true, "component": true,
	"framework": true, "input": true, "output": true, "data": true, "context": true,
	"file type": true, "language": true, "layer": true,
	"authentication": true, "authorization": true, "access control": true, "cryptography": true, "crypto": true,
	"database": true, "network": true, "storage": true, "logging": true, "session": true, "cookie": true,
	"header": true, "request": true, "response": true, "upload": true, "redirect": true,
	"serialization": true, "deserialization": true, "injection": true,
	"semgrep": true, "joern": true, "bandit": true, "gosec": true, "trivy": true, "gitleaks": true, "trufflehog": true,
	"osv": true, "osv scanner": true, "scanner": true, "tool": true,
	"critical": true, "high": true, "medium": true, "low": true, "info": true, "informational": true,
	"index": true, "main": true, "default": true, "base": true, "common": true, "core": true,
	"misc": true, "other": true, "others": true, "test": true, "example": true, "sample": true,
	"bug": true, "quality": true, "performance": true, "maintainability": true,
	"logic": true, "business logic": true, "unsafe": true, "insecure": true, "weak": true,
	"improper": true, "missing": true, "error": true,
	"模板": true, "配置": true, "文件": true, "文件类型": true, "代码": true, "源码": true,
	"脚本": true, "样式": true, "页面": true, "前端": true, "后端": true, "客户端": true,
	"服务端": true, "应用": true, "接口": true, "路由": true, "控制器": true, "服务": true,
	"函数": true, "方法": true, "类": true, "模块": true, "包": true, "依赖": true,
	"库": true, "组件": true, "框架": true, "输入": true, "输出": true, "数据": true,
	"上下文": true, "语言": true, "层级": true,
	"认证": true, "鉴权": true, "授权": true, "访问控制": true, "密码学": true, "加密": true,
	"数据库": true, "网络": true, "存储": true, "日志": true, "会话": true, "请求": true,
	"响应": true, "上传": true, "重定向": true, "序列化": true, "反序列化": true, "注入": true,
	"扫描器": true, "工具": true, "严重": true, "高危": true, "中危": true, "低危": true, "信息": true,
	"默认": true, "基础": true, "公共": true, "核心": true, "其他": true, "示例": true, "样例": true,
	"测试": true, "缺陷": true, "质量": true, "性能": true, "可维护性": true,
	"逻辑": true, "业务逻辑": true, "不安全": true, "薄弱": true, "不当": true, "缺失": true, "错误": true,
}

func isContextOnlyFindingIdentity(normalized string) bool {
	if genericFindingContextLabels[normalized] {
		return true
	}
	for _, suffix := range []string{
		" issue", " risk", " finding", " vulnerability", " problem", " security issue", " security risk",
		"问题", "风险", "发现", "漏洞", "安全问题", "安全风险", "安全漏洞",
	} {
		if !strings.HasSuffix(normalized, suffix) {
			continue
		}
		base := strings.TrimSpace(strings.TrimSuffix(normalized, suffix))
		if genericFindingContextLabels[base] {
			return true
		}
	}
	return false
}

var bareCWEFindingIdentityPattern = regexp.MustCompile(`(?i)^\s*CWE[-_ ]?\d+(?:\s*[,/;、]\s*CWE[-_ ]?\d+)*(?:\s*(?:risk|finding|vulnerability|issue|风险|漏洞|问题))?\s*$`)

// IsBareCWEFindingIdentity rejects labels such as "CWE-462" or
// "CWE-462 risk". The identifier is useful metadata, but without the weakness
// name it does not tell a reviewer what is wrong or how to fix it.
func IsBareCWEFindingIdentity(value string) bool {
	return bareCWEFindingIdentityPattern.MatchString(strings.TrimSpace(value))
}

// IsSpecificFindingIdentity reports whether a title/category is suitable for
// a user-facing vulnerability report.
func IsSpecificFindingIdentity(value string) bool {
	return !IsNegativeFindingIdentity(value) && !IsGenericFindingIdentity(value) && !IsBareCWEFindingIdentity(value)
}

func hasOnlyGenericFindingIdentity(values ...string) bool {
	sawIdentity := false
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		sawIdentity = true
		if IsSpecificFindingIdentity(value) {
			return false
		}
	}
	return sawIdentity
}

// LocalizedCWEIdentity converts the CWE identifiers AICR commonly emits into
// human-readable issue names. Unknown identifiers intentionally return empty:
// a model must provide a supported weakness name rather than publishing an
// opaque "CWE-N risk" card.
func LocalizedCWEIdentity(value, language string) string {
	type identity struct{ en, zh string }
	identities := map[string]identity{
		"16":   {"Configuration", "安全配置不当"},
		"20":   {"Improper input validation", "输入验证不当"},
		"22":   {"Path traversal", "路径遍历"},
		"23":   {"Relative path traversal", "相对路径遍历"},
		"36":   {"Absolute path traversal", "绝对路径遍历"},
		"73":   {"External control of file name or path", "文件名或路径受外部控制"},
		"74":   {"Injection", "注入缺陷"},
		"77":   {"Command injection", "命令注入"},
		"78":   {"OS command injection", "操作系统命令注入"},
		"79":   {"Cross-site scripting (XSS)", "跨站脚本（XSS）"},
		"89":   {"SQL injection", "SQL 注入"},
		"90":   {"LDAP injection", "LDAP 注入"},
		"91":   {"XML injection", "XML 注入"},
		"93":   {"CRLF injection", "CRLF 注入"},
		"94":   {"Code injection", "代码注入"},
		"95":   {"Eval injection", "动态代码求值注入"},
		"98":   {"PHP remote file inclusion", "PHP 远程文件包含"},
		"113":  {"HTTP response splitting", "HTTP 响应拆分"},
		"116":  {"Improper encoding or escaping of output", "输出编码或转义不当"},
		"117":  {"Improper output neutralization for logs", "日志注入"},
		"119":  {"Improper restriction of operations within memory buffer bounds", "内存缓冲区边界限制不当"},
		"120":  {"Buffer copy without checking input size", "未检查输入长度的缓冲区复制"},
		"121":  {"Stack-based buffer overflow", "栈缓冲区溢出"},
		"122":  {"Heap-based buffer overflow", "堆缓冲区溢出"},
		"125":  {"Out-of-bounds read", "越界读取"},
		"134":  {"Externally controlled format string", "外部可控格式字符串"},
		"190":  {"Integer overflow", "整数溢出"},
		"191":  {"Integer underflow", "整数下溢"},
		"200":  {"Exposure of sensitive information", "敏感信息泄露"},
		"209":  {"Information exposure through an error message", "通过错误消息泄露信息"},
		"215":  {"Information exposure through debug information", "通过调试信息泄露敏感数据"},
		"269":  {"Improper privilege management", "权限管理不当"},
		"276":  {"Incorrect default permissions", "默认权限设置不当"},
		"284":  {"Improper access control", "访问控制不当"},
		"285":  {"Improper authorization", "授权检查不当"},
		"287":  {"Improper authentication", "身份认证不当"},
		"288":  {"Authentication bypass using an alternate path or channel", "使用备用路径绕过身份认证"},
		"290":  {"Authentication bypass by spoofing", "通过身份伪造绕过认证"},
		"294":  {"Authentication bypass by capture-replay", "通过重放攻击绕过认证"},
		"295":  {"Improper certificate validation", "证书验证不当"},
		"306":  {"Missing authentication for critical function", "关键功能缺少身份认证"},
		"307":  {"Improper restriction of excessive authentication attempts", "身份认证尝试次数限制不当"},
		"311":  {"Missing encryption of sensitive data", "敏感数据缺少加密"},
		"312":  {"Cleartext storage of sensitive information", "敏感信息明文存储"},
		"319":  {"Cleartext transmission of sensitive information", "敏感信息明文传输"},
		"321":  {"Use of hard-coded cryptographic key", "使用硬编码加密密钥"},
		"325":  {"Missing cryptographic step", "缺少必要的密码学步骤"},
		"326":  {"Inadequate encryption strength", "加密强度不足"},
		"327":  {"Use of a broken or risky cryptographic algorithm", "使用不安全的加密算法"},
		"328":  {"Use of weak hash", "使用弱哈希算法"},
		"329":  {"Generation of predictable IV with CBC mode", "CBC 模式使用可预测初始化向量"},
		"330":  {"Use of insufficiently random values", "随机值强度不足"},
		"331":  {"Insufficient entropy", "熵值不足"},
		"338":  {"Use of cryptographically weak pseudo-random number generator", "使用不安全的伪随机数生成器"},
		"345":  {"Insufficient verification of data authenticity", "数据真实性验证不足"},
		"347":  {"Improper verification of cryptographic signature", "加密签名验证不当"},
		"352":  {"Cross-site request forgery (CSRF)", "跨站请求伪造（CSRF）"},
		"362":  {"Race condition", "竞态条件"},
		"367":  {"Time-of-check time-of-use race condition", "检查时与使用时竞态条件（TOCTOU）"},
		"377":  {"Insecure temporary file", "临时文件使用不安全"},
		"384":  {"Session fixation", "会话固定"},
		"400":  {"Uncontrolled resource consumption", "资源消耗未受限制"},
		"416":  {"Use after free", "释放后使用"},
		"425":  {"Direct request", "直接请求导致访问控制绕过"},
		"426":  {"Untrusted search path", "使用不可信搜索路径"},
		"427":  {"Uncontrolled search path element", "搜索路径元素未受控制"},
		"434":  {"Unrestricted upload of dangerous file", "危险文件上传限制不当"},
		"462":  {"Duplicate key in associative list", "关联列表重复键风险"},
		"476":  {"NULL pointer dereference", "空指针解引用"},
		"494":  {"Download of code without integrity check", "下载代码时缺少完整性校验"},
		"497":  {"Exposure of sensitive system information", "敏感系统信息泄露"},
		"502":  {"Deserialization of untrusted data", "不安全反序列化"},
		"521":  {"Weak password requirements", "密码强度要求不足"},
		"522":  {"Insufficiently protected credentials", "凭据保护不足"},
		"532":  {"Insertion of sensitive information into log file", "日志中写入敏感信息"},
		"538":  {"Insertion of sensitive information into externally accessible file", "敏感信息写入外部可访问文件"},
		"601":  {"Open redirect", "开放重定向"},
		"611":  {"XML external entity injection (XXE)", "XML 外部实体注入（XXE）"},
		"613":  {"Insufficient session expiration", "会话过期控制不足"},
		"614":  {"Sensitive cookie without Secure attribute", "敏感 Cookie 缺少 Secure 属性"},
		"639":  {"Insecure direct object reference (IDOR)", "不安全的直接对象引用（IDOR）"},
		"643":  {"XPath injection", "XPath 注入"},
		"668":  {"Exposure of resource to wrong sphere", "资源暴露范围不当"},
		"732":  {"Incorrect permission assignment for critical resource", "关键资源权限分配不当"},
		"754":  {"Improper check for unusual or exceptional conditions", "异常条件检查不当"},
		"770":  {"Allocation of resources without limits or throttling", "资源分配缺少限制"},
		"772":  {"Missing release of resource after effective lifetime", "资源使用后未及时释放"},
		"780":  {"Use of RSA algorithm without OAEP", "RSA 加密未使用 OAEP 填充"},
		"776":  {"Improper restriction of recursive entity references in DTDs", "XML 实体递归扩展限制不当"},
		"778":  {"Insufficient logging", "安全日志记录不足"},
		"787":  {"Out-of-bounds write", "越界写入"},
		"798":  {"Hard-coded credentials", "硬编码凭据"},
		"829":  {"Inclusion of functionality from untrusted control sphere", "引入不可信来源的功能"},
		"837":  {"Improper enforcement of a single, unique action", "单次唯一操作约束执行不当"},
		"841":  {"Improper enforcement of behavioral workflow", "业务行为工作流约束执行不当"},
		"862":  {"Missing authorization", "缺少授权检查"},
		"863":  {"Incorrect authorization", "授权检查错误"},
		"915":  {"Improperly controlled modification of dynamically determined object attributes", "批量赋值控制不当"},
		"918":  {"Server-side request forgery (SSRF)", "服务端请求伪造（SSRF）"},
		"922":  {"Insecure storage of sensitive information", "敏感信息存储不安全"},
		"942":  {"Permissive cross-domain policy with untrusted domains", "跨域资源共享配置过宽（CORS）"},
		"943":  {"Improper neutralization in data query logic", "数据查询注入"},
		"1004": {"Sensitive cookie without HttpOnly flag", "敏感 Cookie 缺少 HttpOnly 属性"},
		"1275": {"Sensitive cookie with improper SameSite attribute", "敏感 Cookie 的 SameSite 属性设置不当"},
		"1333": {"Inefficient regular expression complexity", "低效正则表达式导致拒绝服务（ReDoS）"},
		"1336": {"Improper neutralization of special elements used in a template engine", "服务端模板注入（SSTI）"},
	}
	for _, match := range regexp.MustCompile(`(?i)\bCWE[-_ ]?(\d+)\b`).FindAllStringSubmatch(value, -1) {
		item, ok := identities[match[1]]
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(language), "en-US") {
			return item.en
		}
		return item.zh
	}
	return ""
}

func inferredFindingIdentity(finding FindingInput, input AgentInput) string {
	for _, value := range []string{finding.Title, finding.Category} {
		if IsSpecificFindingIdentity(value) {
			return strings.TrimSpace(value)
		}
	}
	if identity := LocalizedCWEIdentity(finding.CWE, outputLanguage(input)); identity != "" {
		return identity
	}
	text := strings.ToLower(strings.Join([]string{
		finding.CWE,
		finding.Description,
		finding.DataFlow,
		finding.Suggestion,
	}, " "))
	english := outputLanguage(input) == "en-US"
	type identity struct{ en, zh string }
	checks := []struct {
		needles  []string
		identity identity
	}{
		{[]string{"cwe-89", "sql injection", "sql 注入", "sql注入"}, identity{"SQL injection", "SQL 注入"}},
		{[]string{"cwe-78", "command injection", "os command injection", "命令注入", "命令执行"}, identity{"OS command injection", "命令注入"}},
		{[]string{"cwe-79", "cross-site scripting", " xss", "xss ", "跨站脚本"}, identity{"Cross-site scripting (XSS)", "跨站脚本（XSS）"}},
		{[]string{"cwe-22", "path traversal", "directory traversal", "路径遍历", "路径穿越"}, identity{"Path traversal", "路径穿越"}},
		{[]string{"cwe-918", "server-side request forgery", "ssrf"}, identity{"Server-side request forgery (SSRF)", "服务端请求伪造（SSRF）"}},
		{[]string{"cwe-611", "xml external entity", "xxe", "外部实体"}, identity{"XML external entity injection (XXE)", "XML 外部实体注入（XXE）"}},
		{[]string{"cwe-502", "unsafe deserialization", "insecure deserialization", "反序列化"}, identity{"Unsafe deserialization", "不安全反序列化"}},
		{[]string{"cwe-798", "hard-coded credential", "hardcoded credential", "硬编码凭据", "硬编码密码"}, identity{"Hard-coded credentials", "硬编码凭据"}},
		{[]string{"cwe-862", "cwe-863", "cwe-639", "broken access control", "missing authorization", "improper authorization", "越权", "权限校验", "访问控制"}, identity{"Broken access control", "访问控制缺陷"}},
	}
	for _, check := range checks {
		for _, needle := range check.needles {
			if strings.Contains(text, needle) {
				if english {
					return check.identity.en
				}
				return check.identity.zh
			}
		}
	}
	return ""
}

func cleanFindingFlowEndpoint(value string) string {
	value = strings.TrimSpace(value)
	if IsGenericFindingIdentity(value) || IsBareCWEFindingIdentity(value) {
		return ""
	}
	normalized := strings.ToLower(strings.Join(strings.Fields(value), " "))
	switch normalized {
	case "source", "sink", "propagation", "dangerous function", "dangerous call", "entry point",
		"源头", "污点源头", "危险函数", "危险调用", "传播函数", "执行函数":
		return ""
	default:
		return value
	}
}

func outputLanguage(input AgentInput) string {
	if input.Context != nil && strings.EqualFold(strings.TrimSpace(input.Context["output_language"]), "en-US") {
		return "en-US"
	}
	return "zh-CN"
}

func containsHanText(value string) bool {
	for _, r := range value {
		if r >= '\u3400' && r <= '\u9fff' {
			return true
		}
	}
	return false
}
