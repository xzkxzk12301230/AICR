package scan

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func cleanFindingDisplayValue(value string) string {
	trimmed := strings.TrimSpace(value)
	normalized := strings.ToLower(strings.Trim(trimmed, "-_/.,;:()[]{}<>`'\""))
	switch normalized {
	case "", "none", "null", "nil", "n/a", "na", "unknown", "undefined", "not provided", "未提供", "未知", "无":
		return ""
	default:
		return trimmed
	}
}

var findingCWEIDPattern = regexp.MustCompile(`(?i)\bCWE[-_ ]?(\d+)\b`)

func normalizeCWEValue(value string) string {
	matches := findingCWEIDPattern.FindAllStringSubmatch(value, -1)
	if len(matches) == 0 {
		trimmed := strings.TrimSpace(value)
		if len([]rune(trimmed)) > 200 {
			return string([]rune(trimmed)[:200])
		}
		return trimmed
	}
	seen := make(map[string]bool)
	ids := make([]string, 0, len(matches))
	for _, match := range matches {
		id := "CWE-" + match[1]
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ", ")
}

func findingHasExactCWE(finding models.Finding, expected ...string) bool {
	text := strings.Join([]string{finding.CWE, finding.Title, finding.Category, finding.VulnerabilityType}, " ")
	wanted := make(map[string]bool, len(expected))
	for _, value := range expected {
		wanted[strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(value)), "CWE-")] = true
	}
	for _, match := range findingCWEIDPattern.FindAllStringSubmatch(text, -1) {
		if len(match) > 1 && wanted[match[1]] {
			return true
		}
	}
	return false
}

func containsHan(value string) bool {
	for _, r := range value {
		if r >= '\u3400' && r <= '\u9fff' {
			return true
		}
	}
	return false
}

func predominantlyEnglish(value string) bool {
	latin, han := 0, 0
	for _, r := range value {
		switch {
		case r >= '\u3400' && r <= '\u9fff':
			han++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			latin++
		}
	}
	return latin > 0 && (han == 0 || latin > han*3)
}

func localizedFindingCategory(language string) string {
	if language == "en-US" {
		return "Security vulnerability"
	}
	return "安全漏洞"
}

func localizedFindingTitle(finding models.Finding, language string) string {
	if identity := ai.LocalizedCWEIdentity(finding.CWE, language); identity != "" {
		return identity
	}
	if language == "en-US" {
		return firstNonEmpty(finding.Category, "Security vulnerability")
	}
	if containsHan(finding.Category) {
		return finding.Category
	}
	if !ai.IsGenericFindingIdentity(finding.Category) {
		return finding.Category
	}
	if !ai.IsGenericFindingIdentity(finding.Title) {
		return finding.Title
	}
	return "安全漏洞"
}

func isAIGeneratedFinding(finding models.Finding) bool {
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	return scanner == "ai_llm" || scanner == "ai_agent" || scanner == "candidate" || scanner == "logic_semantic" ||
		strings.HasPrefix(scanner, "ai_llm:") || strings.HasPrefix(scanner, "ai_agent:") ||
		strings.HasPrefix(scanner, "aicr")
}

func isGeneratedOrBundledSourceFinding(finding models.Finding) bool {
	if !isGeneratedOrBundledSourcePath(finding.FilePath) {
		return false
	}
	// Dependency, image and configuration findings refer to manifests or
	// installed packages and remain valid even when the package lives under a
	// generated dependency directory. Only source-analysis findings are gated.
	if findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON); findingType == "dependency" || findingType == "misconfiguration" || findingType == "secret" || findingType == "license" {
		return false
	}
	if isAIGeneratedFinding(finding) {
		return true
	}
	scanner := strings.ToLower(strings.TrimSpace(finding.Scanner))
	return scanner == "semgrep" || scanner == "joern" || scanner == "bandit" || scanner == "gosec" ||
		scanner == "sink_discovery" || scanner == "candidate" || strings.HasPrefix(scanner, "rule:")
}

func findingHasNegativeIdentity(finding models.Finding) bool {
	for _, value := range []string{finding.Title, finding.Category, finding.VulnerabilityType} {
		if ai.IsNegativeFindingIdentity(value) {
			return true
		}
	}
	return false
}

func findingHasExplicitNegativeVerdict(finding models.Finding) bool {
	// Some verifier responses have returned `confirmed` alongside a reason
	// explicitly disproving the reported vulnerability. The structured flag
	// cannot override that source-backed counterexample.
	reason := strings.ToLower(strings.TrimSpace(finding.VerificationReason))
	if reason == "" {
		return false
	}
	return textContainsAny(reason,
		"未发现对象级授权缺失", "未发现功能级授权缺失", "未发现授权缺失",
		"外部无法控制目标对象", "请求参数未被使用，外部无法控制",
		"不构成漏洞", "不存在该漏洞", "不是漏洞",
		"not vulnerable", "no vulnerability", "no authorization bypass",
		"target object is not externally controllable",
	)
}

func localizedTaxonomyLabel(key, label, language string) string {
	if key == "" || ai.IsGenericFindingIdentity(label) {
		return ""
	}
	if strings.HasPrefix(key, "cwe:") {
		return ai.LocalizedCWEIdentity(label, language)
	}
	if language != "en-US" {
		return label
	}
	switch key {
	case "class:sql_injection":
		return "SQL injection"
	case "class:open_redirect":
		return "Open redirect"
	case "class:cryptography":
		return "Weak cryptography"
	case "class:xss":
		return "Cross-site scripting (XSS)"
	case "class:path_traversal":
		return "Path traversal"
	case "class:command_injection":
		return "OS command injection"
	case "class:secret_exposure":
		return "Sensitive information exposure"
	case "class:ssrf":
		return "Server-side request forgery (SSRF)"
	case "class:csrf":
		return "Cross-site request forgery (CSRF)"
	case "class:deserialization":
		return "Unsafe deserialization"
	case "class:mass_assignment":
		return "Mass assignment"
	case "class:object_authorization":
		return "Broken object-level authorization (IDOR/BOLA)"
	case "class:function_authorization":
		return "Broken function-level authorization"
	case "class:role_escalation":
		return "Unauthorized role or permission modification"
	case "class:workflow":
		return "Improper enforcement of behavioral workflow"
	case "class:single_use":
		return "Improper enforcement of a single-use action"
	case "class:price_tampering":
		return "Client-controlled price or amount tampering"
	case "class:race_condition":
		return "Time-of-check time-of-use race condition (TOCTOU)"
	case "class:authorization":
		return "Broken access control"
	case "class:xxe":
		return "XML external entity injection (XXE)"
	case "class:template_injection":
		return "Server-side template injection (SSTI)"
	case "class:nosql_injection":
		return "NoSQL injection"
	case "class:ldap_injection":
		return "LDAP injection"
	case "class:file_upload":
		return "Unrestricted file upload"
	}
	return label
}

func findingHasSpecificIssueIdentity(finding models.Finding) bool {
	for _, value := range []string{finding.Title, finding.Category, finding.VulnerabilityType} {
		if ai.IsSpecificFindingIdentity(value) {
			return true
		}
	}
	key, label := findingTaxonomy(finding)
	if strings.HasPrefix(key, "class:") {
		return !ai.IsGenericFindingIdentity(label)
	}
	return strings.HasPrefix(key, "cwe:") && ai.LocalizedCWEIdentity(finding.CWE, "zh-CN") != ""
}

func findingHasConcreteDisplayIdentity(finding models.Finding) bool {
	for _, value := range []string{finding.Title, finding.Category, finding.VulnerabilityType} {
		if ai.IsSpecificFindingIdentity(value) {
			return true
		}
	}
	return ai.LocalizedCWEIdentity(finding.CWE, "zh-CN") != ""
}

func localizeFindingText(finding models.Finding, language string) models.Finding {
	if language == "en-US" {
		return finding
	}
	if !containsHan(finding.Title) {
		finding.Title = localizedFindingTitle(finding, language)
	}
	if !containsHan(finding.Category) {
		finding.Category = localizedFindingTitle(finding, language)
	}
	if cleanFindingDisplayValue(finding.Description) == "" || predominantlyEnglish(finding.Description) {
		finding.Description = fmt.Sprintf("在 %s:%d 检测到“%s”。请结合源码证据、污点传播链和下方验证方式，确认外部输入的可控性、执行路径以及现有防护是否有效。", finding.FilePath, finding.LineNumber, finding.Title)
	}
	return finding
}

func verificationMethodForFinding(finding models.Finding, language string) string {
	location := finding.FilePath
	if finding.LineNumber > 0 {
		location = fmt.Sprintf("%s:%d", location, finding.LineNumber)
	}
	if language == "en-US" {
		return fmt.Sprintf("Verification method:\n1. Prerequisite: run the affected component in an isolated test environment and enable request/application logs.\n2. Vulnerability input: call the code path at %s with a boundary or malicious value that reaches the reported source variable.\n3. Safe control: repeat the same call with a normal allowed value.\n4. Vulnerable observation: compare whether only the vulnerability input reaches the reported sink, changes authorization/data, or triggers unsafe behavior.\n5. Fixed observation: after applying the fix, the malicious input must be rejected, encoded, allow-listed, or safely parameterized while the safe control still succeeds.", location)
	}
	return fmt.Sprintf("验证方式：\n1. 前置条件：在隔离测试环境启动受影响组件，并开启请求日志和应用日志。\n2. 漏洞输入：调用 %s 对应代码路径，向报告中的源头变量传入可到达该漏洞类型的边界值或恶意值。\n3. 正常对照：使用合法普通值重复同一调用。\n4. 漏洞判定：对比两次结果，确认是否只有漏洞输入到达最终执行函数，并造成越权、数据变化、异常执行或危险输出。\n5. 修复判定：应用修复后，恶意值应被拒绝、编码、白名单限制或参数化处理，同时正常对照仍能成功。", location)
}

// sanitizeFixCode 检查 FixCode 是否为有效代码，清理非代码文本
func sanitizeFixCode(fixCode, functionCode string) string {
	code := stripCodeFences(strings.TrimSpace(fixCode))
	if code == "" {
		return ""
	}
	// 检测常见的非代码文本模式（仅清理明显的非代码描述）
	lowerCode := strings.ToLower(code)
	nonCodePatterns := []string{
		"use the full function body",
		"validate untrusted input",
		"preserve typed data",
		"call safe framework apis",
		"add a regression test",
		"apply the patch to the function",
		"see the function above",
		"refer to the function",
		"modify the function to",
		"update the function to",
		"refactor this code path",
		"untrusted input is validated at the boundary",
	}
	for _, pattern := range nonCodePatterns {
		if strings.Contains(lowerCode, pattern) {
			return ""
		}
	}
	// 仅在极短且完全无代码特征时才清空
	hasCodeFeature := false
	codeFeatures := []string{
		// Go
		"func ", "package ", "import ", "var ", "const ", "type ", "struct ", "interface ",
		":=", "=>", "err :=", "return ",
		// Java
		"public ", "private ", "protected ", "static ", "void ", "class ", "new ",
		"@Override", "@RequestMapping", "@GetMapping", "@PostMapping", "@PathVariable",
		"import ", "package ", "throws ", "try ", "catch ", "finally ",
		"PreparedStatement", "ResultSet", "Connection", "Statement",
		"String ", "int ", "boolean ", "double ", "float ", "long ", "char ",
		// Python
		"def ", "self.", "import ", "from ", "elif ", "print(",
		// JavaScript/TypeScript
		"function ", "let ", "const ", "async ", "await ", "=>", "export ",
		// C/C++
		"#include", "int main", "printf(", "malloc(", "free(",
		// C#
		"using ", "namespace ", "var ",
		// Ruby
		"def ", "end", "puts ",
		// PHP
		"function ", "$", "->", "::",
		// 通用代码特征
		"{}", "();", "(){", "{\n", ";\n", "(\n",
		"SELECT ", "INSERT ", "UPDATE ", "DELETE ", "FROM ", "WHERE ",
		"if ", "for ", "while ", "switch ", "case ",
	}
	for _, feature := range codeFeatures {
		if strings.Contains(code, feature) {
			hasCodeFeature = true
			break
		}
	}
	// 仅当极短（<50字符）且无任何代码特征时才视为非代码
	if !hasCodeFeature && len(code) < 50 {
		return ""
	}
	return code
}

func sanitizePOC(poc string) string {
	value := strings.TrimSpace(poc)
	if value == "" || cleanFindingDisplayValue(value) == "" {
		return ""
	}
	// POC is a reviewer-facing verification method. It may be executable code,
	// a curl/test command, or a precise non-destructive procedure with a normal
	// control and expected observations. Dynamic validation separately extracts
	// executable fenced blocks and safely ignores prose-only methods.
	if len([]rune(value)) < 12 {
		return ""
	}
	lower := strings.ToLower(value)
	for _, marker := range []string{
		"[truncated to token budget]",
		"[context compacted automatically]",
		"[truncated]",
		"https://example.com",
		"http://example.com",
		"httprequest()",
	} {
		if strings.Contains(lower, marker) {
			return ""
		}
	}
	return value
}

// A final scan can take hours, so waiting up to five minutes for PostgreSQL
// crash recovery is cheaper and safer than discarding the completed analysis
// and rerunning every external tool and LLM batch.
var scanDatabaseRetryDelays = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
	15 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
}
