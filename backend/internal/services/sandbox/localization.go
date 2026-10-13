package sandbox

import (
	"fmt"
	"strings"
	"unicode"
)

// LocalizeToolFindingChinese normalizes every external scanner's user-facing
// presentation. Raw provider output, rule IDs, advisory IDs, paths and source
// evidence remain unchanged and are persisted separately by the scan service.
func LocalizeToolFindingChinese(finding ToolFinding) ToolFinding {
	finding.Tool = strings.TrimSpace(finding.Tool)
	if strings.EqualFold(finding.Tool, "trivy") && strings.EqualFold(strings.TrimSpace(finding.FindingType), "license") {
		localizeTrivyLicenseFinding(&finding)
		return finding
	}
	if strings.EqualFold(finding.Tool, "trivy") && strings.TrimSpace(finding.PackageName) != "" {
		localizeTrivyDependencyFinding(&finding)
		return finding
	}
	if isTrivyMisconfigurationFinding(finding) {
		localizeTrivyMisconfigurationFinding(&finding)
		return finding
	}

	originalTitle := strings.TrimSpace(finding.Title)
	originalDescription := firstNonEmptyString(strings.TrimSpace(finding.Description), strings.TrimSpace(finding.Message))
	sourceText := strings.Join([]string{
		finding.AdvisoryTitle,
		finding.Title,
		finding.Description,
		finding.Message,
		finding.RuleID,
		finding.CWE,
	}, " ")
	kind := toolFindingChineseKind(sourceText, finding.CWE, finding.Tool)
	if isDependencyToolFinding(finding) {
		localizeDependencyToolFinding(&finding, kind)
		return finding
	}

	if !containsHanRune(finding.Title) {
		if kind == "未分类安全规则命中" {
			finding.Title = toolChineseDisplayName(finding.Tool) + " 安全规则命中"
		} else {
			finding.Title = kind
		}
		if ruleID := strings.TrimSpace(finding.RuleID); ruleID != "" {
			finding.Title += "（" + ruleID + "）"
		}
	}
	location := localizedToolLocation(finding)
	rule := firstNonEmptyString(strings.TrimSpace(finding.RuleID), "未提供规则编号")
	finding.Description = fmt.Sprintf(
		"%s 在 %s 检测到%s，命中规则 %s，风险等级为%s。请结合所附代码片段和原始工具证据确认实际可达性与影响范围。",
		toolChineseDisplayName(finding.Tool),
		location,
		kind,
		rule,
		trivySeverityChinese(finding.Severity),
	)
	if cwe := strings.TrimSpace(finding.CWE); cwe != "" {
		finding.Description += " 对应弱点分类为 " + cwe + "。"
	}
	if kind == "未分类安全规则命中" {
		if originalTitle != "" {
			finding.Description += " 工具原始规则名称为“" + originalTitle + "”。"
		}
		if originalDescription != "" && !strings.EqualFold(originalDescription, originalTitle) {
			finding.Description += " 工具原始说明为“" + originalDescription + "”。"
		}
		finding.Description += " 当前证据只能证明该规则被命中，不应将其笼统表述为已确认的可利用漏洞。"
	}
	finding.Message = finding.Description
	if !containsHanRune(finding.Suggestion) {
		finding.Suggestion = toolFindingChineseSuggestion(kind, finding)
	}
	return finding
}

func localizeTrivyLicenseFinding(finding *ToolFinding) {
	if finding == nil {
		return
	}
	finding.FindingType = "license"
	licenseName := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(finding.RuleID), "license:"))
	licenseName = firstNonEmptyString(licenseName, strings.TrimSuffix(strings.TrimSpace(finding.Title), " license"), "未识别许可证")
	pkg := strings.TrimSpace(finding.PackageName)
	location := localizedToolLocation(*finding)
	finding.Title = licenseName + " 许可证合规项"
	if pkg != "" {
		finding.Description = fmt.Sprintf("Trivy 在 %s 识别到组件 %s 使用 %s 许可证。这是开源许可证盘点/合规项，不是 XSS、CSRF 或其他代码漏洞，也不需要 Source/Sink 传播链。", location, pkg, licenseName)
	} else {
		finding.Description = fmt.Sprintf("Trivy 在 %s 识别到 %s 许可证。这是开源许可证盘点/合规项，不是 XSS、CSRF 或其他代码漏洞，也不需要 Source/Sink 传播链。", location, licenseName)
	}
	finding.Message = finding.Description
	finding.Suggestion = "请由开源合规负责人核对该许可证与项目发布方式的兼容性，并履行版权声明、NOTICE 或源码提供等适用义务；无需按代码漏洞修复。"
}

func isDependencyToolFinding(finding ToolFinding) bool {
	if strings.TrimSpace(finding.PackageName) != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(finding.Tool)) {
	case "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
		return true
	default:
		return false
	}
}

func localizeDependencyToolFinding(finding *ToolFinding, kind string) {
	pkg := firstNonEmptyString(strings.TrimSpace(finding.PackageName), "第三方依赖")
	advisory := firstNonEmptyString(strings.TrimSpace(finding.RuleID), "对应的安全公告")
	version := firstNonEmptyString(strings.TrimSpace(finding.InstalledVersion), "未知版本")
	if !containsHanRune(finding.Title) {
		if kind == "存在已知安全漏洞" {
			finding.Title = fmt.Sprintf("%s：存在已知依赖漏洞（%s）", pkg, advisory)
		} else {
			finding.Title = pkg + "：" + kind
		}
	}
	finding.Description = fmt.Sprintf(
		"%s 在依赖清单 %s 中检测到第三方组件 %s，当前版本为 %s。该版本受安全公告 %s 影响，风险等级为%s。",
		toolChineseDisplayName(finding.Tool),
		firstNonEmptyString(strings.TrimSpace(finding.FilePath), "未标明位置"),
		pkg,
		version,
		advisory,
		trivySeverityChinese(finding.Severity),
	)
	if impact := localizedDependencyImpact(kind); impact != "" {
		finding.Description += impact
	}
	finding.Message = finding.Description
	if fixed := strings.TrimSpace(finding.FixedVersion); fixed != "" {
		finding.Suggestion = fmt.Sprintf(
			"请在依赖清单中将 %s 从 %s 升级到已修复版本 %s（或经兼容性验证的更高版本），重新生成锁定文件并执行回归测试，随后使用 %s 复扫确认漏洞已消除。",
			pkg,
			version,
			fixed,
			toolChineseDisplayName(finding.Tool),
		)
	} else {
		finding.Suggestion = fmt.Sprintf(
			"当前公告未提供明确的已修复版本。请持续关注 %s 和 %s 的安全公告，补丁发布后尽快升级；在此之前应限制相关功能处理不可信输入，并评估停用或替换该依赖。",
			pkg,
			advisory,
		)
	}
}

func toolFindingChineseKind(text, cwe, tool string) string {
	lower := strings.ToLower(strings.TrimSpace(text))
	switch {
	case strings.Contains(lower, "client xml tag") && strings.Contains(lower, "value substitution"):
		return "客户端 XML 标签存在值替换漏洞"
	case containsAnyText(lower, "remote code execution", "arbitrary code execution", "code execution"):
		return "存在远程代码执行漏洞"
	case containsAnyText(lower, "command injection", "os command", "shell injection") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-78"):
		return "存在命令注入漏洞"
	case strings.Contains(lower, "sql injection") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-89"):
		return "存在 SQL 注入漏洞"
	case containsAnyText(lower, "cross-site scripting", "cross site scripting", " xss", "xss ") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-79"):
		return "存在跨站脚本漏洞"
	case containsAnyText(lower, "server-side request forgery", "server side request forgery", "ssrf") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-918"):
		return "存在服务端请求伪造漏洞"
	case containsAnyText(lower, "xml external entity", "xxe") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-611"):
		return "存在 XML 外部实体注入漏洞"
	case containsAnyText(lower, "path traversal", "directory traversal") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-22"):
		return "存在路径遍历漏洞"
	case containsAnyText(lower, "unsafe deserialization", "insecure deserialization", "deserializ") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-502"):
		return "存在不安全反序列化漏洞"
	case strings.Contains(lower, "prototype pollution"):
		return "存在原型污染漏洞"
	case containsAnyText(lower, "authentication bypass", "auth bypass"):
		return "存在身份认证绕过漏洞"
	case containsAnyText(lower, "privilege escalation", "improper authorization", "missing authorization", "access control") ||
		strings.EqualFold(strings.TrimSpace(cwe), "CWE-862") || strings.EqualFold(strings.TrimSpace(cwe), "CWE-863"):
		return "存在访问控制缺陷"
	case containsAnyText(lower, "open redirect", "unvalidated redirect"):
		return "存在开放重定向漏洞"
	case containsAnyText(lower, "file upload", "unrestricted upload"):
		return "存在不安全文件上传漏洞"
	case containsAnyText(lower, "arbitrary file write", "file overwrite"):
		return "存在任意文件写入漏洞"
	case containsAnyText(lower, "arbitrary file read", "local file inclusion"):
		return "存在任意文件读取漏洞"
	case containsAnyText(lower, "information disclosure", "information leak", "sensitive data", "exposure"):
		return "存在敏感信息泄露漏洞"
	case containsAnyText(lower, "hardcoded", "hard-coded", "api key", "private key", "secret", "credential", "password", "token") ||
		strings.EqualFold(strings.TrimSpace(cwe), "CWE-798") ||
		containsAnyText(strings.ToLower(strings.TrimSpace(tool)), "gitleaks", "trufflehog"):
		return "存在敏感凭据泄露风险"
	case containsAnyText(lower, "denial of service", "dos vulnerability", "redos", "resource exhaustion"):
		return "存在拒绝服务漏洞"
	case containsAnyText(lower, "weak crypt", "weak hash", "insecure hash", "md5", "sha1"):
		return "使用了不安全的密码算法"
	case containsAnyText(lower, "insecure random", "weak random", "predictable random"):
		return "使用了不安全的随机数"
	case containsAnyText(lower, "csrf", "cross-site request forgery"):
		return "存在跨站请求伪造漏洞"
	case containsAnyText(lower, "mass assignment", "auto binding"):
		return "存在批量赋值漏洞"
	case containsAnyText(lower, "license", "licence"):
		return "存在许可证合规风险"
	case containsAnyText(lower, "misconfiguration", "misconfig", "public bucket", "root user", "privileged container", "insecure configuration"):
		return "存在安全配置不当"
	case containsAnyText(lower, "request smuggling"):
		return "存在 HTTP 请求走私漏洞"
	case containsAnyText(lower, "race condition"):
		return "存在竞态条件漏洞"
	case containsAnyText(lower, "buffer overflow", "out-of-bounds", "out of bounds"):
		return "存在越界访问漏洞"
	default:
		return "未分类安全规则命中"
	}
}

func isTrivyMisconfigurationFinding(finding ToolFinding) bool {
	if !strings.EqualFold(strings.TrimSpace(finding.Tool), "trivy") || strings.TrimSpace(finding.PackageName) != "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(finding.FindingType), "misconfiguration") {
		return true
	}
	ruleID := strings.ToUpper(strings.TrimSpace(finding.RuleID))
	return strings.HasPrefix(ruleID, "DS-") || strings.HasPrefix(ruleID, "AVD-DS-")
}

func localizeTrivyMisconfigurationFinding(finding *ToolFinding) {
	if finding == nil {
		return
	}
	finding.FindingType = "misconfiguration"
	ruleID := firstNonEmptyString(strings.TrimSpace(finding.RuleID), "未提供规则编号")
	location := localizedToolLocation(*finding)
	originalTitle := strings.TrimSpace(finding.Title)
	originalDescription := firstNonEmptyString(strings.TrimSpace(finding.Description), strings.TrimSpace(finding.Message))
	originalSuggestion := strings.TrimSpace(finding.Suggestion)
	sourceText := strings.ToLower(strings.Join([]string{ruleID, originalTitle, originalDescription, originalSuggestion, finding.CodeSnippet}, " "))

	if isTrivyDeprecatedMaintainerRule(ruleID, sourceText) {
		value := trivyMaintainerValue(finding.CodeSnippet)
		if value == "" {
			value = "维护者信息"
		}
		finding.Title = "Dockerfile 使用已弃用的 MAINTAINER 指令（" + ruleID + "）"
		finding.Description = fmt.Sprintf(
			"Trivy 在 %s检测到 Dockerfile 使用了已弃用的 MAINTAINER 指令，命中规则 %s。Docker 自 1.13.0 起已弃用该指令并建议改用 LABEL；这是一项容器配置兼容性和维护性问题，不是 CVE 类已知漏洞，也不需要 Source/Sink 传播链。当前维护者值为 %q，Trivy 风险等级为%s。",
			location,
			ruleID,
			value,
			trivySeverityChinese(finding.Severity),
		)
		finding.Message = finding.Description
		finding.Suggestion = fmt.Sprintf(
			"将 %s中的 `MAINTAINER %s` 替换为 `LABEL org.opencontainers.image.authors=%q`；如该值不是实际维护者，请同时改为真实姓名或邮箱。重新构建镜像并运行 Trivy 复扫，确认规则 %s 不再命中。",
			location,
			value,
			value,
			ruleID,
		)
		return
	}

	kind := toolFindingChineseKind(sourceText, finding.CWE, finding.Tool)
	if kind == "未分类安全规则命中" {
		kind = "配置基线规则命中"
	}
	finding.Title = "Trivy 配置检查：" + kind + "（" + ruleID + "）"
	finding.Description = fmt.Sprintf(
		"Trivy 在 %s 命中配置规则 %s，风险等级为%s。这是一项配置基线检查，不等同于已确认的可利用漏洞。",
		location,
		ruleID,
		trivySeverityChinese(finding.Severity),
	)
	if originalTitle != "" {
		finding.Description += " 工具原始规则名称为“" + originalTitle + "”。"
	}
	if originalDescription != "" && !strings.EqualFold(originalDescription, originalTitle) {
		finding.Description += " 工具原始说明为“" + originalDescription + "”。"
	}
	finding.Message = finding.Description
	finding.Suggestion = toolFindingChineseSuggestion(kind, *finding)
	if originalSuggestion != "" && !containsHanRune(originalSuggestion) {
		finding.Suggestion += " Trivy 原始修复提示：" + originalSuggestion
	}
}

func isTrivyDeprecatedMaintainerRule(ruleID, sourceText string) bool {
	canonical := strings.ToUpper(strings.TrimSpace(ruleID))
	return canonical == "DS-0022" || canonical == "AVD-DS-0022" ||
		(strings.Contains(sourceText, "maintainer") && strings.Contains(sourceText, "deprecat"))
}

func trivyMaintainerValue(code string) string {
	for _, line := range strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n") {
		statement := strings.TrimSpace(line)
		if separator := strings.Index(statement, "|"); separator >= 0 {
			statement = strings.TrimSpace(statement[separator+1:])
		}
		fields := strings.Fields(statement)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "MAINTAINER") {
			return strings.TrimSpace(strings.Join(fields[1:], " "))
		}
	}
	return ""
}

func toolFindingChineseSuggestion(kind string, finding ToolFinding) string {
	location := localizedToolLocation(finding)
	switch {
	case strings.Contains(kind, "SQL 注入"):
		return "请在 " + location + " 使用参数化查询或预编译语句，禁止将外部输入直接拼接到 SQL 中，并补充恶意输入回归测试。"
	case strings.Contains(kind, "命令注入"):
		return "请在 " + location + " 避免通过 Shell 拼接并执行外部输入；改用参数数组调用固定程序，并对允许的参数和值实施白名单校验。"
	case strings.Contains(kind, "跨站脚本"):
		return "请根据 HTML、属性、URL 或脚本上下文对输出进行正确编码，避免使用不安全的原始 HTML 渲染接口，并启用内容安全策略。"
	case strings.Contains(kind, "服务端请求伪造"):
		return "请对目标协议、主机和端口实施白名单校验，解析并拦截内网、环回及云元数据地址，同时限制重定向后的目标地址。"
	case strings.Contains(kind, "路径遍历"), strings.Contains(kind, "文件读取"), strings.Contains(kind, "文件写入"):
		return "请对路径执行规范化并限定在预期根目录内，拒绝绝对路径和上级目录跳转，文件访问前再次校验最终解析路径。"
	case strings.Contains(kind, "凭据泄露"):
		return "请立即撤销并轮换已暴露的凭据，从代码和提交历史中清除明文值，改由密钥管理服务或受保护的环境变量注入。"
	case strings.Contains(kind, "反序列化"):
		return "请停止反序列化不可信对象，优先使用安全的数据格式；确需使用时应限制允许的类型并在反序列化前完成签名和完整性校验。"
	case strings.Contains(kind, "密码算法"), strings.Contains(kind, "随机数"):
		return "请改用当前安全的标准密码算法和密码学安全随机数生成器，清理旧算法的兼容路径并补充安全回归测试。"
	case strings.Contains(kind, "访问控制"), strings.Contains(kind, "认证绕过"):
		return "请在服务端统一执行身份认证和对象级授权校验，默认拒绝未授权请求，并为越权访问场景补充自动化测试。"
	case strings.Contains(kind, "文件上传"):
		return "请同时校验扩展名、MIME 类型和文件内容，使用随机文件名保存到不可执行目录，并限制文件大小与访问权限。"
	case strings.Contains(kind, "拒绝服务"):
		return "请限制输入大小、递归深度、执行时间和资源消耗，对异常请求实施限流与隔离，并升级存在缺陷的相关组件。"
	case strings.Contains(kind, "配置不当"):
		return "请按照最小权限原则调整该配置，关闭不必要的公开访问和特权能力，应用变更后重新运行对应工具验证。"
	default:
		return fmt.Sprintf(
			"请审查 %s 命中规则 %s 的代码和调用链，移除不安全用法或增加严格校验，并补充覆盖正常输入与恶意输入的回归测试后重新扫描。",
			location,
			firstNonEmptyString(strings.TrimSpace(finding.RuleID), "未提供"),
		)
	}
}

func localizedDependencyImpact(kind string) string {
	switch {
	case strings.Contains(kind, "代码执行"):
		return " 攻击者可能利用该缺陷在受影响进程中执行非预期代码。"
	case strings.Contains(kind, "拒绝服务"):
		return " 攻击者可能通过特制输入消耗资源或触发异常，造成服务不可用。"
	case strings.Contains(kind, "信息泄露"):
		return " 攻击者可能利用该缺陷读取或暴露不应公开的数据。"
	case strings.Contains(kind, "身份认证绕过"), strings.Contains(kind, "访问控制"):
		return " 攻击者可能绕过预期的身份或权限边界访问受保护功能。"
	default:
		return ""
	}
}

func localizedToolLocation(finding ToolFinding) string {
	location := firstNonEmptyString(strings.TrimSpace(finding.FilePath), "未标明文件")
	if finding.LineNumber <= 0 {
		return location
	}
	if finding.EndLine > finding.LineNumber {
		return fmt.Sprintf("%s 第 %d-%d 行", location, finding.LineNumber, finding.EndLine)
	}
	return fmt.Sprintf("%s 第 %d 行", location, finding.LineNumber)
}

func toolChineseDisplayName(tool string) string {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "npm-audit":
		return "npm audit"
	case "pip-audit":
		return "pip-audit"
	case "osv-scanner":
		return "OSV-Scanner"
	case "gosec":
		return "gosec"
	case "semgrep":
		return "Semgrep"
	case "bandit":
		return "Bandit"
	case "gitleaks":
		return "Gitleaks"
	case "trufflehog":
		return "TruffleHog"
	case "trivy":
		return "Trivy"
	case "joern":
		return "Joern"
	default:
		return firstNonEmptyString(strings.TrimSpace(tool), "外部安全工具")
	}
}

func containsAnyText(value string, fragments ...string) bool {
	for _, fragment := range fragments {
		if strings.Contains(value, fragment) {
			return true
		}
	}
	return false
}

func containsHanRune(value string) bool {
	for _, r := range value {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}
