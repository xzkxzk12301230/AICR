package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const trivyManifestMaxBytes = 16 << 20

// RunTrivyFS performs cross-language dependency, IaC, secret, and license
// analysis in one filesystem pass.
func (t *ExternalTools) RunTrivyFS(ctx context.Context, projectRoot, targetPath string, timeout int) ToolScanResult {
	safePath := smartResolveTargetPath(targetPath, projectRoot)
	result := t.manager.ExecuteToolArgs(ctx, "trivy", projectRoot, nil, timeout, "none", "fs", "--quiet", "--cache-dir", "/opt/trivy-cache", "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--format", "json", "--scanners", "vuln,misconfig,secret,license", safePath)
	return parseTrivyResultForProject(result, projectRoot)
}

func parseTrivyResultForProject(result ExecutionResult, projectRoot string) ToolScanResult {
	scanResult := parseTrivyResult(result)
	if scanResult.Success {
		enrichTrivyDependencyLocations(projectRoot, &scanResult)
	}
	return scanResult
}

func parseTrivyResult(result ExecutionResult) ToolScanResult {
	scanResult := ToolScanResult{Tool: "trivy", Success: result.Success, RawOutput: result.Stdout}
	if !result.Success {
		scanResult.Error = fmt.Sprintf("Trivy 执行失败（退出码=%d）：%s", result.ExitCode, firstNonEmptyString(result.Stderr, result.Stdout))
		return scanResult
	}
	jsonStart := strings.Index(result.Stdout, "{")
	if jsonStart < 0 {
		scanResult.Error = "Trivy produced no JSON output"
		return scanResult
	}
	var report struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				ID               string   `json:"VulnerabilityID"`
				PkgName          string   `json:"PkgName"`
				InstalledVersion string   `json:"InstalledVersion"`
				FixedVersion     string   `json:"FixedVersion"`
				Title            string   `json:"Title"`
				Description      string   `json:"Description"`
				Severity         string   `json:"Severity"`
				CWEIDs           []string `json:"CweIDs"`
			} `json:"Vulnerabilities"`
			Misconfigurations []struct {
				ID            string `json:"ID"`
				AVDID         string `json:"AVDID"`
				Title         string `json:"Title"`
				Description   string `json:"Description"`
				Message       string `json:"Message"`
				Resolution    string `json:"Resolution"`
				Severity      string `json:"Severity"`
				CauseMetadata struct {
					StartLine   int `json:"StartLine"`
					EndLine     int `json:"EndLine"`
					StartColumn int `json:"StartColumn"`
					Code        struct {
						Lines []struct {
							Content string `json:"Content"`
							Number  int    `json:"Number"`
							IsCause bool   `json:"IsCause"`
						} `json:"Lines"`
					} `json:"Code"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
			Secrets []struct {
				RuleID    string `json:"RuleID"`
				Category  string `json:"Category"`
				Title     string `json:"Title"`
				Severity  string `json:"Severity"`
				StartLine int    `json:"StartLine"`
				Match     string `json:"Match"`
			} `json:"Secrets"`
			Licenses []struct {
				Severity string `json:"Severity"`
				Category string `json:"Category"`
				PkgName  string `json:"PkgName"`
				Name     string `json:"Name"`
			} `json:"Licenses"`
		} `json:"Results"`
	}
	if err := json.Unmarshal([]byte(result.Stdout[jsonStart:]), &report); err != nil {
		scanResult.Error = fmt.Sprintf("解析 Trivy 结果失败：%v", err)
		return scanResult
	}
	for _, item := range report.Results {
		for _, vuln := range item.Vulnerabilities {
			cwe := ""
			if len(vuln.CWEIDs) > 0 {
				cwe = vuln.CWEIDs[0]
			}
			finding := ToolFinding{
				Tool:             "trivy",
				FindingType:      "dependency",
				RuleID:           vuln.ID,
				Severity:         normalizeSeverity(vuln.Severity),
				FilePath:         item.Target,
				CWE:              cwe,
				PackageName:      strings.TrimSpace(vuln.PkgName),
				InstalledVersion: strings.TrimSpace(vuln.InstalledVersion),
				FixedVersion:     strings.TrimSpace(vuln.FixedVersion),
				AdvisoryTitle:    strings.TrimSpace(vuln.Title),
			}
			localizeTrivyDependencyFinding(&finding)
			scanResult.Findings = append(scanResult.Findings, finding)
		}
		for _, misconfig := range item.Misconfigurations {
			var code []string
			for _, line := range misconfig.CauseMetadata.Code.Lines {
				if line.Number > 0 {
					code = append(code, fmt.Sprintf("%4d | %s", line.Number, line.Content))
				} else {
					code = append(code, line.Content)
				}
			}
			description := firstNonEmptyString(misconfig.Description, misconfig.Message)
			scanResult.Findings = append(scanResult.Findings, ToolFinding{
				Tool: "trivy", FindingType: "misconfiguration", RuleID: firstNonEmptyString(misconfig.AVDID, misconfig.ID),
				Title: firstNonEmptyString(misconfig.Title, misconfig.Message, "Trivy misconfiguration"), Description: description,
				Suggestion: misconfig.Resolution, Message: description,
				Severity: normalizeSeverity(misconfig.Severity), FilePath: item.Target,
				LineNumber: misconfig.CauseMetadata.StartLine, EndLine: misconfig.CauseMetadata.EndLine,
				Column: misconfig.CauseMetadata.StartColumn, CodeSnippet: strings.Join(code, "\n"),
			})
		}
		for _, secret := range item.Secrets {
			title := firstNonEmptyString(secret.Title, secret.Category, "Trivy secret finding")
			scanResult.Findings = append(scanResult.Findings, ToolFinding{Tool: "trivy", FindingType: "secret", RuleID: secret.RuleID, Title: title, Description: title, Message: title, Severity: normalizeSeverity(secret.Severity), FilePath: item.Target, LineNumber: secret.StartLine, CodeSnippet: secret.Match})
		}
		for _, license := range item.Licenses {
			ruleID := "license:" + firstNonEmptyString(license.Name, license.Category)
			message := fmt.Sprintf("Package %s uses %s license (%s)", license.PkgName, license.Name, license.Category)
			licenseTitle := strings.TrimSpace(license.Name)
			if licenseTitle != "" {
				licenseTitle += " license"
			}
			scanResult.Findings = append(scanResult.Findings, ToolFinding{Tool: "trivy", FindingType: "license", RuleID: ruleID, Title: firstNonEmptyString(licenseTitle, license.Category, "Trivy license finding"), Description: message, Message: message, Severity: normalizeSeverity(license.Severity), FilePath: item.Target, LineNumber: 1, PackageName: license.PkgName})
		}
	}
	return scanResult
}

func localizeTrivyDependencyFinding(finding *ToolFinding) {
	if finding == nil {
		return
	}
	finding.Title = trivyDependencyChineseTitle(finding.PackageName, finding.AdvisoryTitle, finding.RuleID)

	location := strings.TrimSpace(finding.FilePath)
	if location == "" {
		location = "依赖清单"
	}
	if finding.LineNumber > 0 {
		if finding.EndLine > finding.LineNumber {
			location = fmt.Sprintf("%s 第 %d-%d 行", location, finding.LineNumber, finding.EndLine)
		} else {
			location = fmt.Sprintf("%s 第 %d 行", location, finding.LineNumber)
		}
	}
	pkg := firstNonEmptyString(strings.TrimSpace(finding.PackageName), "未知组件")
	version := firstNonEmptyString(strings.TrimSpace(finding.InstalledVersion), "未知版本")
	advisory := firstNonEmptyString(strings.TrimSpace(finding.RuleID), "对应的安全公告")
	description := fmt.Sprintf(
		"Trivy 在 %s 检测到第三方依赖 %s，当前版本为 %s。该版本受 %s 影响，风险等级为%s。",
		location,
		pkg,
		version,
		advisory,
		trivySeverityChinese(finding.Severity),
	)
	if impact := trivyDependencyChineseImpact(finding.AdvisoryTitle); impact != "" {
		description += impact
	}
	finding.Description = description
	finding.Message = description

	target := strings.TrimSpace(finding.FilePath)
	if target == "" {
		target = "依赖清单"
	}
	fixLocation := target
	if finding.LineNumber > 0 {
		if finding.EndLine > finding.LineNumber {
			fixLocation = fmt.Sprintf("%s 第 %d-%d 行的依赖声明", target, finding.LineNumber, finding.EndLine)
		} else {
			fixLocation = fmt.Sprintf("%s 第 %d 行的依赖声明", target, finding.LineNumber)
		}
	}
	fixed := selectApplicableFixedVersions(finding.InstalledVersion, finding.FixedVersion)
	finding.FixedVersion = fixed
	if fixed != "" {
		finding.Suggestion = fmt.Sprintf(
			"请修改 %s，将 %s 从 %s 升级到 Trivy 给出的已修复版本 %s（或经兼容性验证的更高版本），随后重新生成依赖锁定文件、执行回归测试并运行 Trivy 复扫。",
			fixLocation,
			pkg,
			version,
			fixed,
		)
	} else {
		finding.Suggestion = fmt.Sprintf(
			"Trivy 暂未提供 %s 的已修复版本。请持续关注 %s 的安全公告；补丁发布后尽快升级并复扫，在此之前应限制相关功能接收不可信输入。",
			pkg,
			advisory,
		)
	}
}

type trivySemVer struct {
	nums       [4]int
	prerelease string
	raw        string
}

var (
	trivyDistroMetaPattern = regexp.MustCompile(`(?i)(?:ubuntu|deb|el\d|amzn|fc\d|alpine|apk)`)
	trivyDistroPrePattern  = regexp.MustCompile(`(?i)(?:ubuntu|deb|el\d|amzn|fc\d|alpine|^r\d+$|^\d+$)`)
)

func parseComparableTrivySemVer(raw string) (trivySemVer, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, ": <>~^*=|") {
		return trivySemVer{}, false
	}
	normalized := trimmed
	if (normalized[0] == 'v' || normalized[0] == 'V') && len(normalized) > 1 && normalized[1] >= '0' && normalized[1] <= '9' {
		normalized = normalized[1:]
	}
	beforeBuild, buildMeta, hasBuild := strings.Cut(normalized, "+")
	if hasBuild && (buildMeta == "" || trivyDistroMetaPattern.MatchString(buildMeta)) {
		return trivySemVer{}, false
	}
	core, prerelease, hasPre := strings.Cut(beforeBuild, "-")
	if hasPre && (prerelease == "" || trivyDistroPrePattern.MatchString(prerelease)) {
		return trivySemVer{}, false
	}
	parts := strings.Split(core, ".")
	if len(parts) >= 3 {
		switch strings.ToLower(parts[len(parts)-1]) {
		case "release", "final", "ga":
			parts = parts[:len(parts)-1]
		}
	}
	if len(parts) < 2 || len(parts) > 4 {
		return trivySemVer{}, false
	}
	var parsed trivySemVer
	parsed.raw = trimmed
	parsed.prerelease = prerelease
	for i, part := range parts {
		if part == "" {
			return trivySemVer{}, false
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return trivySemVer{}, false
			}
		}
		val, err := strconv.Atoi(part)
		if err != nil || val < 0 {
			return trivySemVer{}, false
		}
		parsed.nums[i] = val
	}
	return parsed, true
}

func compareTrivySemVer(left, right trivySemVer) int {
	for i := 0; i < len(left.nums); i++ {
		if left.nums[i] < right.nums[i] {
			return -1
		}
		if left.nums[i] > right.nums[i] {
			return 1
		}
	}
	if left.prerelease == right.prerelease {
		return 0
	}
	if left.prerelease == "" {
		return 1
	}
	if right.prerelease == "" {
		return -1
	}
	leftIDs := strings.Split(left.prerelease, ".")
	rightIDs := strings.Split(right.prerelease, ".")
	limit := minTrivyInt(len(leftIDs), len(rightIDs))
	for i := 0; i < limit; i++ {
		if leftIDs[i] == rightIDs[i] {
			continue
		}
		lNum, lErr := strconv.Atoi(leftIDs[i])
		rNum, rErr := strconv.Atoi(rightIDs[i])
		switch {
		case lErr == nil && rErr == nil:
			if lNum < rNum {
				return -1
			}
			return 1
		case lErr == nil && rErr != nil:
			return -1
		case lErr != nil && rErr == nil:
			return 1
		default:
			if leftIDs[i] < rightIDs[i] {
				return -1
			}
			return 1
		}
	}
	if len(leftIDs) < len(rightIDs) {
		return -1
	}
	if len(leftIDs) > len(rightIDs) {
		return 1
	}
	return 0
}

func selectApplicableFixedVersions(installedVersion, fixedVersionCSV string) string {
	trimmedFixed := strings.TrimSpace(fixedVersionCSV)
	if trimmedFixed == "" {
		return ""
	}
	if strings.TrimSpace(installedVersion) == "" {
		return trimmedFixed
	}
	installed, ok := parseComparableTrivySemVer(installedVersion)
	if !ok {
		return trimmedFixed
	}
	rawParts := strings.Split(trimmedFixed, ",")
	candidates := make([]trivySemVer, 0, len(rawParts))
	for _, part := range rawParts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		cand, valid := parseComparableTrivySemVer(token)
		if !valid {
			return trimmedFixed
		}
		candidates = append(candidates, cand)
	}
	if len(candidates) == 0 {
		return ""
	}
	applicable := make([]trivySemVer, 0, len(candidates))
	for _, cand := range candidates {
		if compareTrivySemVer(cand, installed) >= 0 {
			applicable = append(applicable, cand)
		}
	}
	if len(applicable) == 0 {
		return ""
	}
	sort.SliceStable(applicable, func(i, j int) bool {
		return compareTrivySemVer(applicable[i], applicable[j]) < 0
	})
	for _, cand := range applicable {
		if cand.nums[0] == installed.nums[0] {
			return cand.raw
		}
	}
	var higher []string
	seen := map[string]bool{}
	for _, cand := range applicable {
		key := strings.ToLower(cand.raw)
		if !seen[key] {
			seen[key] = true
			higher = append(higher, cand.raw)
		}
	}
	return strings.Join(higher, ", ")
}

func trivyDependencyChineseTitle(packageName, advisoryTitle, advisoryID string) string {
	pkg := firstNonEmptyString(strings.TrimSpace(packageName), "第三方依赖")
	if kind := trivyDependencyChineseKind(advisoryTitle); kind != "" {
		return pkg + "：" + kind
	}
	if id := strings.TrimSpace(advisoryID); id != "" {
		return fmt.Sprintf("%s：存在已知安全漏洞（%s）", pkg, id)
	}
	return pkg + "：存在已知安全漏洞"
}

func trivyDependencyChineseKind(title string) string {
	lower := strings.ToLower(strings.TrimSpace(title))
	switch {
	case strings.Contains(lower, "client xml tag") && strings.Contains(lower, "value substitution"):
		subject := strings.TrimSpace(title[:strings.Index(lower, "client xml tag")])
		if subject != "" {
			return subject + " 客户端 XML 标签存在值替换漏洞"
		}
		return "客户端 XML 标签存在值替换漏洞"
	case strings.Contains(lower, "remote code execution") || strings.Contains(lower, "arbitrary code execution"):
		return "存在远程代码执行漏洞"
	case strings.Contains(lower, "command injection"):
		return "存在命令注入漏洞"
	case strings.Contains(lower, "sql injection"):
		return "存在 SQL 注入漏洞"
	case strings.Contains(lower, "cross-site scripting") || strings.Contains(lower, "cross site scripting"):
		return "存在跨站脚本漏洞"
	case strings.Contains(lower, "server-side request forgery") || strings.Contains(lower, "server side request forgery") || strings.Contains(lower, "ssrf"):
		return "存在服务端请求伪造漏洞"
	case strings.Contains(lower, "xml external entity") || strings.Contains(lower, "xxe"):
		return "存在 XML 外部实体注入漏洞"
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "directory traversal"):
		return "存在路径遍历漏洞"
	case strings.Contains(lower, "prototype pollution"):
		return "存在原型污染漏洞"
	case strings.Contains(lower, "authentication bypass") || strings.Contains(lower, "auth bypass"):
		return "存在身份认证绕过漏洞"
	case strings.Contains(lower, "privilege escalation"):
		return "存在权限提升漏洞"
	case strings.Contains(lower, "information disclosure") || strings.Contains(lower, "information leak"):
		return "存在信息泄露漏洞"
	case strings.Contains(lower, "denial of service") || strings.Contains(lower, "dos vulnerability"):
		return "存在拒绝服务漏洞"
	case strings.Contains(lower, "unsafe deserialization") || strings.Contains(lower, "insecure deserialization"):
		return "存在不安全反序列化漏洞"
	default:
		return ""
	}
}

func trivyDependencyChineseImpact(title string) string {
	lower := strings.ToLower(strings.TrimSpace(title))
	switch {
	case strings.Contains(lower, "client xml tag") && strings.Contains(lower, "value substitution"):
		return " 该漏洞涉及 XML 标签的值替换处理，攻击者可能通过特制输入造成标签值被非预期替换；实际影响取决于项目对相关客户端接口的调用方式。"
	case strings.Contains(lower, "remote code execution") || strings.Contains(lower, "arbitrary code execution"):
		return " 攻击者可能利用该缺陷在受影响进程中执行非预期代码。"
	case strings.Contains(lower, "denial of service"):
		return " 攻击者可能通过特制输入消耗资源或触发异常，造成服务不可用。"
	default:
		return ""
	}
}

func trivySeverityChinese(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "未知"
	}
}

type trivyDependencyLocation struct {
	Line    int
	EndLine int
	Snippet string
}

func enrichTrivyDependencyLocations(projectRoot string, result *ToolScanResult) {
	if result == nil || strings.TrimSpace(projectRoot) == "" {
		return
	}
	for index := range result.Findings {
		finding := &result.Findings[index]
		if !strings.EqualFold(strings.TrimSpace(finding.Tool), "trivy") || strings.TrimSpace(finding.PackageName) == "" {
			continue
		}
		location, ok := locateTrivyDependency(projectRoot, finding.FilePath, finding.PackageName, finding.InstalledVersion)
		if ok {
			finding.LineNumber = location.Line
			finding.EndLine = location.EndLine
			finding.CodeSnippet = location.Snippet
		}
		localizeTrivyDependencyFinding(finding)
	}
}

func locateTrivyDependency(projectRoot, target, packageName, installedVersion string) (trivyDependencyLocation, bool) {
	root, err := filepath.Abs(projectRoot)
	if err != nil {
		return trivyDependencyLocation{}, false
	}
	cleanTarget := filepath.Clean(filepath.FromSlash(strings.TrimSpace(target)))
	if cleanTarget == "." || filepath.IsAbs(cleanTarget) {
		return trivyDependencyLocation{}, false
	}
	manifest := filepath.Join(root, cleanTarget)
	absoluteManifest, err := filepath.Abs(manifest)
	if err != nil {
		return trivyDependencyLocation{}, false
	}
	relative, err := filepath.Rel(root, absoluteManifest)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return trivyDependencyLocation{}, false
	}
	info, err := os.Stat(absoluteManifest)
	if err != nil || info.IsDir() || info.Size() <= 0 || info.Size() > trivyManifestMaxBytes {
		return trivyDependencyLocation{}, false
	}
	content, err := os.ReadFile(absoluteManifest)
	if err != nil {
		return trivyDependencyLocation{}, false
	}
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return trivyDependencyLocation{}, false
	}
	if strings.EqualFold(filepath.Base(absoluteManifest), "pom.xml") {
		return locateMavenDependency(lines, packageName)
	}
	return locateGenericDependency(lines, packageName, installedVersion)
}

func locateMavenDependency(lines []string, packageName string) (trivyDependencyLocation, bool) {
	groupID, artifactID := splitTrivyMavenPackage(packageName)
	if artifactID == "" {
		return trivyDependencyLocation{}, false
	}
	artifactPattern := regexp.MustCompile(`(?i)<artifactId>\s*` + regexp.QuoteMeta(artifactID) + `\s*</artifactId>`)
	groupPattern := (*regexp.Regexp)(nil)
	if groupID != "" {
		groupPattern = regexp.MustCompile(`(?i)<groupId>\s*` + regexp.QuoteMeta(groupID) + `\s*</groupId>`)
	}
	for index, line := range lines {
		if !artifactPattern.MatchString(line) {
			continue
		}
		start, end := xmlDependencyBounds(lines, index)
		if start < 0 || end < start {
			continue
		}
		if groupPattern != nil && !groupPattern.MatchString(strings.Join(lines[start:end+1], "\n")) {
			continue
		}
		return trivyDependencyLocation{
			Line:    index + 1,
			EndLine: end + 1,
			Snippet: numberedTrivyLines(lines, start, end),
		}, true
	}
	return trivyDependencyLocation{}, false
}

func splitTrivyMavenPackage(packageName string) (string, string) {
	value := strings.TrimSpace(packageName)
	if index := strings.LastIndex(value, "/"); index > 0 && index < len(value)-1 {
		return value[:index], value[index+1:]
	}
	if index := strings.LastIndex(value, ":"); index > 0 && index < len(value)-1 {
		return value[:index], value[index+1:]
	}
	return "", value
}

func xmlDependencyBounds(lines []string, index int) (int, int) {
	start := -1
	for cursor := index; cursor >= 0 && index-cursor <= 40; cursor-- {
		if strings.Contains(strings.ToLower(lines[cursor]), "<dependency") {
			start = cursor
			break
		}
	}
	if start < 0 {
		return -1, -1
	}
	for cursor := index; cursor < len(lines) && cursor-index <= 40; cursor++ {
		if strings.Contains(strings.ToLower(lines[cursor]), "</dependency>") {
			return start, cursor
		}
	}
	return -1, -1
}

func locateGenericDependency(lines []string, packageName, installedVersion string) (trivyDependencyLocation, bool) {
	pkg := strings.ToLower(strings.TrimSpace(packageName))
	version := strings.ToLower(strings.TrimSpace(installedVersion))
	if pkg == "" {
		return trivyDependencyLocation{}, false
	}
	_, artifact := splitTrivyMavenPackage(pkg)
	bestIndex, bestScore := -1, 0
	for index, line := range lines {
		lower := strings.ToLower(line)
		score := 0
		packageMatched := strings.Contains(lower, pkg)
		artifactMatched := artifact != "" && artifact != pkg && strings.Contains(lower, artifact)
		if !packageMatched && !artifactMatched {
			continue
		}
		if packageMatched {
			score += 40
		}
		if artifactMatched {
			score += 15
		}
		if version != "" && strings.Contains(lower, version) {
			score += 30
		}
		if score > bestScore {
			bestIndex, bestScore = index, score
		}
	}
	if bestIndex < 0 || bestScore < 30 {
		return trivyDependencyLocation{}, false
	}
	// Start at the matched dependency entry so the detail view never opens on
	// an unrelated file header. Keep a few following lines for lockfile version
	// and integrity fields.
	start := bestIndex
	end := minTrivyInt(len(lines)-1, bestIndex+4)
	return trivyDependencyLocation{
		Line:    bestIndex + 1,
		EndLine: end + 1,
		Snippet: numberedTrivyLines(lines, start, end),
	}, true
}

func numberedTrivyLines(lines []string, start, end int) string {
	var output strings.Builder
	for index := start; index <= end && index < len(lines); index++ {
		fmt.Fprintf(&output, "%4d | %s", index+1, lines[index])
		if index < end {
			output.WriteByte('\n')
		}
	}
	return output.String()
}

func minTrivyInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}
