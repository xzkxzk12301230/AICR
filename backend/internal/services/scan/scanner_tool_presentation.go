package scan

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
)

type originalToolPresentation struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Suggestion  string `json:"suggestion"`
}

type toolFindingEvidence struct {
	Tool              string                    `json:"tool"`
	FindingType       string                    `json:"finding_type,omitempty"`
	RuleID            string                    `json:"rule_id"`
	PackageName       string                    `json:"package_name,omitempty"`
	Version           string                    `json:"installed_version,omitempty"`
	InstalledVersions []string                  `json:"installed_versions,omitempty"`
	FixedVersion      string                    `json:"fixed_version,omitempty"`
	ManifestPaths     []string                  `json:"manifest_paths,omitempty"`
	AffectedLocations []string                  `json:"affected_locations,omitempty"`
	RawOutput         string                    `json:"raw_output,omitempty"`
	Code              string                    `json:"code,omitempty"`
	Original          *originalToolPresentation `json:"original,omitempty"`
	Scanner           string                    `json:"scanner,omitempty"`
	EvidenceFrom      []string                  `json:"evidence_scanners,omitempty"`
	ContextTruncated  bool                      `json:"context_truncated,omitempty"`
	SecretProof       bool                      `json:"secret_proof,omitempty"`
	SecretVerified    bool                      `json:"secret_verified,omitempty"`
}

var jdbcPasswordParameter = regexp.MustCompile(`(?i)(?:[?;&]|\b)(?:password|passwd|pwd)\s*=\s*([^;&\s"']+)`)
var jdbcCredentialUserInfo = regexp.MustCompile(`(?i)jdbc:[^\s]+://[^/@:\s]+:([^/@\s]+)@`)

// A detector name and a file/line are not proof that the detected bytes occur
// at that line. In particular, TruffleHog's JDBC detector also reports plain
// connection URLs, which contain no credential at all.
func secretToolFindingHasLocalProof(codePath string, tf sandbox.ToolFinding) bool {
	tool := strings.ToLower(strings.TrimSpace(tf.Tool))
	if tool != "gitleaks" && tool != "trufflehog" {
		return false
	}
	switch strings.ToLower(filepath.Ext(tf.FilePath)) {
	case ".zip", ".jar", ".war", ".class", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".woff", ".woff2":
		// Binary artifacts need extraction and a real source locator. Treating
		// arbitrary byte offsets as source lines produced QMS Polygon hits in ZIPs.
		return false
	}
	raw := strings.TrimSpace(tf.SecretRaw)
	if raw == "" || tf.LineNumber <= 0 {
		return false
	}
	match := strings.SplitN(strings.ReplaceAll(raw, "\r\n", "\n"), "\n", 2)[0]
	if len(match) < 8 {
		return false
	}
	file, ok := resolveFindingPath(codePath, tf.FilePath)
	if !ok {
		return false
	}
	line, complete := boundedToolSourceLine(file, tf.LineNumber, tf.Column)
	if !complete || !strings.Contains(line, match) {
		return false
	}
	if strings.EqualFold(tf.RuleID, "JDBC") || strings.HasPrefix(strings.ToLower(raw), "jdbc:") {
		credential := ""
		if m := jdbcPasswordParameter.FindStringSubmatch(raw); len(m) > 1 {
			credential = m[1]
		} else if m := jdbcCredentialUserInfo.FindStringSubmatch(raw); len(m) > 1 {
			credential = m[1]
		}
		credential = strings.Trim(credential, `"'`)
		if len(credential) < 8 || strings.Contains(credential, "${") || strings.Contains(credential, "#{") ||
			strings.Contains(credential, "{{") || strings.HasPrefix(credential, "<") ||
			findingSecretLooksPlaceholder(models.Finding{CodeSnippet: credential}) {
			return false
		}
		return true
	}
	return !findingSecretLooksPlaceholder(models.Finding{CodeSnippet: raw})
}

func modelFindingFromExternalTool(task *models.ScanTask, codePath string, result sandbox.ToolScanResult, tf sandbox.ToolFinding) models.Finding {
	tool := firstNonEmpty(result.Tool, tf.Tool, "external_tool")
	tf.Tool = tool
	// A checkpoint-restored candidate carries the line-bound proof verdict from
	// its original scan: SecretRaw is never persisted, so the proof cannot be
	// re-run and the recorded verdict must be reused.
	secretProof := tf.SecretProof || secretToolFindingHasLocalProof(codePath, tf)
	tf = sandbox.LocalizeToolFindingChinese(tf)
	protectedTrivy := strings.EqualFold(tool, "trivy")
	findingType := strings.ToLower(strings.TrimSpace(tf.FindingType))
	if protectedTrivy && findingType == "" && strings.TrimSpace(tf.PackageName) != "" {
		findingType = "dependency"
		tf.FindingType = findingType
	}
	if findingType == "" && (strings.EqualFold(tool, "gitleaks") || strings.EqualFold(tool, "trufflehog")) {
		findingType = "secret"
		tf.FindingType = findingType
	}
	if findingType == "" {
		switch strings.ToLower(strings.TrimSpace(tool)) {
		case "osv-scanner", "npm-audit", "pip-audit", "safety", "govulncheck":
			findingType = "dependency"
			tf.FindingType = findingType
		}
	}
	functionCode := ""
	evidenceCode := strings.TrimSpace(tf.CodeSnippet)
	completeCode := true
	dataEvidence := findingType == "secret" || findingType == "dependency" || findingType == "misconfiguration" || findingType == "license" || strings.HasSuffix(strings.ToLower(tf.FilePath), ".map")
	if sourceFile, ok := resolveFindingPath(codePath, tf.FilePath); ok {
		if !dataEvidence {
			functionCode = functionCodeForFinding(sourceFile, tf.LineNumber)
		}
		if evidenceCode == "" {
			evidenceCode, completeCode = boundedToolSourceLine(sourceFile, tf.LineNumber, tf.Column)
			if evidenceCode != "" {
				evidenceCode = fmt.Sprintf("%d | %s", max(1, tf.LineNumber), evidenceCode)
			}
		}
	}
	if protectedTrivy && trivyFindingUsesExactToolEvidence(tf) {
		// Dependency manifests, Dockerfiles and other configuration inputs do not
		// contain application functions. Keep the detail view anchored to Trivy's
		// exact declaration/cause lines instead of showing an unrelated pseudo-
		// function around the file header.
		functionCode = tf.CodeSnippet
		evidenceCode = tf.CodeSnippet
	}
	if len(evidenceCode) > candidateExcerptBytes {
		completeCode = false
		evidenceCode = prefixBytes(evidenceCode, candidateExcerptBytes)
	}
	title := tf.Title
	description := firstNonEmpty(tf.Description, tf.Message)
	suggestion := tf.Suggestion
	if !protectedTrivy {
		title = strings.TrimSpace(title)
		description = strings.TrimSpace(description)
		suggestion = strings.TrimSpace(suggestion)
	}
	if strings.TrimSpace(title) == "" {
		title = fmt.Sprintf("%s：检测到安全问题（%s）", tool, firstNonEmpty(tf.RuleID, "未提供规则编号"))
	}
	if strings.TrimSpace(suggestion) == "" && !protectedTrivy {
		suggestion = "请结合所附代码和原始工具证据确认调用链，移除不安全用法或增加严格校验，补充安全回归测试后重新扫描。"
	}

	evidence := toolFindingEvidence{
		Tool:             tool,
		FindingType:      findingType,
		RuleID:           tf.RuleID,
		PackageName:      strings.TrimSpace(tf.PackageName),
		Version:          strings.TrimSpace(tf.InstalledVersion),
		FixedVersion:     strings.TrimSpace(tf.FixedVersion),
		RawOutput:        trimCommandOutput(result.RawOutput),
		Code:             evidenceCode,
		ContextTruncated: !completeCode,
		SecretProof:      secretProof,
		SecretVerified:   tf.SecretVerified,
	}
	if dedicatedSecretScanner(tool) {
		// Scanner stdout can contain the literal secret and unrelated hits.
		// The line-bound proof above is the only evidence persisted per finding.
		evidence.RawOutput = ""
	} else if findingType == "dependency" && (strings.TrimSpace(tf.PackageName) != "" || strings.TrimSpace(tf.RuleID) != "") {
		// Dependency scanners such as osv-scanner emit full lockfile JSON in
		// stdout; structured package/version/advisory fields carry the per-finding proof.
		evidence.RawOutput = ""
	}
	evidence.Original = &originalToolPresentation{Title: title, Description: description, Suggestion: suggestion}
	evidenceJSON, _ := json.Marshal(evidence)
	dataFlow := externalToolDataFlow(tool, tf.FilePath, tf.LineNumber, evidenceCode)
	if strings.TrimSpace(tf.DataFlow) != "" {
		dataFlow = tf.DataFlow
	}
	if protectedTrivy && findingType == "dependency" {
		dataFlow = trivyDependencyDataFlow(tf, evidenceCode)
	} else if protectedTrivy && findingType == "misconfiguration" {
		dataFlow = trivyConfigurationEvidence(tf, evidenceCode)
	}
	verificationStatus := "needs_review"
	verificationReason := ""
	if protectedTrivy {
		switch findingType {
		case "dependency":
			if externalAdvisoryID(tf.RuleID) != "" && strings.TrimSpace(tf.FilePath) != "" {
				verificationStatus = "not_required"
				verificationReason = "Trivy 已给出稳定漏洞编号、依赖清单位置、安装版本和可用修复版本；第三方依赖公告不适用源码 Source/Propagation/Sink 传播链复核。"
			}
		case "misconfiguration":
			verificationStatus = "not_required"
			verificationReason = "Trivy 已给出具体配置规则、文件位置和命中代码行；配置基线问题不适用 Source/Propagation/Sink 传播链复核。"
		case "license":
			if strings.TrimSpace(tf.RuleID) != "" && strings.TrimSpace(tf.FilePath) != "" {
				verificationStatus = "not_required"
				verificationReason = "Trivy 已给出确定的组件许可证和依赖清单位置；许可证合规问题不适用源码传播链复核。"
			}
		}
	}
	if findingType == "secret" && completeCode && dedicatedSecretScanner(tool) && secretProof && strings.TrimSpace(tf.RuleID) != "" &&
		strings.TrimSpace(tf.FilePath) != "" && tf.LineNumber > 0 && strings.TrimSpace(evidenceCode) != "" {
		verificationStatus = "not_required"
		verificationReason = "专用敏感信息扫描器已给出确定规则、文件位置和命中语句；该类工具证据不适用源码传播链复核。"
	}

	finding := models.Finding{
		ScanTaskID:         task.ID,
		ProjectID:          task.ProjectID,
		FilePath:           tf.FilePath,
		LineNumber:         tf.LineNumber,
		EndLine:            tf.EndLine,
		ColumnStart:        tf.Column,
		Severity:           tf.Severity,
		Category:           tool,
		VulnerabilityType:  trivyVulnerabilityType(protectedTrivy, tf),
		Title:              title,
		Scanner:            tool,
		Description:        description,
		DataFlow:           dataFlow,
		CodeSnippet:        evidenceCode,
		CodeContext:        evidenceCode,
		FunctionCode:       functionCode,
		Suggestion:         suggestion,
		CWE:                tf.CWE,
		CVE:                externalAdvisoryID(tf.RuleID),
		Status:             "open",
		EvidenceJSON:       string(evidenceJSON),
		VerificationStatus: verificationStatus,
		VerificationReason: verificationReason,
		Confidence:         0.8,
	}
	if findingType == "taint_flow" {
		// A reachability path, not a verified vulnerability: sanitizers are
		// not modeled, so the Analyzer must still decide.
		finding.Confidence = 0.6
	}
	return guardCandidateResources(finding)
}

func trivyVulnerabilityType(protected bool, finding sandbox.ToolFinding) string {
	if !protected {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(finding.FindingType)) {
	case "dependency":
		return "第三方依赖已知漏洞"
	case "misconfiguration":
		return "配置基线问题"
	case "secret":
		return "敏感信息泄露风险"
	case "license":
		return "许可证合规风险"
	}
	if strings.TrimSpace(finding.PackageName) != "" {
		return "第三方依赖已知漏洞"
	}
	return ""
}

func trivyFindingUsesExactToolEvidence(finding sandbox.ToolFinding) bool {
	if strings.TrimSpace(finding.PackageName) != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(finding.FindingType)) {
	case "dependency", "misconfiguration", "secret", "license":
		return true
	default:
		return false
	}
}

func trivyDependencyDataFlow(finding sandbox.ToolFinding, code string) string {
	location := fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber)
	if finding.EndLine > finding.LineNumber {
		location = fmt.Sprintf("%s:%d-%d", finding.FilePath, finding.LineNumber, finding.EndLine)
	}
	version := firstNonEmpty(strings.TrimSpace(finding.InstalledVersion), "未知版本")
	output := fmt.Sprintf(
		"依赖声明：%s\n受影响组件：%s %s\n漏洞公告：%s",
		location,
		firstNonEmpty(strings.TrimSpace(finding.PackageName), "未知组件"),
		version,
		firstNonEmpty(strings.TrimSpace(finding.RuleID), "未提供"),
	)
	if strings.TrimSpace(code) != "" {
		output += "\n对应代码：\n" + strings.TrimSpace(code)
	}
	return output
}

func trivyConfigurationEvidence(finding sandbox.ToolFinding, code string) string {
	location := fmt.Sprintf("%s:%d", finding.FilePath, finding.LineNumber)
	if finding.EndLine > finding.LineNumber {
		location = fmt.Sprintf("%s:%d-%d", finding.FilePath, finding.LineNumber, finding.EndLine)
	}
	output := fmt.Sprintf(
		"配置规则：%s\n命中位置：%s\n证据类型：Trivy 静态配置检查（不适用 Source/Sink 传播链）",
		firstNonEmpty(strings.TrimSpace(finding.RuleID), "未提供"),
		location,
	)
	if strings.TrimSpace(code) != "" {
		output += "\n命中代码：\n" + strings.TrimSpace(code)
	}
	return output
}

func externalAdvisoryID(ruleID string) string {
	ruleID = strings.TrimSpace(ruleID)
	lower := strings.ToLower(ruleID)
	if strings.HasPrefix(lower, "cve-") || strings.HasPrefix(lower, "ghsa-") || strings.HasPrefix(lower, "osv-") {
		return ruleID
	}
	return ""
}

func ToolRuleIDFromEvidence(evidenceJSON string) string {
	var evidence toolFindingEvidence
	if json.Unmarshal([]byte(strings.TrimSpace(evidenceJSON)), &evidence) != nil {
		return ""
	}
	return strings.TrimSpace(evidence.RuleID)
}

func ToolFindingTypeFromEvidence(evidenceJSON string) string {
	var evidence toolFindingEvidence
	if json.Unmarshal([]byte(strings.TrimSpace(evidenceJSON)), &evidence) != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(evidence.FindingType))
}

func toolDependencyIdentityFromEvidence(evidenceJSON string) (packageName, version string) {
	pkg, installed, _ := toolDependencyMetadataFromEvidence(evidenceJSON)
	return pkg, installed
}

func toolDependencyMetadataFromEvidence(evidenceJSON string) (packageName, installedVersion, fixedVersion string) {
	trimmed := strings.TrimSpace(evidenceJSON)
	if trimmed == "" {
		return "", "", ""
	}
	var evidence toolFindingEvidence
	if json.Unmarshal([]byte(trimmed), &evidence) == nil {
		packageName = strings.TrimSpace(evidence.PackageName)
		installedVersion = strings.TrimSpace(evidence.Version)
		fixedVersion = strings.TrimSpace(evidence.FixedVersion)
	}
	if packageName != "" && installedVersion != "" {
		return packageName, installedVersion, fixedVersion
	}
	var payload map[string]interface{}
	if json.Unmarshal([]byte(trimmed), &payload) == nil {
		if sources, ok := payload["evidence_sources"].([]interface{}); ok {
			for _, item := range sources {
				child, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				if packageName == "" {
					if v, ok := child["package_name"].(string); ok && strings.TrimSpace(v) != "" {
						packageName = strings.TrimSpace(v)
					}
				}
				if installedVersion == "" {
					if v, ok := child["installed_version"].(string); ok && strings.TrimSpace(v) != "" {
						installedVersion = strings.TrimSpace(v)
					}
				}
				if fixedVersion == "" {
					if v, ok := child["fixed_version"].(string); ok && strings.TrimSpace(v) != "" {
						fixedVersion = strings.TrimSpace(v)
					}
				}
			}
		}
	}
	return packageName, installedVersion, fixedVersion
}

func restoredToolEvidenceJSON(scanner, ruleID, title, description, suggestion string) string {
	return restoredToolEvidenceJSONWithType(scanner, "", ruleID, title, description, suggestion)
}

func restoredToolEvidenceJSONWithType(scanner, findingType, ruleID, title, description, suggestion string) string {
	return restoredToolEvidenceJSONWithPackage(scanner, findingType, ruleID, "", "", "", title, description, suggestion)
}

func restoredToolEvidenceJSONWithPackage(scanner, findingType, ruleID, pkgName, installedVer, fixedVer, title, description, suggestion string) string {
	if !isImmutableExternalScanner(scanner) {
		return ""
	}
	findingType = inferRestoredToolFindingType(scanner, findingType, ruleID, title)
	evidence, _ := json.Marshal(toolFindingEvidence{
		Tool:         strings.TrimSpace(scanner),
		FindingType:  findingType,
		RuleID:       strings.TrimSpace(ruleID),
		PackageName:  strings.TrimSpace(pkgName),
		Version:      strings.TrimSpace(installedVer),
		FixedVersion: strings.TrimSpace(fixedVer),
		Original: &originalToolPresentation{
			Title: title, Description: description, Suggestion: suggestion,
		},
	})
	return string(evidence)
}

func inferRestoredToolFindingType(scanner, findingType, ruleID, title string) string {
	if value := strings.ToLower(strings.TrimSpace(findingType)); value != "" {
		return value
	}
	if !strings.EqualFold(strings.TrimSpace(scanner), "trivy") {
		if strings.EqualFold(strings.TrimSpace(scanner), "gitleaks") || strings.EqualFold(strings.TrimSpace(scanner), "trufflehog") {
			return "secret"
		}
		return ""
	}
	rule := strings.ToUpper(strings.TrimSpace(ruleID))
	text := strings.ToLower(strings.TrimSpace(title))
	switch {
	case externalAdvisoryID(ruleID) != "":
		return "dependency"
	case strings.HasPrefix(rule, "DS-") || strings.HasPrefix(rule, "AVD-DS-"):
		return "misconfiguration"
	case strings.Contains(text, "许可证") || strings.Contains(text, "license"):
		return "license"
	case strings.Contains(text, "敏感信息") || strings.Contains(text, "secret"):
		return "secret"
	case strings.Contains(text, "依赖") || strings.Contains(text, "dependency"):
		return "dependency"
	case strings.Contains(text, "配置") || strings.Contains(text, "misconfiguration"):
		return "misconfiguration"
	default:
		return ""
	}
}

func dedicatedSecretScanner(scanner string) bool {
	switch strings.ToLower(strings.TrimSpace(scanner)) {
	case "trivy", "gitleaks", "trufflehog":
		return true
	default:
		return false
	}
}

func isImmutableExternalScanner(scanner string) bool {
	switch strings.ToLower(strings.TrimSpace(scanner)) {
	case "trivy", "osv-scanner", "npm-audit", "pip-audit", "semgrep", "joern", "bandit", "gosec", "gitleaks", "trufflehog":
		return true
	default:
		return false
	}
}

func isTrivyFinding(finding models.Finding) bool {
	if strings.EqualFold(strings.TrimSpace(finding.Scanner), "trivy") {
		return true
	}
	var evidence toolFindingEvidence
	return json.Unmarshal([]byte(strings.TrimSpace(finding.EvidenceJSON)), &evidence) == nil && strings.EqualFold(strings.TrimSpace(evidence.Tool), "trivy")
}

// RestoreToolFindingPresentation reapplies localized immutable presentation
// fields from external scanner evidence after AI verification or merging.
// Verification metadata may change, but tool-authored user-facing text may not.
func RestoreToolFindingPresentation(finding models.Finding) models.Finding {
	var evidence toolFindingEvidence
	if json.Unmarshal([]byte(strings.TrimSpace(finding.EvidenceJSON)), &evidence) != nil ||
		!isImmutableExternalScanner(evidence.Tool) || evidence.Original == nil {
		return finding
	}
	tool := strings.TrimSpace(evidence.Tool)
	finding.Scanner = tool
	finding.Category = tool
	switch strings.ToLower(strings.TrimSpace(evidence.FindingType)) {
	case "dependency":
		finding.Category = "第三方依赖已知漏洞"
	case "misconfiguration":
		finding.Category = "配置基线问题"
	case "license":
		finding.Category = "许可证合规项"
	}
	if strings.TrimSpace(evidence.Original.Title) != "" {
		finding.Title = evidence.Original.Title
	}
	finding.Description = evidence.Original.Description
	finding.Suggestion = evidence.Original.Suggestion
	if strings.EqualFold(tool, "trivy") {
		// Trivy supplies fixed-version or resolution guidance, not a source
		// patch. Do not let generic code-fix generation masquerade as its output.
		finding.FixCode = ""
		if strings.EqualFold(strings.TrimSpace(evidence.FindingType), "dependency") &&
			externalAdvisoryID(evidence.RuleID) != "" && strings.TrimSpace(finding.FilePath) != "" {
			status := normalizeAgentVerificationStatus(finding.VerificationStatus)
			if status == "" || status == "unverified" || status == "needs_review" {
				finding.VerificationStatus = "not_required"
				finding.VerificationReason = "Trivy 已给出稳定漏洞编号、依赖清单位置、安装版本和可用修复版本；第三方依赖公告不适用源码 Source/Propagation/Sink 传播链复核。"
			}
		}
		if trivyEvidenceIsMisconfiguration(evidence) {
			localized := sandbox.LocalizeToolFindingChinese(sandbox.ToolFinding{
				Tool:        "trivy",
				FindingType: "misconfiguration",
				RuleID:      evidence.RuleID,
				Title:       evidence.Original.Title,
				Description: evidence.Original.Description,
				Suggestion:  evidence.Original.Suggestion,
				Message:     evidence.Original.Description,
				Severity:    finding.Severity,
				FilePath:    finding.FilePath,
				LineNumber:  finding.LineNumber,
				EndLine:     finding.EndLine,
				CodeSnippet: firstNonEmpty(finding.CodeSnippet, finding.FunctionCode, evidence.Code),
			})
			finding.Title = localized.Title
			finding.Description = localized.Description
			finding.Suggestion = localized.Suggestion
			finding.VulnerabilityType = "配置基线问题"
			status := normalizeAgentVerificationStatus(finding.VerificationStatus)
			if status == "" || status == "unverified" || status == "needs_review" {
				finding.VerificationStatus = "not_required"
				finding.VerificationReason = "Trivy 已给出具体配置规则、文件位置和命中代码行；配置基线问题不适用 Source/Propagation/Sink 传播链复核。"
			}
		}
		if strings.EqualFold(strings.TrimSpace(evidence.FindingType), "license") &&
			strings.TrimSpace(evidence.RuleID) != "" && strings.TrimSpace(finding.FilePath) != "" {
			localized := sandbox.LocalizeToolFindingChinese(sandbox.ToolFinding{
				Tool: "trivy", FindingType: "license", RuleID: evidence.RuleID,
				Title: evidence.Original.Title, Description: evidence.Original.Description,
				Suggestion: evidence.Original.Suggestion, Severity: finding.Severity,
				FilePath: finding.FilePath, LineNumber: finding.LineNumber, EndLine: finding.EndLine,
			})
			finding.Title = localized.Title
			finding.Description = localized.Description
			finding.Suggestion = localized.Suggestion
			finding.VulnerabilityType = "许可证合规项"
			status := normalizeAgentVerificationStatus(finding.VerificationStatus)
			if status == "" || status == "unverified" || status == "needs_review" {
				finding.VerificationStatus = "not_required"
				finding.VerificationReason = "Trivy 已给出确定的组件许可证和依赖清单位置；许可证合规问题不适用源码传播链复核。"
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(evidence.FindingType), "secret") && evidence.SecretProof && !findingToolExcerptIncomplete(finding) && dedicatedSecretScanner(tool) &&
		strings.TrimSpace(evidence.RuleID) != "" && strings.TrimSpace(finding.FilePath) != "" && finding.LineNumber > 0 &&
		(strings.TrimSpace(finding.CodeSnippet) != "" || strings.TrimSpace(finding.FunctionCode) != "" || strings.TrimSpace(evidence.Code) != "") {
		status := normalizeAgentVerificationStatus(finding.VerificationStatus)
		if status == "" || status == "unverified" || status == "needs_review" {
			finding.VerificationStatus = "not_required"
			finding.VerificationReason = "专用敏感信息扫描器已给出确定规则、文件位置和命中语句；该类工具证据不适用源码传播链复核。"
		}
	}
	return finding
}

func trivyEvidenceIsMisconfiguration(evidence toolFindingEvidence) bool {
	if strings.EqualFold(strings.TrimSpace(evidence.FindingType), "misconfiguration") {
		return true
	}
	ruleID := strings.ToUpper(strings.TrimSpace(evidence.RuleID))
	return strings.HasPrefix(ruleID, "DS-") || strings.HasPrefix(ruleID, "AVD-DS-")
}

func restoreToolFindingPresentations(findings []models.Finding) []models.Finding {
	for i := range findings {
		findings[i] = RestoreToolFindingPresentation(findings[i])
	}
	return findings
}
