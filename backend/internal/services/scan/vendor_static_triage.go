package scan

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

const (
	defenseDecisionBrowserVendorServerSink = "browser_vendor_server_sink"
	browserVendorTriageReason              = "位于静态前端第三方库路径且经内容核验仅包含浏览器 DOM 运行时特征（无 Node.js 服务端能力）；该类别属于纯服务端危险调用，无法在纯浏览器客户端环境中触发。"
)

var (
	browserVendorDOMPattern        = regexp.MustCompile(`\b(?:window|document|navigator|location)\s*(?:\.|\[)|\b(?:localStorage|sessionStorage|XMLHttpRequest|DOMParser|MutationObserver)\b|\.(?:addEventListener|getElementById|querySelector|querySelectorAll|createElement)\s*\(`)
	browserVendorNodeServerPattern = regexp.MustCompile(`(?i)\b(?:require|import)\s*\(\s*['"](?:node:)?(?:child_process|fs|http|https|http2|net|dgram|cluster|worker_threads|vm|os|mysql|mysql2|pg|sqlite3|mssql|oracledb|mongodb|mongoose|express|koa|fastify|hapi|sequelize|knex|typeorm|prisma)(?:/[a-z0-9_.-]+)*['"]\s*\)|\bfrom\s+['"](?:node:)?(?:child_process|fs|http|https|http2|net|dgram|cluster|worker_threads|vm|mysql|mysql2|pg|sqlite3|express|koa|fastify|sequelize|knex)(?:/[a-z0-9_.-]+)*['"]|\b(?:http|https|net)\.createServer\s*\(|\bchild_process\b|\bexpress\s*\(\s*\)|\bapp\.listen\s*\(|\bserver\.listen\s*\(|\bmysql(?:2)?\s*\.\s*(?:createConnection|createPool|query|connect)\s*\(|\b(?:execSync|spawnSync|execFileSync)\s*\(|\bfs\s*\.\s*(?:readFile|writeFile|readdir|mkdir|unlink|rm|stat|lstat|access|createReadStream|createWriteStream|existsSync|readFileSync|writeFileSync)\s*\(`)
)

type browserVendorFileCheck struct {
	eligible bool
	evidence string
}

// triageBrowserStaticVendorFindings deterministically rejects undecided pure
// server-side sink findings in static browser vendor JS files after verifying
// browser DOM markers and absence of Node.js server-side APIs.
// Client-side risks such as XSS / DOM-XSS and secrets are never exempted.
func triageBrowserStaticVendorFindings(rootPath string, findings []models.Finding, counts map[string]int) {
	if len(findings) == 0 || strings.TrimSpace(rootPath) == "" {
		return
	}
	cache := map[string]browserVendorFileCheck{}
	for i := range findings {
		switch normalizeAgentVerificationStatus(findings[i].VerificationStatus) {
		case "confirmed", "rejected", "not_required":
			continue
		}
		if !isBrowserStaticVendorJSPath(findings[i].FilePath) {
			continue
		}
		category, serverSink := browserVendorServerSinkCategory(findings[i])
		if !serverSink {
			continue
		}
		normPath := normalizeRelativePath(findings[i].FilePath)
		check, seen := cache[normPath]
		if !seen {
			check = inspectBrowserStaticVendorJSFile(rootPath, findings[i].FilePath)
			cache[normPath] = check
		}
		if !check.eligible {
			continue
		}
		metadata := findingMetadataObject(findings[i].FindingMetadata)
		if section, ok := metadata["defense_profile_assessment"].(map[string]interface{}); ok && section["policy"] == ai.DefenseProfilePolicy {
			continue
		}
		assessment := defenseAssessment{
			Decision: defenseDecisionBrowserVendorServerSink,
			Policy:   ai.DefenseProfilePolicy,
			Reason:   browserVendorTriageReason,
			Evidence: []string{fmt.Sprintf("%s: browser_dom=%s; server_sink_category=%s", normPath, check.evidence, category)},
		}
		raw, _ := json.Marshal(assessment)
		var section map[string]interface{}
		_ = json.Unmarshal(raw, &section)
		metadata["defense_profile_assessment"] = section
		findings[i].FindingMetadata = marshalFindingObject(metadata)
		findings[i].VerificationStatus = "rejected"
		findings[i].Status = "false_positive"
		findings[i].VerificationMethod = "defense_profile"
		findings[i].VerificationReason = browserVendorTriageReason
		if counts != nil {
			counts["browser_vendor_server_sink_rejected"]++
		}
	}
}

func isBrowserStaticVendorJSPath(filePath string) bool {
	norm := normalizeRelativePath(filePath)
	if norm == "" {
		return false
	}
	switch strings.ToLower(path.Ext(norm)) {
	case ".js", ".mjs", ".cjs":
	default:
		return false
	}
	slashed := "/" + strings.ToLower(strings.Trim(norm, "/")) + "/"
	for _, seg := range []string{
		"/public/static/",
		"/static/js/",
		"/assets/vendor/",
		"/public/vendor/",
		"/dist/vendor/",
		"/static/vendor/",
		"/assets/static/",
		"/public/assets/vendor/",
		"/public/js/vendor/",
		"/static/libs/",
		"/public/libs/",
		"/assets/libs/",
	} {
		if strings.Contains(slashed, seg) {
			return true
		}
	}
	return false
}

func inspectBrowserStaticVendorJSFile(rootPath, filePath string) browserVendorFileCheck {
	resolved, ok := resolveFindingPath(rootPath, filePath)
	if !ok {
		return browserVendorFileCheck{}
	}
	raw, reason := readAuditableSource(resolved)
	if reason != "" || len(raw) == 0 {
		return browserVendorFileCheck{}
	}
	content := string(raw)
	domMatch := browserVendorDOMPattern.FindString(content)
	if domMatch == "" {
		return browserVendorFileCheck{}
	}
	if browserVendorNodeServerPattern.MatchString(content) {
		return browserVendorFileCheck{}
	}
	return browserVendorFileCheck{eligible: true, evidence: strings.TrimSpace(domMatch)}
}

func browserVendorServerSinkCategory(finding models.Finding) (string, bool) {
	if ToolFindingTypeFromEvidence(finding.EvidenceJSON) == "secret" || dedicatedSecretScanner(finding.Scanner) {
		return "", false
	}
	switch ToolFindingTypeFromEvidence(finding.EvidenceJSON) {
	case "dependency", "license", "misconfiguration":
		return "", false
	}
	if findingHasExactCWE(finding, "79", "798", "321", "532") {
		return "", false
	}
	cat := securityModelCategoryForFinding(finding)
	normalizedCat := strings.TrimPrefix(cat, "category:")
	if normalizedCat == "xss" || normalizedCat == "secret_exposure" || normalizedCat == "hardcoded_crypto_key" {
		return "", false
	}
	combined := strings.ToLower(strings.Join([]string{
		finding.Title,
		finding.Category,
		finding.VulnerabilityType,
		finding.Tags,
	}, " "))
	if strings.Contains(combined, "xss") || strings.Contains(combined, "cross-site scripting") || strings.Contains(combined, "跨站脚本") ||
		strings.Contains(combined, "secret") || strings.Contains(combined, "credential") || strings.Contains(combined, "硬编码凭据") {
		return "", false
	}
	switch normalizedCat {
	case "sql_injection", "command_injection", "ssrf", "path_traversal", "arbitrary_file", "xxe", "deserialization":
		return normalizedCat, true
	}
	if findingHasExactCWE(finding, "73") ||
		(normalizedCat != "file_upload" && (strings.Contains(combined, "arbitrary_file") || strings.Contains(combined, "arbitrary file") || strings.Contains(combined, "任意文件"))) {
		return "arbitrary_file", true
	}
	return "", false
}
