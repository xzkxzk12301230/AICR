package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// Deterministic tool findings used to bypass every verification stage as
// "not_required". That channel produced most of the formal results users saw
// as false positives (unreachable dependency CVEs, unverified secret hits,
// one Trivy row per configuration line). Tool triage keeps the deterministic
// evidence but decides where each finding belongs.
const (
	toolTriageVersion = "tool-triage-v1"
	// Unverified dedicated-scanner secrets are reviewed by the model instead
	// of bypassing verification. The tag reaches the AI stage via Tags.
	secretModelTriageTag  = ai.SecretModelTriageTag
	secretLiveVerifiedTag = "secret_live_verified"
)

var publicKeyMaterialPattern = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PUBLIC KEY-----|-----BEGIN CERTIFICATE-----|\bssh-(?:rsa|ed25519|dss) AAAA|\becdsa-sha2-nistp\d+ AAAA`)

type toolTriageOptions struct {
	// RouteSecretsToModel is set only when an AI verification stage will run.
	RouteSecretsToModel bool
}

// triageDeterministicToolFindings is idempotent and safe to run both before
// AI selection and during finalization.
func triageDeterministicToolFindings(rootPath string, files []string, findings []models.Finding, options toolTriageOptions) ([]models.Finding, map[string]int) {
	counts := map[string]int{}
	for i := range findings {
		findings[i] = triageSecretToolFinding(findings[i], options, counts)
	}
	findings = triageTemplateExampleMisconfigurationFindings(findings, counts)
	var reachability map[string]int
	findings, reachability = applyDependencyReachability(rootPath, files, findings)
	for status, count := range reachability {
		counts["dependency_"+status] += count
	}
	var aggregated int
	findings, aggregated = aggregateTrivyConfigurationFindings(findings)
	if aggregated > 0 {
		counts["trivy_configuration_lines_aggregated"] = aggregated
	}
	return findings, counts
}

func isTemplateExampleEnvFile(filePath string) bool {
	norm := normalizeRelativePath(filePath)
	if norm == "" || norm == "." {
		return false
	}
	base := strings.ToLower(path.Base(norm))
	switch base {
	case ".env.example", ".env.sample", ".env.template", ".env.dist", "example.env":
		return true
	}
	for _, prefix := range []string{".env.example.", ".env.sample.", ".env.template.", ".env.dist."} {
		if strings.HasPrefix(base, prefix) && len(base) > len(prefix) {
			return true
		}
	}
	return false
}

func triageTemplateExampleMisconfigurationFindings(findings []models.Finding, counts map[string]int) []models.Finding {
	for i := range findings {
		finding := &findings[i]
		if !isTemplateExampleEnvFile(finding.FilePath) {
			continue
		}
		ftype := ToolFindingTypeFromEvidence(finding.EvidenceJSON)
		if ftype == "secret" || (dedicatedSecretScanner(finding.Scanner) && ftype == "") {
			continue
		}
		switch normalizeAgentVerificationStatus(finding.VerificationStatus) {
		case "confirmed", "rejected":
			continue
		}
		metadata := findingMetadataObject(finding.FindingMetadata)
		if section, ok := metadata["template_example_triage"].(map[string]interface{}); ok && section["version"] == toolTriageVersion {
			continue
		}
		norm := normalizeRelativePath(finding.FilePath)
		finding.VerificationStatus = "rejected"
		finding.Status = "false_positive"
		finding.VerificationMethod = "tool_triage"
		finding.IsVerified = false
		finding.FixCode = ""
		finding.VerificationReason = appendTextBlock(finding.VerificationReason, "命中位置位于示例环境配置模板文件（"+path.Base(norm)+"），仅作部署环境变量样例，不是实际生效的运行配置或可执行代码。")
		metadata["template_example_triage"] = map[string]interface{}{
			"version":  toolTriageVersion,
			"decision": "template_example_env",
			"file":     norm,
		}
		finding.FindingMetadata = marshalFindingObject(metadata)
		if counts != nil {
			counts["template_example_rejected"]++
		}
	}
	return findings
}

func findingHasTag(finding models.Finding, tag string) bool {
	return containsString(parseFindingStringList(finding.Tags), tag)
}

func triageSecretToolFinding(finding models.Finding, options toolTriageOptions, counts map[string]int) models.Finding {
	if ToolFindingTypeFromEvidence(finding.EvidenceJSON) != "secret" || !dedicatedSecretScanner(finding.Scanner) {
		return finding
	}
	switch normalizeAgentVerificationStatus(finding.VerificationStatus) {
	case "confirmed", "rejected":
		return finding
	}
	metadata := findingMetadataObject(finding.FindingMetadata)
	if section, ok := metadata["secret_triage"].(map[string]interface{}); ok && section["version"] == toolTriageVersion {
		return finding
	}
	var evidence toolFindingEvidence
	_ = json.Unmarshal([]byte(finding.EvidenceJSON), &evidence)
	code := strings.Join([]string{finding.CodeSnippet, evidence.Code}, "\n")
	section := map[string]interface{}{"version": toolTriageVersion, "verified": evidence.SecretVerified, "line_proof": evidence.SecretProof}
	switch {
	case publicKeyMaterialPattern.MatchString(code):
		finding.VerificationStatus = "rejected"
		finding.Status = "false_positive"
		finding.VerificationMethod = "tool_triage"
		finding.VerificationReason = "命中内容是公钥或证书，属于可公开材料，不是需要保密的凭据。"
		section["decision"] = "public_key_material"
		counts["secret_public_key_rejected"]++
	case evidence.SecretVerified && findingHasStableSecretToolEvidence(finding):
		finding.Tags = marshalFindingList(appendUniqueFindingString(parseFindingStringList(finding.Tags), secretLiveVerifiedTag))
		finding.VerificationReason = "TruffleHog 已向服务方在线验证该凭据当前有效，且报告行包含该值；属于确定性证据。"
		section["decision"] = "live_verified"
		counts["secret_live_verified"]++
	case options.RouteSecretsToModel && findingHasStableSecretToolEvidence(finding):
		finding.Tags = marshalFindingList(appendUniqueFindingString(parseFindingStringList(finding.Tags), secretModelTriageTag))
		finding.VerificationStatus = "needs_review"
		finding.VerificationReason = "专用工具已证明该值位于报告行，但未在线验证其有效性；交由模型判断是否为真实凭据（占位符、示例/测试值、公钥、哈希或非敏感标识不应报告）。"
		section["decision"] = "model_review"
		if entropy := secretShannonEntropy(code); entropy > 0 {
			section["entropy"] = math.Round(entropy*100) / 100
		}
		counts["secret_routed_to_model"]++
	default:
		return finding
	}
	metadata["secret_triage"] = section
	finding.FindingMetadata = marshalFindingObject(metadata)
	return finding
}

// secretShannonEntropy of the longest quoted/assigned token; recorded as a
// signal for reviewers, never as an automatic verdict (weak real passwords
// have low entropy and are still findings).
func secretShannonEntropy(code string) float64 {
	best := ""
	for _, token := range strings.FieldsFunc(code, func(r rune) bool {
		return r == '"' || r == '\'' || r == '=' || r == ':' || r == ' ' || r == '\t' || r == '\n' || r == ',' || r == ';'
	}) {
		if len(token) > len(best) && len(token) <= 256 {
			best = token
		}
	}
	if len(best) < 8 {
		return 0
	}
	frequency := map[rune]float64{}
	for _, r := range best {
		frequency[r]++
	}
	entropy := 0.0
	total := float64(len([]rune(best)))
	for _, count := range frequency {
		p := count / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// aggregateTrivyConfigurationFindings folds one Trivy rule's hits in one file
// into a single finding with affected locations. Persisted rows (with an ID)
// are never folded so earlier scan results stay consistent.
func aggregateTrivyConfigurationFindings(findings []models.Finding) ([]models.Finding, int) {
	groups := map[string][]int{}
	var order []string
	for i, finding := range findings {
		if strings.TrimSpace(finding.ID) != "" || !isTrivyFinding(finding) || ToolFindingTypeFromEvidence(finding.EvidenceJSON) != "misconfiguration" {
			continue
		}
		key := strings.ToLower(ToolRuleIDFromEvidence(finding.EvidenceJSON) + "|" + normalizeRelativePath(finding.FilePath))
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], i)
	}
	drop := map[int]bool{}
	folded := 0
	for _, key := range order {
		members := groups[key]
		if len(members) < 2 {
			continue
		}
		sort.SliceStable(members, func(a, b int) bool { return findings[members[a]].LineNumber < findings[members[b]].LineNumber })
		primary := &findings[members[0]]
		metadata := findingMetadataObject(primary.FindingMetadata)
		locations := findingMetadataLocations(metadata)
		for _, index := range members {
			locations = appendUniqueFindingLocation(locations, findings[index])
		}
		values := make([]interface{}, 0, len(locations))
		for _, location := range locations {
			values = append(values, location)
		}
		metadata["affected_locations"] = values
		metadata["trivy_aggregation"] = map[string]interface{}{"version": toolTriageVersion, "lines": len(members)}
		primary.FindingMetadata = marshalFindingObject(metadata)
		primary.Description = appendTextBlock(primary.Description, fmt.Sprintf("同一配置规则在该文件中共命中 %d 处，已合并为一条（见受影响位置）。", len(members)))
		for _, index := range members[1:] {
			drop[index] = true
			folded++
		}
	}
	if len(drop) == 0 {
		return findings, 0
	}
	result := make([]models.Finding, 0, len(findings)-len(drop))
	for i, finding := range findings {
		if !drop[i] {
			result = append(result, finding)
		}
	}
	return result, folded
}
