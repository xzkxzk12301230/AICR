package scan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aicr/platform/internal/models"
)

type ManualReviewClassification struct {
	Eligible bool
	Category string
	Reason   string
}

// ClassifyManualReviewCandidate is the single boundary for the human review
// queue. Local uncertainty alone is not a queue reason after P0/P1 completion;
// the candidate must identify an external evidence boundary or a concrete
// uncovered source path. Provider/stage failures are machine retry work, not
// vulnerability-analysis work for a human reviewer.
func ClassifyManualReviewCandidate(finding models.Finding) ManualReviewClassification {
	if !FindingIsReviewCandidate(finding) {
		return ManualReviewClassification{}
	}
	missing := reviewMissingEvidence(finding)
	if containsAnyString(missing, "independent_confirmation_evidence_incomplete") {
		return ManualReviewClassification{Eligible: false, Category: "rerun_required", Reason: "独立盲审的源码引用或证明字段尚未闭合，应补齐自动验证，不作为人工漏洞判定任务。"}
	}
	if containsAnyString(missing, "analyzer_budget_deferred") {
		return ManualReviewClassification{Eligible: false, Category: "review_capacity_required", Reason: "该候选尚未进入模型深度验证批次，应继续自动验证，不属于人工漏洞复核任务。"}
	}
	for _, value := range missing {
		if strings.HasPrefix(normalizeReviewEvidenceKey(value), "evidence_closure_incomplete") {
			return ManualReviewClassification{Eligible: false, Category: "rerun_required", Reason: "本地自动补证未完成，需要补充源码、调整预算或重跑补证阶段；不作为人工漏洞判定任务。"}
		}
	}
	for _, value := range missing {
		normalized := normalizeReviewEvidenceKey(value)
		if strings.Contains(normalized, "candidate_scoped_uncovered_source") || strings.Contains(normalized, "uncovered_source") {
			return ManualReviewClassification{
				Eligible: false, Category: "coverage_required",
				Reason: "候选涉及本次未扫描的仓库源码；应补扫该文件后自动验证，而不是交给安全人员猜测。",
			}
		}
	}
	for _, value := range missing {
		normalized := normalizeReviewEvidenceKey(value)
		if reviewExternalEvidenceKey(normalized) {
			return ManualReviewClassification{
				Eligible: true, Category: "external_evidence_gap",
				Reason: "需要人工取得自动扫描范围外的证据：" + strings.TrimSpace(value),
			}
		}
		if findingBusinessRuleGap(finding, normalized) {
			return ManualReviewClassification{
				Eligible: true, Category: "external_evidence_gap",
				Reason: "源码未定义该业务规则，需要业务方确认：" + strings.TrimSpace(value),
			}
		}
	}
	for _, value := range missing {
		normalized := normalizeReviewEvidenceKey(value)
		if strings.HasPrefix(normalized, "cross_repository") || strings.HasPrefix(normalized, "runtime_configuration") {
			return ManualReviewClassification{
				Eligible: false, Category: "evidence_acquisition_required",
				Reason: "模型给出的跨仓库/运行时标签未指出可核验的外部证据；先检索本仓库调用方、配置和部署清单。",
			}
		}
	}
	for _, value := range missing {
		normalized := normalizeReviewEvidenceKey(value)
		if strings.Contains(normalized, "_stage_") || strings.HasSuffix(normalized, "_stage") ||
			strings.Contains(normalized, "automated_verification_incomplete") ||
			strings.HasPrefix(normalized, "analyzer_output_missing") ||
			strings.HasPrefix(normalized, "confirmer_") {
			return ManualReviewClassification{
				Eligible: false, Category: "rerun_required",
				Reason: "自动扫描阶段失败、截断或未完整完成，请重跑未完成阶段：" + strings.TrimSpace(value),
			}
		}
	}

	// Backward-compatible classification for rows saved before structured P2
	// missing_evidence keys were introduced.
	reason := strings.ToLower(strings.Join([]string{finding.VerificationReason, finding.Description}, " "))
	switch {
	case textContainsAny(reason, "output truncated", "输出被截断", "批次执行失败", "request failed", "请求失败", "stage partial", "partial stage"):
		return ManualReviewClassification{Eligible: false, Category: "rerun_required", Reason: "自动扫描阶段失败、截断或未完整完成，请重跑未完成阶段。"}
	case strings.Contains(reason, "候选证据涉及未覆盖源码范围"):
		return ManualReviewClassification{Eligible: false, Category: "coverage_required", Reason: "候选调用链涉及未扫描的仓库源码，请补扫后自动验证。"}
	}
	return ManualReviewClassification{}
}

func reviewMissingEvidence(finding models.Finding) []string {
	result := parseFindingStringList(finding.MissingEvidence)
	metadata := parseFindingObject(finding.FindingMetadata)
	if contract, ok := metadata["evidence_contract"].(map[string]interface{}); ok {
		switch values := contract["missing"].(type) {
		case []interface{}:
			for _, value := range values {
				result = appendUniqueFindingString(result, fmt.Sprint(value))
			}
		case []string:
			for _, value := range values {
				result = appendUniqueFindingString(result, value)
			}
		}
	}
	return result
}

func normalizeReviewEvidenceKey(value string) string {
	return strings.Trim(strings.NewReplacer("-", "_", " ", "_", "/", "_").Replace(strings.ToLower(strings.TrimSpace(value))), "_,.:;：；")
}

func reviewExternalEvidenceKey(value string) bool {
	if value == "external_service" || strings.HasPrefix(value, "external_service_") || strings.HasPrefix(value, "external_service:") {
		return true
	}
	if value == "reflection_target" || strings.HasPrefix(value, "reflection_target_") || strings.HasPrefix(value, "reflection_target:") {
		return true
	}
	// A bare cross_repository marker (or a local method name suffixed to it)
	// is not proof that another repository is needed. These were the dominant
	// source of spurious human work in QMS. Require an actual repository locator.
	if strings.HasPrefix(value, "cross_repository") {
		return textContainsAny(value, "https:", "http:", "git@", ".git", "github.com", "gitlab.com", "bitbucket.org", "repository_url", "repo_url")
	}
	// Source-resident configuration and its call path must be searched locally.
	// Only an explicitly deployment-specific fact requires human acquisition.
	if strings.HasPrefix(value, "runtime_configuration") {
		return textContainsAny(value, "deployment_", "production_", "environment_variable", "filesystem_permission", "gateway_header", "runtime_evidence")
	}
	return false
}

type ReviewCluster struct {
	ID   string
	Kind string
	Key  string
}

// FindingReviewCluster groups the human work unit, not the persisted finding.
// A dependency advisory, a concrete call chain, or a same-function/rule root
// cause is reviewed once while member findings remain individually auditable.
func FindingReviewCluster(finding models.Finding) ReviewCluster {
	taxonomy, _ := findingTaxonomy(finding)
	if taxonomy == "" {
		taxonomy = findingIssueKey(finding)
	}
	kind := "root_cause"
	components := []string{strings.ToLower(strings.TrimSpace(finding.ProjectID)), taxonomy}
	findingType := ToolFindingTypeFromEvidence(finding.EvidenceJSON)
	if findingType == "dependency" {
		kind = "dependency"
		evidence := parseFindingObject(finding.EvidenceJSON)
		// The same advisory/package/version is one review unit even when a
		// monorepo declares it in several manifest or lock files.
		components = []string{strings.ToLower(strings.TrimSpace(finding.ProjectID)), "dependency",
			strings.ToLower(strings.TrimSpace(firstNonEmpty(finding.CVE, ToolRuleIDFromEvidence(finding.EvidenceJSON)))),
			strings.ToLower(reviewMetadataText(evidence, "package_name")),
			strings.ToLower(reviewMetadataText(evidence, "installed_version")),
		}
	} else if chain := normalizedReviewChain(finding); chain != "" {
		kind = "call_chain"
		components = append(components, chain)
	} else {
		components = append(components,
			strings.ToLower(strings.TrimSpace(normalizeRelativePath(finding.FilePath))),
			strings.ToLower(strings.TrimSpace(finding.FunctionName)),
			strings.ToLower(strings.TrimSpace(firstNonEmpty(ToolRuleIDFromEvidence(finding.EvidenceJSON), finding.MatchedRuleCode, finding.Scanner))),
			strings.ToLower(strings.TrimSpace(firstNonEmpty(finding.Sink, finding.SourceVariable))),
		)
	}
	key := strings.Join(components, "|")
	digest := sha256.Sum256([]byte(key))
	return ReviewCluster{ID: fmt.Sprintf("review-%x", digest[:10]), Kind: kind, Key: key}
}

func reviewMetadataText(metadata map[string]interface{}, key string) string {
	value, exists := metadata[key]
	if !exists || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func normalizedReviewChain(finding models.Finding) string {
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	if len(nodes) == 0 {
		return ""
	}
	parts := make([]string, 0, len(nodes))
	for _, node := range nodes {
		role := strings.ToLower(strings.TrimSpace(node.Role))
		if role == "" {
			continue
		}
		parts = append(parts, strings.Join([]string{
			role,
			strings.ToLower(strings.TrimSpace(normalizeRelativePath(node.FilePath))),
			strings.ToLower(strings.TrimSpace(node.Name)),
		}, ":"))
	}
	if len(parts) == 0 {
		return ""
	}
	raw, _ := json.Marshal(parts)
	digest := sha256.Sum256(raw)
	return fmt.Sprintf("chain:%x", digest[:12])
}
