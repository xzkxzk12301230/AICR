package scan

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/models"
)

var relatedRoutePattern = regexp.MustCompile(`/[A-Za-z0-9_.*{}/-]+`)

func h2SpecificFinding(f models.Finding) bool {
	return strings.Contains(strings.ToLower(f.Title), "h2") && strings.Contains(strings.ToLower(f.CodeSnippet+f.FunctionCode), "/h2-console")
}
func broadAuthorizationFinding(f models.Finding) bool {
	return !h2SpecificFinding(f) && (f.Title == "缺少授权检查" || f.Title == "未授权访问" || f.Title == "授权绕过" || f.Title == "访问控制缺失")
}
func exactH2OnlyHypothesis(f models.Finding) bool {
	// A broad Code-SAG hypothesis at the same line is NOT automatically the
	// H2 hypothesis: root/contacts/method authorization may be a separate issue.
	routes := relatedRoutePattern.FindAllString(f.Description, -1)
	if len(routes) == 0 {
		return false
	}
	for _, route := range routes {
		if route != "/h2-console" && route != "/h2-console/**" && route != "/h2-console/" {
			return false
		}
	}
	return strings.Contains(strings.ToLower(f.CodeSnippet+f.FunctionCode), "/h2-console/**")
}

func relateOverlappingAuthorizationCandidates(findings []models.Finding) []models.Finding {
	result := append([]models.Finding(nil), findings...)
	byLocation := map[string][]int{}
	key := func(f models.Finding) string {
		return fmt.Sprintf("%s:%d", normalizeRelativePath(f.FilePath), f.LineNumber)
	}
	for i, f := range result {
		if f.LineNumber > 0 && h2SpecificFinding(f) {
			byLocation[key(f)] = append(byLocation[key(f)], i)
		}
	}
	drop := map[int]bool{}
	for i, f := range result {
		if !broadAuthorizationFinding(f) {
			continue
		}
		matches := byLocation[key(f)]
		if len(matches) != 1 {
			continue
		}
		j := matches[0]
		specific := result[j]
		relation := map[string]interface{}{"title": specific.Title, "file_path": specific.FilePath, "line": specific.LineNumber, "fingerprint": firstNonEmpty(specific.Fingerprint, findingFingerprint(specific)), "verdict_not_inherited": true}
		f.FindingMetadata = mergeFindingEvidenceSection(f.FindingMetadata, "related_source_finding", relation)
		const marker = "相关候选定位（不是确认依据）"
		if !strings.Contains(f.DataFlow, marker) {
			f.DataFlow = appendTextBlock(f.DataFlow, marker+"：同一位置另有“"+specific.Title+"”。请复用实际源码/配置，区分 H2 路由与其他根路径、业务方法权限；范围不同则保留独立候选，不能继承其确认结论。")
		}
		result[i] = f
		if exactH2OnlyHypothesis(f) && strings.Contains(strings.ToLower(specific.CodeSnippet+specific.FunctionCode), "/h2-console/**") && normalizeAgentVerificationStatus(f.VerificationStatus) != "rejected" && normalizeAgentVerificationStatus(specific.VerificationStatus) == "confirmed" {
			// Preserve the original alias/trace for audit; only an already confirmed
			// exact same hypothesis can absorb the broad duplicate.
			alias := map[string]interface{}{"title": f.Title, "description": f.Description, "scanner": f.Scanner, "verification_status": f.VerificationStatus, "verification_reason": f.VerificationReason, "finding_metadata": parseFindingObject(f.FindingMetadata)}
			meta := parseFindingObject(result[j].FindingMetadata)
			aliases, _ := meta["equivalent_authorization_candidate"].(map[string]interface{})
			if aliases == nil {
				aliases = map[string]interface{}{}
			}
			aliases[normalizationCandidateKey(f)] = alias
			result[j].FindingMetadata = mergeFindingEvidenceSection(result[j].FindingMetadata, "equivalent_authorization_candidate", aliases)
			drop[i] = true
		}
	}
	out := result[:0]
	for i, f := range result {
		if !drop[i] {
			out = append(out, f)
		}
	}
	return out
}

// Ensure arbitrary metadata cannot be mistaken for source-derived evidence.
func relatedCandidatePromptContext(raw string) string {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &m) != nil || len(m["related_source_finding"]) == 0 {
		return ""
	}
	return "相关候选仅用于检索定位，必须独立核对作用范围及原始证据：" + string(m["related_source_finding"])
}
