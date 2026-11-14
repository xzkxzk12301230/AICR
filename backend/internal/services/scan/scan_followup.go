package scan

import (
	"encoding/json"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"strings"
)

const ScanFollowupPolicy = "risk-ranked-evidence-followup-v1"

// Follow-up work includes retrieval/execution repairs. Inclusion never promotes
// an uncertain finding to a confirmed vulnerability or authorizes a bulk verdict.
type ScanFollowup struct {
	Category               string                     `json:"category"`
	Priority               string                     `json:"priority"`
	Action                 string                     `json:"action"`
	Reason                 string                     `json:"reason"`
	StopReason             string                     `json:"stop_reason,omitempty"`
	SecurityReviewRequired bool                       `json:"security_review_required"`
	Missing                []string                   `json:"missing,omitempty"`
	PendingRequests        []ai.EvidenceRequest       `json:"pending_requests,omitempty"`
	LastLookup             []ai.EvidenceRequestStatus `json:"last_lookup,omitempty"`
}

func ClassifyScanFollowup(f models.Finding) *ScanFollowup {
	if !FindingIsReviewCandidate(f) || strings.EqualFold(f.Status, "fixed") {
		return nil
	}
	manual := ClassifyManualReviewCandidate(f)
	result := &ScanFollowup{Category: "evidence_review", Priority: "P2", Action: "核验现有证据并定位未闭合事实；保留待复核状态。", Reason: manual.Reason, Missing: reviewMissingEvidence(f)}
	switch strings.ToLower(f.Severity) {
	case "critical":
		result.Priority = "P0"
		result.SecurityReviewRequired = true
	case "high":
		result.Priority = "P1"
		result.SecurityReviewRequired = true
	case "low", "info":
		result.Priority = "P3"
	}
	var trace ai.EvidenceRecoveryTrace
	if value := parseFindingObject(f.FindingMetadata)["evidence_recovery"]; value != nil {
		raw, _ := json.Marshal(value)
		_ = json.Unmarshal(raw, &trace)
	}
	result.StopReason = trace.StopReason
	result.PendingRequests = trace.PendingRequests
	result.Missing = append(result.Missing, trace.RemainingGaps...)
	if len(trace.Steps) > 0 {
		result.LastLookup = trace.Steps[len(trace.Steps)-1].RequestStatuses
	}
	stop := strings.ToLower(trace.StopReason)
	switch {
	case strings.Contains(stop, "budget"), strings.Contains(stop, "round_limit"), strings.Contains(stop, "window"):
		result.Category = "budget_or_window"
		result.Action = "检查实际用量、重复检索和未读分页，缩小必需证据范围后重新扫描；高风险候选同步安排安全复核。"
	case strings.Contains(stop, "source_not_in_scan"), manual.Category == "coverage_required":
		result.Category = "source_input"
		result.Action = "核对请求路径、上传清单、扫描选择及排除原因；只补充确实缺失的必要源码，然后重新扫描。"
	case strings.Contains(stop, "request_failed"), strings.Contains(stop, "queue"), strings.Contains(stop, "truncated"), manual.Category == "rerun_required" && stop == "":
		result.Category = "execution_failure"
		result.Action = "修复网关、队列或输出执行失败后重新扫描；按候选风险保留人工复核优先级。"
	case strings.Contains(stop, "no_new"), strings.Contains(stop, "lookup"):
		result.Category = "retrieval_stalled"
		result.Action = "从实际声明、导入和注册关系改正请求，核验调用绑定及未读区间；不要重复索要同一源码。"
	case strings.Contains(stop, "verification"), strings.Contains(stop, "contract"):
		result.Category = "verification_contract"
		result.Action = "核验候选类型、原始源码引用和缺失证明字段；不能用框架常识代替证据。"
	case manual.Eligible:
		result.Category = "external_evidence"
		result.Action = "取得明确的外部或部署证据，逐候选完成安全复核。"
		result.SecurityReviewRequired = true
	}
	if result.Reason == "" {
		result.Reason = "自动审计尚未形成满足证据契约的结论；处理优先级不代表漏洞已确认。"
	}
	return result
}

func ScanFollowupMetrics(findings []models.Finding) map[string]interface{} {
	categories, priorities, stops := map[string]int{}, map[string]int{}, map[string]int{}
	total, high := 0, 0
	for _, f := range findings {
		work := ClassifyScanFollowup(f)
		if work == nil {
			continue
		}
		total++
		categories[work.Category]++
		priorities[work.Priority]++
		if work.StopReason != "" {
			stops[work.StopReason]++
		}
		if work.Priority == "P0" || work.Priority == "P1" {
			high++
		}
	}
	return map[string]interface{}{"policy": ScanFollowupPolicy, "total": total, "high_risk_unclosed_candidates": high, "by_category": categories, "by_priority": priorities, "by_stop_reason": stops, "counting_basis": "one followup per review candidate; priority does not imply confirmation"}
}
