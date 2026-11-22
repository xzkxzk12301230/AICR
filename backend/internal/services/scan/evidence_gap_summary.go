package scan

import (
	"fmt"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func noNewEvidenceLabel(steps []ai.EvidenceRecoveryStep) string {
	return noNewEvidenceLabelWithContext(steps, nil, nil)
}

func noNewEvidenceLabelWithContext(steps []ai.EvidenceRecoveryStep, remainingGaps, missingEvidence []string) string {
	const (
		unspecified         = "本轮未新增证据，验证仍待完成"
		noActionableRequest = "本轮未提出新的可执行本地检索目标（仍待明确缺失源码或外部事实）"
		coverageNoteOnly    = "本轮未新增证据（仅存在历史源码覆盖范围说明，未报告本地检索失败）"
	)
	if len(steps) == 0 {
		return unspecified
	}
	// Earlier rounds may have resolved their misses. Only the terminal
	// lookup and its request-level statuses describe this stop.
	last := steps[len(steps)-1]
	var reasons []string
	historicalOnly := false
	addGap := func(gap string) {
		if ai.IsHistoricalSemanticIndexGap(gap) {
			historicalOnly = true
			return
		}
		if label := ai.EvidenceLookupGapLabel(gap); label != "" {
			reasons = appendUniqueString(reasons, label)
		}
	}
	for _, gap := range last.Missing {
		addGap(gap)
	}
	alreadyAvailable := len(last.RequestStatuses) > 0
	for _, status := range last.RequestStatuses {
		for _, gap := range status.Missing {
			addGap(gap)
		}
		if status.Status != "already_supplied" && status.Status != "inventoried" {
			alreadyAvailable = false
		}
	}
	if len(reasons) > 0 {
		sort.Strings(reasons)
		return strings.Join(reasons, "、")
	}
	if alreadyAvailable {
		if len(last.RepeatedFailedRequests) > 0 {
			return "重复请求已知未命中目标，其余请求仅涉及已提供源码或清单"
		}
		return "本轮仅涉及已提供源码或清单，验证仍待完成"
	}
	if len(last.Requests) == 0 && len(last.RepeatedFailedRequests) == 0 && len(last.RequestStatuses) == 0 {
		if label := noActionableRequestGapLabel(last, remainingGaps, missingEvidence); label != "" {
			return label
		}
		if last.RepairKind == "no_actionable_request" || historicalOnly || last.Round > 0 || last.Outcome != "" {
			return noActionableRequest
		}
		return unspecified
	}
	if len(last.RepeatedFailedRequests) > 0 {
		return ai.EvidenceLookupGapLabel("repeated_failed_lookup")
	}
	if historicalOnly {
		return coverageNoteOnly
	}
	return unspecified
}

func noActionableRequestGapLabel(last ai.EvidenceRecoveryStep, remainingGaps, missingEvidence []string) string {
	combined := make([]string, 0, len(remainingGaps)+len(last.ValidationErrors)+len(missingEvidence))
	combined = append(combined, remainingGaps...)
	combined = append(combined, last.ValidationErrors...)
	combined = append(combined, missingEvidence...)
	for _, raw := range combined {
		if strings.Contains(strings.ToLower(strings.TrimSpace(raw)), "invalid_evidence_id") {
			return "证据引用编号未对齐（末轮未发起新检索，需校验源码行号引用）"
		}
	}
	for _, raw := range combined {
		if strings.Contains(strings.ToLower(strings.TrimSpace(raw)), "unmounted_entrypoint") {
			return "全仓未发现静态挂载或调用入口（死代码/待确认动态挂载）"
		}
	}
	for _, raw := range combined {
		if strings.Contains(strings.ToLower(strings.TrimSpace(raw)), "business_rule") {
			return "待项目方确认业务规则边界（末轮无新增本地检索目标）"
		}
	}
	for _, raw := range combined {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if strings.Contains(lower, "runtime_configuration:") || strings.Contains(lower, "cross_repository:") {
			return "依赖扫描范围外的运行配置或外部仓库实现（末轮无新增本地检索目标）"
		}
	}
	return ""
}

func automatedEvidenceGapLabel(f models.Finding) string {
	if trace := recoveryTraceFromMetadata(f.FindingMetadata); trace != nil && trace.Blocked {
		switch trace.StopReason {
		case "request_budget_exhausted":
			return "补证请求额度不足"
		case "input_budget_exhausted", "no_new_evidence_after_compaction":
			return "证据输入窗口不足"
		case "no_new_evidence":
			return noNewEvidenceLabelWithContext(trace.Steps, trace.RemainingGaps, parseFindingStringList(f.MissingEvidence))
		case "integrity_repair_incomplete":
			return "注释反证的源码复核尚未完成"
		case "round_limit":
			return "达到补证轮次上限，仍有未闭合证据"
		case "no_unattempted_targets":
			return "待验证目标均已尝试，仍有未闭合证据"
		case "progress_stalled":
			return "补证推进无新增有效进展，仍有未闭合证据"
		case "queue_retry_exhausted":
			return "本地调度排队重试已达上限（待执行的补证请求尚未发送）"
		case "request_failed":
			if len(trace.Steps) > 0 {
				switch trace.Steps[len(trace.Steps)-1].RequestFailure {
				case "queue_stalled":
					return "本地调度排队无进展（补证请求尚未发送）"
				case "provider_timeout":
					return "补证模型调用超时（请求已发送）"
				case "gateway_or_transport":
					return "补证网关或网络请求失败"
				}
			}
			return "补证模型请求失败"
		case "invalid_output":
			if len(trace.Steps) > 0 && trace.Steps[len(trace.Steps)-1].OutputTruncated {
				return "补证输出截断且恢复未获得有效结论"
			}
			return "补证模型未返回有效结构化结论"
		case "incomplete_verification_fields":
			if len(trace.Steps) > 0 {
				var fields []string
				for _, err := range trace.Steps[len(trace.Steps)-1].ValidationErrors {
					switch {
					case strings.Contains(err, "role entry"):
						fields = appendUniqueString(fields, "入口节点")
					case strings.Contains(err, "role object"):
						fields = appendUniqueString(fields, "对象或状态节点")
					case strings.Contains(err, "role effect"):
						fields = appendUniqueString(fields, "执行或提交节点")
					case strings.Contains(err, "external_controllability:"):
						fields = appendUniqueString(fields, "外部可控性")
					case strings.Contains(err, "variable_connectivity:"):
						fields = appendUniqueString(fields, "变量连通性")
					case strings.Contains(err, "dangerous_call:"):
						fields = appendUniqueString(fields, "危险调用")
					case strings.Contains(err, "defense_effectiveness:"):
						fields = appendUniqueString(fields, "防护有效性")
					case strings.HasPrefix(err, "source:"):
						fields = appendUniqueString(fields, "独立源码引用与证明/反证节点")
					case strings.HasPrefix(err, "mapper_query:"):
						fields = appendUniqueString(fields, "真实 SQL 执行与参数绑定")
					}
				}
				if len(fields) > 0 {
					return "模型未补齐验证字段（" + strings.Join(fields, "、") + "）"
				}
			}
			return "补证模型仍缺少必要验证字段"
		}
	}
	// Request failures (gateway outage, network) are execution failures, not an
	// unfinished model verification; name the stage that must be rerun.
	if strings.Contains(f.MissingEvidence, "confirmer_request_failed") {
		if strings.Contains(f.MissingEvidence, "analyzer_request_failed") {
			return "分析与确认模型请求均失败，需重跑这两个阶段"
		}
		return "确认模型请求失败（网关或网络），需重跑确认阶段"
	}
	if strings.Contains(f.MissingEvidence, "analyzer_request_failed") {
		return "分析模型请求失败（网关或网络），需重跑分析阶段"
	}
	if strings.Contains(f.MissingEvidence, "independent_confirmation_evidence_incomplete") {
		return "独立盲审的源码引用或漏洞类型必要证据未通过校验"
	}
	return "模型验证未完成或源码覆盖不足"
}

func automatedEvidenceGapSummary(findings []models.Finding) string {
	counts := map[string]int{}
	for _, f := range findings {
		if normalizeAgentVerificationStatus(f.VerificationStatus) != "needs_review" {
			continue
		}
		if isExternalOrRuleBoundaryOnly(f, recoveryTraceFromMetadata(f.FindingMetadata)) {
			continue
		}
		if findingHasAutomatedVerificationFailure(f) {
			counts[automatedEvidenceGapLabel(f)]++
		}
	}
	var keys, parts []string
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, "；")
}
