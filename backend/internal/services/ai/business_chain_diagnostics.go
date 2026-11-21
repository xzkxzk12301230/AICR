package ai

import (
	"fmt"
	"sort"
	"strings"
)

func businessChainGapCode(gap string) string {
	code, _, _ := strings.Cut(strings.TrimSpace(gap), ":")
	for {
		next := strings.TrimPrefix(strings.TrimPrefix(code, "chain_repair_"), "chain_plan_")
		if next == code {
			return code
		}
		code = next
	}
}

func businessChainStopKind(code string) string {
	if strings.HasPrefix(code, "provider_finish_") {
		return "request"
	}
	switch code {
	case "chain_round_limit":
		return "round_limit"
	case "chain_request_budget", "chain_provider_request_budget", "chain_token_budget":
		return "request_budget"
	case "checkpoint_write_failed":
		return "checkpoint"
	case "unclosed_business_checks":
		return "unclosed"
	case "chain_external_evidence_required":
		return "external_evidence"
	case "chain_source_not_in_scan":
		return "source_not_in_scan"
	case "no_new_chain_source":
		return "no_new"
	case "chain_output_truncated":
		return "output"
	case "invalid_chain_response", "invalid_check_contract":
		return "contract"
	case "chain_input_limit", "input_limit":
		return "input"
	case "stage_interrupted", "lookup_cancelled", "context_canceled":
		return "interrupted"
	case "queue_stalled", "provider_timeout", "gateway_or_transport", "provider_error":
		return "request"
	}
	return ""
}

// Stop reasons are mutually exclusive per job. Use explicit precedence rather
// than whichever recognized gap happened to be appended last. Detailed source
// misses are counted separately and never replace an actual execution failure.
func businessChainPrimaryReason(result BusinessChainResult) string {
	present := map[string]bool{}
	for _, gap := range result.Gaps {
		present[businessChainStopKind(businessChainGapCode(gap))] = true
	}
	for _, kind := range []string{"checkpoint", "request_budget", "round_limit", "input", "interrupted", "output", "contract", "request", "source_not_in_scan", "no_new", "external_evidence", "unclosed"} {
		if present[kind] {
			return kind
		}
	}
	return "source"
}

var businessChainDetailLabels = map[string]string{
	"outside_scan_selection":            "请求源码不在扫描范围",
	"source_not_in_scan":                "宿主已核验所需源码缺失",
	"local_lookup_unresolved":           "精确声明或配置项未定位",
	"reference_not_found":               "符号引用或调用点未定位",
	"reference_search_ambiguous":        "符号引用存在歧义",
	"reference_dispatch_ambiguous":      "调用目标存在歧义",
	"ambiguous_java_declaration":        "Java 声明存在歧义",
	"chain_navigation_window":           "业务链导航窗口已满",
	"unsupported_request":               "不支持的检索请求类型",
	"inventory_not_found":               "源码清单查询未命中",
	"selected_extension_absent":         "当前扫描范围内没有所请求扩展名的文件",
	"inventory_partial":                 "源码清单查询尚未完整",
	"invalid_discovery_symbol":          "源码清单查询符号无效",
	"invalid_request_symbols":           "检索符号无效",
	"lookup_request_batch_window":       "检索请求批次已满，剩余请求待处理",
	"lookup_reference_window":           "检索引用窗口已满",
	"lookup_source_continuation":        "源码分页尚未读完",
	"source_window":                     "所需源码区间尚未完整提供",
	"lookup_page_cap":                   "大文件分页已达上限，需按方法精确区间检索",
	"source_window_capped":              "大文件剩余分页已按上限停止（非待补源码）",
	"external_evidence_required":        "需外部/部署证据（扫描范围内无对应源码或 DDL）",
	"chain_source_partial":              "业务链源码尚未完整",
	"repository_evidence_prompt_budget": "源码输入窗口不足",
	"source_unavailable":                "源码读取失败",
	"source_hash_mismatch":              "源码快照不匹配",
	"route_unresolved":                  "路由绑定尚未解析",
	"other_source_gap":                  "其他源码或导航缺口",
	"repeated_failed_lookup":            "重复请求已确认未命中的检索目标（未再检索）",
}

// historicalSemanticIndexGapCodes are semantic-index parser notes and initial
// evidence coverage limits from RepositoryEvidence.Gaps, not host lookup failures.
var historicalSemanticIndexGapCodes = map[string]bool{
	"recovered_intervals_not_whole_repository_coverage": true,
	"nested_execution_scope_not_resolved":               true,
	"nested_execution_scope_requires_verification":      true,
	"nested_type_not_indexed":                           true,
	"receiver_type_unresolved":                          true,
	"method_signature_unresolved":                       true,
	"declaration_only":                                  true,
	"global_function_unresolved":                        true,
	"duplicate_qualified_type":                          true,
	"ambiguous_implementation_or_overload":              true,
	"repository_binding_pass_incomplete":                true,
	"repository_call_window":                            true,
	"repository_method_window":                          true,
	"repository_reference_window":                       true,
	"repository_call_depth":                             true,
	"repository_caller_depth":                           true,
	"repository_value_transfer_window":                  true,
}

// IsHistoricalSemanticIndexGap reports whether gap is a historical semantic-index
// parser note or initial evidence coverage limit rather than a host lookup miss.
func IsHistoricalSemanticIndexGap(gap string) bool {
	trimmed := strings.TrimSpace(gap)
	if trimmed == "" {
		return false
	}
	code := businessChainGapCode(trimmed)
	if businessChainStopKind(code) != "" || businessChainDetailLabels[code] != "" {
		return false
	}
	if at := strings.LastIndex(trimmed, ":"); at >= 0 {
		if suffix := strings.TrimSpace(trimmed[at+1:]); businessChainDetailLabels[suffix] != "" {
			return false
		}
	}
	if historicalSemanticIndexGapCodes[code] {
		return true
	}
	// Handle "<path>:<code...>" forms such as
	// "TenantConfig.java:nested_execution_scope_not_resolved:31" or
	// "RoleExample.java:nested_type_not_indexed:66".
	if strings.Contains(trimmed, ":") {
		for _, part := range strings.Split(trimmed, ":") {
			if historicalSemanticIndexGapCodes[strings.TrimSpace(part)] {
				return true
			}
		}
	}
	// Handle "<path>:<line> <call> <resolution>" forms such as
	// "app/Models/Contact.php:55 where receiver_type_unresolved",
	// "app/Models/User.php:222 hasMany method_signature_unresolved:App\\Models\\User#hasMany",
	// "src/Service.java:88 query declaration_only".
	if fields := strings.Fields(trimmed); len(fields) >= 2 {
		if historicalSemanticIndexGapCodes[businessChainGapCode(fields[len(fields)-1])] {
			return true
		}
	}
	return false
}

func businessChainDetailKind(gap string) string {
	code := businessChainGapCode(gap)
	if code == "" || businessChainStopKind(code) != "" {
		return ""
	}
	if _, known := businessChainDetailLabels[code]; known {
		return code
	}
	// Some host navigation gaps use file:function:reason instead of a reason
	// prefix. Count the stable known suffix, never each source path as a class.
	if at := strings.LastIndex(gap, ":"); at >= 0 {
		if suffix := strings.TrimSpace(gap[at+1:]); businessChainDetailLabels[suffix] != "" {
			return suffix
		}
	}
	if IsHistoricalSemanticIndexGap(gap) {
		return ""
	}
	return "other_source_gap"
}

// EvidenceLookupGapLabel describes a host lookup without exposing paths or model output.
func EvidenceLookupGapLabel(gap string) string {
	return businessChainDetailLabels[businessChainDetailKind(gap)]
}

// BusinessChainDiagnosticGaps is the single membership basis for detail
// reasons of an incomplete job. It is used by the partial-reason text below
// AND by the scan-health gap_groups, so both report the same causes:
// terminal gaps + the final lookup's misses + the final round's input-window
// gaps (source omitted from the last prompt, e.g. repository_evidence_prompt_budget).
// Older, resolved lookup misses are excluded. Each distinct string appears
// once. Completed jobs have no membership.
func BusinessChainDiagnosticGaps(result BusinessChainResult) []string {
	if result.Status == "completed" {
		return nil
	}
	gaps := append([]string(nil), result.Gaps...)
	if n := len(result.LookupReviews); n > 0 {
		review := result.LookupReviews[n-1]
		gaps = append(gaps, review.Missing...)
		for _, status := range review.RequestStatuses {
			gaps = append(gaps, status.Missing...)
		}
	} else if n := len(result.RecoverySteps); n > 0 {
		step := result.RecoverySteps[n-1]
		gaps = append(gaps, step.Missing...)
		for _, status := range step.RequestStatuses {
			gaps = append(gaps, status.Missing...)
		}
	}
	if n := len(result.RecoverySteps); n > 0 {
		gaps = append(gaps, result.RecoverySteps[n-1].InputGaps...)
	}
	return mergeUniqueFindingStrings(nil, gaps)
}

// These are diagnostic memberships, not another count of failed jobs. Each
// job counts at most once per code (see BusinessChainDiagnosticGaps).
func businessChainIncompleteDetails(results []BusinessChainResult) (map[string]int, string) {
	counts := map[string]int{}
	for _, result := range results {
		if result.Status == "completed" {
			continue
		}
		gaps := BusinessChainDiagnosticGaps(result)
		seen := map[string]bool{}
		for _, gap := range gaps {
			code := businessChainDetailKind(gap)
			if code == "" || seen[code] {
				continue
			}
			seen[code] = true
			counts[code]++
		}
	}
	var keys, parts []string
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", businessChainDetailLabels[key], counts[key]))
	}
	return counts, strings.Join(parts, "；")
}

// A terminal missing-upload diagnosis requires host evidence for every
// remaining request. It says why automatic retrieval stops, not that a check
// is decided. Mixed local gaps, truncation and unfinished source stay open.
func businessChainSourceNotInScanOnly(requests []EvidenceRequest, lookup EvidenceLookupResult, packet BusinessChainPacket, entryPath string) bool {
	if lookup.Complete || len(lookup.References) > 0 || len(lookup.Continuations) > 0 || hasOutstandingChainSource(packet) || hasPermanentChainGap(packet.Gaps, entryPath) {
		return false
	}
	isContext := func(file string) bool {
		file = cleanValidatedAgentFilePath(file)
		if file == "" {
			return false
		}
		for _, request := range requests {
			absent := cleanValidatedAgentFilePath(request.FilePath)
			if absent == "" || file == absent || strings.HasPrefix(file, strings.TrimSuffix(absent, "/")+"/") {
				return false
			}
		}
		return true
	}
	for _, ref := range packet.References {
		if ref.Truncated || !isContext(ref.FilePath) {
			return false
		}
	}
	missing := append([]string(nil), lookup.Missing...)
	for _, gap := range packet.Gaps {
		if !chainSourceWindowCovered(gap, packet.References) {
			missing = append(missing, gap)
		}
	}
	verified := lookup
	verified.Missing = missing
	verified.RequestStatuses = append([]EvidenceRequestStatus(nil), lookup.RequestStatuses...)
	for i, status := range verified.RequestStatuses {
		// A failed exact lookup can also return project context (e.g. pom.xml).
		// It is not the absent target. Permit only already-read complete source
		// intervals, so context neither blocks this terminal nor hides work.
		for _, target := range status.Targets {
			if target.Kind != "source" || !isContext(target.FilePath) || !chainSourceWindowCovered(fmt.Sprintf("source_window:%s|%d|%d", target.FilePath, target.Line, target.EndLine), packet.References) {
				return false
			}
		}
		verified.RequestStatuses[i].Targets = nil
	}
	// Requested-again context can be ignored only after proving every byte is
	// already present in the packet, just like request-scoped context targets.
	for _, ref := range verified.RequestedReferences {
		if !isContext(ref.FilePath) {
			return false
		}
	}
	if !businessChainSourceView(packet.References).containsAll(verified.RequestedReferences) {
		return false
	}
	verified.RequestedReferences = nil
	_, absent := sourceNotInScanLookupOnly(requests, verified)
	return absent
}

// Persisted stop flags are not enough to reuse an absent-source diagnosis.
// Recheck its host lookup against the saved pending requests and source pages.
func reusableBusinessChainAbsentSource(state BusinessChainState, entryPath string) bool {
	result := state.Result
	if result.Status != "incomplete" || result.Failure == nil || result.Failure.Retryable || result.Failure.Kind != "source_not_in_scan" || result.Failure.NextAction != "provide_missing_source" || businessChainPrimaryReason(result) != "source_not_in_scan" || len(state.Continuations) > 0 || len(result.LookupReviews) == 0 || len(result.RecoverySteps) == 0 {
		return false
	}
	review := result.LookupReviews[len(result.LookupReviews)-1]
	step := result.RecoverySteps[len(result.RecoverySteps)-1]
	if len(review.Provided) > 0 || review.Reconcile || step.Outcome != EvidenceStopSourceNotInScan || !sameBusinessChainRequests(result.RemainingRequests, review.Requests) || !sameBusinessChainRequests(result.RemainingRequests, step.Requests) || !sameBusinessChainRequests(result.RemainingRequests, state.Working.Requests) {
		return false
	}
	lookup := EvidenceLookupResult{Complete: review.Complete, Missing: review.Missing, RequestStatuses: review.RequestStatuses}
	return businessChainSourceNotInScanOnly(result.RemainingRequests, lookup, state.Packet, entryPath)
}

func sameBusinessChainRequests(left, right []EvidenceRequest) bool {
	if len(left) == 0 || len(left) != len(right) {
		return false
	}
	counts := map[string]int{}
	for _, request := range left {
		counts[recoveryRequestIdentity(request)]++
	}
	for _, request := range right {
		key := recoveryRequestIdentity(request)
		if counts[key] == 0 {
			return false
		}
		counts[key]--
	}
	return true
}
