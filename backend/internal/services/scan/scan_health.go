package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// The scan health report computes what every scan postmortem so far started
// with by hand: where automation stopped and why, which lookups did not
// answer their request, which "cannot decide here" categories models used,
// and how verdicts moved since the project's previous scan. On 2026-10-15 a
// new business_rule category turned 12 rejected IDOR candidates into human
// review; the verdict drift section reports such a shift on the scan itself.
const ScanHealthVersion = "scan-health-v5-cross-model-review-debt-inconclusive"

// ScanHealthInput is one scan as stored: the task row, its findings, and the
// checkpoints and events the report reads. Export bundles carry the same data.
type ScanHealthInput struct {
	Task        models.ScanTask
	Findings    []models.Finding
	Checkpoints []models.AgentCheckpoint
	Events      []models.AgentEvent
}

type ScanHealthAlert struct {
	Level    string   `json:"level"`          // high | medium | info
	Tier     string   `json:"tier,omitempty"` // blocking | trend | note
	Kind     string   `json:"kind"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Examples []string `json:"examples,omitempty"`
}

type ScanHealthCount struct {
	Key      string   `json:"key"`
	Count    int      `json:"count"`
	Previous int      `json:"previous"`
	Examples []string `json:"examples,omitempty"`
}

type ScanHealthVerdicts struct {
	Class            string `json:"class"`
	Confirmed        int    `json:"confirmed"`
	Rejected         int    `json:"rejected"`
	Review           int    `json:"review"`
	PrevConfirmed    int    `json:"previous_confirmed"`
	PrevRejected     int    `json:"previous_rejected"`
	PrevReview       int    `json:"previous_review"`
	Drifted          bool   `json:"drifted"`
	PreviousCompared bool   `json:"previous_compared"`
}

type ScanHealthChange struct {
	Location string `json:"location"`
	Class    string `json:"class"`
	From     string `json:"from"`
	To       string `json:"to"`
}

type ScanHealthStage struct {
	Name                string  `json:"name"`
	Minutes             float64 `json:"minutes"`
	PreviousMinutes     float64 `json:"previous_minutes"`
	ActiveMinutes       float64 `json:"active_minutes,omitempty"`
	UpstreamWaitMinutes float64 `json:"upstream_wait_minutes,omitempty"`
	SpanMinutes         float64 `json:"span_minutes,omitempty"`
}

type ScanHealthChains struct {
	ExternalUnknownChecks          int               `json:"external_unknown_checks"`
	PreviousExternalUnknownChecks  int               `json:"previous_external_unknown_checks"`
	Total                          int               `json:"total"`
	Completed                      int               `json:"completed"`
	PreviousCompleted              int               `json:"previous_completed"`
	Incomplete                     int               `json:"incomplete"`
	PreviousIncomplete             int               `json:"previous_incomplete"`
	LocalIncomplete                int               `json:"local_incomplete"`
	PreviousLocalIncomplete        int               `json:"previous_local_incomplete"`
	Inconclusive                   int               `json:"inconclusive"`
	PreviousInconclusive           int               `json:"previous_inconclusive"`
	ExecutionFailed                int               `json:"execution_failed"`
	PreviousExecutionFailed        int               `json:"previous_execution_failed"`
	ExternalOnlyIncomplete         int               `json:"external_only_incomplete"`
	PreviousExternalOnlyIncomplete int               `json:"previous_external_only_incomplete"`
	ClosureRate                    float64           `json:"closure_rate"`
	PreviousClosureRate            float64           `json:"previous_closure_rate"`
	Gaps                           []ScanHealthCount `json:"gaps,omitempty"`
	GapGroups                      []ScanHealthCount `json:"gap_groups,omitempty"`
	UnknownDimensions              []ScanHealthCount `json:"unknown_dimensions,omitempty"`
	Calls                          int               `json:"calls"`
	PreviousCalls                  int               `json:"previous_calls"`
}

type ScanHealthFactItem struct {
	FactKey            string   `json:"fact_key"`
	Category           string   `json:"category"`
	AffectedCount      int      `json:"affected_count"`
	Examples           []string `json:"examples,omitempty"`
	SuggestedInvariant string   `json:"suggested_invariant"`
}

type ScanHealthReport struct {
	Version                  string               `json:"version"`
	TaskID                   string               `json:"task_id"`
	PreviousTaskID           string               `json:"previous_task_id,omitempty"`
	PreviousHidden           bool                 `json:"previous_hidden,omitempty"` // cleared from the UI, rows kept
	CurrentModel             string               `json:"current_model,omitempty"`
	PreviousModel            string               `json:"previous_model,omitempty"`
	Alerts                   []ScanHealthAlert    `json:"alerts"`
	Verdicts                 []ScanHealthVerdicts `json:"verdicts"`
	VerdictFamilies          []ScanHealthVerdicts `json:"verdict_families,omitempty"`
	Recovery                 []ScanHealthCount    `json:"recovery_stops"`
	Chains                   ScanHealthChains     `json:"business_chains"`
	LookupViolations         []ScanHealthCount    `json:"lookup_violations,omitempty"`
	RepeatedLookups          ScanHealthCount      `json:"repeated_lookups"`
	OpenGaps                 []ScanHealthCount    `json:"open_gap_categories,omitempty"`
	IntegrityReopen          ScanHealthCount      `json:"integrity_reopened"`
	IntegrityClosed          ScanHealthCount      `json:"integrity_later_closed"`
	ContractOverrides        ScanHealthCount      `json:"contract_overrides"`
	MultiCategoryCoexistence ScanHealthCount      `json:"multi_category_coexistence"`
	DeploymentFactsChecklist []ScanHealthFactItem `json:"deployment_facts_checklist,omitempty"`
	Changes                  []ScanHealthChange   `json:"verdict_changes,omitempty"`
	ChangeCount              int                  `json:"verdict_change_count"`
	CWEChanges               []string             `json:"cwe_label_changes,omitempty"`
	Stages                   []ScanHealthStage    `json:"stages,omitempty"`
	Markdown                 string               `json:"markdown"`
}

const (
	healthExamples = 5
	healthChanges  = 40
)

type scanHealthStageTiming struct {
	active float64
	span   float64
	wait   float64
}

type healthRelocationCandidate struct {
	line   int
	class  string
	status string // confirmed | needs_review | rejected
}

// scanHealthFacts is one scan reduced to what the report compares.
type scanHealthFacts struct {
	verdicts                 map[string]map[string]int              // class -> verdict -> count
	locations                map[string]string                      // location|class -> verdict
	activeFileFindings       map[string][]healthRelocationCandidate // normalized file_path -> findings with line/class/status
	cwes                     map[string]map[string]bool             // location -> CWEs reported there
	recovery                 map[string]*ScanHealthCount
	openGaps                 map[string]*ScanHealthCount
	reopened                 ScanHealthCount
	integrityClosed          ScanHealthCount
	contractOverrides        ScanHealthCount
	coexistence              ScanHealthCount
	factItems                map[string]*ScanHealthFactItem
	repeated                 ScanHealthCount
	chains                   ScanHealthChains
	hardChainExecutionFailed int
	chainGaps                map[string]*ScanHealthCount
	localChainGaps           map[string]*ScanHealthCount
	unknownDim               map[string]*ScanHealthCount
	lookups                  map[string]*ScanHealthCount
	stages                   map[string]scanHealthStageTiming
	stageUnits               map[string]int
}

func healthVerdict(f models.Finding) string {
	status := strings.ToLower(strings.TrimSpace(f.Status))
	verification := normalizeAgentVerificationStatus(f.VerificationStatus)
	switch {
	case status == "false_positive" || status == "ignored" || verification == "rejected":
		return "rejected"
	case status == "confirmed" || verification == "confirmed":
		return "confirmed"
	case verification == "needs_review":
		return "review"
	}
	return ""
}

func healthLocation(f models.Finding) string {
	return fmt.Sprintf("%s:%d", normalizeRelativePath(f.FilePath), f.LineNumber)
}

func healthClass(f models.Finding) string {
	key, _ := findingTaxonomy(f)
	if cwe, ok := strings.CutPrefix(key, "cwe:"); ok {
		return strings.ToUpper(cwe)
	}
	if key = strings.TrimPrefix(key, "class:"); key != "" {
		return key
	}
	return strings.ToUpper(firstNonEmpty(strings.TrimSpace(f.CWE), "unclassified"))
}

// Open-gap categories: the ways a model can say "this cannot be decided from
// the scanned source". A sudden rise usually means a prompt invited it.
var healthOpenGapCategories = []string{"business_rule", "runtime_configuration", "external_dependency", "cross_repository", "external_service", "source_not_in_scan"}

func healthVerdictPrecedence(verdict string) int {
	switch verdict {
	case "confirmed":
		return 3
	case "review":
		return 2
	case "rejected":
		return 1
	default:
		return 0
	}
}

func recordDeploymentFactItem(items map[string]*ScanHealthFactItem, category, rawFact, example string) {
	category = strings.TrimSpace(category)
	if category == "" {
		category = "external_or_deployment"
	}
	clean := strings.TrimSpace(rawFact)
	for _, prefix := range []string{"business_rule", "runtime_configuration", "external_dependency", "external_service", "external_or_deployment"} {
		lower := strings.ToLower(clean)
		if strings.HasPrefix(lower, prefix) {
			rest := strings.TrimLeft(clean[len(prefix):], " :：-_")
			if rest != "" {
				clean = rest
			}
			break
		}
	}
	clean = truncateRunes(clean, 120)
	if clean == "" {
		clean = category
	}
	normKey := normalizeReviewEvidenceKey(clean)
	if normKey == "" {
		normKey = category
	}
	factKey := category + ":" + truncateRunes(normKey, 96)
	entry := items[factKey]
	if entry == nil {
		entry = &ScanHealthFactItem{
			FactKey:            factKey,
			Category:           category,
			SuggestedInvariant: buildSuggestedInvariant(category, clean),
		}
		items[factKey] = entry
	}
	entry.AffectedCount++
	if example != "" && len(entry.Examples) < healthExamples && !containsAnyString(entry.Examples, example) {
		entry.Examples = append(entry.Examples, example)
	}
}

func buildSuggestedInvariant(category, cleanFact string) string {
	switch category {
	case "business_rule":
		return fmt.Sprintf("业务归属与权限约束（确认后可写入 business_invariants）：%s", cleanFact)
	case "runtime_configuration":
		return fmt.Sprintf("运行与部署配置声明（确认后可写入 business_invariants）：生产环境对 %s 的强制配置状态", cleanFact)
	case "external_dependency":
		return fmt.Sprintf("外部依赖安全边界声明（确认后可写入 business_invariants）：外部组件/服务对 %s 的防护约定", cleanFact)
	default:
		return fmt.Sprintf("外部或网关部署事实（确认后可写入 business_invariants）：%s", cleanFact)
	}
}

func sortedFactItems(items map[string]*ScanHealthFactItem) []ScanHealthFactItem {
	if len(items) == 0 {
		return nil
	}
	out := make([]ScanHealthFactItem, 0, len(items))
	for _, item := range items {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AffectedCount != out[j].AffectedCount {
			return out[i].AffectedCount > out[j].AffectedCount
		}
		return out[i].FactKey < out[j].FactKey
	})
	return out
}

func countInto(counts map[string]*ScanHealthCount, key, example string) {
	entry := counts[key]
	if entry == nil {
		entry = &ScanHealthCount{Key: key}
		counts[key] = entry
	}
	entry.Count++
	if example != "" && len(entry.Examples) < healthExamples {
		entry.Examples = append(entry.Examples, example)
	}
}

func recoveryRequestLabel(q ai.EvidenceRequest) string {
	label := strings.TrimSpace(path.Base(normalizeRelativePath(q.FilePath)))
	if q.FilePath == "" {
		label = ""
	}
	if q.Symbol != "" {
		label = strings.TrimSpace(label + " " + q.Symbol)
	}
	if q.Line > 0 {
		label += fmt.Sprintf(":%d", q.Line)
	}
	return firstNonEmpty(label, q.Kind)
}

func collectScanHealthFacts(input ScanHealthInput) scanHealthFacts {
	facts := scanHealthFacts{
		verdicts: map[string]map[string]int{}, locations: map[string]string{}, activeFileFindings: map[string][]healthRelocationCandidate{}, cwes: map[string]map[string]bool{},
		recovery: map[string]*ScanHealthCount{}, openGaps: map[string]*ScanHealthCount{},
		factItems: map[string]*ScanHealthFactItem{},
		chainGaps: map[string]*ScanHealthCount{}, localChainGaps: map[string]*ScanHealthCount{}, unknownDim: map[string]*ScanHealthCount{},
		lookups: map[string]*ScanHealthCount{}, stages: map[string]scanHealthStageTiming{}, stageUnits: map[string]int{},
	}
	declaredInvariants := taskDeclaredBusinessInvariants(input.Task)
	seenFunctionOpenGap := map[string]bool{}
	for _, f := range input.Findings {
		if len(declaredInvariants) > 0 && normalizeAgentVerificationStatus(f.VerificationStatus) == "needs_review" {
			if invDecision, matchedInvs, ok := resolveFindingWithBusinessInvariants(f, declaredInvariants); ok {
				f = applyBusinessInvariantResolution(f, invDecision, matchedInvs)
			}
		}
		verdict := healthVerdict(f)
		class := healthClass(f)
		where := healthLocation(f)
		label := fmt.Sprintf("%s %s", where, firstNonEmpty(f.CWE, class))
		if verdict != "" {
			if facts.verdicts[class] == nil {
				facts.verdicts[class] = map[string]int{}
			}
			facts.verdicts[class][verdict]++
			locKey := where + "|" + class
			if healthVerdictPrecedence(verdict) > healthVerdictPrecedence(facts.locations[locKey]) {
				facts.locations[locKey] = verdict
			}
			candStatus := healthRelocationStatus(verdict)
			metaForLoc := parseFindingObject(f.FindingMetadata)
			candClasses := healthCandidateClasses(metaForLoc, class)
			normFile := normalizeRelativePath(f.FilePath)
			for _, cc := range candClasses {
				recordHealthRelocationCandidate(facts.activeFileFindings, normFile, f.LineNumber, cc, candStatus)
			}
			for _, loc := range findingMetadataLocations(metaForLoc) {
				locFile := normalizeRelativePath(fmt.Sprint(loc["file_path"]))
				locLine := healthMetadataLineInt(loc["line_start"])
				for _, cc := range candClasses {
					recordHealthRelocationCandidate(facts.activeFileFindings, locFile, locLine, cc, candStatus)
				}
			}
		}
		if cwe := strings.ToUpper(strings.TrimSpace(f.CWE)); cwe != "" {
			if facts.cwes[where] == nil {
				facts.cwes[where] = map[string]bool{}
			}
			facts.cwes[where][cwe] = true
		}
		if trace := recoveryTraceFromMetadata(f.FindingMetadata); trace != nil && trace.StopReason != "" {
			key := trace.StopReason
			if automatedEvidenceUnfinished(f) {
				key += "（未完成）"
			} else if trace.Blocked {
				key += "（后续已关闭）"
			}
			example := label
			if n := len(trace.Steps); n > 0 {
				var last []string
				for _, q := range trace.Steps[n-1].Requests {
					last = append(last, recoveryRequestLabel(q))
				}
				example += fmt.Sprintf("，%d 轮，最后请求 %s", n, strings.Join(last, "、"))
			}
			countInto(facts.recovery, key, example)
			// A request the model repeats in a later round of the same
			// candidate. Counted once per candidate: the host also replays
			// requests itself when the shared window was full.
			seen := map[string]bool{}
		repeat:
			for _, step := range trace.Steps {
				for _, q := range step.Requests {
					identity := strings.Join([]string{q.Kind, normalizeRelativePath(q.FilePath), q.Symbol, fmt.Sprint(q.Line), fmt.Sprint(q.EndLine)}, "|")
					if seen[identity] {
						facts.repeated.Count++
						if len(facts.repeated.Examples) < healthExamples {
							facts.repeated.Examples = append(facts.repeated.Examples, label+"：重复请求 "+recoveryRequestLabel(q))
						}
						break repeat
					}
				}
				for _, q := range step.Requests {
					seen[strings.Join([]string{q.Kind, normalizeRelativePath(q.FilePath), q.Symbol, fmt.Sprint(q.Line), fmt.Sprint(q.EndLine)}, "|")] = true
				}
			}
		}
		if trace := recoveryTraceFromMetadata(f.FindingMetadata); (trace == nil || trace.StopReason == "") && automatedEvidenceUnfinished(f) {
			countInto(facts.recovery, "verification_incomplete（未完成）", label)
		}
		if verdict == "review" {
			seenCat := map[string]bool{}
			for _, gap := range parseFindingStringList(f.MissingEvidence) {
				key := normalizeReviewEvidenceKey(gap)
				for _, category := range healthOpenGapCategories {
					if strings.HasPrefix(key, category) {
						if !seenCat[category] {
							seenCat[category] = true
							funcGapKey := ""
							if f.FunctionStartLine > 0 {
								funcGapKey = fmt.Sprintf("%s|%d|%s", normalizeRelativePath(f.FilePath), f.FunctionStartLine, category)
							}
							if funcGapKey == "" || !seenFunctionOpenGap[funcGapKey] {
								if funcGapKey != "" {
									seenFunctionOpenGap[funcGapKey] = true
								}
								countInto(facts.openGaps, category, label+" "+truncateRunes(gap, 80))
							}
						}
						switch category {
						case "business_rule", "runtime_configuration", "external_dependency":
							recordDeploymentFactItem(facts.factItems, category, gap, label)
						case "external_service":
							recordDeploymentFactItem(facts.factItems, "external_dependency", gap, label)
						}
						break
					}
				}
			}
		}
		metaObj := parseFindingObject(f.FindingMetadata)
		if hasContractOverrideMetadata(metaObj) {
			facts.contractOverrides.Count++
			if len(facts.contractOverrides.Examples) < healthExamples {
				example := label
				if reason := strings.TrimSpace(f.VerificationReason); reason != "" {
					example += "：" + truncateRunes(reason, 120)
				}
				facts.contractOverrides.Examples = append(facts.contractOverrides.Examples, example)
			}
		}
		if integrity, ok := metaObj["rejection_integrity"].(map[string]interface{}); ok {
			entry := &facts.reopened
			if verdict != "review" {
				entry = &facts.integrityClosed
			}
			entry.Count++
			if len(entry.Examples) < healthExamples {
				var details []string
				for _, key := range []string{"reasons", "markers", "noop_sanitizers", "comment_nodes"} {
					if value := integrity[key]; value != nil {
						raw, _ := json.Marshal(value)
						details = append(details, key+"="+string(raw))
					}
				}
				entry.Examples = append(entry.Examples, label+" "+truncateRunes(strings.Join(details, "; "), 400))
			}
		}
	}
	facts.coexistence = computeMultiCategoryCoexistence(facts.locations)
	latestChain := map[string]ai.BusinessChainResult{}
	var chainOrder []string
	lookupTotals := map[string]int{}
	for _, cp := range input.Checkpoints {
		switch cp.AgentName {
		case "Independent Business Chain Audit":
			var state struct {
				Result ai.BusinessChainResult `json:"result"`
			}
			if json.Unmarshal([]byte(cp.StateJSON), &state) != nil || state.Result.JobID == "" || state.Result.Status == "" || state.Result.Status == "planned" {
				continue
			}
			if _, known := latestChain[state.Result.JobID]; !known {
				chainOrder = append(chainOrder, state.Result.JobID)
			}
			latestChain[state.Result.JobID] = state.Result
		case lookupAuditAgent:
			var state struct {
				Violation LookupViolation `json:"violation"`
			}
			if json.Unmarshal([]byte(cp.StateJSON), &state) == nil && state.Violation.Kind != "" {
				countInto(facts.lookups, state.Violation.Kind, strings.TrimSpace(state.Violation.Anchor+" "+recoveryRequestLabel(state.Violation.Request)+"："+state.Violation.Detail))
			}
		case lookupAuditTotalAgent:
			var state struct {
				Counts map[string]int `json:"counts"`
			}
			if json.Unmarshal([]byte(cp.StateJSON), &state) == nil {
				for kind, count := range state.Counts {
					lookupTotals[kind] = max(lookupTotals[kind], count)
				}
			}
		}
	}
	// Totals cover the examples; applied after them so that checkpoint order
	// does not matter (the 1016 java export listed the totals first and the
	// report counted 2 examples on top of a total of 2).
	for kind, count := range lookupTotals {
		if entry := facts.lookups[kind]; entry != nil {
			entry.Count = max(entry.Count, count)
		} else {
			facts.lookups[kind] = &ScanHealthCount{Key: kind, Count: count}
		}
	}
	residualContractOrTrunc := 0
	boundedStops := 0
	for _, id := range chainOrder {
		result := latestChain[id]
		facts.chains.Total++
		facts.chains.Calls += result.Calls
		externalOnlyChain := chainIsExternalOnlyIncomplete(result)
		resolvedCheckIdx := map[int]bool{}
		totalUnknownChecks := 0
		if len(declaredInvariants) > 0 {
			for ci, check := range result.Checks {
				if check.Status != "unknown" {
					continue
				}
				totalUnknownChecks++
				if strings.EqualFold(strings.TrimSpace(check.GapScope), "external_or_deployment") || strings.TrimSpace(check.MissingFact) != "" || externalOnlyChain {
					factText := firstNonEmpty(strings.TrimSpace(check.MissingFact), strings.TrimSpace(check.Reason), strings.TrimSpace(check.Dimension))
					if businessChainFactResolvedByInvariants(factText, check.Dimension, declaredInvariants) {
						resolvedCheckIdx[ci] = true
					}
				}
			}
		}
		effectiveExtUnknown := max(0, result.ExternalUnknownChecks-len(resolvedCheckIdx))
		facts.chains.ExternalUnknownChecks += effectiveExtUnknown
		chainResolvedByInvariants := externalOnlyChain && totalUnknownChecks > 0 && len(resolvedCheckIdx) == totalUnknownChecks
		if result.Status == "completed" || chainResolvedByInvariants {
			facts.chains.Completed++
		} else {
			facts.chains.Incomplete++
			externalOnly := externalOnlyChain
			if externalOnly {
				facts.chains.ExternalOnlyIncomplete++
			} else {
				facts.chains.LocalIncomplete++
				reason := healthBusinessChainPrimaryReason(result)
				switch {
				case ai.IsBusinessChainHardExecutionStop(reason):
					facts.chains.ExecutionFailed++
					facts.hardChainExecutionFailed++
				case ai.IsBusinessChainResidualContractOrOutputStop(reason):
					residualContractOrTrunc++
				default:
					boundedStops++
				}
			}
			// Same membership basis as the business_chain_audit partial
			// reason text, so "源码输入窗口不足" etc. agree in both places.
			for _, gap := range ai.BusinessChainDiagnosticGaps(result) {
				countInto(facts.chainGaps, gap, "")
				if !externalOnly {
					countInto(facts.localChainGaps, gap, "")
				}
			}
		}
		for ci, check := range result.Checks {
			if check.Status == "unknown" && !resolvedCheckIdx[ci] {
				countInto(facts.unknownDim, check.Dimension, "")
				if strings.EqualFold(strings.TrimSpace(check.GapScope), "external_or_deployment") || strings.TrimSpace(check.MissingFact) != "" || externalOnlyChain {
					chainExample := fmt.Sprintf("业务链 %s (%s)", truncateRunes(id, 12), firstNonEmpty(check.Dimension, "unknown"))
					if len(check.Evidence) > 0 && strings.TrimSpace(check.Evidence[0].FilePath) != "" {
						chainExample = fmt.Sprintf("%s:%d (%s)", normalizeRelativePath(check.Evidence[0].FilePath), check.Evidence[0].Line, firstNonEmpty(check.Dimension, "unknown"))
					}
					factText := firstNonEmpty(strings.TrimSpace(check.MissingFact), strings.TrimSpace(check.Reason), strings.TrimSpace(check.Dimension))
					recordDeploymentFactItem(facts.factItems, "external_or_deployment", factText, chainExample)
				}
			}
		}
		for _, review := range result.LookupReviews {
			if len(review.RequestedAgain) > 0 {
				facts.repeated.Count++
				if len(facts.repeated.Examples) < healthExamples {
					facts.repeated.Examples = append(facts.repeated.Examples, fmt.Sprintf("业务链 %s 第 %d 轮重复请求已提供的源码 %s", truncateRunes(id, 12), review.Round, review.RequestedAgain[0].FilePath))
				}
				break
			}
		}
	}
	if ai.BusinessChainCohortOptionAAllowsInconclusive(facts.chains.Total, facts.chains.ExecutionFailed, residualContractOrTrunc) {
		facts.chains.Inconclusive = facts.chains.LocalIncomplete
	} else {
		facts.chains.Inconclusive = boundedStops
		facts.chains.ExecutionFailed += residualContractOrTrunc
	}
	facts.chains.ClosureRate = ai.BusinessChainClosureRate(facts.chains.Total, facts.chains.Completed, facts.chains.ExternalOnlyIncomplete)
	facts.stages, facts.stageUnits = computeScanStageTimingsWithUnits(input.Events)
	if input.Task.StartedAt != nil && input.Task.CompletedAt != nil {
		total := input.Task.CompletedAt.Sub(*input.Task.StartedAt).Minutes()
		facts.stages["总耗时"] = scanHealthStageTiming{active: total, span: total}
	} else if input.Task.CompletedAt != nil && !input.Task.CreatedAt.IsZero() {
		total := input.Task.CompletedAt.Sub(input.Task.CreatedAt).Minutes()
		facts.stages["总耗时"] = scanHealthStageTiming{active: total, span: total}
	}
	return facts
}

func hasContractOverrideMetadata(meta map[string]interface{}) bool {
	if len(meta) == 0 {
		return false
	}
	if v, ok := meta["contract_override"].(bool); ok && v {
		return true
	}
	if ec, ok := meta["evidence_contract"].(map[string]interface{}); ok {
		if v, ok := ec["contract_override"].(bool); ok && v {
			return true
		}
	}
	return false
}

const stageIdleGapThreshold = 5 * time.Minute

func isStageEnvelopeEvent(e models.AgentEvent) bool {
	switch strings.ToLower(strings.TrimSpace(e.EventType)) {
	case "agent_start", "agent_complete", "agent_error":
		return true
	}
	return false
}

func isSubUnitStartEvent(e models.AgentEvent) bool {
	if isStageEnvelopeEvent(e) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(e.Status)) {
	case "running", "started":
		return true
	}
	return false
}

func isSubUnitEndEvent(e models.AgentEvent) bool {
	if isStageEnvelopeEvent(e) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(e.Status)) {
	case "completed", "failed", "incomplete", "cancelled":
		return true
	}
	return false
}

func stageEventSortRank(e models.AgentEvent) int {
	switch strings.ToLower(strings.TrimSpace(e.EventType)) {
	case "agent_start":
		return 0
	case "agent_complete", "agent_error":
		return 4
	}
	if isSubUnitEndEvent(e) {
		return 1
	}
	if isSubUnitStartEvent(e) {
		return 3
	}
	return 2
}

type stageEventConcurrencyMeta struct {
	hasProviderActive bool
	providerActive    int
	hasProviderQueued bool
	providerQueued    int
	hasActiveUnits    bool
	activeUnits       int
	processedUnits    int
}

func parseStageEventConcurrencyMeta(raw string) stageEventConcurrencyMeta {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return stageEventConcurrencyMeta{}
	}
	obj := parseFindingObject(trimmed)
	if len(obj) == 0 {
		return stageEventConcurrencyMeta{}
	}
	var meta stageEventConcurrencyMeta
	if v, ok := obj["provider_active"]; ok && v != nil {
		meta.hasProviderActive = true
		meta.providerActive = max(0, healthMetadataLineInt(v))
	}
	if v, ok := obj["provider_queued"]; ok && v != nil {
		meta.hasProviderQueued = true
		meta.providerQueued = max(0, healthMetadataLineInt(v))
	}
	if v, ok := obj["active_units"]; ok && v != nil {
		meta.hasActiveUnits = true
		meta.activeUnits = max(0, healthMetadataLineInt(v))
	}
	completed := max(0, healthMetadataLineInt(obj["completed_inputs"]))
	failed := max(0, healthMetadataLineInt(obj["failed_inputs"]))
	processed := max(0, healthMetadataLineInt(obj["processed_inputs"]))
	meta.processedUnits = max(processed, completed+failed)
	return meta
}

// computeScanStageTimings separates active execution time from upstream-stage
// wait gaps and semaphore queue waiting. Streaming stages such as Analyzer Agent
// start with Scan Agent, finish early batches, sit idle or queued behind Business
// Chain Audit, and resume afterward. Single start+complete pairs (< 4 events)
// retain full span as active time.
func computeScanStageTimings(events []models.AgentEvent) map[string]scanHealthStageTiming {
	timings, _ := computeScanStageTimingsWithUnits(events)
	return timings
}

func computeScanStageTimingsWithUnits(events []models.AgentEvent) (map[string]scanHealthStageTiming, map[string]int) {
	out := map[string]scanHealthStageTiming{}
	stageUnits := map[string]int{}
	byAgent := map[string][]models.AgentEvent{}
	type timedEvent struct {
		ev   models.AgentEvent
		meta stageEventConcurrencyMeta
	}
	var allValid []timedEvent
	for _, event := range events {
		name := strings.TrimSpace(event.AgentName)
		if event.CreatedAt.IsZero() || name == "" {
			continue
		}
		event.AgentName = name
		meta := parseStageEventConcurrencyMeta(event.MetadataJSON)
		if meta.processedUnits > stageUnits[name] {
			stageUnits[name] = meta.processedUnits
		}
		byAgent[name] = append(byAgent[name], event)
		allValid = append(allValid, timedEvent{ev: event, meta: meta})
	}
	sort.SliceStable(allValid, func(i, j int) bool {
		return allValid[i].ev.CreatedAt.Before(allValid[j].ev.CreatedAt)
	})
	hasOtherStageBetween := func(agentName string, start, end time.Time) bool {
		idx := sort.Search(len(allValid), func(i int) bool {
			return allValid[i].ev.CreatedAt.After(start)
		})
		for i := idx; i < len(allValid) && allValid[i].ev.CreatedAt.Before(end); i++ {
			if allValid[i].ev.AgentName != agentName {
				return true
			}
		}
		return false
	}
	otherStageMaxActiveUnits := func(agentName string, start, end time.Time) int {
		idx := sort.Search(len(allValid), func(i int) bool {
			return !allValid[i].ev.CreatedAt.Before(start)
		})
		maxOther := 0
		for i := idx; i < len(allValid) && !allValid[i].ev.CreatedAt.After(end); i++ {
			if allValid[i].ev.AgentName == agentName {
				continue
			}
			u := 0
			if allValid[i].meta.hasActiveUnits {
				u = allValid[i].meta.activeUnits
			} else if isSubUnitStartEvent(allValid[i].ev) || !isStageEnvelopeEvent(allValid[i].ev) {
				u = 1
			}
			if u > maxOther {
				maxOther = u
			}
		}
		return maxOther
	}
	for name, list := range byAgent {
		sort.SliceStable(list, func(i, j int) bool {
			if !list[i].CreatedAt.Equal(list[j].CreatedAt) {
				return list[i].CreatedAt.Before(list[j].CreatedAt)
			}
			return stageEventSortRank(list[i]) < stageEventSortRank(list[j])
		})
		spanDur := list[len(list)-1].CreatedAt.Sub(list[0].CreatedAt)
		if spanDur <= 0 {
			out[name] = scanHealthStageTiming{}
			continue
		}
		if len(list) < 4 {
			mins := spanDur.Minutes()
			out[name] = scanHealthStageTiming{active: mins, span: mins}
			continue
		}
		hasSubUnitStart := false
		for _, ev := range list {
			if isSubUnitStartEvent(ev) {
				hasSubUnitStart = true
				break
			}
		}
		activeSubUnits := 0
		var activeDur time.Duration
		for i := 0; i < len(list)-1; i++ {
			ev := list[i]
			meta := parseStageEventConcurrencyMeta(ev.MetadataJSON)
			et := strings.ToLower(strings.TrimSpace(ev.EventType))
			switch {
			case et == "agent_complete" || et == "agent_error":
				activeSubUnits = 0
			case isSubUnitStartEvent(ev):
				activeSubUnits++
			case isSubUnitEndEvent(ev):
				if activeSubUnits > 0 {
					activeSubUnits--
				}
			}
			if meta.hasActiveUnits {
				if meta.activeUnits == 0 && !isSubUnitStartEvent(ev) {
					activeSubUnits = 0
				} else if meta.activeUnits > 0 && activeSubUnits == 0 {
					activeSubUnits = meta.activeUnits
				}
			}
			gap := list[i+1].CreatedAt.Sub(ev.CreatedAt)
			if gap <= 0 {
				continue
			}
			if meta.hasProviderActive && meta.providerActive == 0 {
				continue
			}
			queueWeight := 1.0
			if meta.hasProviderQueued && meta.providerQueued > 0 {
				pa := meta.providerActive
				if !meta.hasProviderActive || pa <= 0 {
					pa = max(1, activeSubUnits)
				}
				queueWeight = float64(pa) / float64(pa+meta.providerQueued)
				otherActive := otherStageMaxActiveUnits(name, ev.CreatedAt, list[i+1].CreatedAt)
				if hasOtherStageBetween(name, ev.CreatedAt, list[i+1].CreatedAt) && gap > stageIdleGapThreshold && !isSubUnitEndEvent(list[i+1]) {
					queueWeight = 0
				} else if otherActive > 0 {
					ownUnits := activeSubUnits
					if meta.hasActiveUnits && meta.activeUnits > 0 {
						ownUnits = meta.activeUnits
					}
					ownUnits = max(1, ownUnits)
					if share := float64(ownUnits) / float64(ownUnits+otherActive); share < queueWeight {
						queueWeight = share
					}
				}
			}
			if queueWeight <= 0 {
				continue
			}
			scaledGap := time.Duration(float64(gap) * queueWeight)
			if hasSubUnitStart {
				if activeSubUnits == 0 {
					continue
				}
				if gap > 25*time.Minute && !isSubUnitEndEvent(list[i+1]) && hasOtherStageBetween(name, ev.CreatedAt, list[i+1].CreatedAt) {
					activeSubUnits = 0
					continue
				}
				activeDur += scaledGap
			} else {
				if gap > stageIdleGapThreshold && (hasOtherStageBetween(name, ev.CreatedAt, list[i+1].CreatedAt) || gap > 30*time.Minute) {
					continue
				}
				activeDur += scaledGap
			}
		}
		spanMin := spanDur.Minutes()
		activeMin := min(spanMin, activeDur.Minutes())
		waitMin := max(0, spanMin-activeMin)
		out[name] = scanHealthStageTiming{active: activeMin, span: spanMin, wait: waitMin}
	}
	return out, stageUnits
}

func truncateRunes(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "…"
}

func sortedHealthCounts(counts map[string]*ScanHealthCount, previous map[string]*ScanHealthCount) []ScanHealthCount {
	keys := map[string]bool{}
	for key := range counts {
		keys[key] = true
	}
	for key := range previous {
		keys[key] = true
	}
	var out []ScanHealthCount
	for key := range keys {
		entry := ScanHealthCount{Key: key}
		if current := counts[key]; current != nil {
			entry = *current
		}
		if prior := previous[key]; prior != nil {
			entry.Previous = prior.Count
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// verdictDrifted flags a class whose verdict mix moved, not merely its size:
// confirmed or review changed by at least 3 findings and its share by 25
// points. Fewer rejected candidates alone is no regression.
func verdictDrifted(now, before map[string]int) bool {
	total, prior := now["confirmed"]+now["rejected"]+now["review"], before["confirmed"]+before["rejected"]+before["review"]
	if max(total, prior) < 5 || total == 0 || prior == 0 {
		return false
	}
	for _, verdict := range []string{"confirmed", "review"} {
		delta := now[verdict] - before[verdict]
		share := float64(now[verdict])/float64(total) - float64(before[verdict])/float64(prior)
		if (delta >= 3 || delta <= -3) && math.Abs(share) >= 0.25 {
			return true
		}
	}
	return false
}

var stageOrder = []string{"总耗时", "Scan Agent", "Business Chain Audit", "Analyzer Agent", "Confirmer Agent"}

func scanHealthTaskModelIdentity(snapshotJSON string) string {
	if strings.TrimSpace(snapshotJSON) == "" {
		return ""
	}
	var payload struct {
		LLM struct {
			Model          string `json:"model"`
			AnalyzerModel  string `json:"analyzer_model"`
			ConfirmerModel string `json:"confirmer_model"`
		} `json:"llm"`
	}
	if json.Unmarshal([]byte(snapshotJSON), &payload) != nil {
		return ""
	}
	primary := firstNonEmpty(
		strings.TrimSpace(payload.LLM.AnalyzerModel),
		strings.TrimSpace(payload.LLM.Model),
		strings.TrimSpace(payload.LLM.ConfirmerModel),
	)
	confirmer := strings.TrimSpace(payload.LLM.ConfirmerModel)
	if primary != "" && confirmer != "" && !strings.EqualFold(primary, confirmer) {
		return primary + "/" + confirmer
	}
	return primary
}

func computeMultiCategoryCoexistence(locations map[string]string) ScanHealthCount {
	byWhere := map[string]map[string]string{}
	for key, verdict := range locations {
		where, class, ok := strings.Cut(key, "|")
		if !ok || where == "" || class == "" {
			continue
		}
		if byWhere[where] == nil {
			byWhere[where] = map[string]string{}
		}
		byWhere[where][class] = verdict
	}
	wheres := make([]string, 0, len(byWhere))
	for where := range byWhere {
		wheres = append(wheres, where)
	}
	sort.Strings(wheres)
	out := ScanHealthCount{Key: "multi_category_coexistence"}
	for _, where := range wheres {
		var confirmedClasses, rejectedClasses []string
		for class, verdict := range byWhere[where] {
			switch verdict {
			case "confirmed":
				confirmedClasses = append(confirmedClasses, class)
			case "rejected":
				rejectedClasses = append(rejectedClasses, class)
			}
		}
		if len(confirmedClasses) > 0 && len(rejectedClasses) > 0 {
			out.Count++
			if len(out.Examples) < healthExamples {
				sort.Strings(confirmedClasses)
				sort.Strings(rejectedClasses)
				out.Examples = append(out.Examples, fmt.Sprintf("%s：确认[%s] 与 驳回[%s] 并存（同一行不同漏洞维度的独立裁决）", where, strings.Join(confirmedClasses, "、"), strings.Join(rejectedClasses, "、")))
			}
		}
	}
	return out
}

func healthChainClosurePercent(chains ScanHealthChains) float64 {
	if chains.Total <= 0 {
		return 100.0
	}
	if chains.ClosureRate > 1.0 {
		return chains.ClosureRate
	}
	return chains.ClosureRate * 100.0
}

func isHealthyBaselineChains(status string, chains ScanHealthChains) bool {
	if chains.ExecutionFailed > 0 {
		return false
	}
	if chains.Total > 0 {
		return healthChainClosurePercent(chains) >= 95.0
	}
	return !strings.EqualFold(strings.TrimSpace(status), "completed_with_warnings")
}

func taskHasBaselineExecutionDegradation(task models.ScanTask) bool {
	if taskHasRetryableExecutionWarning(task) {
		return true
	}
	phase := strings.TrimSpace(task.Phase)
	return strings.EqualFold(phase, "provider_rate_limited") || strings.EqualFold(phase, "provider_gateway_degraded")
}

func isHealthyBaselineTask(task models.ScanTask, chains ScanHealthChains) bool {
	if taskHasBaselineExecutionDegradation(task) {
		return false
	}
	return isHealthyBaselineChains(task.Status, chains)
}

func crossClassCWERelocationOffset(driftedRows []ScanHealthVerdicts, now, before scanHealthFacts) (int, bool) {
	if len(driftedRows) == 0 {
		return 0, false
	}
	confirmedByWhere := func(locs map[string]string) map[string]map[string]bool {
		out := map[string]map[string]bool{}
		for key, verdict := range locs {
			if verdict != "confirmed" {
				continue
			}
			where, class, ok := strings.Cut(key, "|")
			if !ok || where == "" || class == "" {
				continue
			}
			if out[where] == nil {
				out[where] = map[string]bool{}
			}
			out[where][class] = true
		}
		return out
	}
	beforeConfirmed := confirmedByWhere(before.locations)
	nowConfirmed := confirmedByWhere(now.locations)
	relocatedOut := map[string]int{}
	relocatedIn := map[string]int{}
	totalRelocated := 0
	for where, prevClasses := range beforeConfirmed {
		currClasses := nowConfirmed[where]
		if len(currClasses) == 0 {
			continue
		}
		var lost, gained []string
		for c := range prevClasses {
			if !currClasses[c] {
				lost = append(lost, c)
			}
		}
		for c := range currClasses {
			if !prevClasses[c] {
				gained = append(gained, c)
			}
		}
		if len(lost) == 0 || len(gained) == 0 {
			continue
		}
		sort.Strings(lost)
		sort.Strings(gained)
		pairs := min(len(lost), len(gained))
		for i := 0; i < pairs; i++ {
			relocatedOut[lost[i]]++
			relocatedIn[gained[i]]++
			totalRelocated++
		}
	}
	if totalRelocated == 0 {
		return 0, false
	}
	for _, row := range driftedRows {
		v := now.verdicts[row.Class]
		p := before.verdicts[row.Class]
		adjusted := map[string]int{
			"confirmed": max(0, v["confirmed"]+relocatedOut[row.Class]-relocatedIn[row.Class]),
			"rejected":  v["rejected"],
			"review":    v["review"],
		}
		if verdictDrifted(adjusted, p) {
			return 0, false
		}
	}
	return totalRelocated, true
}

func isReviewBacklogResolutionDrift(rows []ScanHealthVerdicts) bool {
	if len(rows) == 0 {
		return false
	}
	for _, row := range rows {
		if row.Confirmed < row.PrevConfirmed || row.Review >= row.PrevReview {
			return false
		}
		if row.Confirmed <= row.PrevConfirmed && row.Rejected <= row.PrevRejected {
			return false
		}
	}
	return true
}

// BuildScanHealthReport compares current with previous (nil for a first scan).
func BuildScanHealthReport(current ScanHealthInput, previous *ScanHealthInput) ScanHealthReport {
	now := collectScanHealthFacts(current)
	before := scanHealthFacts{}
	currModel := scanHealthTaskModelIdentity(current.Task.SnapshotJSON)
	prevModel := ""
	report := ScanHealthReport{
		Version:      ScanHealthVersion,
		TaskID:       current.Task.ID,
		CurrentModel: currModel,
		Alerts:       []ScanHealthAlert{},
	}
	if previous != nil {
		before = collectScanHealthFacts(*previous)
		prevModel = scanHealthTaskModelIdentity(previous.Task.SnapshotJSON)
		report.PreviousTaskID = previous.Task.ID
		report.PreviousHidden = previous.Task.DeletedAt.Valid
		report.PreviousModel = prevModel
	}
	crossModel := prevModel != "" && currModel != "" && !strings.EqualFold(prevModel, currModel)
	classes := map[string]bool{}
	for class := range now.verdicts {
		classes[class] = true
	}
	for class := range before.verdicts {
		classes[class] = true
	}
	var drifted, minorDrift []string
	var driftedRows []ScanHealthVerdicts
	for class := range classes {
		v, p := now.verdicts[class], before.verdicts[class]
		row := ScanHealthVerdicts{Class: class, Confirmed: v["confirmed"], Rejected: v["rejected"], Review: v["review"],
			PrevConfirmed: p["confirmed"], PrevRejected: p["rejected"], PrevReview: p["review"], PreviousCompared: previous != nil}
		row.Drifted = previous != nil && verdictDrifted(v, p)
		if row.Drifted {
			detail := fmt.Sprintf("%s：确认 %d→%d、驳回 %d→%d、待复核 %d→%d", class, row.PrevConfirmed, row.Confirmed, row.PrevRejected, row.Rejected, row.PrevReview, row.Review)
			if row.Confirmed == 0 && row.PrevConfirmed == 0 && absHealthDelta(row.Review-row.PrevReview) < 5 {
				minorDrift = append(minorDrift, detail)
			} else {
				drifted = append(drifted, detail)
				driftedRows = append(driftedRows, row)
			}
		}
		report.Verdicts = append(report.Verdicts, row)
	}
	sort.Slice(report.Verdicts, func(i, j int) bool {
		a, b := report.Verdicts[i], report.Verdicts[j]
		if a.Drifted != b.Drifted {
			return a.Drifted
		}
		ta, tb := a.Confirmed+a.Rejected+a.Review, b.Confirmed+b.Rejected+b.Review
		if ta != tb {
			return ta > tb
		}
		return a.Class < b.Class
	})
	sort.Strings(drifted)
	report.Recovery = sortedHealthCounts(now.recovery, before.recovery)
	report.OpenGaps = sortedHealthCounts(now.openGaps, before.openGaps)
	report.LookupViolations = sortedHealthCounts(now.lookups, before.lookups)
	report.RepeatedLookups = now.repeated
	report.RepeatedLookups.Key, report.RepeatedLookups.Previous = "repeated_lookups", before.repeated.Count
	report.IntegrityReopen = now.reopened
	report.IntegrityReopen.Key, report.IntegrityReopen.Previous = "integrity_reopened", before.reopened.Count
	report.IntegrityClosed = now.integrityClosed
	report.IntegrityClosed.Key, report.IntegrityClosed.Previous = "integrity_later_closed", before.integrityClosed.Count
	report.ContractOverrides = now.contractOverrides
	report.ContractOverrides.Key, report.ContractOverrides.Previous = "contract_overrides", before.contractOverrides.Count
	report.MultiCategoryCoexistence = now.coexistence
	report.MultiCategoryCoexistence.Key, report.MultiCategoryCoexistence.Previous = "multi_category_coexistence", before.coexistence.Count
	report.DeploymentFactsChecklist = sortedFactItems(now.factItems)
	report.Chains = now.chains
	report.Chains.PreviousCompleted = before.chains.Completed
	report.Chains.PreviousExternalUnknownChecks = before.chains.ExternalUnknownChecks
	report.Chains.PreviousIncomplete, report.Chains.PreviousCalls = before.chains.Incomplete, before.chains.Calls
	report.Chains.PreviousLocalIncomplete = before.chains.LocalIncomplete
	report.Chains.PreviousInconclusive = before.chains.Inconclusive
	report.Chains.PreviousExecutionFailed = before.chains.ExecutionFailed
	report.Chains.PreviousExternalOnlyIncomplete = before.chains.ExternalOnlyIncomplete
	report.Chains.PreviousClosureRate = before.chains.ClosureRate
	report.Chains.Gaps = sortedHealthCounts(now.chainGaps, before.chainGaps)
	report.Chains.GapGroups = groupedHealthGaps(report.Chains.Gaps)
	report.Chains.UnknownDimensions = sortedHealthCounts(now.unknownDim, before.unknownDim)

	var crossFamilyCWEChanges []string
	var disappearedExamples []string
	if previous != nil {
		keys := make([]string, 0, len(now.locations))
		for key := range now.locations {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			was, ok := before.locations[key]
			if !ok || was == now.locations[key] {
				continue
			}
			report.ChangeCount++
			if len(report.Changes) < healthChanges {
				location, class, _ := strings.Cut(key, "|")
				report.Changes = append(report.Changes, ScanHealthChange{Location: location, Class: class, From: was, To: now.locations[key]})
			}
		}
		beforeConfirmedKeys := make([]string, 0, len(before.locations))
		for beforeKey, beforeVerdict := range before.locations {
			if beforeVerdict == "confirmed" {
				beforeConfirmedKeys = append(beforeConfirmedKeys, beforeKey)
			}
		}
		sort.Strings(beforeConfirmedKeys)
		for _, beforeKey := range beforeConfirmedKeys {
			if now.locations[beforeKey] != "" {
				continue
			}
			where, class, ok := strings.Cut(beforeKey, "|")
			if !ok || where == "" {
				continue
			}
			file, line := splitHealthLocation(where)
			if hasRelocatedHealthFinding(now.activeFileFindings, file, line, class, 20) {
				continue
			}
			report.ChangeCount++
			if len(report.Changes) < healthChanges {
				report.Changes = append(report.Changes, ScanHealthChange{
					Location: where,
					Class:    class,
					From:     "confirmed",
					To:       "missing",
				})
			}
			disappearedExamples = append(disappearedExamples, fmt.Sprintf("%s %s", where, class))
		}
		var cweChanges []string
		for location, cwes := range now.cwes {
			// Only a relabelling: no CWE in common. A location that kept one of
			// its labels while merges added or dropped others is not one.
			if was, ok := before.cwes[location]; ok && !setsIntersect(was, cwes) {
				entry := fmt.Sprintf("%s：%s → %s", location, sortedSet(was), sortedSet(cwes))
				cweChanges = append(cweChanges, entry)
				if cweChangesCrossContractFamily(was, cwes) {
					crossFamilyCWEChanges = append(crossFamilyCWEChanges, entry)
				}
			}
		}
		sort.Strings(cweChanges)
		if len(cweChanges) > healthChanges {
			cweChanges = cweChanges[:healthChanges]
		}
		report.CWEChanges = cweChanges
		sort.Strings(crossFamilyCWEChanges)
		if len(crossFamilyCWEChanges) > healthChanges {
			crossFamilyCWEChanges = crossFamilyCWEChanges[:healthChanges]
		}
	}
	round1 := func(v float64) float64 { return math.Round(v*10) / 10 }
	for _, name := range stageOrder {
		if st, ok := now.stages[name]; ok {
			activeMin := round1(st.active)
			spanMin := round1(st.span)
			waitMin := round1(max(0, st.span-st.active))
			report.Stages = append(report.Stages, ScanHealthStage{
				Name:                name,
				Minutes:             activeMin,
				PreviousMinutes:     round1(before.stages[name].active),
				ActiveMinutes:       activeMin,
				UpstreamWaitMinutes: waitMin,
				SpanMinutes:         spanMin,
			})
		}
	}

	priorClosurePct := healthChainClosurePercent(before.chains)
	currClosurePct := healthChainClosurePercent(now.chains)
	incompleteBaseline := previous != nil && !isHealthyBaselineTask(previous.Task, before.chains)
	executionDegradedBaseline := previous != nil && incompleteBaseline && (before.hardChainExecutionFailed > 0 ||
		taskHasBaselineExecutionDegradation(previous.Task) ||
		(before.chains.Total == 0 && strings.EqualFold(strings.TrimSpace(previous.Task.Status), "completed_with_warnings")))
	openGapIncompleteBaseline := previous != nil && (incompleteBaseline ||
		(before.chains.Total > 0 && priorClosurePct < 95.0 && currClosurePct >= 95.0))
	displayClosurePct := priorClosurePct
	if before.chains.Total == 0 {
		displayClosurePct = 0
	}

	// Alerts, most actionable first.
	if previous != nil && incompleteBaseline {
		detail := fmt.Sprintf("上次基线状态为 %s（业务链闭合率 %.1f%%，执行异常 %d 条），跨轮次重复检索与阶段耗时对比已抑制，其余对比项仅作提示参考。", firstNonEmpty(previous.Task.Status, "unknown"), displayClosurePct, before.chains.ExecutionFailed)
		if executionDegradedBaseline {
			detail = fmt.Sprintf("上次基线存在阶段执行失败或异常中断（状态 %s，阶段 %s，业务链闭合率 %.1f%%，执行异常 %d 条），跨轮次逐项波动对比已全部抑制，仅保留本条基线不可比提示。",
				firstNonEmpty(previous.Task.Status, "unknown"), firstNonEmpty(previous.Task.Phase, "-"), displayClosurePct, before.chains.ExecutionFailed)
		}
		report.Alerts = append(report.Alerts, ScanHealthAlert{
			Level:  "info",
			Tier:   "note",
			Kind:   "baseline_not_comparable",
			Title:  fmt.Sprintf("上次基线未完整闭合（闭合率 %.1f%%），跨轮次对比仅作参考", displayClosurePct),
			Detail: detail,
		})
	}
	if len(minorDrift) > 0 && !executionDegradedBaseline {
		sort.Strings(minorDrift)
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "info", Tier: "note", Kind: "verdict_drift_small_sample", Title: "小样本待复核分布变化", Detail: "两次均无确认结果，保留波动记录供抽检；不据此推断质量改善或退化。", Examples: minorDrift})
	}
	if report.IntegrityClosed.Count > 0 {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "info", Tier: "note", Kind: "integrity_later_closed", Title: fmt.Sprintf("完整性重开后又关闭 %d 个", report.IntegrityClosed.Count), Detail: "保留历史轨迹，请核对后续关闭依据。", Examples: report.IntegrityClosed.Examples})
	}
	for _, entry := range report.LookupViolations {
		if entry.Count > 0 {
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "high", Tier: "blocking", Kind: "lookup_violation", Title: "检索结果没有回答请求：" + lookupViolationLabel(entry.Key),
				Detail: fmt.Sprintf("%d 次。主机检索缺陷，修复后请把示例加入 internal/services/scan/testdata/lookupreplay。", entry.Count), Examples: entry.Examples})
		}
	}
	if len(disappearedExamples) > 0 && !executionDegradedBaseline {
		level := "medium"
		if len(disappearedExamples) >= 2 {
			level = "high"
		}
		tier := "blocking"
		title := fmt.Sprintf("上次已确认发现本轮完全消失 %d 处", len(disappearedExamples))
		detail := "上次已确认的漏洞位置（及同文件 ±20 行同族非驳回范围内）在本轮未产生任何候选或裁决记录；请核对是否发生源码裁剪、入口漏扫或规则回退。"
		switch {
		case crossModel:
			level = "info"
			tier = "note"
			title = fmt.Sprintf("上次已确认发现（跨模型：%s → %s）本轮未命中 %d 处", prevModel, currModel, len(disappearedExamples))
			detail = "本次扫描更换了模型，上次部分已确认位置在本轮未生成候选；请结合样例抽检是否属于跨模型召回差异。"
		case incompleteBaseline:
			level = "info"
			tier = "note"
			title = fmt.Sprintf("与上次未完整闭合基线（闭合率 %.1f%%）相比，已确认发现未重复命中 %d 处", displayClosurePct, len(disappearedExamples))
			detail = "上次基线未完整闭合，位置差异仅作提示参考。"
		}
		report.Alerts = append(report.Alerts, ScanHealthAlert{
			Level:    level,
			Tier:     tier,
			Kind:     "confirmed_disappeared",
			Title:    title,
			Detail:   detail,
			Examples: firstStrings(disappearedExamples, healthExamples),
		})
	}
	if len(drifted) > 0 && !executionDegradedBaseline {
		relocatedCount, cweRelocated := crossClassCWERelocationOffset(driftedRows, now, before)
		switch {
		case crossModel:
			report.Alerts = append(report.Alerts, ScanHealthAlert{
				Level:    "info",
				Tier:     "note",
				Kind:     "verdict_drift",
				Title:    fmt.Sprintf("与上次扫描（跨模型：%s → %s）相比，结论分布变化", prevModel, currModel),
				Detail:   "本次扫描更换了模型，不同模型的推理边界与待复核收敛能力存在差异；请结合样例核对关键确认项。",
				Examples: drifted,
			})
		case incompleteBaseline:
			displayClosurePct := priorClosurePct
			if before.chains.Total == 0 {
				displayClosurePct = 0
			}
			report.Alerts = append(report.Alerts, ScanHealthAlert{
				Level:    "info",
				Tier:     "note",
				Kind:     "verdict_drift",
				Title:    fmt.Sprintf("与上次未完整闭合基线（闭合率 %.1f%%）相比，结论分布更新", displayClosurePct),
				Detail:   fmt.Sprintf("上次基线存在未完整闭合状态（状态 %s，业务链闭合率 %.1f%%，执行异常 %d 条），本次闭合恢复后的分布变化仅作提示参考。", firstNonEmpty(previous.Task.Status, "unknown"), displayClosurePct, before.chains.ExecutionFailed),
				Examples: drifted,
			})
		case cweRelocated:
			report.Alerts = append(report.Alerts, ScanHealthAlert{
				Level:    "info",
				Tier:     "note",
				Kind:     "verdict_drift",
				Title:    "与上次扫描相比，部分确认发现发生跨类别 CWE 归类调整，确认总量稳定",
				Detail:   fmt.Sprintf("共有 %d 处同位置已确认漏洞发生跨类别 CWE 重标迁移，对冲同位置跨类迁移后各类别确认分布稳定。", relocatedCount),
				Examples: drifted,
			})
		case isReviewBacklogResolutionDrift(driftedRows):
			report.Alerts = append(report.Alerts, ScanHealthAlert{
				Level:    "info",
				Tier:     "note",
				Kind:     "verdict_drift",
				Title:    "与上次扫描相比，待复核积压已收敛为明确结论",
				Detail:   "确认漏洞数未回退，分布变化主要来自上次未决的待复核候选在本次完成取证并收敛为明确结论。",
				Examples: drifted,
			})
		default:
			report.Alerts = append(report.Alerts, ScanHealthAlert{
				Level:    "high",
				Tier:     "trend",
				Kind:     "verdict_drift",
				Title:    "与上次扫描相比，结论分布明显变化",
				Detail:   "核对是提示词或规则改动引起的回退，还是确有改进。",
				Examples: drifted,
			})
		}
	}
	// Surges compare with the previous scan; a first scan has nothing to
	// compare with (on 2026-10-16 "68 repeated lookups, previous 0" was
	// reported against no previous scan at all).
	for _, entry := range report.OpenGaps {
		if previous != nil && !executionDegradedBaseline && entry.Count-entry.Previous >= 3 && entry.Count >= 2*max(1, entry.Previous) {
			level := "medium"
			tier := "trend"
			detail := fmt.Sprintf("待复核候选中 %d 个（上次 %d 个）。确认模型没有借此回避本地判断。", entry.Count, entry.Previous)
			if openGapIncompleteBaseline {
				displayClosurePct := priorClosurePct
				if before.chains.Total == 0 {
					displayClosurePct = 0
				}
				level = "info"
				tier = "note"
				detail = fmt.Sprintf("待复核候选中 %d 个（上次 %d 个）。上次扫描未完整闭合（状态 %s，业务链闭合率 %.1f%%），本次闭合恢复后的缺口类别计数仅作提示参考。",
					entry.Count, entry.Previous, firstNonEmpty(previous.Task.Status, "unknown"), displayClosurePct)
			}
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: level, Tier: tier, Kind: "open_gap_surge", Title: "“无法在源码内判定”类别使用突增：" + entry.Key,
				Detail: detail, Examples: entry.Examples})
		}
	}
	blocked := 0
	var blockedExamples []string
	for _, entry := range report.Recovery {
		if strings.HasSuffix(entry.Key, "（未完成）") {
			blocked += entry.Count
			for _, example := range entry.Examples {
				if len(blockedExamples) < healthExamples {
					blockedExamples = append(blockedExamples, entry.Key+"："+example)
				}
			}
		}
	}
	if blocked > 0 {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Tier: "blocking", Kind: "recovery_incomplete", Title: fmt.Sprintf("自动补证未完成 %d 个", blocked),
			Detail: "按结束原因分组见“补证结束原因”。", Examples: blockedExamples})
	}
	if report.Chains.LocalIncomplete > 0 {
		localGapGroups := groupedHealthGaps(sortedHealthCounts(now.localChainGaps, before.localChainGaps))
		var gaps []string
		for _, gap := range localGapGroups[:min(10, len(localGapGroups))] {
			if gap.Count > 0 {
				gaps = append(gaps, fmt.Sprintf("%s %d", gap.Key, gap.Count))
			}
		}
		boundedInconclusiveMax := max(1, report.Chains.Total*3/100)
		boundedInconclusive := report.Chains.ExecutionFailed == 0 && report.Chains.Total > 0 &&
			report.Chains.Inconclusive == report.Chains.LocalIncomplete &&
			report.Chains.Inconclusive <= boundedInconclusiveMax
		if boundedInconclusive || (report.Chains.ExecutionFailed == 0 && report.Chains.Total >= 20) {
			title := fmt.Sprintf("业务链有界未决（inconclusive）%d/%d 条（闭合率 %.1f%%）", report.Chains.Inconclusive, report.Chains.Total, report.Chains.ClosureRate*100)
			if previous != nil {
				title += fmt.Sprintf("（上次 %d 条）", report.Chains.PreviousLocalIncomplete)
			}
			if report.Chains.ExternalOnlyIncomplete > 0 {
				title += fmt.Sprintf("（另有 %d 条仅缺外部/部署证据）", report.Chains.ExternalOnlyIncomplete)
			}
			chainTier := "blocking"
			if boundedInconclusive {
				chainTier = "note"
			}
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "info", Tier: chainTier, Kind: "chain_incomplete", Title: title, Detail: strings.Join(gaps, "，")})
		} else {
			title := fmt.Sprintf("业务链本地未完成 %d/%d 条", report.Chains.LocalIncomplete, report.Chains.Total)
			if previous != nil {
				title += fmt.Sprintf("（上次 %d 条）", report.Chains.PreviousLocalIncomplete)
			}
			if report.Chains.ExternalOnlyIncomplete > 0 {
				title += fmt.Sprintf("（另有 %d 条仅缺外部/部署证据）", report.Chains.ExternalOnlyIncomplete)
			}
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Tier: "blocking", Kind: "chain_incomplete", Title: title, Detail: strings.Join(gaps, "，")})
		}
	}
	if repeated := report.RepeatedLookups; previous != nil && !incompleteBaseline && repeated.Count-repeated.Previous >= 5 && float64(repeated.Count) >= 1.5*float64(repeated.Previous) {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Tier: "trend", Kind: "repeated_lookup", Title: fmt.Sprintf("重复检索的候选或业务链 %d 个（上次 %d 个）", repeated.Count, repeated.Previous),
			Detail: "模型反复请求同一目标，通常说明返回的内容没有回答它的问题。", Examples: report.RepeatedLookups.Examples})
	}
	if report.IntegrityReopen.Count > 0 {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Tier: "blocking", Kind: "integrity_reopened", Title: fmt.Sprintf("驳回被完整性检查重新打开 %d 个", report.IntegrityReopen.Count),
			Detail: "核对是否为真实的提示词注入，还是正常代码被误判。", Examples: report.IntegrityReopen.Examples})
	}
	for _, stage := range report.Stages {
		if !incompleteBaseline && stage.PreviousMinutes > 0 && stage.Minutes-stage.PreviousMinutes >= 30 && stage.Minutes >= 1.5*stage.PreviousMinutes {
			if shouldSuppressSlowerStageByThroughput(stage, now, before) {
				continue
			}
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "info", Tier: "trend", Kind: "slower_stage", Title: fmt.Sprintf("%s 耗时 %.0f 分钟（上次 %.0f 分钟）", stage.Name, stage.Minutes, stage.PreviousMinutes),
				Detail: "若调用次数未增加，多为与其他扫描共享并发槽位时的排队。"})
		}
	}
	if len(crossFamilyCWEChanges) > 0 && !executionDegradedBaseline {
		cweTier := "note"
		if previous != nil && totalConfirmedVerdicts(now.verdicts) < totalConfirmedVerdicts(before.verdicts) {
			cweTier = "trend"
		}
		report.Alerts = append(report.Alerts, ScanHealthAlert{
			Level:    "info",
			Tier:     cweTier,
			Kind:     "cwe_label_change",
			Title:    fmt.Sprintf("同一位置的跨类别 CWE 标签与上次不同 %d 处", len(crossFamilyCWEChanges)),
			Detail:   "验证合同随 CWE 类别选择，跨类别标签变化可能影响结论；同类别 CWE 互换仅保留在报告 JSON 中。",
			Examples: firstStrings(crossFamilyCWEChanges, healthExamples),
		})
	}
	if report.Chains.ExternalUnknownChecks > 0 {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "info", Tier: "note", Kind: "chain_external_evidence", Title: fmt.Sprintf("%d 个业务链检查依赖外部或部署证据", report.Chains.ExternalUnknownChecks), Detail: "这些检查仍计入未闭合覆盖；补充指定的外部事实后复核，重复检索相同源码不能解决该缺口。"})
	}
	rank := map[string]int{"high": 0, "medium": 1, "info": 2}
	sort.SliceStable(report.Alerts, func(i, j int) bool { return rank[report.Alerts[i].Level] < rank[report.Alerts[j].Level] })
	report.VerdictFamilies = healthVerdictFamilies(report.Verdicts)
	report.Markdown = renderScanHealthMarkdown(report)
	return report
}

func absHealthDelta(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func lookupViolationLabel(kind string) string {
	switch kind {
	case LookupSilentEmpty:
		return "既无源码也无说明"
	case LookupPathNotResolved:
		return "可对应的文件未被解析"
	case LookupLinesNotDelivered:
		return "请求的行没有返回"
	case LookupSymbolNotDelivered:
		return "返回的源码不含所请求的标识符"
	case LookupDeclarationNotDeliver:
		return "所请求的声明行未返回"
	}
	return kind
}

var healthLevelLabel = map[string]string{"high": "高", "medium": "中", "info": "提示"}

func renderScanHealthMarkdown(r ScanHealthReport) string {
	var b strings.Builder
	b.WriteString("# 扫描自检报告\n\n")
	fmt.Fprintf(&b, "任务 `%s`", r.TaskID)
	if r.PreviousTaskID != "" {
		fmt.Fprintf(&b, "，对比同项目上一次扫描 `%s`", r.PreviousTaskID)
		if r.PreviousHidden {
			b.WriteString("（已被“清理分析数据”隐藏，记录仍在数据库中）")
		}
	} else {
		b.WriteString("，同项目没有可对比的上一次扫描")
	}
	b.WriteString("。\n\n")
	fmt.Fprintf(&b, "## 需要关注（%d）\n\n", len(r.Alerts))
	if len(r.Alerts) == 0 {
		b.WriteString("没有发现需要关注的问题。\n\n")
	}
	for _, alert := range r.Alerts {
		fmt.Fprintf(&b, "- **[%s] %s**", healthLevelLabel[alert.Level], alert.Title)
		if alert.Detail != "" {
			b.WriteString("：" + alert.Detail)
		}
		b.WriteString("\n")
		for _, example := range alert.Examples {
			fmt.Fprintf(&b, "  - %s\n", example)
		}
	}
	b.WriteString("\n## 结论分布\n\n| 类别 | 确认 | 驳回 | 待复核 | 上次（确认/驳回/待复核） |\n| --- | ---: | ---: | ---: | --- |\n")
	for _, v := range r.Verdicts {
		mark := ""
		if v.Drifted {
			mark = " ⚠"
		}
		previous := "-"
		if v.PreviousCompared {
			previous = fmt.Sprintf("%d/%d/%d", v.PrevConfirmed, v.PrevRejected, v.PrevReview)
		}
		fmt.Fprintf(&b, "| %s%s | %d | %d | %d | %s |\n", v.Class, mark, v.Confirmed, v.Rejected, v.Review, previous)
	}
	compared := r.PreviousTaskID != ""
	was := func(n int) string {
		if !compared {
			return "-"
		}
		return fmt.Sprint(n)
	}
	writeCounts := func(title string, counts []ScanHealthCount) {
		if len(counts) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n## %s\n\n| 项目 | 本次 | 上次 |\n| --- | ---: | ---: |\n", title)
		for _, c := range counts {
			fmt.Fprintf(&b, "| %s | %d | %s |\n", c.Key, c.Count, was(c.Previous))
		}
	}
	writeCounts("补证结束原因", r.Recovery)
	fmt.Fprintf(&b, "\n## 业务链\n\n完成 %d/%d 条（有效闭合率 %.1f%%），未完成 %d 条（其中本地未完成 %d 条：有界未决 %d 条、执行异常 %d 条；仅缺外部/部署证据 %d 条；上次 %s 条）；调用 %d 次（上次 %s 次）。\n",
		r.Chains.Completed, r.Chains.Total, r.Chains.ClosureRate*100, r.Chains.Incomplete, r.Chains.LocalIncomplete, r.Chains.Inconclusive, r.Chains.ExecutionFailed, r.Chains.ExternalOnlyIncomplete, was(r.Chains.PreviousIncomplete), r.Chains.Calls, was(r.Chains.PreviousCalls))
	writeCounts("业务链未完成原因（按缺口代码分组，前 10 项）", r.Chains.GapGroups[:min(10, len(r.Chains.GapGroups))])
	b.WriteString("\n分组统计是缺口出现次数，可重叠，不等于独立任务数。完整路径、符号与计数保留在报告 JSON 的 business_chains.gaps 中。\n")
	writeCounts("业务链未知维度", r.Chains.UnknownDimensions)
	writeCounts("检索不变式违例", r.LookupViolations)
	writeCounts("“无法在源码内判定”类别（待复核候选）", r.OpenGaps)
	fmt.Fprintf(&b, "\n重复检索 %d 次（上次 %s 次）；驳回被重新打开 %d 个（上次 %s 个）。\n", r.RepeatedLookups.Count, was(r.RepeatedLookups.Previous), r.IntegrityReopen.Count, was(r.IntegrityReopen.Previous))
	if r.ContractOverrides.Count > 0 {
		fmt.Fprintf(&b, "\n契约护栏保留待复核（contract_overrides）%d 个（上次 %s 个）。\n", r.ContractOverrides.Count, was(r.ContractOverrides.Previous))
	}
	if r.ChangeCount > 0 {
		fmt.Fprintf(&b, "\n## 结论变化的位置（%d）\n\n| 位置 | 类别 | 上次 | 本次 |\n| --- | --- | --- | --- |\n", r.ChangeCount)
		for _, c := range r.Changes {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c.Location, c.Class, c.From, c.To)
		}
	}
	if len(r.Stages) > 0 {
		b.WriteString("\n## 阶段耗时（分钟）\n\n| 阶段 | 本次 | 上次 |\n| --- | ---: | ---: |\n")
		hasUpstreamWait := false
		for _, s := range r.Stages {
			previous := "-"
			if compared {
				previous = fmt.Sprintf("%.1f", s.PreviousMinutes)
			}
			current := fmt.Sprintf("%.1f", s.Minutes)
			if s.UpstreamWaitMinutes >= 5.0 {
				hasUpstreamWait = true
				current = fmt.Sprintf("%.1f (等待上游 %.1f 分钟)", s.Minutes, s.UpstreamWaitMinutes)
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", s.Name, current, previous)
		}
		if hasUpstreamWait {
			b.WriteString("\n注：“本次”耗时仅统计阶段自身活跃执行时间；括号内“等待上游”为流式阶段等待前置阶段（如业务链审计）产出的空闲挂起时间，不计入活跃耗时。\n")
		}
	}
	return b.String()
}

func totalConfirmedVerdicts(verdicts map[string]map[string]int) int {
	total := 0
	for _, counts := range verdicts {
		total += counts["confirmed"]
	}
	return total
}

func stageWorkUnits(stageName string, facts scanHealthFacts) int {
	units := facts.stageUnits[stageName]
	if stageName == "Business Chain Audit" && facts.chains.Calls > units {
		units = facts.chains.Calls
	}
	return units
}

func shouldSuppressSlowerStageByThroughput(stage ScanHealthStage, now, before scanHealthFacts) bool {
	if stage.UpstreamWaitMinutes >= 15 && stage.Minutes-stage.PreviousMinutes < 30 {
		return true
	}
	currUnits := stageWorkUnits(stage.Name, now)
	prevUnits := stageWorkUnits(stage.Name, before)
	if currUnits > 0 && prevUnits > 0 {
		currAvg := stage.Minutes / float64(currUnits)
		prevAvg := stage.PreviousMinutes / float64(prevUnits)
		if currAvg < 1.35*prevAvg {
			return true
		}
	}
	return false
}

func healthRelocationStatus(verdict string) string {
	switch verdict {
	case "confirmed":
		return "confirmed"
	case "review":
		return "needs_review"
	case "rejected":
		return "rejected"
	default:
		return ""
	}
}

func healthCandidateClasses(meta map[string]interface{}, primaryClass string) []string {
	out := []string{primaryClass}
	if len(meta) == 0 {
		return out
	}
	seen := map[string]bool{strings.ToLower(strings.TrimSpace(primaryClass)): true}
	rawList, ok := meta["merged_cwes"]
	if !ok || rawList == nil {
		return out
	}
	var cwes []string
	switch typed := rawList.(type) {
	case []string:
		cwes = typed
	case []interface{}:
		for _, item := range typed {
			cwes = append(cwes, fmt.Sprint(item))
		}
	}
	for _, cwe := range cwes {
		cwe = strings.TrimSpace(cwe)
		if cwe == "" {
			continue
		}
		mc := healthClass(models.Finding{CWE: cwe})
		lower := strings.ToLower(strings.TrimSpace(mc))
		if lower != "" && !seen[lower] {
			seen[lower] = true
			out = append(out, mc)
		}
	}
	return out
}

func recordHealthRelocationCandidate(activeFileFindings map[string][]healthRelocationCandidate, file string, line int, class, status string) {
	file = strings.TrimSpace(file)
	class = strings.TrimSpace(class)
	status = strings.TrimSpace(status)
	if file == "" || class == "" || status == "" {
		return
	}
	existing := activeFileFindings[file]
	for i := range existing {
		if existing[i].line == line && strings.EqualFold(existing[i].class, class) {
			if healthRelocationStatusRank(status) > healthRelocationStatusRank(existing[i].status) {
				existing[i].status = status
			}
			return
		}
	}
	activeFileFindings[file] = append(existing, healthRelocationCandidate{
		line:   line,
		class:  class,
		status: status,
	})
}

func healthRelocationStatusRank(status string) int {
	switch status {
	case "confirmed":
		return 3
	case "needs_review":
		return 2
	case "rejected":
		return 1
	default:
		return 0
	}
}

func healthRelocationFamily(class string) string {
	norm := strings.ToLower(strings.TrimSpace(class))
	switch norm {
	case "authorization", "object_authorization", "function_authorization", "role_escalation", "access_control", "authentication",
		"cwe-269", "cwe-284", "cwe-285", "cwe-287", "cwe-306", "cwe-639", "cwe-862", "cwe-863":
		return "auth_access"
	case "workflow", "business_logic", "price_tampering", "single_use", "concurrency_sync", "interaction_frequency", "race_condition",
		"cwe-362", "cwe-367", "cwe-662", "cwe-799", "cwe-837", "cwe-840", "cwe-841":
		return "workflow_concurrency"
	case "credential_lifecycle", "session_fixation", "weak_random", "weak_password",
		"cwe-330", "cwe-331", "cwe-338", "cwe-384", "cwe-521", "cwe-613", "cwe-620", "cwe-640":
		return "credential_token"
	case "secret_exposure", "cleartext_exposure", "hardcoded_crypto_key",
		"cwe-256", "cwe-259", "cwe-312", "cwe-319", "cwe-321", "cwe-522", "cwe-798":
		return "secret_cleartext"
	case "information_exposure", "user_enumeration",
		"cwe-200", "cwe-203", "cwe-204", "cwe-209", "cwe-215", "cwe-359":
		return "info_disclosure"
	case "mass_assignment", "cwe-915":
		return "mass_assignment"
	case "nosql_injection", "cwe-943":
		return "nosql_injection"
	case "sql_injection", "cwe-89":
		return "sql_injection"
	case "xss", "cwe-79", "cwe-80":
		return "xss"
	case "cors", "cwe-942":
		return "cors"
	case "path_traversal", "cwe-22", "cwe-23", "cwe-36":
		return "path_traversal"
	case "resource_exhaustion", "cwe-400", "cwe-770", "cwe-1333":
		return "resource_exhaustion"
	default:
		return norm
	}
}

func healthRelocationClassCompatible(candClass, targetClass string) bool {
	c := strings.ToLower(strings.TrimSpace(candClass))
	t := strings.ToLower(strings.TrimSpace(targetClass))
	if c == "" || t == "" {
		return false
	}
	if c == t {
		return true
	}
	return healthRelocationFamily(c) == healthRelocationFamily(t)
}

func healthMetadataLineInt(raw interface{}) int {
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	default:
		return 0
	}
}

func splitHealthLocation(where string) (string, int) {
	idx := strings.LastIndex(where, ":")
	if idx < 0 {
		return normalizeRelativePath(where), 0
	}
	line, err := strconv.Atoi(strings.TrimSpace(where[idx+1:]))
	if err != nil {
		return normalizeRelativePath(where), 0
	}
	return normalizeRelativePath(where[:idx]), line
}

func hasRelocatedHealthFinding(activeFileFindings map[string][]healthRelocationCandidate, file string, line int, class string, maxDelta int) bool {
	candidates := activeFileFindings[normalizeRelativePath(file)]
	if len(candidates) == 0 {
		return false
	}
	for _, cand := range candidates {
		if cand.status != "confirmed" && cand.status != "needs_review" {
			continue
		}
		// An exact same-line non-rejected finding (confirmed or needs_review) whose
		// CWE changed across families is tracked under cwe_label_change / verdict_drift,
		// not as an un-emitted vanished location.
		if line > 0 && cand.line == line {
			return true
		}
		if !healthRelocationClassCompatible(cand.class, class) {
			continue
		}
		if line <= 0 || (cand.line > 0 && absHealthDelta(cand.line-line) <= maxDelta) {
			return true
		}
	}
	return false
}

func sortedSet(values map[string]bool) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return strings.Join(keys, "+")
}

func setsIntersect(left, right map[string]bool) bool {
	for key := range left {
		if right[key] {
			return true
		}
	}
	return false
}

func groupedHealthGaps(gaps []ScanHealthCount) []ScanHealthCount {
	now, before := map[string]*ScanHealthCount{}, map[string]*ScanHealthCount{}
	for _, gap := range gaps {
		code, rest, _ := strings.Cut(gap.Key, ":")
		kind, _, _ := strings.Cut(rest, ":")
		switch kind {
		case "source", "callers", "search_files", "search_declarations", "search_schema", "global_auth_config", "service_callee", "database_constraint", "transaction_locking", "mapper_query", "policy", "tenant_plugin":
			code += "/" + kind
		}
		if fields := strings.Fields(code); len(fields) > 0 {
			code = fields[0]
		} else {
			code = "unspecified_gap"
		}
		if now[code] == nil {
			now[code] = &ScanHealthCount{Key: code}
			before[code] = &ScanHealthCount{Key: code}
		}
		now[code].Count += gap.Count
		before[code].Count += gap.Previous
		if len(now[code].Examples) < healthExamples {
			now[code].Examples = append(now[code].Examples, gap.Key)
		}
	}
	return sortedHealthCounts(now, before)
}

// Optional presentation/sampling families only. Exact verdict rows, comparison
// fingerprints and automated verdict cache identities are never merged.
func healthVerdictFamilies(rows []ScanHealthVerdicts) []ScanHealthVerdicts {
	groups := map[string]ScanHealthVerdicts{}
	for _, row := range rows {
		key := row.Class
		switch key {
		case "CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-639":
			key = "访问控制"
		case "CWE-287", "CWE-306":
			key = "身份认证"
		case "CWE-79", "CWE-80":
			key = "跨站脚本"
		case "CWE-22", "CWE-23", "CWE-36":
			key = "路径遍历"
		}
		group := groups[key]
		group.Class = key
		group.Confirmed += row.Confirmed
		group.Rejected += row.Rejected
		group.Review += row.Review
		group.PrevConfirmed += row.PrevConfirmed
		group.PrevRejected += row.PrevRejected
		group.PrevReview += row.PrevReview
		group.PreviousCompared = group.PreviousCompared || row.PreviousCompared
		group.Drifted = group.Drifted || row.Drifted
		groups[key] = group
	}
	out := make([]ScanHealthVerdicts, 0, len(groups))
	for _, group := range groups {
		out = append(out, group)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out
}

func healthBusinessChainGapCode(gap string) string {
	code, _, _ := strings.Cut(strings.TrimSpace(gap), ":")
	for {
		next := strings.TrimPrefix(strings.TrimPrefix(code, "chain_repair_"), "chain_plan_")
		if next == code {
			return code
		}
		code = next
	}
}

func healthBusinessChainStopKind(code string) string {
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

func healthBusinessChainPrimaryReason(result ai.BusinessChainResult) string {
	present := map[string]bool{}
	for _, gap := range result.Gaps {
		present[healthBusinessChainStopKind(healthBusinessChainGapCode(gap))] = true
	}
	for _, kind := range []string{"checkpoint", "request_budget", "round_limit", "input", "interrupted", "output", "contract", "request", "source_not_in_scan", "no_new", "external_evidence", "unclosed"} {
		if present[kind] {
			return kind
		}
	}
	return "source"
}

// chainIsExternalOnlyIncomplete aligns with ai.BusinessChainAudit's external-only
// classification: every unknown check is validated as external/deployment scope
// and the job's primary stop reason is external_evidence.
func chainIsExternalOnlyIncomplete(result ai.BusinessChainResult) bool {
	if result.Status == "completed" || len(result.Checks) == 0 {
		return false
	}
	unknown := 0
	for _, check := range result.Checks {
		if check.Status == "unknown" {
			unknown++
		}
	}
	return healthBusinessChainPrimaryReason(result) == "external_evidence" && result.ExternalUnknownChecks == unknown
}

// healthCWEContractFamily aligns with ai.findingEvidenceContract / confirmationCategory.
func healthCWEContractFamily(cwe string) string {
	switch strings.ToUpper(strings.TrimSpace(cwe)) {
	case "CWE-89":
		return "sql"
	case "CWE-1104", "CWE-1395":
		return "dependency"
	case "CWE-200", "CWE-209", "CWE-215", "CWE-359", "CWE-532", "CWE-598":
		return "disclosure"
	case "CWE-639", "CWE-862", "CWE-863", "CWE-306", "CWE-285", "CWE-284", "CWE-287":
		return "authorization"
	case "CWE-840", "CWE-841", "CWE-837", "CWE-799", "CWE-662", "CWE-472", "CWE-602", "CWE-915", "CWE-362", "CWE-367":
		return "business_state"
	case "CWE-16", "CWE-203", "CWE-204", "CWE-256", "CWE-259", "CWE-295", "CWE-312", "CWE-319", "CWE-321", "CWE-325", "CWE-326", "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331", "CWE-338", "CWE-347", "CWE-460", "CWE-476", "CWE-489", "CWE-494", "CWE-522", "CWE-613", "CWE-614", "CWE-620", "CWE-640", "CWE-754", "CWE-755", "CWE-759", "CWE-760", "CWE-780", "CWE-798", "CWE-829", "CWE-916", "CWE-1004":
		return "intrinsic"
	case "CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-74", "CWE-77", "CWE-78", "CWE-79", "CWE-90", "CWE-91", "CWE-93", "CWE-94", "CWE-95", "CWE-98", "CWE-113", "CWE-117", "CWE-434", "CWE-502", "CWE-601", "CWE-611", "CWE-643", "CWE-918", "CWE-943", "CWE-1336":
		return "taint"
	default:
		return "taint"
	}
}

// cweChangesCrossContractFamily reports whether a CWE relabelling crosses
// confirmationCategory contract families. Same-family swaps (e.g. CWE-639 <->
// CWE-862, CWE-362 <-> CWE-662) and unauthorized-actor access/exposure swaps
// (CWE-284/CWE-285/CWE-639/CWE-862/CWE-863 <-> CWE-200) remain in JSON details
// without triggering a noisy alert.
func cweChangesCrossContractFamily(before, after map[string]bool) bool {
	if len(before) == 0 || len(after) == 0 {
		return false
	}
	beforeFamilies := make(map[string]bool, len(before))
	afterFamilies := make(map[string]bool, len(after))
	for cwe := range before {
		beforeFamilies[healthCWEContractFamily(cwe)] = true
	}
	for cwe := range after {
		afterFamilies[healthCWEContractFamily(cwe)] = true
	}
	if setsIntersect(beforeFamilies, afterFamilies) {
		return false
	}
	isAuthzOrUnauthorizedExposure := func(cwes map[string]bool) bool {
		for cwe := range cwes {
			upper := strings.ToUpper(strings.TrimSpace(cwe))
			if upper == "CWE-200" {
				continue
			}
			if healthCWEContractFamily(upper) != "authorization" {
				return false
			}
		}
		return true
	}
	if isAuthzOrUnauthorizedExposure(before) && isAuthzOrUnauthorizedExposure(after) {
		return false
	}
	return true
}
