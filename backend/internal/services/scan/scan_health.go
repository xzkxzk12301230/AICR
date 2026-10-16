package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"sort"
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
const ScanHealthVersion = "scan-health-v1"

// ScanHealthInput is one scan as stored: the task row, its findings, and the
// checkpoints and events the report reads. Export bundles carry the same data.
type ScanHealthInput struct {
	Task        models.ScanTask
	Findings    []models.Finding
	Checkpoints []models.AgentCheckpoint
	Events      []models.AgentEvent
}

type ScanHealthAlert struct {
	Level    string   `json:"level"` // high | medium | info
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
	Name            string  `json:"name"`
	Minutes         float64 `json:"minutes"`
	PreviousMinutes float64 `json:"previous_minutes"`
}

type ScanHealthChains struct {
	Total              int               `json:"total"`
	Incomplete         int               `json:"incomplete"`
	PreviousIncomplete int               `json:"previous_incomplete"`
	Gaps               []ScanHealthCount `json:"gaps,omitempty"`
	UnknownDimensions  []ScanHealthCount `json:"unknown_dimensions,omitempty"`
	Calls              int               `json:"calls"`
	PreviousCalls      int               `json:"previous_calls"`
}

type ScanHealthReport struct {
	Version          string               `json:"version"`
	TaskID           string               `json:"task_id"`
	PreviousTaskID   string               `json:"previous_task_id,omitempty"`
	PreviousHidden   bool                 `json:"previous_hidden,omitempty"` // cleared from the UI, rows kept
	Alerts           []ScanHealthAlert    `json:"alerts"`
	Verdicts         []ScanHealthVerdicts `json:"verdicts"`
	Recovery         []ScanHealthCount    `json:"recovery_stops"`
	Chains           ScanHealthChains     `json:"business_chains"`
	LookupViolations []ScanHealthCount    `json:"lookup_violations,omitempty"`
	RepeatedLookups  ScanHealthCount      `json:"repeated_lookups"`
	OpenGaps         []ScanHealthCount    `json:"open_gap_categories,omitempty"`
	IntegrityReopen  ScanHealthCount      `json:"integrity_reopened"`
	Changes          []ScanHealthChange   `json:"verdict_changes,omitempty"`
	ChangeCount      int                  `json:"verdict_change_count"`
	CWEChanges       []string             `json:"cwe_label_changes,omitempty"`
	Stages           []ScanHealthStage    `json:"stages,omitempty"`
	Markdown         string               `json:"markdown"`
}

const (
	healthExamples = 5
	healthChanges  = 40
)

// scanHealthFacts is one scan reduced to what the report compares.
type scanHealthFacts struct {
	verdicts   map[string]map[string]int  // class -> verdict -> count
	locations  map[string]string          // location|class -> verdict
	cwes       map[string]map[string]bool // location -> CWEs reported there
	recovery   map[string]*ScanHealthCount
	openGaps   map[string]*ScanHealthCount
	reopened   ScanHealthCount
	repeated   ScanHealthCount
	chains     ScanHealthChains
	chainGaps  map[string]*ScanHealthCount
	unknownDim map[string]*ScanHealthCount
	lookups    map[string]*ScanHealthCount
	stages     map[string]float64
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
var healthOpenGapCategories = []string{"business_rule", "runtime_configuration", "cross_repository", "external_service", "source_not_in_scan"}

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
		verdicts: map[string]map[string]int{}, locations: map[string]string{}, cwes: map[string]map[string]bool{},
		recovery: map[string]*ScanHealthCount{}, openGaps: map[string]*ScanHealthCount{},
		chainGaps: map[string]*ScanHealthCount{}, unknownDim: map[string]*ScanHealthCount{},
		lookups: map[string]*ScanHealthCount{}, stages: map[string]float64{},
	}
	for _, f := range input.Findings {
		verdict := healthVerdict(f)
		class := healthClass(f)
		where := healthLocation(f)
		label := fmt.Sprintf("%s %s", where, firstNonEmpty(f.CWE, class))
		if verdict != "" {
			if facts.verdicts[class] == nil {
				facts.verdicts[class] = map[string]int{}
			}
			facts.verdicts[class][verdict]++
			facts.locations[where+"|"+class] = verdict
		}
		if cwe := strings.ToUpper(strings.TrimSpace(f.CWE)); cwe != "" {
			if facts.cwes[where] == nil {
				facts.cwes[where] = map[string]bool{}
			}
			facts.cwes[where][cwe] = true
		}
		if trace := recoveryTraceFromMetadata(f.FindingMetadata); trace != nil && trace.StopReason != "" {
			key := trace.StopReason
			if trace.Blocked {
				key += "（未完成）"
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
		if verdict == "review" {
			for _, gap := range parseFindingStringList(f.MissingEvidence) {
				key := normalizeReviewEvidenceKey(gap)
				for _, category := range healthOpenGapCategories {
					if strings.HasPrefix(key, category) {
						countInto(facts.openGaps, category, label+" "+truncateRunes(gap, 80))
						break
					}
				}
			}
		}
		if integrity, ok := parseFindingObject(f.FindingMetadata)["rejection_integrity"].(map[string]interface{}); ok {
			facts.reopened.Count++
			if len(facts.reopened.Examples) < healthExamples {
				facts.reopened.Examples = append(facts.reopened.Examples, label+" "+truncateRunes(fmt.Sprint(integrity["markers"]), 120))
			}
		}
	}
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
	for _, id := range chainOrder {
		result := latestChain[id]
		facts.chains.Total++
		facts.chains.Calls += result.Calls
		if result.Status != "completed" {
			facts.chains.Incomplete++
			for _, gap := range result.Gaps {
				countInto(facts.chainGaps, gap, "")
			}
		}
		for _, check := range result.Checks {
			if check.Status == "unknown" {
				countInto(facts.unknownDim, check.Dimension, "")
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
	first, last := map[string]time.Time{}, map[string]time.Time{}
	for _, event := range input.Events {
		name := event.AgentName
		if event.CreatedAt.IsZero() || name == "" {
			continue
		}
		if t, ok := first[name]; !ok || event.CreatedAt.Before(t) {
			first[name] = event.CreatedAt
		}
		if t, ok := last[name]; !ok || event.CreatedAt.After(t) {
			last[name] = event.CreatedAt
		}
	}
	for name, start := range first {
		facts.stages[name] = last[name].Sub(start).Minutes()
	}
	if input.Task.StartedAt != nil && input.Task.CompletedAt != nil {
		facts.stages["总耗时"] = input.Task.CompletedAt.Sub(*input.Task.StartedAt).Minutes()
	} else if input.Task.CompletedAt != nil && !input.Task.CreatedAt.IsZero() {
		facts.stages["总耗时"] = input.Task.CompletedAt.Sub(input.Task.CreatedAt).Minutes()
	}
	return facts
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

// BuildScanHealthReport compares current with previous (nil for a first scan).
func BuildScanHealthReport(current ScanHealthInput, previous *ScanHealthInput) ScanHealthReport {
	now := collectScanHealthFacts(current)
	before := scanHealthFacts{}
	report := ScanHealthReport{Version: ScanHealthVersion, TaskID: current.Task.ID, Alerts: []ScanHealthAlert{}}
	if previous != nil {
		before = collectScanHealthFacts(*previous)
		report.PreviousTaskID = previous.Task.ID
		report.PreviousHidden = previous.Task.DeletedAt.Valid
	}
	classes := map[string]bool{}
	for class := range now.verdicts {
		classes[class] = true
	}
	for class := range before.verdicts {
		classes[class] = true
	}
	var drifted []string
	for class := range classes {
		v, p := now.verdicts[class], before.verdicts[class]
		row := ScanHealthVerdicts{Class: class, Confirmed: v["confirmed"], Rejected: v["rejected"], Review: v["review"],
			PrevConfirmed: p["confirmed"], PrevRejected: p["rejected"], PrevReview: p["review"], PreviousCompared: previous != nil}
		row.Drifted = previous != nil && verdictDrifted(v, p)
		if row.Drifted {
			drifted = append(drifted, fmt.Sprintf("%s：确认 %d→%d、驳回 %d→%d、待复核 %d→%d", class, row.PrevConfirmed, row.Confirmed, row.PrevRejected, row.Rejected, row.PrevReview, row.Review))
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
	report.LookupViolations = sortedHealthCounts(now.lookups, nil)
	report.RepeatedLookups = now.repeated
	report.RepeatedLookups.Key, report.RepeatedLookups.Previous = "repeated_lookups", before.repeated.Count
	report.IntegrityReopen = now.reopened
	report.IntegrityReopen.Key, report.IntegrityReopen.Previous = "integrity_reopened", before.reopened.Count
	report.Chains = now.chains
	report.Chains.PreviousIncomplete, report.Chains.PreviousCalls = before.chains.Incomplete, before.chains.Calls
	report.Chains.Gaps = sortedHealthCounts(now.chainGaps, before.chainGaps)
	report.Chains.UnknownDimensions = sortedHealthCounts(now.unknownDim, before.unknownDim)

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
		var cweChanges []string
		for location, cwes := range now.cwes {
			// Only a relabelling: no CWE in common. A location that kept one of
			// its labels while merges added or dropped others is not one.
			if was, ok := before.cwes[location]; ok && !setsIntersect(was, cwes) {
				cweChanges = append(cweChanges, fmt.Sprintf("%s：%s → %s", location, sortedSet(was), sortedSet(cwes)))
			}
		}
		sort.Strings(cweChanges)
		if len(cweChanges) > healthChanges {
			cweChanges = cweChanges[:healthChanges]
		}
		report.CWEChanges = cweChanges
	}
	for _, name := range stageOrder {
		if minutes, ok := now.stages[name]; ok {
			report.Stages = append(report.Stages, ScanHealthStage{Name: name, Minutes: math.Round(minutes*10) / 10, PreviousMinutes: math.Round(before.stages[name]*10) / 10})
		}
	}

	// Alerts, most actionable first.
	for _, entry := range report.LookupViolations {
		if entry.Count > 0 {
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "high", Kind: "lookup_violation", Title: "检索结果没有回答请求：" + lookupViolationLabel(entry.Key),
				Detail: fmt.Sprintf("%d 次。主机检索缺陷，修复后请把示例加入 internal/services/scan/testdata/lookupreplay。", entry.Count), Examples: entry.Examples})
		}
	}
	if len(drifted) > 0 {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "high", Kind: "verdict_drift", Title: "与上次扫描相比，结论分布明显变化",
			Detail: "核对是提示词或规则改动引起的回退，还是确有改进。", Examples: drifted})
	}
	// Surges compare with the previous scan; a first scan has nothing to
	// compare with (on 2026-10-16 "68 repeated lookups, previous 0" was
	// reported against no previous scan at all).
	for _, entry := range report.OpenGaps {
		if previous != nil && entry.Count-entry.Previous >= 3 && entry.Count >= 2*max(1, entry.Previous) {
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Kind: "open_gap_surge", Title: "“无法在源码内判定”类别使用突增：" + entry.Key,
				Detail: fmt.Sprintf("待复核候选中 %d 个（上次 %d 个）。确认模型没有借此回避本地判断。", entry.Count, entry.Previous), Examples: entry.Examples})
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
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Kind: "recovery_incomplete", Title: fmt.Sprintf("自动补证未完成 %d 个", blocked),
			Detail: "按结束原因分组见“补证结束原因”。", Examples: blockedExamples})
	}
	if report.Chains.Incomplete > 0 {
		var gaps []string
		for _, gap := range report.Chains.Gaps {
			if gap.Count > 0 {
				gaps = append(gaps, fmt.Sprintf("%s %d", gap.Key, gap.Count))
			}
		}
		title := fmt.Sprintf("业务链未完成 %d/%d 条", report.Chains.Incomplete, report.Chains.Total)
		if previous != nil {
			title += fmt.Sprintf("（上次 %d 条）", report.Chains.PreviousIncomplete)
		}
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Kind: "chain_incomplete", Title: title, Detail: strings.Join(gaps, "，")})
	}
	if repeated := report.RepeatedLookups; previous != nil && repeated.Count-repeated.Previous >= 5 && float64(repeated.Count) >= 1.5*float64(repeated.Previous) {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Kind: "repeated_lookup", Title: fmt.Sprintf("重复检索的候选或业务链 %d 个（上次 %d 个）", repeated.Count, repeated.Previous),
			Detail: "模型反复请求同一目标，通常说明返回的内容没有回答它的问题。", Examples: report.RepeatedLookups.Examples})
	}
	if report.IntegrityReopen.Count > 0 {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "medium", Kind: "integrity_reopened", Title: fmt.Sprintf("驳回被完整性检查重新打开 %d 个", report.IntegrityReopen.Count),
			Detail: "核对是否为真实的提示词注入，还是正常代码被误判。", Examples: report.IntegrityReopen.Examples})
	}
	for _, stage := range report.Stages {
		if stage.PreviousMinutes > 0 && stage.Minutes-stage.PreviousMinutes >= 30 && stage.Minutes >= 1.5*stage.PreviousMinutes {
			report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "info", Kind: "slower_stage", Title: fmt.Sprintf("%s 耗时 %.0f 分钟（上次 %.0f 分钟）", stage.Name, stage.Minutes, stage.PreviousMinutes),
				Detail: "若调用次数未增加，多为与其他扫描共享并发槽位时的排队。"})
		}
	}
	if len(report.CWEChanges) > 0 {
		report.Alerts = append(report.Alerts, ScanHealthAlert{Level: "info", Kind: "cwe_label_change", Title: fmt.Sprintf("同一位置的 CWE 标签与上次不同 %d 处", len(report.CWEChanges)),
			Detail: "验证合同若随 CWE 选择，标签变化会改变结论。", Examples: firstStrings(report.CWEChanges, healthExamples)})
	}
	report.Markdown = renderScanHealthMarkdown(report)
	return report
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
	fmt.Fprintf(&b, "\n## 业务链\n\n完成 %d/%d 条，未完成 %d 条（上次 %s 条）；调用 %d 次（上次 %s 次）。\n",
		r.Chains.Total-r.Chains.Incomplete, r.Chains.Total, r.Chains.Incomplete, was(r.Chains.PreviousIncomplete), r.Chains.Calls, was(r.Chains.PreviousCalls))
	writeCounts("业务链未完成原因", r.Chains.Gaps)
	writeCounts("业务链未知维度", r.Chains.UnknownDimensions)
	writeCounts("检索不变式违例", r.LookupViolations)
	writeCounts("“无法在源码内判定”类别（待复核候选）", r.OpenGaps)
	fmt.Fprintf(&b, "\n重复检索 %d 次（上次 %s 次）；驳回被重新打开 %d 个（上次 %s 个）。\n", r.RepeatedLookups.Count, was(r.RepeatedLookups.Previous), r.IntegrityReopen.Count, was(r.IntegrityReopen.Previous))
	if r.ChangeCount > 0 {
		fmt.Fprintf(&b, "\n## 结论变化的位置（%d）\n\n| 位置 | 类别 | 上次 | 本次 |\n| --- | --- | --- | --- |\n", r.ChangeCount)
		for _, c := range r.Changes {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c.Location, c.Class, c.From, c.To)
		}
	}
	if len(r.Stages) > 0 {
		b.WriteString("\n## 阶段耗时（分钟）\n\n| 阶段 | 本次 | 上次 |\n| --- | ---: | ---: |\n")
		for _, s := range r.Stages {
			previous := "-"
			if compared {
				previous = fmt.Sprintf("%.1f", s.PreviousMinutes)
			}
			fmt.Fprintf(&b, "| %s | %.1f | %s |\n", s.Name, s.Minutes, previous)
		}
	}
	return b.String()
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
