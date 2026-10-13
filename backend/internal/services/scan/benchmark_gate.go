package scan

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/aicr/platform/internal/models"
)

// EvaluateBenchmarkOffline evaluates exported findings against labels without
// a database, for CI regression gates and local replays.
func EvaluateBenchmarkOffline(task *models.ScanTask, cases []models.BenchmarkCase, findings []models.Finding) map[string]interface{} {
	for i := range cases {
		if cases[i].ID == "" {
			cases[i].ID = firstNonEmpty(cases[i].ClusterID, fmt.Sprintf("case-%d", i+1))
		}
	}
	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = fmt.Sprintf("finding-%d", i+1)
		}
	}
	_, metrics := evaluateBenchmarkCases(task, cases, findings)
	// Round-trip through JSON so the offline result has exactly the shape a
	// stored baseline file is read back with.
	raw, _ := json.Marshal(metrics)
	normalized := map[string]interface{}{}
	_ = json.Unmarshal(raw, &normalized)
	return normalized
}

// BenchmarkGateThresholds bounds acceptable regressions. Drops are absolute
// differences of ratios (0.02 = two percentage points).
type BenchmarkGateThresholds struct {
	MaxConfirmedRecallDrop   float64 `json:"max_confirmed_recall_drop"`
	MaxCandidateRecallDrop   float64 `json:"max_candidate_recall_drop"`
	MaxPrecisionDrop         float64 `json:"max_precision_drop"`
	MaxTaxonomyRecallDrop    float64 `json:"max_taxonomy_recall_drop"`
	MinTaxonomyCases         int     `json:"min_taxonomy_cases"`
	MaxNewConfirmedNegatives int     `json:"max_new_confirmed_negatives"`
	MaxPendingRateIncrease   float64 `json:"max_pending_rate_increase"`
	AllowDatasetChange       bool    `json:"allow_dataset_change"`
	// Stability gates apply only when both runs carry a stability section
	// (evalgate -repeat-findings). MinStabilityJaccard is absolute; 0 disables.
	MinStabilityJaccard float64 `json:"min_stability_jaccard"`
	MaxStabilityDrop    float64 `json:"max_stability_drop"`
	// MaxTokensPerTPIncrease is relative (0.25 = +25%); 0 disables.
	MaxTokensPerTPIncrease float64 `json:"max_tokens_per_tp_increase"`
}

func DefaultBenchmarkGateThresholds() BenchmarkGateThresholds {
	return BenchmarkGateThresholds{
		MaxConfirmedRecallDrop: 0.02, MaxCandidateRecallDrop: 0.02, MaxPrecisionDrop: 0.02,
		MaxTaxonomyRecallDrop: 0.05, MinTaxonomyCases: 5, MaxNewConfirmedNegatives: 0,
		MaxPendingRateIncrease: 0.05, MaxStabilityDrop: 0.05,
	}
}

type BenchmarkGateResult struct {
	Passed       bool                   `json:"passed"`
	Comparable   bool                   `json:"comparable"`
	Reason       string                 `json:"reason,omitempty"`
	Violations   []string               `json:"violations"`
	Improvements []string               `json:"improvements"`
	Summary      map[string]interface{} `json:"summary"`
}

// EvaluateBenchmarkGate compares two evaluations of the same labeled dataset.
// Any recall/precision drop beyond the thresholds, or any new labeled negative
// reaching a formal report, fails the gate.
func EvaluateBenchmarkGate(current, baseline map[string]interface{}, thresholds BenchmarkGateThresholds) BenchmarkGateResult {
	result := BenchmarkGateResult{Passed: true, Comparable: true, Violations: []string{}, Improvements: []string{}, Summary: map[string]interface{}{}}
	if baseline == nil {
		result.Comparable = false
		result.Reason = "no_baseline"
		return result
	}
	currentDataset, _ := current["dataset_fingerprint"].(string)
	baselineDataset, _ := baseline["dataset_fingerprint"].(string)
	if currentDataset != baselineDataset && !thresholds.AllowDatasetChange {
		result.Comparable = false
		result.Passed = false
		result.Reason = "dataset_changed"
		result.Violations = append(result.Violations, "标注集指纹不同：基线与当前不是同一标注集，不能直接比较；请先在旧版本上重新生成基线或显式允许标注集变化")
		return result
	}
	ratioDelta := func(name, key string, maxDrop float64, availableKey string) {
		if availableKey != "" {
			if available, _ := current[availableKey].(bool); !available {
				return
			}
			if available, _ := baseline[availableKey].(bool); !available {
				return
			}
		}
		currentValue, okCurrent := current[key].(float64)
		baselineValue, okBaseline := baseline[key].(float64)
		if !okCurrent || !okBaseline {
			return
		}
		delta := currentValue - baselineValue
		result.Summary[key] = map[string]float64{"baseline": baselineValue, "current": currentValue, "delta": delta}
		switch {
		case delta < -maxDrop:
			result.Violations = append(result.Violations, fmt.Sprintf("%s 下降 %.2f 个百分点（%.2f%% → %.2f%%），超过阈值 %.2f", name, -delta*100, baselineValue*100, currentValue*100, maxDrop*100))
		case delta > 0.0001:
			result.Improvements = append(result.Improvements, fmt.Sprintf("%s 提升 %.2f 个百分点", name, delta*100))
		}
	}
	ratioDelta("正式召回率", "confirmed_recall", thresholds.MaxConfirmedRecallDrop, "recall_available")
	ratioDelta("候选召回率", "candidate_recall", thresholds.MaxCandidateRecallDrop, "recall_available")
	ratioDelta("已标注准确率", "labeled_precision", thresholds.MaxPrecisionDrop, "labeled_precision_available")

	currentNegatives := int(benchmarkNumber(current["confirmed_negative_regressions"]))
	baselineNegatives := int(benchmarkNumber(baseline["confirmed_negative_regressions"]))
	result.Summary["confirmed_negative_regressions"] = map[string]int{"baseline": baselineNegatives, "current": currentNegatives}
	if currentNegatives-baselineNegatives > thresholds.MaxNewConfirmedNegatives {
		result.Violations = append(result.Violations, fmt.Sprintf("已知负例被正式报告的数量由 %d 增加到 %d", baselineNegatives, currentNegatives))
	} else if currentNegatives < baselineNegatives {
		result.Improvements = append(result.Improvements, fmt.Sprintf("已知负例正式误报由 %d 降为 %d", baselineNegatives, currentNegatives))
	}

	currentFunnel, _ := current["funnel"].(map[string]interface{})
	baselineFunnel, _ := baseline["funnel"].(map[string]interface{})
	if currentPending, ok := currentFunnel["pending_rate"].(float64); ok {
		if baselinePending, ok := baselineFunnel["pending_rate"].(float64); ok {
			result.Summary["pending_rate"] = map[string]float64{"baseline": baselinePending, "current": currentPending}
			if currentPending-baselinePending > thresholds.MaxPendingRateIncrease {
				result.Violations = append(result.Violations, fmt.Sprintf("正例停留在待复核的比例由 %.2f%% 上升到 %.2f%%", baselinePending*100, currentPending*100))
			}
		}
	}

	currentTaxonomy, _ := current["by_taxonomy"].(map[string]interface{})
	baselineTaxonomy, _ := baseline["by_taxonomy"].(map[string]interface{})
	names := make([]string, 0, len(currentTaxonomy))
	for name := range currentTaxonomy {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		now, _ := currentTaxonomy[name].(map[string]interface{})
		before, _ := baselineTaxonomy[name].(map[string]interface{})
		if before == nil || int(benchmarkNumber(now["reportable_cases"])) < thresholds.MinTaxonomyCases {
			continue
		}
		nowRecall, okNow := now["confirmed_recall"].(float64)
		beforeRecall, okBefore := before["confirmed_recall"].(float64)
		if !okNow || !okBefore {
			continue
		}
		if nowRecall-beforeRecall < -thresholds.MaxTaxonomyRecallDrop {
			result.Violations = append(result.Violations, fmt.Sprintf("类别 %s 正式召回率下降 %.2f 个百分点（%.2f%% → %.2f%%）", name, (beforeRecall-nowRecall)*100, beforeRecall*100, nowRecall*100))
		}
	}
	evaluateStabilityAndCostGate(current, baseline, thresholds, &result)
	result.Passed = len(result.Violations) == 0
	return result
}

func evaluateStabilityAndCostGate(current, baseline map[string]interface{}, thresholds BenchmarkGateThresholds, result *BenchmarkGateResult) {
	currentStability, _ := current["stability"].(map[string]interface{})
	baselineStability, _ := baseline["stability"].(map[string]interface{})
	if value, ok := currentStability["confirmed_jaccard"].(float64); ok {
		if thresholds.MinStabilityJaccard > 0 && value < thresholds.MinStabilityJaccard {
			result.Violations = append(result.Violations, fmt.Sprintf("两次扫描的正式发现重合度 %.2f 低于下限 %.2f", value, thresholds.MinStabilityJaccard))
		}
		if before, ok := baselineStability["confirmed_jaccard"].(float64); ok {
			result.Summary["confirmed_jaccard"] = map[string]float64{"baseline": before, "current": value, "delta": value - before}
			if value-before < -thresholds.MaxStabilityDrop {
				result.Violations = append(result.Violations, fmt.Sprintf("两次扫描的正式发现重合度由 %.2f 下降到 %.2f", before, value))
			} else if value-before > 0.0001 {
				result.Improvements = append(result.Improvements, fmt.Sprintf("正式发现重合度提升 %.2f", value-before))
			}
		}
	}
	nowCost, _ := benchmarkNested(current, "efficiency", "tokens_per_confirmed_true_positive").(float64)
	beforeCost, _ := benchmarkNested(baseline, "efficiency", "tokens_per_confirmed_true_positive").(float64)
	if nowCost > 0 && beforeCost > 0 {
		result.Summary["tokens_per_confirmed_true_positive"] = map[string]float64{"baseline": beforeCost, "current": nowCost}
		ratio := nowCost/beforeCost - 1
		if thresholds.MaxTokensPerTPIncrease > 0 && ratio > thresholds.MaxTokensPerTPIncrease {
			result.Violations = append(result.Violations, fmt.Sprintf("每个已确认真阳性的 token 消耗上升 %.0f%%（%.0f → %.0f）", ratio*100, beforeCost, nowCost))
		} else if ratio < -0.0001 {
			result.Improvements = append(result.Improvements, fmt.Sprintf("每个已确认真阳性的 token 消耗下降 %.0f%%", -ratio*100))
		}
	}
}
