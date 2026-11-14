package scan

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// Comparison is diagnostic, never a verdict-learning input or scan suppressor.
func CompareBenchmarkRuns(current, baseline models.BenchmarkRun) map[string]interface{} {
	result := map[string]interface{}{"comparable": false, "current_run_id": current.ID, "baseline_run_id": baseline.ID, "quality_gate": "unavailable"}
	var a, b map[string]interface{}
	_ = json.Unmarshal([]byte(current.MetricsJSON), &a)
	_ = json.Unmarshal([]byte(baseline.MetricsJSON), &b)
	reason := ""
	switch {
	case current.ProjectID == "" || current.ProjectID != baseline.ProjectID:
		reason = "项目不同，不能比较"
	case current.ScanTaskID == baseline.ScanTaskID:
		reason = "同一次扫描的重复评估不能作为扫描效果改进对照"
	case !supportedBenchmarkQualityVersion(a["metric_version"]) || a["metric_version"] != b["metric_version"]:
		reason = "评估口径不同，请对两次扫描重新运行评估"
	case a["provisional"] != false || b["provisional"] != false:
		reason = "扫描尚未完整结束，暂不做最终比较"
	case a["source_fingerprint"] == nil || a["source_fingerprint"] == "" || a["source_fingerprint"] != b["source_fingerprint"]:
		reason = "源码快照不同或缺失，不能将差异归因于扫描策略"
	case a["dataset_fingerprint"] == nil || a["dataset_fingerprint"] == "" || a["dataset_fingerprint"] != b["dataset_fingerprint"]:
		reason = "评估样本或标签不同，请使用同一组样本重新评估"
	}
	if reason != "" {
		result["reason"] = reason
		return result
	}
	result["comparable"] = true
	result["controlled_conditions"] = a["conditions_policy"] == benchmarkConditionsPolicy && b["conditions_policy"] == benchmarkConditionsPolicy && a["conditions_fingerprint"] != nil && a["conditions_fingerprint"] != "" && a["conditions_fingerprint"] == b["conditions_fingerprint"]
	result["causal_attribution"] = "not_established; compare matched verdicts and isolate model/engine changes before attributing differences"
	result["reason"] = "同源码、同样本对比；准确率仅覆盖已标注样本，未标注发现不能当作误报"
	delta := map[string]interface{}{}
	for _, key := range []string{"candidate_recall", "confirmed_recall", "labeled_precision", "confirmed_negative_regressions", "unlabeled_confirmed_findings", "annotation_conflicts", "elapsed_seconds"} {
		if (key == "candidate_recall" || key == "confirmed_recall") && (a["recall_available"] != true || b["recall_available"] != true) {
			continue
		}
		if a[key] != nil && b[key] != nil {
			delta[key] = benchmarkNumber(a[key]) - benchmarkNumber(b[key])
		}
	}
	for _, key := range []string{"formal", "human_review", "automatic_followup", "unresolved"} {
		delta[key] = benchmarkNumber(benchmarkNested(a, "workload", "counts", key)) - benchmarkNumber(benchmarkNested(b, "workload", "counts", key))
	}
	if benchmarkNested(a, "cost", "available") == true && benchmarkNested(b, "cost", "available") == true {
		for _, key := range []string{"input_tokens", "output_tokens", "total_tokens", "requests"} {
			delta[key] = benchmarkNumber(benchmarkNested(a, "cost", key)) - benchmarkNumber(benchmarkNested(b, "cost", key))
		}
	}
	result["delta"] = delta
	var regressions []string
	if benchmarkNested(a, "seedless_business_chains", "available") == true && benchmarkNested(b, "seedless_business_chains", "available") == true {
		for _, key := range []string{"discovery_recall", "confirmed_recall", "candidate_false_positives", "chain_origin_cases"} {
			delta["seedless_"+key] = benchmarkNumber(benchmarkNested(a, "seedless_business_chains", key)) - benchmarkNumber(benchmarkNested(b, "seedless_business_chains", key))
		}
		if benchmarkNumber(delta["seedless_discovery_recall"]) < 0 {
			regressions = append(regressions, "无先验候选业务链的发现召回下降")
		}
		if benchmarkNumber(delta["seedless_candidate_false_positives"]) > 0 {
			regressions = append(regressions, "业务链安全对照误报增加，不能以候选数量增长判定有效")
		}
	}
	if a["has_warnings"] == true && b["has_warnings"] != true {
		regressions = append(regressions, "当前扫描新增执行告警，请核对覆盖和补证是否完整")
	}
	if benchmarkNumber(a["annotation_conflicts"])+benchmarkNumber(b["annotation_conflicts"]) > 0 {
		result["quality_gate"] = "annotation_required"
		result["regressions"] = []string{"样本标签有冲突，应先修正评估数据"}
		return result
	}
	if a["recall_available"] == true && b["recall_available"] == true {
		if benchmarkNumber(a["candidate_recall"]) < benchmarkNumber(b["candidate_recall"]) {
			regressions = append(regressions, "已标注正例的候选召回下降")
		}
		if benchmarkNumber(a["confirmed_recall"]) < benchmarkNumber(b["confirmed_recall"]) {
			regressions = append(regressions, "已标注正例的正式召回下降")
		}
	}
	if benchmarkNumber(a["confirmed_negative_regressions"]) > benchmarkNumber(b["confirmed_negative_regressions"]) {
		regressions = append(regressions, "已知负例被正式误报的数量增加")
	}
	if benchmarkNumber(delta["human_review"]) < 0 && benchmarkNumber(delta["automatic_followup"])+benchmarkNumber(delta["unresolved"]) > 0 {
		regressions = append(regressions, "人工复核减少但自动补证/未决积压增加，不能视为复核问题已解决")
	}
	if len(regressions) > 0 {
		result["quality_gate"] = "regression"
	} else if a["recall_available"] == true && benchmarkNumber(a["negative_cases"]) > 0 {
		result["quality_gate"] = "no_known_regression"
	} else {
		result["quality_gate"] = "insufficient_labels"
		regressions = append(regressions, "缺少适用正例或负例，不能评价整体误报治理效果")
	}
	result["regressions"] = regressions
	return result
}

func benchmarkNumber(value interface{}) float64 {
	switch n := value.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}
func benchmarkNested(value map[string]interface{}, path ...string) interface{} {
	var current interface{} = value
	for _, key := range path {
		m, ok := current.(map[string]interface{})
		if !ok {
			return nil
		}
		current = m[key]
	}
	return current
}

// Shared by HTML/PDF/Markdown report rendering without leaking source or keys.
func BenchmarkQualityReport(raw string) string {
	var m map[string]interface{}
	if json.Unmarshal([]byte(raw), &m) != nil || !supportedBenchmarkQualityVersion(m["metric_version"]) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n## 扫描质量与复核成本\n\n")
	if benchmarkNested(m, "seedless_business_chains", "available") == true {
		fmt.Fprintf(&b, "- 无先验候选业务链基准：发现召回率 %.2f%%；确认召回率 %.2f%%；独立业务链命中 %.0f；安全对照误报 %.0f。此分组不等于全项目召回率。\n", benchmarkNumber(benchmarkNested(m, "seedless_business_chains", "discovery_recall"))*100, benchmarkNumber(benchmarkNested(m, "seedless_business_chains", "confirmed_recall"))*100, benchmarkNumber(benchmarkNested(m, "seedless_business_chains", "chain_origin_cases")), benchmarkNumber(benchmarkNested(m, "seedless_business_chains", "candidate_false_positives")))
	}
	if m["labeled_precision_available"] == true {
		fmt.Fprintf(&b, "- 已标注样本准确率：%.2f%%（仅已匹配正负例，不是全项目准确率）\n", benchmarkNumber(m["labeled_precision"])*100)
	} else {
		b.WriteString("- 已标注样本准确率：不可计算\n")
	}
	fmt.Fprintf(&b, "- 未标注样本：%.0f；标签冲突：%.0f；重复样本：%.0f\n", benchmarkNumber(m["unlabeled_cases"]), benchmarkNumber(m["annotation_conflicts"]), benchmarkNumber(m["duplicate_cases"]))
	if benchmarkNumber(m["learning_visible_cases"]) > 0 {
		b.WriteString("- 部分历史样本可能参与过规则学习，只能用于回归检查，不能作为独立盲测准确率。\n")
	}
	if m["has_warnings"] == true {
		b.WriteString("- 扫描存在执行告警，请核对覆盖和补证完整性，不能仅凭问题数量减少判定优化有效。\n")
	}
	fmt.Fprintf(&b, "- 人工复核记录：%.0f；复核组：%.0f；自动待补证：%.0f；其他未决：%.0f\n", benchmarkNumber(benchmarkNested(m, "workload", "counts", "human_review")), benchmarkNumber(benchmarkNested(m, "workload", "human_review_clusters")), benchmarkNumber(benchmarkNested(m, "workload", "counts", "automatic_followup")), benchmarkNumber(benchmarkNested(m, "workload", "counts", "unresolved")))
	if benchmarkNested(m, "cost", "available") == true {
		fmt.Fprintf(&b, "- 输入：%.2f M token；输出：%.2f M token；已计量请求数：%.0f\n", benchmarkNumber(benchmarkNested(m, "cost", "input_tokens"))/1e6, benchmarkNumber(benchmarkNested(m, "cost", "output_tokens"))/1e6, benchmarkNumber(benchmarkNested(m, "cost", "requests")))
		if benchmarkNumber(benchmarkNested(m, "cost", "estimated_input_tokens"))+benchmarkNumber(benchmarkNested(m, "cost", "estimated_output_tokens")) > 0 {
			b.WriteString("- Token 包含估算数据，不代表供应商账单。\n")
		}
	} else {
		b.WriteString("- Token：暂无计量数据，不按 0 计算。\n")
	}
	if m["elapsed_seconds"] != nil {
		fmt.Fprintf(&b, "- 执行时长：%.2f 分钟\n", benchmarkNumber(m["elapsed_seconds"])/60)
	}
	if m["provisional"] != false {
		b.WriteString("- 此次评估时任务尚未结束，数据仅为阶段快照。\n")
	}
	b.WriteString("- 样本仅用于评估，不自动修改漏洞结论或抑制规则。\n")
	return b.String()
}
