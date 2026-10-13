package scan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const benchmarkMetricVersion = "benchmark-v4-seedless-quality"

// Historical v3 reports remain readable and comparable with other v3 reports;
// never compare different metric versions as if their denominators were equal.
func supportedBenchmarkQualityVersion(value interface{}) bool {
	return value == benchmarkMetricVersion || value == "benchmark-v3-quality"
}

// Evaluation labels are never inferred from a model's title, description or
// suggested fix. Legacy unlabeled samples remain visible, but not ground truth.
func benchmarkEvaluationExpectation(item models.BenchmarkCase) string {
	var label struct {
		Expectation string `json:"expectation"`
	}
	if json.Unmarshal([]byte(item.Expected), &label) == nil {
		switch label.Expectation {
		case "report", "not_report", "review":
			return label.Expectation
		}
	}
	switch strings.TrimSpace(item.Expected) {
	case "report", "not_report", "review":
		return strings.TrimSpace(item.Expected)
	}
	return "unlabeled"
}

func benchmarkDigest(value interface{}) string {
	hash := sha256.New()
	if err := streamBenchmarkJSON(hash, value); err != nil {
		// A partial/empty fingerprint must never become a valid cache identity.
		panic(fmt.Sprintf("benchmark digest encoding failed: %v", err))
	}
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func benchmarkCaseIdentity(item models.BenchmarkCase) string {
	var scope struct {
		Scanner       string `json:"scanner"`
		EvidenceScope string `json:"evidence_scope"`
		SourceAnchor  string `json:"source_anchor"`
		Seedless      bool   `json:"seedless"`
		Dimension     string `json:"dimension"`
	}
	_ = json.Unmarshal([]byte(item.Expected), &scope)
	title := ""
	if item.Taxonomy == "" {
		title = item.Title
	}
	return benchmarkDigest([]interface{}{item.ClusterID, item.FilePath, item.LineNumber, item.Taxonomy, item.Category, item.EntryAnchor, item.EffectAnchor, item.SourceRevision, benchmarkEvaluationExpectation(item), scope, title})
}

// Same labeled sample counts once even if imported twice. Inconsistent labels
// on one cluster, or one report matched to both positive and negative samples,
// are annotation conflicts, not a scanner TP/FP.
func benchmarkEvaluationCases(task *models.ScanTask, cases []models.BenchmarkCase, findings []models.Finding) ([]models.BenchmarkCase, map[string]bool, int) {
	unique := make([]models.BenchmarkCase, 0, len(cases))
	seen := map[string]bool{}
	duplicates := 0
	for _, c := range cases {
		key := benchmarkCaseIdentity(c)
		if seen[key] {
			duplicates++
			continue
		}
		seen[key] = true
		unique = append(unique, c)
	}
	conflicts := map[string]bool{}
	clusters := map[string][]models.BenchmarkCase{}
	applicable := make([]bool, len(unique))
	identities := make([]string, len(unique))
	expectations := make([]string, len(unique))
	for i, c := range unique {
		// Snapshot applicability is constant throughout this evaluation. Do not
		// reparse a large task snapshot for every case/finding combination.
		applicable[i] = benchmarkCaseAppliesToSnapshot(task, c)
		identities[i] = benchmarkCaseIdentity(c)
		expectations[i] = benchmarkEvaluationExpectation(c)
		if c.ClusterID != "" && applicable[i] {
			clusters[c.ClusterID] = append(clusters[c.ClusterID], c)
		}
	}
	for _, group := range clusters {
		labels := map[string]bool{}
		for _, c := range group {
			labels[benchmarkEvaluationExpectation(c)] = true
		}
		if labels["report"] && labels["not_report"] {
			for _, c := range group {
				conflicts[benchmarkCaseIdentity(c)] = true
			}
		}
	}
	// One finding matched by both a positive and a negative label is an
	// annotation conflict. Index by basename instead of cases x findings.
	index := newBenchmarkFindingIndex(findings)
	positive := map[int][]string{}
	negative := map[int][]string{}
	for i, c := range unique {
		if !applicable[i] || (expectations[i] != "report" && expectations[i] != "not_report") {
			continue
		}
		for _, position := range index.matchPositions(c) {
			if expectations[i] == "report" {
				positive[position] = append(positive[position], identities[i])
			} else {
				negative[position] = append(negative[position], identities[i])
			}
		}
	}
	for position, keys := range positive {
		if len(negative[position]) == 0 {
			continue
		}
		for _, key := range append(keys, negative[position]...) {
			conflicts[key] = true
		}
	}
	return unique, conflicts, duplicates
}

func addBenchmarkQualityMetrics(task *models.ScanTask, cases []models.BenchmarkCase, findings []models.Finding, metrics map[string]interface{}) {
	metrics["metric_version"] = benchmarkMetricVersion
	metrics["enabled"] = len(cases) > 0
	metrics["precision_scope"] = "matched_labeled_cases_only_not_project_wide"
	metrics["evaluation_only"] = true
	learningVisible := 0
	for _, c := range cases {
		if !benchmarkCaseEvaluationOnly(c) {
			learningVisible++
		}
	}
	metrics["learning_visible_cases"] = learningVisible
	addLabeledQualityRates(metrics)
	if groups, ok := metrics["by_taxonomy"].(map[string]map[string]interface{}); ok {
		for _, group := range groups {
			addLabeledQualityRates(group)
		}
	}
	caseKeys := make([]string, 0, len(cases))
	for _, c := range cases {
		caseKeys = append(caseKeys, benchmarkCaseIdentity(c))
	}
	sort.Strings(caseKeys)
	metrics["dataset_fingerprint"] = benchmarkDigest(caseKeys)
	metrics["source_fingerprint"] = scanTaskSourceFingerprint(task)
	var snapshot map[string]interface{}
	_ = json.Unmarshal([]byte(task.SnapshotJSON), &snapshot)
	if snapshot["llm"] != nil && snapshot["task_config"] != nil {
		metrics["conditions_fingerprint"] = benchmarkDigest(map[string]interface{}{"llm": snapshot["llm"], "task_config": snapshot["task_config"], "scan_type": task.ScanType, "limits": snapshot["limits"]})
	}
	metrics["workload"] = benchmarkWorkload(findings)
	metrics["seedless_business_chains"] = benchmarkSeedlessMetrics(task, cases, findings)
	metrics["cost"] = benchmarkTokenCost(task.LLMUsage)
	setBenchmarkTiming(metrics, task, time.Now().UTC())
	setBenchmarkEfficiency(metrics)
}

// Explicit held-out subgroup, not a claim that every novel finding was missed
// by a historical run. Compare identical source/dataset/conditions to establish
// improvement. Positive discovery and safe-control regressions are both counted.
func benchmarkSeedlessMetrics(task *models.ScanTask, cases []models.BenchmarkCase, findings []models.Finding) map[string]interface{} {
	candidates := scanBenchmarkReportableFindings(findings)
	confirmed := scanBenchmarkConfirmedFindings(candidates)
	cases, conflicts, _ := benchmarkEvaluationCases(task, cases, candidates)
	var chainFindings []models.Finding
	for _, f := range candidates {
		var tags []string
		_ = json.Unmarshal([]byte(f.Tags), &tags)
		if containsString(tags, "business_chain_audit") {
			chainFindings = append(chainFindings, f)
		}
	}
	total, discovered, verified, chain, negatives, fp, confirmedFP := 0, 0, 0, 0, 0, 0, 0
	var missed, regressions []string
	for _, c := range cases {
		var label struct {
			Seedless bool `json:"seedless"`
		}
		_ = json.Unmarshal([]byte(c.Expected), &label)
		if !label.Seedless || !benchmarkCaseEvaluationOnly(c) || conflicts[benchmarkCaseIdentity(c)] || !benchmarkCaseAppliesToSnapshot(task, c) {
			continue
		}
		hit, formal := scanBenchmarkCaseMatched(c, candidates) != nil, scanBenchmarkCaseMatched(c, confirmed) != nil
		switch benchmarkEvaluationExpectation(c) {
		case "report":
			total++
			if hit {
				discovered++
			} else {
				missed = append(missed, c.ID)
			}
			if formal {
				verified++
			}
			if scanBenchmarkCaseMatched(c, chainFindings) != nil {
				chain++
			}
		case "not_report":
			negatives++
			if hit {
				fp++
				regressions = append(regressions, c.ID)
			}
			if formal {
				confirmedFP++
			}
		}
	}
	m := map[string]interface{}{"available": total > 0, "scope": "explicit_held_out_seedless_cases_only", "positive_cases": total, "discovered_cases": discovered, "confirmed_cases": verified, "chain_origin_cases": chain, "safe_controls": negatives, "candidate_false_positives": fp, "confirmed_false_positives": confirmedFP, "missed_case_ids": missed, "regression_case_ids": regressions, "discovery_recall": nil, "confirmed_recall": nil, "discovery_precision": nil}
	if total > 0 {
		m["discovery_recall"] = float64(discovered) / float64(total)
		m["confirmed_recall"] = float64(verified) / float64(total)
	}
	if discovered+fp > 0 {
		m["discovery_precision"] = float64(discovered) / float64(discovered+fp)
	}
	return m
}

func addLabeledQualityRates(metrics map[string]interface{}) {
	count := func(key string) int { value, _ := metrics[key].(int); return value }
	tp, fp := count("confirmed_matched_cases"), count("confirmed_negative_regressions")
	metrics["labeled_precision_available"] = tp+fp > 0
	metrics["labeled_precision"] = nil
	if tp+fp > 0 {
		metrics["labeled_precision"] = float64(tp) / float64(tp+fp)
	}
	metrics["negative_regression_rate_available"] = count("negative_cases") > 0
	metrics["negative_regression_rate"] = nil
	if count("negative_cases") > 0 {
		metrics["negative_regression_rate"] = float64(fp) / float64(count("negative_cases"))
	}
	// Case-level precision is deliberately not relabeled as overall finding
	// accuracy. Unlabeled novel findings remain neither TP nor FP.
}

func benchmarkWorkload(findings []models.Finding) map[string]interface{} {
	counts := map[string]int{"total": len(findings), "formal": 0, "human_review": 0, "automatic_followup": 0, "unresolved": 0, "rejected": 0, "ignored": 0}
	clusters := map[string]bool{}
	reasons := map[string]int{}
	for _, f := range findings {
		status := strings.ToLower(strings.TrimSpace(f.Status))
		switch {
		case status == "ignored":
			counts["ignored"]++
		case status == "false_positive" || normalizeAgentVerificationStatus(f.VerificationStatus) == "rejected":
			counts["rejected"]++
		case FindingIsFormal(f):
			counts["formal"]++
		default:
			classification := ClassifyManualReviewCandidate(f)
			if classification.Eligible {
				counts["human_review"]++
				clusters[FindingReviewCluster(f).ID] = true
			} else if classification.Category != "" {
				counts["automatic_followup"]++
				reasons[classification.Category]++
			} else {
				counts["unresolved"]++
			}
		}
	}
	return map[string]interface{}{"counts": counts, "human_review_clusters": len(clusters), "automatic_followup_reasons": reasons, "scope": "persisted_findings_not_ground_truth"}
}

func benchmarkTokenCost(usage *models.LLMUsageSummary) map[string]interface{} {
	result := map[string]interface{}{"available": false, "unit": "tokens", "billing_cost_available": false}
	if usage == nil || usage.Requests <= 0 {
		return result
	}
	result["available"] = true
	result["input_tokens"] = usage.InputTokens
	result["output_tokens"] = usage.OutputTokens
	result["total_tokens"] = usage.InputTokens + usage.OutputTokens
	result["requests"] = usage.Requests
	result["estimated_input_tokens"] = usage.EstimatedInputTokens
	result["estimated_output_tokens"] = usage.EstimatedOutputTokens
	result["cached_input_tokens"] = usage.CachedInputTokens
	if usage.InputTokens > 0 {
		result["cache_hit_rate"] = float64(usage.CachedInputTokens) / float64(usage.InputTokens)
	}
	if len(usage.ByStage) > 0 {
		stages := map[string]interface{}{}
		for stage, summary := range usage.ByStage {
			stages[stage] = map[string]interface{}{"input_tokens": summary.InputTokens, "output_tokens": summary.OutputTokens, "cached_input_tokens": summary.CachedInputTokens, "requests": summary.Requests}
		}
		result["by_stage"] = stages
	}
	return result
}

func setBenchmarkTiming(metrics map[string]interface{}, task *models.ScanTask, now time.Time) {
	metrics["has_warnings"] = strings.TrimSpace(task.ErrorMsg) != "" || task.Status == "completed_with_warnings"
	metrics["task_status"] = task.Status
	metrics["task_id"] = task.ID
	metrics["provisional"] = task.CompletedAt == nil || (task.Status != "completed" && task.Status != "completed_with_warnings")
	metrics["elapsed_seconds"] = nil
	end := now
	if task.CompletedAt != nil {
		end = *task.CompletedAt
	}
	if task.StartedAt != nil && !end.Before(*task.StartedAt) {
		metrics["elapsed_seconds"] = end.Sub(*task.StartedAt).Seconds()
	}
	metrics["measured_at"] = now.Format(time.RFC3339Nano)
}

const benchmarkUsageColumns = `COALESCE(SUM(input_tokens),0) AS input_tokens, COALESCE(SUM(output_tokens),0) AS output_tokens, COALESCE(SUM(CASE WHEN input_estimated THEN input_tokens ELSE 0 END),0) AS estimated_input_tokens, COALESCE(SUM(CASE WHEN output_estimated THEN output_tokens ELSE 0 END),0) AS estimated_output_tokens, COALESCE(SUM(cached_input_tokens),0) AS cached_input_tokens, COUNT(*) AS requests`

func loadBenchmarkTokenUsage(db *gorm.DB, task *models.ScanTask) error {
	var usage models.LLMUsageSummary
	err := db.Model(&models.LLMUsageEvent{}).Select(benchmarkUsageColumns).Where("task_id = ?", task.ID).Scan(&usage).Error
	if err != nil {
		return err
	}
	var stages []struct {
		Stage string `gorm:"column:stage"`
		models.LLMUsageSummary
	}
	if usage.Requests > 0 && db.Model(&models.LLMUsageEvent{}).Select("stage, "+benchmarkUsageColumns).Where("task_id = ?", task.ID).Group("stage").Scan(&stages).Error == nil {
		usage.ByStage = map[string]models.LLMUsageSummary{}
		for _, row := range stages {
			usage.ByStage[firstNonEmpty(row.Stage, "unattributed")] = row.LLMUsageSummary
		}
	}
	if usage.Requests > 0 {
		task.LLMUsage = &usage
	} else {
		task.LLMUsage = nil
	}
	return nil
}

// Evaluation runs just before task completion so evaluator errors can still
// become task warnings. Seal timing only AFTER the completion write succeeds.
func sealBenchmarkCompletion(db *gorm.DB, task *models.ScanTask) error {
	var run models.BenchmarkRun
	if err := db.Where("scan_task_id = ? AND project_id = ?", task.ID, task.ProjectID).Order("created_at DESC, id DESC").First(&run).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil
		}
		return err
	}
	var metrics map[string]interface{}
	if json.Unmarshal([]byte(run.MetricsJSON), &metrics) != nil || !supportedBenchmarkQualityVersion(metrics["metric_version"]) {
		return nil
	}
	setBenchmarkTiming(metrics, task, time.Now().UTC())
	setBenchmarkEfficiency(metrics)
	raw, _ := json.Marshal(metrics)
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.BenchmarkRun{}).Where("id = ?", run.ID).Update("metrics_json", string(raw)).Error; err != nil {
			return err
		}
		return tx.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("benchmark_metrics_json", string(raw)).Error
	})
}
