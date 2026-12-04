package scan

import (
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// scanEvaluationFindingColumns projects all lightweight Finding columns read by
// updateAgentQualityMetrics, recordScanHealth, and runBenchmarkRegressionWithFindings,
// omitting multi-hundred-KB TOAST columns (code_context, function_code, poc,
// poc_code, fix_code, data_flow, chain_nodes).
var scanEvaluationFindingColumns = []string{
	"id", "created_at", "updated_at", "project_id", "scan_task_id",
	"file_path", "line_number", "end_line",
	"function_name", "function_start_line", "function_end_line", "class_name",
	"severity", "dimension", "scanner", "cwe", "cve", "category", "title",
	"vulnerability_type", "description", "source", "sink", "source_variable", "code_snippet",
	"status", "verification_status", "verification_reason", "verification_method",
	"confidence", "confidence_tier", "evidence_grade", "is_verified",
	"matched_rule_code", "fingerprint", "missing_evidence", "finding_metadata",
	"evidence_json", "tags",
}

func finalizeScanEvaluation(db *gorm.DB, task *models.ScanTask) {
	if db == nil || task == nil {
		return
	}
	var findings []models.Finding
	if err := db.Select(scanEvaluationFindingColumns).Where("project_id = ? AND scan_task_id = ?", task.ProjectID, task.ID).Find(&findings).Error; err != nil {
		log.Printf("[Scan %s] load findings for evaluation failed: %v", task.ID, err)
		return
	}
	updateAgentQualityMetrics(db, task, findings)
	recordScanHealth(db, task, findings)
	if _, metrics, err := runBenchmarkRegressionInternal(db, task, findings, true, true); err != nil {
		recordScanWarning(db, task, fmt.Sprintf("基准回归失败：%v", err))
	} else {
		recordBenchmarkRegressionEvent(db, task, metrics)
	}
}

func RunBenchmarkRegression(db *gorm.DB, task *models.ScanTask) (*models.BenchmarkRun, map[string]interface{}, error) {
	return runBenchmarkRegressionInternal(db, task, nil, false, false)
}

func runBenchmarkRegressionWithFindings(db *gorm.DB, task *models.ScanTask, findings []models.Finding) (*models.BenchmarkRun, map[string]interface{}, error) {
	return runBenchmarkRegressionInternal(db, task, findings, true, false)
}

func runBenchmarkRegressionInternal(db *gorm.DB, task *models.ScanTask, findings []models.Finding, findingsLoaded, narrowProjection bool) (*models.BenchmarkRun, map[string]interface{}, error) {
	if db == nil || task == nil || strings.TrimSpace(task.ProjectID) == "" {
		return nil, nil, nil
	}
	var project models.Project
	if err := db.First(&project, "id = ?", task.ProjectID).Error; err == nil {
		if _, err := EnsureCuratedProjectBenchmarks(db, &project); err != nil {
			return nil, nil, err
		}
	}
	var cases []models.BenchmarkCase
	if err := db.Where("project_id = ? AND is_active = ?", task.ProjectID, true).
		Order("created_at ASC, id ASC").
		Find(&cases).Error; err != nil {
		return nil, nil, err
	}
	if !findingsLoaded {
		if err := db.Select(scanEvaluationFindingColumns).Where("project_id = ? AND scan_task_id = ?", task.ProjectID, task.ID).Find(&findings).Error; err != nil {
			return nil, nil, err
		}
		narrowProjection = true
	}
	if narrowProjection {
		hydrateBenchmarkAnchorFunctionCode(db, task, cases, findings)
	}
	// A metering gap must not become zero cost or prevent quality evaluation.
	costErr := loadBenchmarkTokenUsage(db, task)
	run, metrics := evaluateBenchmarkCases(task, cases, findings)
	if costErr != nil {
		metrics["cost"] = map[string]interface{}{"available": false, "reason": "meter_query_failed"}
		raw, _ := json.Marshal(metrics)
		run.MetricsJSON = string(raw)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(run).Error; err != nil {
			return err
		}
		return tx.Model(&models.ScanTask{}).Where("id = ?", task.ID).Update("benchmark_metrics_json", run.MetricsJSON).Error
	}); err != nil {
		return nil, nil, err
	}
	return run, metrics, nil
}

// Evaluation is isolated from discovery and verdict learning. An incomplete
// real-project baseline cannot label every previously unknown finding false.
func evaluateBenchmarkCases(task *models.ScanTask, cases []models.BenchmarkCase, findings []models.Finding) (*models.BenchmarkRun, map[string]interface{}) {
	if task == nil {
		task = &models.ScanTask{}
	}
	candidateFindings := scanBenchmarkReportableFindings(findings)
	confirmedFindings := scanBenchmarkConfirmedFindings(candidateFindings)
	cases, conflictingCases, duplicates := benchmarkEvaluationCases(task, cases, candidateFindings)
	candidateMatched := 0
	confirmedMatched := 0
	reportableCases := 0
	negativeCases := 0
	reviewOnlyCases := 0
	candidateNegativeRegressions := 0
	confirmedNegativeRegressions := 0
	caseSummaries := make([]map[string]interface{}, 0, len(cases))
	coveredFindingIDs := map[string]bool{}
	coveredConfirmedFindingIDs := map[string]bool{}
	inapplicableCases := 0
	unlabeledCases, annotationConflicts := 0, 0
	byTaxonomy := map[string]map[string]interface{}{}
	candidateIndex := newBenchmarkFindingIndex(candidateFindings)
	confirmedIndex := newBenchmarkFindingIndex(confirmedFindings)
	for _, item := range cases {
		if !benchmarkCaseAppliesToSnapshot(task, item) {
			inapplicableCases++
			caseSummaries = append(caseSummaries, map[string]interface{}{
				"id": item.ID, "cluster_id": item.ClusterID, "title": item.Title,
				"file_path": item.FilePath, "taxonomy": item.Taxonomy,
				"outcome": "source_revision_unverified", "source_revision": item.SourceRevision,
			})
			continue
		}
		expectation := benchmarkEvaluationExpectation(item)
		if expectation == "unlabeled" || conflictingCases[benchmarkCaseIdentity(item)] {
			outcome := "unlabeled_sample"
			if expectation == "unlabeled" {
				unlabeledCases++
			} else {
				outcome = "annotation_conflict"
				annotationConflicts++
			}
			caseSummaries = append(caseSummaries, map[string]interface{}{"id": item.ID, "title": item.Title, "file_path": item.FilePath, "outcome": outcome})
			continue
		}
		candidateMatch := candidateIndex.first(item)
		confirmedMatch := confirmedIndex.first(item)
		if candidateMatch != nil {
			coveredFindingIDs[candidateMatch.ID] = true
		}
		// Match all duplicate detector reports for the same case, not only the
		// first one, so they don't inflate the novel-finding counter.
		for _, matched := range candidateIndex.matches(item) {
			coveredFindingIDs[matched.ID] = true
		}
		for _, matched := range confirmedIndex.matches(item) {
			coveredConfirmedFindingIDs[matched.ID] = true
		}
		outcome := "missed"
		switch expectation {
		case "not_report":
			negativeCases++
			if candidateMatch != nil {
				candidateNegativeRegressions++
				outcome = "false_positive_regression"
			} else {
				outcome = "suppressed"
			}
			if confirmedMatch != nil {
				confirmedNegativeRegressions++
				outcome = "confirmed_false_positive_regression"
			}
		case "review":
			reviewOnlyCases++
			if candidateMatch != nil {
				outcome = "review_matched"
			}
		default:
			reportableCases++
			if candidateMatch != nil {
				candidateMatched++
				outcome = "candidate_matched"
			}
			if confirmedMatch != nil {
				confirmedMatched++
				outcome = "confirmed_matched"
			}
		}
		candidateID, confirmedID := "", ""
		if candidateMatch != nil {
			candidateID = candidateMatch.ID
		}
		if confirmedMatch != nil {
			confirmedID = confirmedMatch.ID
			coveredConfirmedFindingIDs[confirmedMatch.ID] = true
		}
		caseSummaries = append(caseSummaries, map[string]interface{}{
			"id":                   item.ID,
			"cluster_id":           item.ClusterID,
			"taxonomy":             item.Taxonomy,
			"title":                item.Title,
			"file_path":            item.FilePath,
			"line_number":          item.LineNumber,
			"severity":             item.Severity,
			"expectation":          expectation,
			"outcome":              outcome,
			"candidate_matched":    candidateMatch != nil,
			"confirmed_matched":    confirmedMatch != nil,
			"candidate_finding_id": candidateID,
			"confirmed_finding_id": confirmedID,
		})
		taxonomy := firstNonEmpty(item.Taxonomy, item.Category, "unspecified")
		group := byTaxonomy[taxonomy]
		if group == nil {
			group = map[string]interface{}{"reportable_cases": 0, "candidate_matched_cases": 0, "confirmed_matched_cases": 0, "negative_cases": 0, "candidate_negative_regressions": 0, "confirmed_negative_regressions": 0, "review_only_cases": 0}
			byTaxonomy[taxonomy] = group
		}
		increment := func(key string) { group[key] = group[key].(int) + 1 }
		switch expectation {
		case "not_report":
			increment("negative_cases")
			if candidateMatch != nil {
				increment("candidate_negative_regressions")
			}
			if confirmedMatch != nil {
				increment("confirmed_negative_regressions")
			}
		case "review":
			increment("review_only_cases")
		default:
			increment("reportable_cases")
			if candidateMatch != nil {
				increment("candidate_matched_cases")
			}
			if confirmedMatch != nil {
				increment("confirmed_matched_cases")
			}
		}
	}
	unexpectedFindings := 0
	for _, finding := range candidateFindings {
		if !coveredFindingIDs[finding.ID] {
			unexpectedFindings++
		}
	}
	unexpectedConfirmedFindings := 0
	for _, finding := range confirmedFindings {
		if !coveredConfirmedFindingIDs[finding.ID] {
			unexpectedConfirmedFindings++
		}
	}
	falsePositives := confirmedNegativeRegressions
	candidateRecall, confirmedRecall := 0.0, 0.0
	if reportableCases > 0 {
		candidateRecall = float64(candidateMatched) / float64(reportableCases)
		confirmedRecall = float64(confirmedMatched) / float64(reportableCases)
	}
	for _, group := range byTaxonomy {
		total := group["reportable_cases"].(int)
		group["recall_available"] = total > 0
		group["candidate_recall"], group["confirmed_recall"] = 0.0, 0.0
		if total > 0 {
			group["candidate_recall"] = float64(group["candidate_matched_cases"].(int)) / float64(total)
			group["confirmed_recall"] = float64(group["confirmed_matched_cases"].(int)) / float64(total)
		}
	}
	metrics := map[string]interface{}{
		"enabled":                        true,
		"metric_version":                 "benchmark-v2",
		"recall_available":               reportableCases > 0,
		"inapplicable_cases":             inapplicableCases,
		"applicable_cases":               len(cases) - inapplicableCases,
		"by_taxonomy":                    byTaxonomy,
		"unlabeled_findings":             unexpectedFindings,
		"unlabeled_confirmed_findings":   unexpectedConfirmedFindings,
		"false_positive_scope":           "confirmed_matches_of_known_negative_cases",
		"case_count":                     len(cases),
		"reportable_cases":               reportableCases,
		"negative_cases":                 negativeCases,
		"review_only_cases":              reviewOnlyCases,
		"candidate_matched_cases":        candidateMatched,
		"confirmed_matched_cases":        confirmedMatched,
		"matched_cases":                  confirmedMatched,
		"candidate_missed_cases":         reportableCases - candidateMatched,
		"confirmed_missed_cases":         reportableCases - confirmedMatched,
		"missed_cases":                   reportableCases - confirmedMatched,
		"candidate_recall":               candidateRecall,
		"confirmed_recall":               confirmedRecall,
		"recall":                         confirmedRecall,
		"report_recall":                  confirmedRecall,
		"false_positives":                falsePositives,
		"candidate_negative_regressions": candidateNegativeRegressions,
		"confirmed_negative_regressions": confirmedNegativeRegressions,
		"false_positive_regressions":     confirmedNegativeRegressions,
		"unexpected_findings":            unexpectedFindings,
		"unexpected_confirmed_findings":  unexpectedConfirmedFindings,
		"cases":                          caseSummaries,
		"duplicate_cases":                duplicates,
		"unlabeled_cases":                unlabeledCases,
		"annotation_conflicts":           annotationConflicts,
	}
	addBenchmarkQualityMetrics(task, cases, findings, metrics)
	metrics["funnel"] = benchmarkFunnelAttribution(task, cases, conflictingCases, findings)
	raw, _ := json.Marshal(metrics)
	run := models.BenchmarkRun{
		ProjectID:             task.ProjectID,
		ScanTaskID:            task.ID,
		TotalCases:            len(cases),
		CandidateMatchedCases: candidateMatched,
		ConfirmedMatchedCases: confirmedMatched,
		MatchedCases:          confirmedMatched,
		MissedCases:           reportableCases - confirmedMatched,
		ReportableCases:       reportableCases,
		Recall:                confirmedRecall,
		CandidateRecall:       candidateRecall,
		ConfirmedRecall:       confirmedRecall,
		ReportRecall:          confirmedRecall,
		FalsePositives:        falsePositives,
		MetricsJSON:           string(raw),
	}
	return &run, metrics
}

func scanBenchmarkConfirmedFindings(findings []models.Finding) []models.Finding {
	result := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if FindingIsFormal(finding) {
			result = append(result, finding)
		}
	}
	return result
}

func scanBenchmarkReportableFindings(findings []models.Finding) []models.Finding {
	result := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if normalizeAgentVerificationStatus(finding.VerificationStatus) == "rejected" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(finding.Status)) {
		case "false_positive", "ignored":
			continue
		default:
			result = append(result, finding)
		}
	}
	return result
}

func scanBenchmarkCaseMatched(item models.BenchmarkCase, findings []models.Finding) *models.Finding {
	for i := range findings {
		finding := &findings[i]
		if item.FilePath != "" && !benchmarkPathMatches(item.FilePath, finding.FilePath) {
			continue
		}
		if item.LineNumber > 0 {
			if finding.LineNumber <= 0 || item.LineNumber < finding.LineNumber || item.LineNumber > max(finding.LineNumber, finding.EndLine) {
				continue
			}
		}
		var expectedScope struct {
			Scanner       string `json:"scanner"`
			EvidenceScope string `json:"evidence_scope"`
			SourceAnchor  string `json:"source_anchor"`
		}
		_ = json.Unmarshal([]byte(item.Expected), &expectedScope)
		if expectedScope.SourceAnchor != "" && !strings.Contains(normalizedBenchmarkSource(finding.CodeSnippet), normalizedBenchmarkSource(expectedScope.SourceAnchor)) {
			continue
		}
		if expectedScope.Scanner != "" && finding.Scanner != expectedScope.Scanner {
			continue
		}
		// A matching story in generated prose is not detection of the source
		// location. Anchors must occur in this report's source excerpt/function.
		right := strings.ToLower(strings.Join([]string{finding.FunctionCode, finding.CodeSnippet}, "\n"))
		// Pinned excerpt baselines require primary source evidence. A mention
		// of a known method in generated prose or an unrelated caller's context
		// must not inflate recall or turn a novel finding into a false positive.
		switch expectedScope.EvidenceScope {
		case "direct_sink":
			right = strings.ToLower(finding.CodeSnippet)
		case "source_function":
			right = strings.ToLower(strings.Join([]string{finding.FunctionCode, finding.CodeSnippet}, "\n"))
		}
		entryMatched := item.EntryAnchor == "" || benchmarkAnchorMatches(item.EntryAnchor, right)
		effectMatched := item.EffectAnchor == "" || benchmarkAnchorMatches(item.EffectAnchor, right)
		if !entryMatched || !effectMatched {
			continue
		}
		if item.Taxonomy != "" {
			taxonomy, _ := findingTaxonomy(*finding)
			identity := strings.ToLower(strings.Join([]string{finding.CWE, finding.Category, finding.VulnerabilityType}, " "))
			if !benchmarkTaxonomyMatches(item.Taxonomy, taxonomy, identity) {
				continue
			}
		} else if item.Title != "" {
			left := strings.ToLower(item.Title + " " + item.Category)
			right = strings.ToLower(finding.Title + " " + finding.Category)
			matchedText := false
			if title := strings.TrimSpace(item.Title); title != "" && strings.Contains(right, strings.ToLower(title)) {
				matchedText = true
			}
			if category := strings.TrimSpace(item.Category); category != "" && strings.Contains(right, strings.ToLower(category)) {
				matchedText = true
			}
			if category := strings.TrimSpace(finding.Category); category != "" && strings.Contains(left, strings.ToLower(category)) {
				matchedText = true
			}
			if !matchedText {
				continue
			}
		}
		return finding
	}
	return nil
}

func benchmarkPathMatches(expected, actual string) bool {
	expected = strings.ToLower(filepath.ToSlash(strings.TrimSpace(expected)))
	actual = strings.ToLower(filepath.ToSlash(strings.TrimSpace(actual)))
	if expected == "" {
		return true
	}
	if expected == actual || strings.HasSuffix(actual, "/"+expected) || (!strings.Contains(expected, "/") && filepath.Base(actual) == expected) {
		return true
	}
	// Catalog negatives may intentionally address a generated file family.
	return expected == "mapper.xml" && strings.HasSuffix(actual, "mapper.xml")
}

func benchmarkAnchorMatches(anchor, haystack string) bool {
	for _, candidate := range strings.Split(strings.ToLower(anchor), "|") {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" && strings.Contains(haystack, candidate) {
			return true
		}
	}
	return false
}

func benchmarkTaxonomyMatches(expected, actual, text string) bool {
	expected = strings.ToLower(strings.TrimSpace(expected))
	actual = strings.ToLower(strings.TrimSpace(actual))
	if expected == actual || strings.Contains(actual, expected) || strings.Contains(text, expected) {
		return true
	}
	synonyms := map[string][]string{
		"sql_injection":           {"sql injection", "sql 注入", "cwe-89"},
		"sensitive_data":          {"cwe-312", "cleartext", "密钥集明文", "敏感信息"},
		"payment_workflow":        {"payment", "pay", "workflow", "支付", "状态"},
		"object_authorization":    {"idor", "bola", "authorization", "越权", "对象级授权"},
		"function_authorization":  {"authorization", "permission", "权限", "功能级授权"},
		"price_tampering":         {"price", "amount", "金额", "价格", "篡改"},
		"account_recovery":        {"password", "reset", "authcode", "验证码", "改密", "账号"},
		"unrestricted_upload":     {"upload", "file", "上传", "文件"},
		"generated_sql":           {"sql", "mybatis", "mapper"},
		"dependency_reachability": {"dependency", "cve", "ssrf", "xss", "依赖"},
		"example_secret":          {"secret", "token", "凭据", "密钥"},
		"public_identifier":       {"appid", "identifier", "标识"},
	}
	for _, token := range synonyms[expected] {
		if strings.Contains(actual+" "+text, token) {
			return true
		}
	}
	return false
}

func recordBenchmarkRegressionEvent(db *gorm.DB, task *models.ScanTask, metrics map[string]interface{}) {
	if task == nil || task.ScanType != "agent" || metrics == nil {
		return
	}
	if enabled, ok := metrics["enabled"].(bool); ok && !enabled {
		recordAgentEvent(db, task.ID, "benchmark", "evaluator", "Benchmark Evaluator", "reporting", "", "completed",
			"质量评估已记录复核工作量和 Token 成本；没有启用的基准用例，不计算准确率和召回率", metrics)
		return
	}
	candidateRecall := fmt.Sprintf("%v", metrics["candidate_recall"])
	confirmedRecall := fmt.Sprintf("%v", metrics["confirmed_recall"])
	if available, ok := metrics["recall_available"].(bool); ok && !available {
		candidateRecall, confirmedRecall = "无适用正例，不计算", "无适用正例，不计算"
	}
	falsePositives := fmt.Sprintf("%v", metrics["false_positives"])
	recordAgentEvent(db, task.ID, "benchmark", "evaluator", "Benchmark Evaluator", "reporting", "", "completed",
		"基准回归已完成：候选召回率="+candidateRecall+"，正式召回率="+confirmedRecall+"，已知负例误报数="+falsePositives+fmt.Sprintf("，基线外待核验=%v，不适用样本=%v", metrics["unlabeled_findings"], metrics["inapplicable_cases"]), metrics)
}

// hydrateBenchmarkAnchorFunctionCode loads function_code only for the handful of
// findings whose file matches a benchmark case with EntryAnchor/EffectAnchor, so
// normal scans with 0 anchor cases read zero function_code TOAST rows.
func hydrateBenchmarkAnchorFunctionCode(db *gorm.DB, task *models.ScanTask, cases []models.BenchmarkCase, findings []models.Finding) {
	if db == nil || task == nil || len(cases) == 0 || len(findings) == 0 {
		return
	}
	var anchorCases []models.BenchmarkCase
	for _, c := range cases {
		if strings.TrimSpace(c.EntryAnchor) != "" || strings.TrimSpace(c.EffectAnchor) != "" {
			anchorCases = append(anchorCases, c)
		}
	}
	if len(anchorCases) == 0 {
		return
	}
	var ids []string
	indexByID := map[string][]int{}
	for i := range findings {
		if findings[i].ID == "" || findings[i].FunctionCode != "" {
			continue
		}
		for _, c := range anchorCases {
			if c.FilePath == "" || benchmarkPathMatches(c.FilePath, findings[i].FilePath) {
				if _, seen := indexByID[findings[i].ID]; !seen {
					ids = append(ids, findings[i].ID)
				}
				indexByID[findings[i].ID] = append(indexByID[findings[i].ID], i)
				break
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	var rows []struct {
		ID           string `gorm:"column:id"`
		FunctionCode string `gorm:"column:function_code"`
	}
	if db.Model(&models.Finding{}).Select("id", "function_code").Where("scan_task_id = ? AND id IN ?", task.ID, ids).Scan(&rows).Error != nil {
		return
	}
	for _, row := range rows {
		for _, idx := range indexByID[row.ID] {
			findings[idx].FunctionCode = row.FunctionCode
		}
	}
}
