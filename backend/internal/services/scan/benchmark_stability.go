package scan

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// Run-to-run stability and per-true-positive cost. Model output varies between
// runs of the same commit; how much it varies is a product metric, not noise
// to average away. Two findings are the same when file and taxonomy match and
// their lines are within benchmarkStabilityLineTolerance.
const benchmarkStabilityLineTolerance = 3

type stabilityKey struct{ file, taxonomy string }

func stabilityGroups(findings []models.Finding) map[stabilityKey][]int {
	groups := map[stabilityKey][]int{}
	for _, finding := range findings {
		key, _ := findingTaxonomy(finding)
		group := stabilityKey{strings.ToLower(normalizeRelativePath(finding.FilePath)), key}
		groups[group] = append(groups[group], finding.LineNumber)
	}
	for key := range groups {
		sort.Ints(groups[key])
	}
	return groups
}

// findingSetJaccard matches findings greedily within each file/taxonomy group.
func findingSetJaccard(first, second []models.Finding) (float64, int) {
	if len(first) == 0 && len(second) == 0 {
		return 1, 0
	}
	a, b := stabilityGroups(first), stabilityGroups(second)
	matched := 0
	for key, linesA := range a {
		linesB := b[key]
		used := make([]bool, len(linesB))
		for _, line := range linesA {
			best, bestDistance := -1, benchmarkStabilityLineTolerance+1
			for j, other := range linesB {
				if used[j] {
					continue
				}
				distance := line - other
				if distance < 0 {
					distance = -distance
				}
				if distance < bestDistance {
					best, bestDistance = j, distance
				}
			}
			if best >= 0 {
				used[best] = true
				matched++
			}
		}
	}
	return float64(matched) / float64(len(first)+len(second)-matched), matched
}

// BenchmarkStability compares two scans of the same source and labels.
func BenchmarkStability(task *models.ScanTask, cases []models.BenchmarkCase, first, second []models.Finding) map[string]interface{} {
	candidatesA, candidatesB := scanBenchmarkReportableFindings(first), scanBenchmarkReportableFindings(second)
	confirmedA, confirmedB := scanBenchmarkConfirmedFindings(candidatesA), scanBenchmarkConfirmedFindings(candidatesB)
	candidateJaccard, candidateMatched := findingSetJaccard(candidatesA, candidatesB)
	confirmedJaccard, confirmedMatched := findingSetJaccard(confirmedA, confirmedB)
	evaluated, conflicts, _ := benchmarkEvaluationCases(task, cases, append(append([]models.Finding(nil), candidatesA...), candidatesB...))
	labeled, agreeing := 0, 0
	var flipped []string
	for _, item := range evaluated {
		expectation := benchmarkEvaluationExpectation(item)
		if (expectation != "report" && expectation != "not_report") || conflicts[benchmarkCaseIdentity(item)] || !benchmarkCaseAppliesToSnapshot(task, item) {
			continue
		}
		labeled++
		hitA := scanBenchmarkCaseMatched(item, confirmedA) != nil
		hitB := scanBenchmarkCaseMatched(item, confirmedB) != nil
		if hitA == hitB {
			agreeing++
		} else if len(flipped) < 20 {
			flipped = append(flipped, firstNonEmpty(item.ClusterID, item.Title)+" "+item.FilePath)
		}
	}
	result := map[string]interface{}{
		"runs":                   2,
		"line_tolerance":         benchmarkStabilityLineTolerance,
		"candidate_jaccard":      candidateJaccard,
		"confirmed_jaccard":      confirmedJaccard,
		"candidate_matched":      candidateMatched,
		"confirmed_matched":      confirmedMatched,
		"candidates":             []int{len(candidatesA), len(candidatesB)},
		"confirmed":              []int{len(confirmedA), len(confirmedB)},
		"labeled_cases":          labeled,
		"case_agreement":         nil,
		"flipped_labeled_cases":  flipped,
		"case_agreement_scope":   "confirmed outcome of each applicable report/not_report label",
		"jaccard_identity_scope": "file + taxonomy + line within tolerance",
	}
	if labeled > 0 {
		result["case_agreement"] = float64(agreeing) / float64(labeled)
	}
	return result
}

// BenchmarkStabilityOffline normalizes IDs like EvaluateBenchmarkOffline and
// round-trips through JSON so the section matches a stored baseline.
func BenchmarkStabilityOffline(task *models.ScanTask, cases []models.BenchmarkCase, first, second []models.Finding) map[string]interface{} {
	for i := range cases {
		if cases[i].ID == "" {
			cases[i].ID = firstNonEmpty(cases[i].ClusterID, "case-"+strconv.Itoa(i+1))
		}
	}
	raw, _ := json.Marshal(BenchmarkStability(task, cases, first, second))
	normalized := map[string]interface{}{}
	_ = json.Unmarshal(raw, &normalized)
	return normalized
}

// setBenchmarkEfficiency derives cost and time per confirmed true positive
// from the token meter and task timing already in the metrics.
func setBenchmarkEfficiency(metrics map[string]interface{}) {
	truePositives := benchmarkNumber(metrics["confirmed_matched_cases"])
	efficiency := map[string]interface{}{"confirmed_true_positives": int(truePositives)}
	if truePositives > 0 {
		if cost, ok := metrics["cost"].(map[string]interface{}); ok && cost["available"] == true {
			efficiency["tokens_per_confirmed_true_positive"] = benchmarkNumber(cost["total_tokens"]) / truePositives
			efficiency["requests_per_confirmed_true_positive"] = benchmarkNumber(cost["requests"]) / truePositives
		}
		if seconds, ok := metrics["elapsed_seconds"].(float64); ok {
			efficiency["seconds_per_confirmed_true_positive"] = seconds / truePositives
		}
	}
	metrics["efficiency"] = efficiency
}
