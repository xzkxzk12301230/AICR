package scan

import (
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
)

const benchmarkFunnelVersion = "funnel-v1"

// HumanReviewVerificationMethod marks verdicts written by an analyst. The
// funnel must not attribute a human decision to an automated stage.
const HumanReviewVerificationMethod = "人工分析员复核"

// Stage reached by a finding, ordered from "lost earliest" to "reported".
// For a positive label the best stage over all matching findings is where the
// sample ended; for a negative label it is how far the false positive got.
const (
	funnelNotGenerated      = "not_generated"
	funnelHumanRejected     = "human_rejected"
	funnelAnalyzerRejected  = "analyzer_rejected"
	funnelCacheRejected     = "cache_rejected"
	funnelConfirmerRejected = "confirmer_rejected"
	funnelSuppressed        = "suppressed"
	funnelBudgetDeferred    = "budget_deferred"
	funnelExternalGap       = "external_evidence_gap"
	funnelPendingReview     = "pending_review"
	funnelLikely            = "likely"
	funnelHumanConfirmed    = "human_confirmed"
	funnelConfirmed         = "confirmed"
)

var benchmarkFunnelStageRank = map[string]int{
	funnelNotGenerated:      0,
	funnelHumanRejected:     1,
	funnelAnalyzerRejected:  1,
	funnelCacheRejected:     2,
	funnelConfirmerRejected: 2,
	funnelSuppressed:        3,
	funnelBudgetDeferred:    4,
	funnelExternalGap:       5,
	funnelPendingReview:     6,
	funnelLikely:            7,
	funnelHumanConfirmed:    8,
	funnelConfirmed:         9,
}

// benchmarkFindingFunnelStage classifies one persisted finding. Rejected
// findings are kept here on purpose: a true positive that a verifier rejected
// is a verification loss, not a generator miss.
func benchmarkFindingFunnelStage(f models.Finding) string {
	status := strings.ToLower(strings.TrimSpace(f.Status))
	verification := normalizeAgentVerificationStatus(f.VerificationStatus)
	method := strings.TrimSpace(f.VerificationMethod)
	if method == HumanReviewVerificationMethod {
		switch status {
		case "confirmed", "fixed":
			return funnelHumanConfirmed
		case "false_positive", "ignored":
			return funnelHumanRejected
		}
	}
	if status == "ignored" {
		return funnelSuppressed
	}
	if verification == "rejected" || status == "false_positive" {
		switch {
		case strings.Contains(method, "independent_blind_review"), strings.Contains(method, "adversarial"), strings.Contains(method, "second_opinion"):
			return funnelConfirmerRejected
		case method == "exact_verdict_cache":
			return funnelCacheRejected
		default:
			return funnelAnalyzerRejected
		}
	}
	if FindingIsFormal(f) {
		if FindingConfidenceTier(f) == ConfidenceTierLikely {
			return funnelLikely
		}
		return funnelConfirmed
	}
	missing := parseFindingStringList(f.MissingEvidence)
	for _, item := range missing {
		if strings.TrimSpace(item) == "analyzer_budget_deferred" {
			return funnelBudgetDeferred
		}
	}
	for _, item := range missing {
		if reviewExternalEvidenceKey(normalizeReviewEvidenceKey(item)) {
			return funnelExternalGap
		}
	}
	return funnelPendingReview
}

// benchmarkFindingIndex narrows case matching to findings whose basename can
// satisfy benchmarkPathMatches. A labeled corpus such as OWASP Benchmark has
// thousands of cases; a full cases x findings scan with lower-cased function
// bodies was quadratic in both dimensions.
type benchmarkFindingIndex struct {
	all    []models.Finding
	byBase map[string][]int
}

func newBenchmarkFindingIndex(findings []models.Finding) *benchmarkFindingIndex {
	index := &benchmarkFindingIndex{all: findings, byBase: make(map[string][]int, len(findings))}
	for i := range findings {
		base := strings.ToLower(path.Base(filepath.ToSlash(strings.TrimSpace(findings[i].FilePath))))
		index.byBase[base] = append(index.byBase[base], i)
	}
	return index
}

func (x *benchmarkFindingIndex) candidates(item models.BenchmarkCase) []models.Finding {
	expected := strings.ToLower(filepath.ToSlash(strings.TrimSpace(item.FilePath)))
	if expected == "" || expected == "mapper.xml" {
		return x.all
	}
	positions := x.byBase[path.Base(expected)]
	result := make([]models.Finding, 0, len(positions))
	for _, i := range positions {
		result = append(result, x.all[i])
	}
	return result
}

// matchPositions returns positions (into the indexed slice) of every finding
// matching the case, preserving input order.
func (x *benchmarkFindingIndex) matchPositions(item models.BenchmarkCase) []int {
	expected := strings.ToLower(filepath.ToSlash(strings.TrimSpace(item.FilePath)))
	var positions []int
	check := func(i int) {
		if scanBenchmarkCaseMatched(item, x.all[i:i+1]) != nil {
			positions = append(positions, i)
		}
	}
	if expected == "" || expected == "mapper.xml" {
		for i := range x.all {
			check(i)
		}
		return positions
	}
	for _, i := range x.byBase[path.Base(expected)] {
		check(i)
	}
	return positions
}

// matches returns every finding matching the case, preserving input order.
func (x *benchmarkFindingIndex) matches(item models.BenchmarkCase) []models.Finding {
	positions := x.matchPositions(item)
	result := make([]models.Finding, 0, len(positions))
	for _, i := range positions {
		result = append(result, x.all[i])
	}
	return result
}

func (x *benchmarkFindingIndex) first(item models.BenchmarkCase) *models.Finding {
	candidates := x.candidates(item)
	if match := scanBenchmarkCaseMatched(item, candidates); match != nil {
		found := *match
		return &found
	}
	return nil
}

type benchmarkFunnelGroup struct {
	PositiveCases  int            `json:"positive_cases"`
	NegativeCases  int            `json:"negative_cases"`
	PositiveStages map[string]int `json:"positive_stages"`
	NegativeStages map[string]int `json:"negative_stages"`
}

func newBenchmarkFunnelGroup() *benchmarkFunnelGroup {
	return &benchmarkFunnelGroup{PositiveStages: map[string]int{}, NegativeStages: map[string]int{}}
}

// benchmarkFunnelAttribution answers "where did each labeled sample end?".
// Matching uses ALL findings including rejected/ignored rows so a verifier
// rejecting a real vulnerability is visible separately from a generator miss.
func benchmarkFunnelAttribution(task *models.ScanTask, cases []models.BenchmarkCase, conflicts map[string]bool, findings []models.Finding) map[string]interface{} {
	index := newBenchmarkFindingIndex(findings)
	overall := newBenchmarkFunnelGroup()
	byTaxonomy := map[string]*benchmarkFunnelGroup{}
	generatorHits, generatorUnique := map[string]int{}, map[string]int{}
	var lost []map[string]interface{}
	for _, item := range cases {
		if !benchmarkCaseAppliesToSnapshot(task, item) || conflicts[benchmarkCaseIdentity(item)] {
			continue
		}
		expectation := benchmarkEvaluationExpectation(item)
		if expectation != "report" && expectation != "not_report" {
			continue
		}
		matched := index.matches(item)
		stage := funnelNotGenerated
		generators := map[string]bool{}
		for _, finding := range matched {
			candidate := benchmarkFindingFunnelStage(finding)
			if benchmarkFunnelStageRank[candidate] > benchmarkFunnelStageRank[stage] {
				stage = candidate
			}
			for _, scanner := range append([]string{finding.Scanner}, EvidenceScannersFromJSON(finding.EvidenceJSON)...) {
				if scanner = strings.ToLower(strings.TrimSpace(scanner)); scanner != "" {
					generators[scanner] = true
				}
			}
		}
		taxonomy := firstNonEmpty(item.Taxonomy, item.Category, "unspecified")
		group := byTaxonomy[taxonomy]
		if group == nil {
			group = newBenchmarkFunnelGroup()
			byTaxonomy[taxonomy] = group
		}
		if expectation == "report" {
			overall.PositiveCases++
			overall.PositiveStages[stage]++
			group.PositiveCases++
			group.PositiveStages[stage]++
			for generator := range generators {
				generatorHits[generator]++
				if len(generators) == 1 {
					generatorUnique[generator]++
				}
			}
			if benchmarkFunnelStageRank[stage] < benchmarkFunnelStageRank[funnelLikely] && len(lost) < 50 {
				lost = append(lost, map[string]interface{}{"id": item.ID, "title": item.Title, "file_path": item.FilePath, "line_number": item.LineNumber, "taxonomy": taxonomy, "stage": stage})
			}
			continue
		}
		overall.NegativeCases++
		overall.NegativeStages[stage]++
		group.NegativeCases++
		group.NegativeStages[stage]++
	}
	result := map[string]interface{}{
		"version":               benchmarkFunnelVersion,
		"positive_cases":        overall.PositiveCases,
		"negative_cases":        overall.NegativeCases,
		"positive_stages":       overall.PositiveStages,
		"negative_stages":       overall.NegativeStages,
		"by_taxonomy":           byTaxonomy,
		"generator_hits":        generatorHits,
		"generator_unique_hits": generatorUnique,
		"lost_case_samples":     lost,
		"scope":                 "labeled_cases_only_all_findings_including_rejected",
	}
	if overall.PositiveCases > 0 {
		total := float64(overall.PositiveCases)
		generated := overall.PositiveCases - overall.PositiveStages[funnelNotGenerated]
		rejected := overall.PositiveStages[funnelAnalyzerRejected] + overall.PositiveStages[funnelConfirmerRejected] + overall.PositiveStages[funnelCacheRejected]
		pending := overall.PositiveStages[funnelPendingReview] + overall.PositiveStages[funnelExternalGap] + overall.PositiveStages[funnelBudgetDeferred]
		result["generation_recall"] = float64(generated) / total
		result["verification_loss_rate"] = float64(rejected) / total
		result["pending_rate"] = float64(pending) / total
	}
	if overall.NegativeCases > 0 {
		reported := overall.NegativeStages[funnelConfirmed] + overall.NegativeStages[funnelLikely]
		result["negative_reported_rate"] = float64(reported) / float64(overall.NegativeCases)
	}
	return result
}

func sortedFunnelStages(stages map[string]int) []string {
	keys := make([]string, 0, len(stages))
	for key := range stages {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if benchmarkFunnelStageRank[keys[i]] != benchmarkFunnelStageRank[keys[j]] {
			return benchmarkFunnelStageRank[keys[i]] > benchmarkFunnelStageRank[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}
