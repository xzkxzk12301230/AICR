package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// CI quality gate. A pipeline fails when a finding at or above a severity in
// the selected confidence tiers is present; with NewOnly, only findings absent
// from a baseline scan count, so a pull request is judged on what it adds.
// Baseline identity ignores line numbers (code moves between commits): file,
// weakness taxonomy, function and the normalized reported statement.
const qualityGatePolicyVersion = "quality-gate-v1"

type QualityGatePolicy struct {
	FailOn      string   `json:"fail_on"` // critical | high | medium | low | none
	Tiers       []string `json:"tiers"`
	NewOnly     bool     `json:"new_only"`
	MaxBlocking int      `json:"max_blocking"`
}

type QualityGateFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Tier     string `json:"tier"`
	CWE      string `json:"cwe,omitempty"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	EndLine  int    `json:"end_line,omitempty"`
	Baseline string `json:"baseline"` // new | existing | unknown
	Summary  string `json:"summary,omitempty"`
}

type QualityGateResult struct {
	Version        string               `json:"version"`
	Passed         bool                 `json:"passed"`
	Policy         QualityGatePolicy    `json:"policy"`
	BaselineScanID string               `json:"baseline_scan_id,omitempty"`
	Blocking       []QualityGateFinding `json:"blocking"`
	Counted        []QualityGateFinding `json:"counted"`
	Counts         map[string]int       `json:"counts"`
	Fixed          int                  `json:"fixed"`
	Reason         string               `json:"reason"`
}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// NormalizeQualityGatePolicy fills defaults: high, confirmed + likely.
func NormalizeQualityGatePolicy(policy QualityGatePolicy) QualityGatePolicy {
	policy.FailOn = strings.ToLower(strings.TrimSpace(policy.FailOn))
	if policy.FailOn == "" {
		policy.FailOn = "high"
	}
	var tiers []string
	for _, tier := range policy.Tiers {
		if normalized := normalizeConfidenceTier(tier); normalized != "" && !containsString(tiers, normalized) {
			tiers = append(tiers, normalized)
		}
	}
	if len(tiers) == 0 {
		tiers = []string{ConfidenceTierConfirmed, ConfidenceTierLikely}
	}
	policy.Tiers = tiers
	if policy.MaxBlocking < 0 {
		policy.MaxBlocking = 0
	}
	return policy
}

// QualityGateBaselineKey identifies a finding across commits.
func QualityGateBaselineKey(f models.Finding) string {
	taxonomy, _ := findingTaxonomy(f)
	statement := strings.Join(strings.Fields(strings.SplitN(strings.TrimSpace(f.CodeSnippet), "\n", 2)[0]), " ")
	if statement == "" {
		statement = strings.Join(strings.Fields(f.Sink), " ")
	}
	parts := []string{normalizeRelativePath(f.FilePath), taxonomy, strings.ToLower(strings.TrimSpace(f.FunctionName)), statement}
	if statement == "" && strings.TrimSpace(f.FunctionName) == "" {
		// Nothing stable to anchor on: fall back to a coarse line bucket.
		parts = append(parts, strings.Repeat("~", f.LineNumber/25))
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(digest[:12])
}

// EvaluateQualityGate decides pass/fail. baseline may be nil (no baseline).
func EvaluateQualityGate(current, baseline []models.Finding, policy QualityGatePolicy) QualityGateResult {
	policy = NormalizeQualityGatePolicy(policy)
	result := QualityGateResult{Version: qualityGatePolicyVersion, Policy: policy, Blocking: []QualityGateFinding{}, Counted: []QualityGateFinding{}, Counts: map[string]int{}}
	baselineKeys := map[string]bool{}
	for _, finding := range baseline {
		if gateCountable(finding) {
			baselineKeys[QualityGateBaselineKey(finding)] = true
		}
	}
	threshold, failOnAny := severityRank[policy.FailOn]
	currentKeys := map[string]bool{}
	for _, finding := range current {
		if !gateCountable(finding) {
			continue
		}
		tier := FindingConfidenceTier(finding)
		key := QualityGateBaselineKey(finding)
		currentKeys[key] = true
		status := "unknown"
		if baseline != nil {
			status = "new"
			if baselineKeys[key] {
				status = "existing"
			}
		}
		result.Counts["tier_"+tier]++
		result.Counts["severity_"+strings.ToLower(finding.Severity)]++
		result.Counts["baseline_"+status]++
		if !containsString(policy.Tiers, tier) {
			continue
		}
		item := QualityGateFinding{ID: finding.ID, Title: firstNonEmpty(finding.Title, finding.Category), Severity: strings.ToLower(finding.Severity), Tier: tier, CWE: finding.CWE,
			File: normalizeRelativePath(finding.FilePath), Line: finding.LineNumber, EndLine: finding.EndLine, Baseline: status, Summary: gateSummary(finding)}
		result.Counted = append(result.Counted, item)
		if !failOnAny || severityRank[item.Severity] < threshold {
			continue
		}
		if policy.NewOnly && status == "existing" {
			continue
		}
		result.Blocking = append(result.Blocking, item)
	}
	for key := range baselineKeys {
		if !currentKeys[key] {
			result.Fixed++
		}
	}
	sortGateFindings(result.Blocking)
	sortGateFindings(result.Counted)
	result.Passed = len(result.Blocking) <= policy.MaxBlocking
	switch {
	case !failOnAny:
		result.Reason = "fail_on=none: report only"
	case result.Passed:
		result.Reason = "no blocking finding at or above " + policy.FailOn
	default:
		result.Reason = strconv.Itoa(len(result.Blocking)) + " blocking finding(s) at or above " + policy.FailOn
	}
	return result
}

// gateCountable excludes rejected, ignored and fixed findings.
func gateCountable(f models.Finding) bool {
	switch strings.ToLower(strings.TrimSpace(f.Status)) {
	case "false_positive", "ignored", "fixed":
		return false
	}
	return normalizeAgentVerificationStatus(f.VerificationStatus) != "rejected"
}

func gateSummary(f models.Finding) string {
	text := strings.TrimSpace(firstNonEmpty(f.VerificationReason, f.Description))
	if runes := []rune(text); len(runes) > 400 {
		text = string(runes[:400]) + "…"
	}
	return text
}

func sortGateFindings(items []QualityGateFinding) {
	sort.SliceStable(items, func(i, j int) bool {
		if severityRank[items[i].Severity] != severityRank[items[j].Severity] {
			return severityRank[items[i].Severity] > severityRank[items[j].Severity]
		}
		if items[i].File != items[j].File {
			return items[i].File < items[j].File
		}
		return items[i].Line < items[j].Line
	})
}
