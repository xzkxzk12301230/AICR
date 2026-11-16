package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

func (r *repositoryEvidenceResolver) resolve(ctx context.Context, f ai.FindingInput, requests []ai.EvidenceRequest) ai.EvidenceLookupResult {
	// Immutable scan selection/index, candidate location and source context form
	// the cache key. Never cache cancellation, partial source, or delivered pages.
	contextFinding := f
	contextFinding.EvidenceRecovery = nil
	raw, _ := json.Marshal([]interface{}{contextFinding, requests})
	key := sha256.Sum256(raw)
	if cached, ok := r.negativeLookups.Load(key); ok && ctx.Err() == nil {
		result := cloneLookupResult(cached.(ai.EvidenceLookupResult))
		metrics := r.lookupBatchMetrics(requests, 0, 0)
		metrics.CacheHit = true
		result.Batches = []ai.EvidenceLookupBatch{metrics}
		return result
	}
	batch, deferred := r.lookupRequestBatch(requests)
	result := r.resolveRaw(ctx, f, batch)
	result.Batches = []ai.EvidenceLookupBatch{r.lookupBatchMetrics(requests, len(batch), len(deferred))}
	if len(deferred) > 0 {
		result.Complete = false
		result.Continuations = append(result.Continuations, deferred...)
		result.Missing = appendUniqueString(result.Missing, "lookup_request_batch_window")
		result.Feedback = append(result.Feedback, fmt.Sprintf("Host processed %d prioritized requests; %d are deferred in source_continuations, NOT missing or satisfied. Do not expand guessed paths; continue actual source targets first.", len(batch), len(deferred)))
	}
	declarationSuggestions := 0
	for i := range result.RequestStatuses {
		result.RequestStatuses[i].SourceScope = r.describeSourceScope(result.RequestStatuses[i])
		status := &result.RequestStatuses[i]
		r.describeLookupDiagnostic(status)
		if declarationSuggestions < 3 && (status.Status == "not_found" || status.Status == "ambiguous") && status.Request.Symbol != "" {
			declarationSuggestions++
			alternatives, feedback := r.declarationMissNavigation(ctx, status.Request, f.FilePath)
			status.Alternatives = alternatives
			result.Feedback = appendUniqueString(result.Feedback, feedback)
		}
	}
	// A miss remains a miss. Offer actual targets in the nearest selected
	// directory as navigation, instead of another guessed filename.
	suggestions := 0
	for i := range result.RequestStatuses {
		status := &result.RequestStatuses[i]
		if suggestions >= 3 || status.Status != "not_found" || status.Request.FilePath == "" || len(status.Alternatives) > 0 {
			continue
		}
		alternatives := r.missingPathAlternatives(ctx, status.Request.FilePath)
		if isDiscoveryRequest(status.Request.Kind) {
			alternatives = r.discoveryAlternatives(ctx, status.Request)
		}
		if len(alternatives) == 0 {
			continue
		}
		status.Alternatives = alternatives
		raw, _ := json.Marshal(map[string]interface{}{"failed_request": status.Request, "alternative_targets": alternatives, "next_action": "select_actual_declaration"})
		result.Feedback = appendUniqueString(result.Feedback, "Actual selected directory alternatives (navigation only; original request remains unresolved): "+string(raw))
		suggestions++
	}

	cacheable := len(result.RequestStatuses) > 0 && len(result.References) == 0 && len(result.RequestedReferences) == 0 && len(result.Continuations) == 0 && ctx.Err() == nil
	for _, status := range result.RequestStatuses {
		cacheable = cacheable && (status.Status == "not_found" || status.Status == "ambiguous" || status.Status == "external")
	}
	if cacheable {
		r.negativeLookups.LoadOrStore(key, cloneLookupResult(result))
	}
	return result
}

func cloneLookupResult(result ai.EvidenceLookupResult) ai.EvidenceLookupResult {
	// Cached failures contain small navigation diagnostics, no source payload.
	raw, _ := json.Marshal(result)
	var clone ai.EvidenceLookupResult
	_ = json.Unmarshal(raw, &clone)
	return clone
}

// The input result is already scoped by request provenance, including corrected
// paths and deferred pages. Do not infer ownership from symbol substrings.
func describeLookupRequest(request ai.EvidenceRequest, result ai.EvidenceLookupResult) ai.EvidenceRequestStatus {
	s := ai.EvidenceRequestStatus{Request: request, Status: "unresolved", NextAction: "refine_source_target"}
	for _, refs := range [][]ai.RepositorySourceReference{result.References, result.RequestedReferences} {
		for _, ref := range refs {
			s.Targets = append(s.Targets, ai.EvidenceRequest{Kind: "source", FilePath: ref.FilePath, Symbol: ref.Symbol, Line: ref.Line, EndLine: ref.EndLine})
		}
	}
	if len(result.References) > 0 {
		s.Status, s.NextAction = "supplied", "evaluate_source"
	} else if len(result.RequestedReferences) > 0 {
		s.Status, s.NextAction = "already_supplied", "evaluate_source"
	}
	for _, missing := range result.Missing {
		s.Missing = append(s.Missing, missing)
		code, _, _ := strings.Cut(missing, ":")
		switch {
		case code == "external_evidence_required":
			// Verified absent from every repository SQL/migration file.
			if s.Status != "failed" && s.Status != "ambiguous" && s.Status != "supplied" {
				s.Status, s.NextAction = "external", "needs_review"
			}
		case code == "lookup_page_cap":
			// Whole-file paging stopped by the large-file cap: not missing and
			// not a pending continuation; the next step is one exact method.
			if s.Status != "failed" && s.Status != "ambiguous" {
				s.Status, s.NextAction = "partial", "search_declarations_exact_interval"
			}
		case strings.Contains(code, "cancelled"), strings.Contains(code, "unavailable"):
			s.Status, s.NextAction = "failed", "retry_retrieval"
		case strings.Contains(code, "ambiguous"):
			if s.Status != "failed" {
				s.Status, s.NextAction = "ambiguous", "select_actual_declaration"
			}
		case strings.Contains(code, "unresolved"), strings.Contains(code, "outside_scan_selection"), strings.Contains(code, "source_not_in_scan"), strings.Contains(code, "line_out_of_range"), strings.Contains(code, "invalid_request_symbols"), strings.Contains(code, "not_found"), code == "invalid_discovery_symbol", strings.Contains(code, "outside_workspace"):
			if s.Status != "ambiguous" && s.Status != "failed" {
				s.Status, s.NextAction = "not_found", "select_actual_declaration"
			}
		case strings.Contains(code, "window"), strings.Contains(code, "continuation"), strings.Contains(code, "partial"):
			if s.Status == "supplied" || s.Status == "already_supplied" || s.Status == "unresolved" {
				s.Status, s.NextAction = "partial", "continue_exact_interval"
			}
		}
	}
	for _, q := range result.Continuations {
		s.Targets = append(s.Targets, q)
		if s.Status == "supplied" || s.Status == "already_supplied" || s.Status == "unresolved" {
			s.Status, s.NextAction = "partial", "continue_exact_interval"
		}
	}
	if request.Kind == "runtime_configuration" || request.Kind == "cross_repository" {
		s.Status, s.NextAction = "external", "needs_review"
	}
	return s
}

// Bound each retrieval batch, preserving every deferred request for checkpoints
// and continuation. Selected source outranks guessed negative-path expansion.
func (r *repositoryEvidenceResolver) lookupRequestBatch(requests []ai.EvidenceRequest) ([]ai.EvidenceRequest, []ai.EvidenceRequest) {
	if len(requests) <= 24 {
		return requests, nil
	}
	ordered := append([]ai.EvidenceRequest(nil), requests...)
	rank := func(q ai.EvidenceRequest) int {
		p := normalizeRelativePath(q.FilePath)
		if _, ok := r.allowed[p]; ok && !isDiscoveryRequest(q.Kind) {
			return 0
		}
		if r.rootedRequestPath(p) != "" && !isDiscoveryRequest(q.Kind) {
			return 1
		}
		if isDiscoveryRequest(q.Kind) {
			return 2
		}
		return 3
	}
	sort.SliceStable(ordered, func(i, j int) bool { return rank(ordered[i]) < rank(ordered[j]) })
	return ordered[:24], ordered[24:]
}
