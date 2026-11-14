package ai

import (
	"context"
	"encoding/json"
	"strings"
)

const businessLookupReusedFeedbackPrefix = "Host reused an exact terminal lookup"

// Reviews are bound to this job's source fingerprint and policy. Reuse only
// exact, terminal local misses. Supplied source may have left the prompt;
// partial pages, cancellation and other execution failures must be retried.
func resolveBusinessChainEvidence(ctx context.Context, anchor FindingInput, requests []EvidenceRequest, reviews []BusinessChainLookupReview, resolve func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult) EvidenceLookupResult {
	pending := make([]EvidenceRequest, 0, len(requests))
	cached := EvidenceLookupResult{Complete: true}
	for _, q := range requests {
		var prior *EvidenceRequestStatus
		for i := len(reviews) - 1; i >= 0 && prior == nil; i-- {
			for j := range reviews[i].RequestStatuses {
				s := &reviews[i].RequestStatuses[j]
				if s.Request == q {
					prior = s
					break
				}
			}
		}
		if prior == nil || !terminalBusinessLookupMiss(*prior) || ctx.Err() != nil {
			pending = append(pending, q)
			continue
		}
		cached.Complete = false
		raw, _ := json.Marshal(prior)
		var copyStatus EvidenceRequestStatus
		_ = json.Unmarshal(raw, &copyStatus)
		cached.RequestStatuses = append(cached.RequestStatuses, copyStatus)
		cached.Missing = mergeUniqueFindingStrings(cached.Missing, copyStatus.Missing)
		cached.Feedback = append(cached.Feedback, businessLookupReusedFeedbackPrefix+" from this unchanged source snapshot (no new source, not a safety/absence conclusion). Choose a concrete alternative or retain the explicit gap: "+string(raw))
	}
	if len(pending) == 0 {
		return cached
	}
	result := resolve(ctx, anchor, pending)
	result.Complete = result.Complete && cached.Complete
	result.RequestStatuses = append(result.RequestStatuses, cached.RequestStatuses...)
	result.Missing = mergeUniqueFindingStrings(result.Missing, cached.Missing)
	result.Feedback = mergeUniqueFindingStrings(result.Feedback, cached.Feedback)
	return result
}

func terminalBusinessLookupMiss(s EvidenceRequestStatus) bool {
	if s.Status != "not_found" || len(s.Missing) == 0 || len(s.Targets) > 0 {
		return false
	}
	for _, gap := range s.Missing {
		code, _, _ := strings.Cut(gap, ":")
		switch code {
		case "outside_scan_selection", "source_not_in_scan", "local_lookup_unresolved", "inventory_not_found", "invalid_discovery_symbol", "invalid_request_symbols", "reference_not_found", "unsupported_request":
		default:
			return false
		}
	}
	return true
}
