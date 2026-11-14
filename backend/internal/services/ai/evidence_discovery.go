package ai

import "context"

// Inventory results are navigation, not evidence. Follow only exact targets
// returned by the host, never the alternatives suggested for a failed search.
func discoveredEvidenceSourceRequests(statuses []EvidenceRequestStatus) []EvidenceRequest {
	var requests []EvidenceRequest
	for _, status := range statuses {
		if status.Status != "inventoried" && status.Status != "partial" {
			continue
		}
		// A partial source/caller lookup already delivered its source. Its
		// Targets include those delivered intervals as well as pending pages;
		// re-reading all of them here spends the local window on old pages.
		// Only inventory searches need discovery-to-source expansion. Exact
		// unfinished source intervals are handled by drainEvidencePages.
		if status.Status == "partial" && status.Request.Kind != "" && status.Request.Kind != "search_files" && status.Request.Kind != "search_declarations" && status.Request.Kind != "search_schema" {
			continue
		}
		for _, target := range status.Targets {
			if target.Kind != "source" || target.FilePath == "" || target.Line < 0 || target.EndLine < 0 || target.EndLine > 0 && (target.Line == 0 || target.EndLine < target.Line) {
				continue
			}
			requests = append(requests, target)
		}
	}
	return prioritizeExactRecoveryRequests(requests)
}

// A successful inventory lookup already knows where to read source. Fetch it
// before another model call instead of asking the model to copy coordinates.
// The single bounded lookup preserves unresolved inventories and source pages;
// it cannot turn a filename, a search miss or an incomplete page into proof.
func resolveDiscoveredEvidence(ctx context.Context, finding FindingInput, lookup EvidenceLookupResult, resolve func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult) (EvidenceLookupResult, []EvidenceRequest) {
	lookup, requests := resolveDiscoveredEvidenceOnce(ctx, finding, lookup, resolve)
	return drainEvidencePages(ctx, finding, lookup, requests, resolve)
}

func resolveDiscoveredEvidenceOnce(ctx context.Context, finding FindingInput, lookup EvidenceLookupResult, resolve func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult) (EvidenceLookupResult, []EvidenceRequest) {
	targets := discoveredEvidenceSourceRequests(lookup.RequestStatuses)
	refs := append(append([]RepositorySourceReference(nil), lookup.References...), lookup.RequestedReferences...)
	unread := targets[:0]
	for _, target := range targets {
		if !sourceRequestCovered(target, refs) {
			unread = append(unread, target)
		}
	}
	targets = unread
	if len(targets) == 0 || resolve == nil || ctx.Err() != nil {
		return lookup, nil
	}
	const maxDiscoverySources = 24
	requests := targets[:min(len(targets), maxDiscoverySources)]
	follow := resolve(ctx, finding, requests)
	// Complete=false is expected for inventory-only responses. Clear that bit
	// only when every original request was inventoried or already supplied and
	// there were no independent retrieval failures or unfinished pages.
	discoveryOnly := len(lookup.Missing) == 0 && len(lookup.Continuations) == 0
	for _, status := range lookup.RequestStatuses {
		switch status.Status {
		case "inventoried":
			discoveryOnly = discoveryOnly && len(status.Targets) > 0 && len(discoveredEvidenceSourceRequests([]EvidenceRequestStatus{status})) == len(prioritizeExactRecoveryRequests(status.Targets)) && len(status.Missing) == 0
		case "supplied", "already_supplied":
			discoveryOnly = discoveryOnly && len(status.Missing) == 0
		default:
			discoveryOnly = false
		}
	}
	lookup.Batches = append(lookup.Batches, follow.Batches...)
	lookup.References = append(lookup.References, follow.References...)
	lookup.RequestedReferences = append(lookup.RequestedReferences, follow.RequestedReferences...)
	lookup.RequestStatuses = append(lookup.RequestStatuses, follow.RequestStatuses...)
	lookup.Missing = mergeUniqueFindingStrings(lookup.Missing, follow.Missing)
	lookup.Feedback = mergeUniqueFindingStrings(lookup.Feedback, follow.Feedback)
	lookup.Continuations = prioritizeExactRecoveryRequests(append(append(lookup.Continuations, follow.Continuations...), targets[len(requests):]...))
	lookup.Complete = (lookup.Complete || discoveryOnly) && follow.Complete && len(lookup.Missing) == 0 && len(lookup.Continuations) == 0
	return lookup, requests
}
