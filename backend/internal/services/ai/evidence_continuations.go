package ai

import "strings"

// Host continuations identify the exact omitted work. Replaying every original
// request as well re-expands whole files and caller graphs on each round. Keep
// the old fallback for resolvers without provenance, and for broad inventories
// that reached a limit before they could enumerate the remaining targets.
func lookupRecoveryContinuations(requests []EvidenceRequest, result EvidenceLookupResult) []EvidenceRequest {
	next := append([]EvidenceRequest(nil), result.Continuations...)
	for _, gap := range result.Missing {
		if gap == "lookup_reference_window" {
			if len(result.Continuations) == 0 || len(result.RequestStatuses) != len(requests) {
				next = append(next, requests...)
				continue
			}
			for _, status := range result.RequestStatuses {
				if !containsChainString(status.Missing, "lookup_reference_window") {
					continue
				}
				covered := false
				for _, target := range status.Targets {
					for _, continuation := range result.Continuations {
						covered = covered || target == continuation
					}
				}
				if !covered {
					next = append(next, status.Request)
				}
			}
		}
		if file, ok := strings.CutPrefix(gap, "lookup_source_continuation:"); ok && file != "" && len(result.Continuations) == 0 {
			for _, request := range requests {
				if request.FilePath == file {
					next = append(next, request)
				}
			}
		}
	}
	return prioritizeExactRecoveryRequests(next)
}
