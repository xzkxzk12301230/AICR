package ai

import "strings"

// Host continuations identify the exact omitted work. Replaying every original
// request as well re-expands whole files and caller graphs on each round. Keep
// the old fallback for resolvers without provenance, and for broad inventories
// that reached a limit before they could enumerate the remaining targets.
func pageCappedLookupFiles(missing []string) map[string]bool {
	capped := map[string]bool{}
	for _, m := range missing {
		if file, ok := strings.CutPrefix(m, "lookup_page_cap:"); ok && file != "" {
			capped[file] = true
		}
	}
	return capped
}

func lookupRecoveryContinuations(requests []EvidenceRequest, result EvidenceLookupResult) []EvidenceRequest {
	capped := pageCappedLookupFiles(result.Missing)
	_, trimmedContinuations := dropPageCappedChainSource(result.Missing, nil, result.Continuations)
	next := append([]EvidenceRequest(nil), trimmedContinuations...)
	for _, gap := range result.Missing {
		if gap == "lookup_reference_window" {
			if len(trimmedContinuations) == 0 && len(capped) == 0 || len(result.RequestStatuses) != len(requests) {
				for _, req := range requests {
					if !capped[req.FilePath] {
						next = append(next, req)
					}
				}
				continue
			}
			for _, status := range result.RequestStatuses {
				if capped[status.Request.FilePath] || !containsChainString(status.Missing, "lookup_reference_window") {
					continue
				}
				covered := false
				for _, target := range status.Targets {
					for _, continuation := range trimmedContinuations {
						covered = covered || target == continuation
					}
				}
				if !covered {
					next = append(next, status.Request)
				}
			}
		}
		if file, ok := strings.CutPrefix(gap, "lookup_source_continuation:"); ok && file != "" && !capped[file] && len(trimmedContinuations) == 0 {
			for _, request := range requests {
				if request.FilePath == file {
					next = append(next, request)
				}
			}
		}
	}
	return prioritizeExactRecoveryRequests(next)
}
