package ai

// A discovery lookup emits both inventory_not_found and a verified absent
// directory. The first is a description of the same miss, not an additional
// unresolved request. Only request-scoped host proof permits removing it.
// Other errors, unconsumed targets and source pages must remain blocking.
func sourceNotInScanLookupOnly(requests []EvidenceRequest, lookup EvidenceLookupResult) ([]string, bool) {
	if lookup.Complete || len(lookup.References) > 0 || len(lookup.RequestedReferences) > 0 || len(lookup.Continuations) > 0 || len(requests) == 0 || len(lookup.RequestStatuses) != len(requests) {
		return nil, false
	}
	remaining := map[string]int{}
	for _, request := range requests {
		remaining[recoveryRequestIdentity(request)]++
	}
	verifiedInventoryMiss := false
	var missing []string
	for _, status := range lookup.RequestStatuses {
		key := recoveryRequestIdentity(status.Request)
		if remaining[key] == 0 || status.Status != "not_found" || len(status.Targets) > 0 {
			return nil, false
		}
		var scoped []string
		inventoryMiss := false
		for _, gap := range status.Missing {
			if gap == "inventory_not_found" && (status.Request.Kind == "search_files" || status.Request.Kind == "search_declarations") {
				inventoryMiss = true
				continue
			}
			scoped = append(scoped, gap)
		}
		if _, ok := sourceNotInScanOnly([]EvidenceRequest{status.Request}, scoped); !ok {
			return nil, false
		}
		verifiedInventoryMiss = verifiedInventoryMiss || inventoryMiss
		missing = append(missing, scoped...)
		remaining[key]--
	}
	for _, gap := range lookup.Missing {
		if gap == "inventory_not_found" && verifiedInventoryMiss {
			continue
		}
		missing = append(missing, gap)
	}
	return sourceNotInScanOnly(requests, missing)
}
