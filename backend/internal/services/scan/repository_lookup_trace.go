package scan

import "github.com/aicr/platform/internal/services/ai"

// Keep request provenance through normalization, correction, paging and shared
// deduplication. Diagnostics from one request must never classify another one
// merely because their symbols or paths contain the same text.
type lookupRequestTrace struct {
	request   ai.EvidenceRequest
	targets   []ai.RepositorySourceReference
	missing   []string
	inventory []ai.EvidenceRequest
}

type indexedLookupRequest struct {
	request ai.EvidenceRequest
	origin  int
}

type indexedLookupReference struct {
	ref    ai.RepositorySourceReference
	origin int
}

func (trace *lookupRequestTrace) includes(path string, line, end int) bool {
	for _, target := range trace.targets {
		if normalizeRelativePath(path) != normalizeRelativePath(target.FilePath) {
			continue
		}
		if line <= 0 || target.Line <= 0 || target.Line <= line && max(line, end) <= max(target.Line, target.EndLine) {
			return true
		}
	}
	return false
}

func (trace *lookupRequestTrace) status(result ai.EvidenceLookupResult) ai.EvidenceRequestStatus {
	local := ai.EvidenceLookupResult{Missing: trace.missing}
	for _, ref := range result.References {
		if trace.includes(ref.FilePath, ref.Line, ref.EndLine) {
			local.References = append(local.References, ref)
		}
	}
	for _, ref := range result.RequestedReferences {
		if trace.includes(ref.FilePath, ref.Line, ref.EndLine) {
			local.RequestedReferences = append(local.RequestedReferences, ref)
		}
	}
	for _, q := range result.Continuations {
		if trace.includes(q.FilePath, q.Line, q.EndLine) {
			local.Continuations = append(local.Continuations, q)
		}
	}
	status := describeLookupRequest(trace.request, local)
	if trace.inventory != nil {
		status.Targets = trace.inventory
		if len(trace.missing) == 0 {
			status.Status, status.NextAction = "inventoried", "select_actual_declaration"
		}
	}
	return status
}
