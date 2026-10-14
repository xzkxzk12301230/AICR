package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Pages are complete source intervals, not claims of whole-file coverage. A
// lookup is complete only when all intervals in the requested scope have been
// delivered. Stable interval fingerprints advance retrieval beyond file heads.
func (r *repositoryEvidenceResolver) evidencePages(ref ai.RepositorySourceReference, delivered, selected map[string]bool) ([]ai.RepositorySourceReference, bool) {
	source := r.source(ref.FilePath)
	if source.reason != "" {
		return []ai.RepositorySourceReference{ref}, false
	}
	lines := strings.Split(source.code, "\n")
	// Truncated describes a reference, not a request for every line in its
	// file. In particular a line-5484 DOM sink must not restart at line 1.
	start, end := max(0, ref.Line-1), min(len(lines), ref.EndLine)
	if start >= end {
		return []ai.RepositorySourceReference{ref}, false
	}
	var pages []ai.RepositorySourceReference
	var prior []ai.RepositorySourceReference
	complete := true
	for pos := start; pos < end; pos += 60 {
		last := min(end, pos+60)
		page := ai.RepositorySourceReference{Kind: "requested_source_page", FilePath: ref.FilePath, Symbol: ref.Symbol, Line: pos + 1, EndLine: last,
			Code: strings.Join(lines[pos:last], "\n"), Applicability: "complete source interval only; use all delivered intervals for the requested scope and independently verify activation/invocation; " + ref.Applicability}
		key := ai.EvidenceReferenceFingerprint(page)
		if selected[key] {
			continue
		}
		if delivered[key] {
			// A model may need an earlier interval again after prompt compaction.
			// Return it separately from fresh progress; keep both windows bounded.
			if len(prior) < 4 {
				prior = append(prior, page)
			}
			continue
		}
		// Eight 60-line pages (480 lines) per reference and lookup. With four,
		// the 2026-10-14 idurar helpers.js candidate spent its whole evidence
		// request budget paging Invoice.pug and Payment.pug 240 lines at a time;
		// prompts there stayed far below the 390K context (p90 58K tokens).
		if len(pages) >= 8 {
			complete = false
			continue
		}
		pages = append(pages, page)
	}
	return append(pages, prior...), complete
}
