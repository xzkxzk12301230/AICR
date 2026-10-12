package scan

import (
	"context"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Rebuild index-owned metadata but retain recovery source that can be checked
// against THIS scan's selected files. A prior verdict, model-authored labels or
// an arbitrary checkpoint snippet are never trusted as security evidence.
func (x *repositorySemanticIndex) refreshedFindingEvidence(ctx context.Context, f ai.FindingInput) *ai.RepositoryEvidence {
	if x == nil {
		return nil
	}
	base := x.evidenceFor(f)
	if f.RepositoryEvidence == nil {
		return base
	}
	// Only freshly generated index metadata is trusted. Delivery fingerprints
	// record history, not source authenticity, and incoming Calls/Transfers can
	// contain model or checkpoint claims about bindings and reachability.
	owned := map[string]bool{}
	if base != nil {
		for _, ref := range base.References {
			owned[ai.EvidenceReferenceFingerprint(ref)] = true
		}
	}
	r := &repositoryEvidenceResolver{root: x.root, index: x, allowed: x.selectedSourcePaths}
	var recovered []ai.RepositorySourceReference
	seen := map[string]bool{}
	for _, ref := range f.RepositoryEvidence.References {
		if ctx.Err() != nil {
			break
		}
		key := ai.EvidenceReferenceFingerprint(ref)
		if seen[key] || owned[key] || ref.Truncated || ref.Line < 1 || ref.EndLine < ref.Line {
			continue
		}
		p := normalizeRelativePath(ref.FilePath)
		if _, ok := x.selectedSourcePaths[p]; !ok {
			continue
		}
		s := r.source(p)
		if s.reason != "" {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(s.code, "\r\n", "\n"), "\n")
		if ref.EndLine > len(lines) || strings.ReplaceAll(ref.Code, "\r\n", "\n") != strings.Join(lines[ref.Line-1:ref.EndLine], "\n") {
			continue
		}
		ref.FilePath = p
		ref.Code = strings.Join(lines[ref.Line-1:ref.EndLine], "\n")
		key = ai.EvidenceReferenceFingerprint(ref)
		if seen[key] || owned[key] {
			continue
		}
		seen[key] = true
		if ref.FocusLine < ref.Line || ref.FocusLine > ref.EndLine {
			ref.FocusLine = ref.Line
		}
		ref.Kind = "recovered_source_context"
		ref.Symbol = ""
		ref.Applicability = "revalidated exact selected source interval from prior recovery; independently verify invocation, guards and all verdict facets"
		recovered = append(recovered, ref)
	}
	if len(recovered) == 0 {
		return base
	}
	if base == nil {
		base = &ai.RepositoryEvidence{Version: repositorySemanticVersion, Complete: false, Gaps: []string{"recovered_intervals_not_whole_repository_coverage"}}
	}
	// Retain every index-owned reference; recovered context uses only the
	// remaining bounded window rather than displacing current call/guard source.
	remaining := maxRepositoryEvidenceReferences - len(base.References)
	if len(recovered) > remaining {
		recovered = recovered[:max(0, remaining)]
		base.Complete = false
		base.Gaps = appendUniqueString(base.Gaps, "repository_reference_window")
	}
	base.References = append(recovered, base.References...)
	return base
}
