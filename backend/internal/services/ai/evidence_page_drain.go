package ai

import (
	"context"
	"sort"
	"strings"
)

// Read only host-issued, exact unfinished source intervals. This local work
// consumes neither a verification round nor an LLM request. Bound reads and
// payload size and stop immediately on no progress/cancellation.
func drainEvidencePages(ctx context.Context, finding FindingInput, out EvidenceLookupResult, requests []EvidenceRequest, resolve func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult) (EvidenceLookupResult, []EvidenceRequest) {
	if resolve == nil || len(out.References)+len(out.RequestedReferences) == 0 {
		return out, requests
	}
	seen := map[string]bool{}
	tokens := 0
	for _, ref := range append(append([]RepositorySourceReference(nil), out.References...), out.RequestedReferences...) {
		key := EvidenceReferenceFingerprint(ref)
		if seen[key] {
			continue
		}
		seen[key] = true
		tokens += EstimateTextTokens(ref.Code)
	}
	// Copy recovery state: never mutate the caller's durable Seen slice.
	trace := EvidenceRecoveryTrace{}
	if finding.EvidenceRecovery != nil {
		trace = *finding.EvidenceRecovery
	}
	trace.Seen = append([]string(nil), trace.Seen...)
	for key := range seen {
		trace.Seen = append(trace.Seen, key)
	}
	sort.Strings(trace.Seen)
	finding.EvidenceRecovery = &trace
	attempted := map[EvidenceRequest]bool{}
	originalPending := append([]EvidenceRequest(nil), out.Continuations...)
	lastFollowComplete := false
	for _, q := range requests {
		attempted[q] = true
	}
	for pass := 0; pass < 3 && tokens < 48000 && ctx.Err() == nil; pass++ {
		var batch []EvidenceRequest
		for _, q := range prioritizeExactRecoveryRequests(out.Continuations) {
			if q.Kind == "source" && q.FilePath != "" && q.Line > 0 && q.EndLine >= q.Line && !attempted[q] {
				batch = append(batch, q)
				if len(batch) == 24 {
					break
				}
			}
		}
		if len(batch) == 0 {
			break
		}
		for _, q := range batch {
			attempted[q] = true
		}
		follow := resolve(ctx, finding, batch)
		lastFollowComplete = follow.Complete
		requests = append(requests, batch...)
		progress := 0
		for _, ref := range append(append([]RepositorySourceReference(nil), follow.References...), follow.RequestedReferences...) {
			key := EvidenceReferenceFingerprint(ref)
			if seen[key] {
				continue
			}
			seen[key] = true
			trace.Seen = append(trace.Seen, key)
			out.References = append(out.References, ref)
			tokens += EstimateTextTokens(ref.Code)
			progress++
		}
		out.Batches = append(out.Batches, follow.Batches...)
		out.RequestStatuses = append(out.RequestStatuses, follow.RequestStatuses...)
		sort.Strings(trace.Seen)
		out.Missing = mergeUniqueFindingStrings(out.Missing, follow.Missing)
		out.Feedback = mergeUniqueFindingStrings(out.Feedback, follow.Feedback)
		pending := append(append([]EvidenceRequest(nil), out.Continuations...), follow.Continuations...)
		out.Continuations = nil
		refs := append(append([]RepositorySourceReference(nil), out.References...), out.RequestedReferences...)
		for _, q := range prioritizeExactRecoveryRequests(pending) {
			if !sourceRequestCovered(q, refs) {
				out.Continuations = append(out.Continuations, q)
			}
		}
		if progress == 0 {
			out.Feedback = mergeUniqueFindingStrings(out.Feedback, []string{"Exact source continuation made no progress; retain unresolved intervals and refine the target or record the missing fact, do not repeat the identical read as a new verification round."})
			break
		}
	}
	// Only retire paging diagnostics when actual complete source covers their
	// targets. Discovery failures, ambiguity and unavailable source survive.
	refs := append(append([]RepositorySourceReference(nil), out.References...), out.RequestedReferences...)
	all := len(out.RequestStatuses) > 0
	if !all && lastFollowComplete && len(originalPending) > 0 {
		// Older resolver callbacks have no per-request statuses. They can
		// close paging only with complete source for every original interval.
		all = true
		for _, q := range originalPending {
			all = all && sourceRequestCovered(q, refs)
		}
		for _, gap := range out.Missing {
			all = all && pageNavigationGap(gap)
		}
	}
	for i := range out.RequestStatuses {
		s := &out.RequestStatuses[i]
		if s.Status == "inventoried" {
			covered := len(s.Targets) > 0
			for _, q := range s.Targets {
				covered = covered && sourceRequestCovered(q, refs)
			}
			all = all && covered
		}
		if s.Status == "partial" && len(s.Targets) > 0 {
			covered := true
			for _, q := range s.Targets {
				covered = covered && sourceRequestCovered(q, refs)
			}
			for _, gap := range s.Missing {
				covered = covered && pageNavigationGap(gap)
			}
			if covered {
				s.Status, s.NextAction, s.Missing = "supplied", "evaluate_source", nil
			}
		}
		all = all && (s.Status == "supplied" || s.Status == "already_supplied" || s.Status == "inventoried") && len(s.Missing) == 0
	}
	if all && len(out.Continuations) == 0 {
		missing := []string{}
		for _, gap := range out.Missing {
			if !pageNavigationGap(gap) {
				missing = append(missing, gap)
			}
		}
		out.Missing = missing
		out.Complete = len(out.Missing) == 0
	}
	if capped := pageCappedLookupFiles(out.Missing); len(capped) > 0 {
		_, out.Continuations = dropPageCappedChainSource(out.Missing, nil, out.Continuations)
		pruned := make([]string, 0, len(out.Missing))
		for _, gap := range out.Missing {
			if file, ok := strings.CutPrefix(gap, "lookup_source_continuation:"); ok && capped[file] {
				continue
			}
			if gap == "lookup_reference_window" && len(out.Continuations) == 0 {
				continue
			}
			pruned = append(pruned, gap)
		}
		out.Missing = pruned
	}
	return out, requests
}

func pageNavigationGap(gap string) bool {
	code, _, _ := strings.Cut(gap, ":")
	return code == "lookup_reference_window" || code == "lookup_source_continuation"
}

func sourceRequestCovered(q EvidenceRequest, refs []RepositorySourceReference) bool {
	if q.Kind != "source" || q.FilePath == "" || q.Line < 1 || q.EndLine < q.Line {
		return false
	}
	next := q.Line
	for next <= q.EndLine {
		end := next - 1
		for _, ref := range refs {
			if ref.Truncated || ref.FilePath != q.FilePath || ref.Line < 1 || ref.Line > next {
				continue
			}
			last := ref.Line + len(strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")) - 1
			if ref.EndLine > 0 {
				last = min(last, ref.EndLine)
			}
			if last >= next {
				end = max(end, last)
			}
		}
		if end < next {
			return false
		}
		next = end + 1
	}
	return true
}
