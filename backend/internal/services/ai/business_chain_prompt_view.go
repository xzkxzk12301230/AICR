package ai

import (
	"fmt"
	"strings"
)

// Checkpoint hashes identify saved source snapshots. The model already receives
// host evidence IDs alongside all source; replaying storage hashes in every
// navigation/retrieval manifest spends budget without supplying more evidence.
// Copy every modified slice so checkpoint/reuse validation retains its hashes.
func businessChainPromptPacket(packet BusinessChainPacket) BusinessChainPacket {
	view := packet
	view.Summaries = append([]FunctionSecuritySummary(nil), packet.Summaries...)
	for i := range view.Summaries {
		view.Summaries[i].SourceHash = ""
	}
	view.SuppliedCurrentSource = businessChainSuppliedIntervals(packet.References)
	return view
}

func businessChainSuppliedIntervals(refs []RepositorySourceReference) []string {
	if len(refs) == 0 {
		return nil
	}
	const maxIntervals = 32
	intervals := make([]string, 0, min(len(refs), maxIntervals))
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		file := strings.TrimSpace(ref.FilePath)
		if file == "" || ref.Line < 1 {
			continue
		}
		end := max(ref.Line, ref.EndLine)
		entry := fmt.Sprintf("%s:%d-%d", file, ref.Line, end)
		if ref.Truncated {
			entry += "(truncated)"
		}
		if seen[entry] {
			continue
		}
		seen[entry] = true
		intervals = append(intervals, entry)
		if len(intervals) >= maxIntervals {
			break
		}
	}
	return intervals
}

func businessChainPromptReview(review *BusinessChainLookupReview) *BusinessChainLookupReview {
	if review == nil {
		return nil
	}
	view := *review
	stripHashes := func(source []BusinessChainSourceAvailability) []BusinessChainSourceAvailability {
		out := append([]BusinessChainSourceAvailability(nil), source...)
		for i := range out {
			out[i].SourceFingerprint = ""
		}
		return out
	}
	view.Provided = stripHashes(review.Provided)
	view.RequestedAgain = stripHashes(review.RequestedAgain)
	view.CurrentSource = stripHashes(review.CurrentSource)
	view.OmittedSource = stripHashes(review.OmittedSource)
	return &view
}
