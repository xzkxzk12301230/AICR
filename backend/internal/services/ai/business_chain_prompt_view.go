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
	view.SuppliedCurrentSource = businessChainSuppliedIntervals(packet.References, packet.AllSuppliedReferences)
	return view
}

func businessChainSuppliedManifest(packet BusinessChainPacket) string {
	return formatSuppliedSourceManifest(packet.References, packet.AllSuppliedReferences)
}

func businessChainSuppliedIntervals(refs []RepositorySourceReference, cumulative ...[]RepositorySourceReference) []string {
	if len(refs) == 0 && len(cumulative) == 0 {
		return nil
	}
	const maxIntervals = 48
	intervals := make([]string, 0, min(len(refs)+8, maxIntervals))
	seen := make(map[string]bool, len(refs)+8)
	addGroup := func(group []RepositorySourceReference) {
		for _, ref := range group {
			if len(intervals) >= maxIntervals {
				return
			}
			file := strings.TrimSpace(ref.FilePath)
			if file == "" || ref.Line < 1 {
				continue
			}
			end := max(ref.Line, ref.EndLine)
			var entry string
			if ref.Truncated {
				entry = fmt.Sprintf("%s:%d-%d(truncated)", file, ref.Line, end)
			} else if eid := sourceEvidenceID(ref); eid != "" && strings.TrimSpace(ref.Code) != "" {
				lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
				actualEnd := ref.Line + len(lines) - 1
				if ref.EndLine > 0 {
					actualEnd = max(ref.Line, min(actualEnd, ref.EndLine))
				}
				entry = fmt.Sprintf("%s | %s:%d-%d", eid, file, ref.Line, actualEnd)
			} else {
				entry = fmt.Sprintf("%s:%d-%d", file, ref.Line, end)
			}
			if seen[entry] {
				continue
			}
			seen[entry] = true
			intervals = append(intervals, entry)
		}
	}
	addGroup(refs)
	for _, group := range cumulative {
		addGroup(group)
	}
	if len(intervals) == 0 {
		return nil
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
