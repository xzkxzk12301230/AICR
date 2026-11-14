package ai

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
	return view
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
