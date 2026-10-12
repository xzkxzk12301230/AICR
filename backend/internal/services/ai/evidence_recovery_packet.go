package ai

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Presentation only: validators keep the immutable unnumbered host source.
// Explicit original line numbers prevent the model from citing excerpt offsets.
func recoveryEvidencePromptJSON(packet *RepositoryEvidence, budget int) []byte {
	view := *packet
	view.References = numberedSourceReferences(packet.References)
	raw, _ := json.Marshal(view)
	if EstimateTextTokens(string(raw)) <= budget {
		return raw
	}
	raw, _ = json.Marshal(packet) // never drop evidence merely to add formatting
	return raw
}

func numberedSourceReferences(refs []RepositorySourceReference) []RepositorySourceReference {
	view := append([]RepositorySourceReference(nil), refs...)
	for i := range view {
		ref := &view[i]
		if ref.Line < 1 || ref.Truncated {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
		for j := range lines {
			lines[j] = fmt.Sprintf("%d | %s", ref.Line+j, lines[j])
		}
		ref.Code = strings.Join(lines, "\n")
		ref.Applicability += "; code uses ORIGINAL_LINE | source; quote source without the numeric prefix"
	}
	return view
}

// Preserve complete fresh declarations/pages before retained context. Shrinking
// every reference according to the total count repeatedly removed the very
// guards/constraints requested by the model while replaying unrelated headers.
func packRecoveryEvidence(fresh, retained []RepositorySourceReference, complete bool, gaps []string, budget int) *RepositoryEvidence {
	packet := &RepositoryEvidence{Version: "targeted-source-v2", Complete: complete, Gaps: append([]string(nil), gaps...)}
	seen := map[string]bool{}
	fits := func(ref RepositorySourceReference) bool {
		trial := *packet
		trial.References = append(append([]RepositorySourceReference(nil), packet.References...), ref)
		raw, _ := json.Marshal(trial)
		return EstimateTextTokens(string(raw)) <= budget
	}
	for _, group := range [][]RepositorySourceReference{fresh, retained} {
		for _, ref := range group {
			key := EvidenceReferenceFingerprint(ref)
			if seen[key] {
				continue
			}
			seen[key] = true
			if fits(ref) {
				packet.References = append(packet.References, ref)
				continue
			}
			packet.Complete = false
			if len(packet.Gaps) == 0 || packet.Gaps[len(packet.Gaps)-1] != "repository_evidence_prompt_budget" {
				packet.Gaps = append(packet.Gaps, "repository_evidence_prompt_budget")
			}
			if len(packet.References) == 0 {
				// One over-sized declaration still gets explicit bounded evidence.
				compactRepositoryReference(&ref, max(48, budget/2))
				ref.Truncated = true
				if fits(ref) {
					packet.References = append(packet.References, ref)
				}
			}
		}
	}
	// Adding diagnostics also consumes tokens; never overrun at the boundary.
	for {
		raw, _ := json.Marshal(packet)
		if EstimateTextTokens(string(raw)) <= budget {
			break
		}
		packet.Complete = false
		if len(packet.References) > 0 {
			packet.References = packet.References[:len(packet.References)-1]
		} else {
			packet.Gaps = []string{"repository_evidence_prompt_budget"}
			break
		}
	}
	return packet
}
