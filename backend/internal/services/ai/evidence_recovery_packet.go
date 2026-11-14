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
	view.References = sourceReferencesWithIDs(packet.References)
	raw, _ = json.Marshal(view) // never drop evidence merely to add formatting
	return raw
}

func numberedSourceReferences(refs []RepositorySourceReference) []RepositorySourceReference {
	view := sourceReferencesWithIDs(refs)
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

// Preserve complete fresh declarations/pages while pinning essential entry/sink
// anchors and references actually cited by existing conclusions from retained
// context so that newly retrieved large files do not evict active evidence IDs.
func packRecoveryEvidence(fresh, retained []RepositorySourceReference, complete bool, gaps []string, budget int, dependentNodes ...FindingChainNode) *RepositoryEvidence {
	packet := &RepositoryEvidence{Version: "targeted-source-v2", Complete: complete, Gaps: append([]string(nil), gaps...)}
	addBudgetGap := func() {
		packet.Complete = false
		if len(packet.Gaps) == 0 || packet.Gaps[len(packet.Gaps)-1] != "repository_evidence_prompt_budget" {
			packet.Gaps = append(packet.Gaps, "repository_evidence_prompt_budget")
		}
	}
	seen := map[string]bool{}
	fits := func(ref RepositorySourceReference) bool {
		trial := *packet
		trial.References = append(append([]RepositorySourceReference(nil), packet.References...), ref)
		raw, _ := json.Marshal(trial)
		return EstimateTextTokens(string(raw)) <= budget
	}

	var pinned []RepositorySourceReference
	var otherRetained []RepositorySourceReference
	for _, ref := range retained {
		lowerApp := strings.ToLower(ref.Applicability)
		lowerKind := strings.ToLower(ref.Kind)
		isPinned := isReferenceDependedOn(ref, dependentNodes) ||
			ref.FocusLine > 0 ||
			strings.Contains(lowerApp, "entry") ||
			strings.Contains(lowerApp, "sink") ||
			strings.Contains(lowerApp, "anchor") ||
			strings.Contains(lowerKind, "entry") ||
			strings.Contains(lowerKind, "sink")
		if isPinned {
			pinned = append(pinned, ref)
		} else {
			otherRetained = append(otherRetained, ref)
		}
	}

	// Compact individual oversized fresh references so one huge file does not starve other evidence.
	freshCopy := append([]RepositorySourceReference(nil), fresh...)
	for i := range freshCopy {
		ref := &freshCopy[i]
		if EstimateTextTokens(ref.Code) > budget/2 && (len(freshCopy)+len(pinned) > 1) {
			compactRepositoryReference(ref, max(48, budget/3))
			ref.Truncated = true
			addBudgetGap()
		}
	}

	for _, group := range [][]RepositorySourceReference{pinned, freshCopy, otherRetained} {
		for _, ref := range group {
			key := EvidenceReferenceFingerprint(ref)
			if seen[key] {
				continue
			}
			seen[key] = true
			if fits(ref) {
				if ref.Truncated {
					addBudgetGap()
				}
				packet.References = append(packet.References, ref)
				continue
			}
			addBudgetGap()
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
	for _, ref := range packet.References {
		if ref.Truncated {
			addBudgetGap()
			break
		}
	}
	return packet
}

func isReferenceDependedOn(ref RepositorySourceReference, nodes []FindingChainNode) bool {
	if len(nodes) == 0 {
		return false
	}
	refID := sourceEvidenceID(ref)
	endLine := max(ref.Line, ref.EndLine)
	for _, node := range nodes {
		if node.EvidenceID != "" && (node.EvidenceID == refID || node.EvidenceID == ref.EvidenceID) {
			return true
		}
		targetLine := node.Line
		if targetLine <= 0 {
			targetLine = node.EvidenceLine
		}
		if node.FilePath != "" && chainPathMatches(ref.FilePath, node.FilePath) {
			if targetLine > 0 && ref.Line <= targetLine && targetLine <= endLine {
				return true
			}
			if targetLine <= 0 && strings.TrimSpace(node.Evidence) != "" && strings.Contains(ref.Code, strings.TrimSpace(node.Evidence)) {
				return true
			}
		} else if node.FilePath == "" && targetLine > 0 && ref.Line <= targetLine && targetLine <= endLine && strings.TrimSpace(node.Evidence) != "" {
			if chainSourceQuote(ref.FilePath, targetLine, node.Evidence, []RepositorySourceReference{ref}) {
				return true
			}
		}
	}
	return false
}

func dependentBusinessChainNodes(job BusinessChainJob, working, decision businessChainDecision, result BusinessChainResult) []FindingChainNode {
	var nodes []FindingChainNode
	if job.Entry.FilePath != "" && job.Entry.Line > 0 {
		nodes = append(nodes, FindingChainNode{FilePath: job.Entry.FilePath, Line: job.Entry.Line})
	}
	for _, checks := range [][]BusinessChainCheck{working.Checks, decision.Checks, result.Checks} {
		for _, check := range checks {
			nodes = append(nodes, check.Evidence...)
		}
	}
	for _, findings := range [][]FindingInput{working.Findings, decision.Findings, result.Findings} {
		for _, f := range findings {
			nodes = append(nodes, FindingChainNode{
				EvidenceID:     f.EvidenceID,
				EvidenceLine:   f.EvidenceLine,
				EvidenceOffset: f.EvidenceOffset,
				FilePath:       f.FilePath,
				Line:           f.LineNumber,
				Evidence:       f.CodeSnippet,
			})
			nodes = append(nodes, f.ChainNodes...)
		}
	}
	return nodes
}

func dependentVerificationNodes(f FindingInput, d findingVerificationDecision) []FindingChainNode {
	nodes := []FindingChainNode{{
		EvidenceID:     f.EvidenceID,
		EvidenceLine:   f.EvidenceLine,
		EvidenceOffset: f.EvidenceOffset,
		FilePath:       f.FilePath,
		Line:           f.LineNumber,
		Evidence:       f.CodeSnippet,
	}}
	nodes = append(nodes, f.ChainNodes...)
	nodes = append(nodes, d.ChainNodes...)
	return nodes
}
