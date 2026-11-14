package ai

import (
	"encoding/json"
	"strings"
)

// Location hints describe only host source already in the repair prompt. They
// never rewrite a decision, select proof roles, or salvage a fabricated quote.
// In the 1022 scans the model repeatedly copied partial JSP/route statements
// after being told only that a quote was invalid. Show the exact ID coordinate
// alternative so another attempt does not have to reproduce the same string.
func verificationSourceRepairInstruction(packet *RepositoryEvidence, d findingVerificationDecision) string {
	if packet == nil {
		return ""
	}
	type sourceLocation struct {
		FilePath       string `json:"file_path"`
		Line           int    `json:"line"`
		EvidenceID     string `json:"evidence_id"`
		EvidenceOffset int    `json:"evidence_offset"`
	}
	var hints []sourceLocation
	var idHints []string
	seen := map[string]bool{}
	for _, node := range d.ChainNodes[:min(12, len(d.ChainNodes))] {
		probe := node
		if !resolveEvidenceNode(&probe, packet.References) || strings.TrimSpace(probe.Evidence) == "" {
			if hint := evidenceNodeCoordinateHint(node, packet.References); hint != "" && !seen[hint] {
				idHints = append(idHints, hint)
				seen[hint] = true
			}
		}
		for _, ref := range packet.References {
			if ref.Truncated || ref.Line < 1 || node.Line < ref.Line || node.Line > ref.EndLine || !storageSameSourcePath(node.FilePath, ref.FilePath) {
				continue
			}
			offset := node.Line - ref.Line
			candidate := FindingChainNode{EvidenceID: sourceEvidenceID(ref), EvidenceOffset: offset}
			if !resolveEvidenceNode(&candidate, []RepositorySourceReference{ref}) || strings.TrimSpace(candidate.Evidence) == "" {
				continue
			}
			hint := sourceLocation{FilePath: ref.FilePath, Line: node.Line, EvidenceID: candidate.EvidenceID, EvidenceOffset: offset}
			raw, _ := json.Marshal(hint)
			if !seen[string(raw)] {
				hints = append(hints, hint)
				seen[string(raw)] = true
			}
			break
		}
	}
	if len(hints) == 0 && len(idHints) == 0 {
		return ""
	}
	raw, _ := json.Marshal(hints)
	return "\nSOURCE COORDINATE REPAIR: prefer evidence_id and evidence_line (ORIGINAL_LINE); legacy evidence_offset remains a zero-based snippet offset. Omit file_path, line and evidence in the returned ID node. The following host coordinates locate previously cited lines, not validated proof roles or conclusions. Inspect the source and choose the correct nonblank statement and role yourself; do not copy an earlier claim or treat these coordinates as proof. Invalid/missing locations still require exact retrieval.\n" + string(raw) + strings.Join(idHints, "\n")
}
