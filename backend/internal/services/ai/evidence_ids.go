package ai

import (
	"encoding/json"
	"fmt"
	"strings"
)

// IDs bind to immutable, unnumbered source and coordinates, never a model claim.
// Recompute after packing/truncation; do not trust an ID carried by an input ref.
func sourceEvidenceID(ref RepositorySourceReference) string {
	return "src_" + EvidenceReferenceFingerprint(ref)
}

func sourceReferencesWithIDs(refs []RepositorySourceReference) []RepositorySourceReference {
	view := append([]RepositorySourceReference(nil), refs...)
	for i := range view {
		view[i].EvidenceID = sourceEvidenceID(refs[i])
	}
	return view
}

// A valid ID reconstructs only a source location. Semantic proof, roles and
// counterexamples still pass through the existing independent validators.
func resolveEvidenceNode(node *FindingChainNode, refs []RepositorySourceReference) bool {
	if node.EvidenceID == "" {
		return node.EvidenceOffset == 0 && node.EvidenceLine == 0
	}
	for _, ref := range refs {
		if sourceEvidenceID(ref) != node.EvidenceID || ref.Truncated || ref.Line < 1 {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
		refEndLine := ref.Line + len(lines) - 1
		if ref.EndLine > 0 {
			refEndLine = min(refEndLine, ref.EndLine)
		}
		offset := node.EvidenceOffset
		if node.EvidenceLine != 0 {
			if node.EvidenceLine > 0 && offset == 0 && (node.EvidenceLine < ref.Line || node.EvidenceLine > refEndLine) {
				return rebindSameFileSiblingPage(node, ref.FilePath, refs)
			}
			if node.EvidenceLine < ref.Line || offset != 0 && offset != node.EvidenceLine-ref.Line {
				return false
			}
			offset = node.EvidenceLine - ref.Line
		}
		if offset < 0 || offset >= len(lines) || ref.EndLine > 0 && ref.Line+offset > ref.EndLine {
			return false
		}
		line, quote := ref.Line+offset, lines[offset]
		if node.FilePath != "" && node.FilePath != ref.FilePath || node.Line != 0 && node.Line != line || node.Evidence != "" && strings.TrimSpace(node.Evidence) != strings.TrimSpace(quote) {
			return false // never silently overwrite conflicting model coordinates
		}
		node.FilePath, node.Line, node.Evidence = ref.FilePath, line, quote
		node.EvidenceOffset = offset
		return true
	}
	return rebindUnmatchedEvidenceNode(node, refs)
}

// rebindSameFileSiblingPage handles the case where a node carries a valid
// non-truncated evidence_id for targetFile alongside an explicit original
// evidence_line (and zero legacy offset) belonging to a unique non-truncated
// sibling page of the same file.
func rebindSameFileSiblingPage(node *FindingChainNode, targetFile string, refs []RepositorySourceReference) bool {
	if node == nil || node.EvidenceLine <= 0 || node.EvidenceOffset != 0 || targetFile == "" {
		return false
	}
	if node.FilePath != "" && node.FilePath != targetFile {
		return false
	}
	if node.Line != 0 && node.Line != node.EvidenceLine {
		return false
	}
	type siblingMatch struct {
		ref    RepositorySourceReference
		offset int
		quote  string
	}
	var matches []siblingMatch
	seenIDs := map[string]bool{}
	for _, sib := range refs {
		if sib.Truncated || sib.Line < 1 || sib.FilePath != targetFile {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(sib.Code, "\r\n", "\n"), "\n")
		sibEnd := sib.Line + len(lines) - 1
		if sib.EndLine > 0 {
			sibEnd = min(sibEnd, sib.EndLine)
		}
		if node.EvidenceLine < sib.Line || node.EvidenceLine > sibEnd {
			continue
		}
		offset := node.EvidenceLine - sib.Line
		if offset < 0 || offset >= len(lines) {
			continue
		}
		quote := lines[offset]
		if strings.TrimSpace(quote) == "" {
			continue
		}
		if node.Evidence != "" && strings.TrimSpace(node.Evidence) != strings.TrimSpace(quote) {
			continue
		}
		id := sourceEvidenceID(sib)
		if seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		matches = append(matches, siblingMatch{ref: sib, offset: offset, quote: quote})
	}
	if len(matches) != 1 {
		return false
	}
	chosen := matches[0]
	node.EvidenceID = sourceEvidenceID(chosen.ref)
	node.FilePath = chosen.ref.FilePath
	node.Line = node.EvidenceLine
	node.Evidence = chosen.quote
	node.EvidenceOffset = chosen.offset
	return true
}

// isPlausibleSourceEvidenceID checks that id resembles a host-issued src_<hex>
// fingerprint from an earlier source window so fabricated labels like
// "invented" or trivial repeating placeholders can never be rebound.
func isPlausibleSourceEvidenceID(id string) bool {
	hexPart, ok := strings.CutPrefix(strings.TrimSpace(id), "src_")
	if !ok || len(hexPart) < 32 || len(hexPart) > 68 {
		return false
	}
	var seen uint16
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		switch {
		case c >= '0' && c <= '9':
			seen |= 1 << (c - '0')
		case c >= 'a' && c <= 'f':
			seen |= 1 << (10 + c - 'a')
		default:
			return false
		}
	}
	distinct := 0
	for ; seen != 0; seen &= seen - 1 {
		distinct++
	}
	return distinct >= 6
}

// rebindUnmatchedEvidenceNode deterministically rebuilds an unmatched or stale
// evidence_id only when non-conflicting coordinates/snippet uniquely resolve
// to a non-truncated supplied reference. Conflicting or ambiguous inputs fail.
func rebindUnmatchedEvidenceNode(node *FindingChainNode, refs []RepositorySourceReference) bool {
	if node == nil || !isPlausibleSourceEvidenceID(node.EvidenceID) || node.EvidenceOffset != 0 {
		return false
	}
	if node.EvidenceLine > 0 && node.Line > 0 && node.EvidenceLine != node.Line {
		return false
	}
	targetLine := node.EvidenceLine
	if targetLine <= 0 {
		targetLine = node.Line
	}
	if targetLine <= 0 {
		return false
	}
	type candidateMatch struct {
		ref    RepositorySourceReference
		offset int
		quote  string
	}
	extractAtTarget := func(ref RepositorySourceReference) (candidateMatch, bool) {
		if ref.Truncated || ref.Line < 1 {
			return candidateMatch{}, false
		}
		lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
		refEndLine := ref.Line + len(lines) - 1
		if ref.EndLine > 0 {
			refEndLine = min(refEndLine, ref.EndLine)
		}
		if targetLine < ref.Line || targetLine > refEndLine {
			return candidateMatch{}, false
		}
		offset := targetLine - ref.Line
		if offset < 0 || offset >= len(lines) {
			return candidateMatch{}, false
		}
		quote := lines[offset]
		if strings.TrimSpace(quote) == "" {
			return candidateMatch{}, false
		}
		return candidateMatch{ref: ref, offset: offset, quote: quote}, true
	}

	if strings.TrimSpace(node.FilePath) != "" {
		var matches []candidateMatch
		distinctFiles := map[string]bool{}
		cleanNodePath := cleanValidatedAgentFilePath(node.FilePath)
		var exactMatches []candidateMatch
		for _, ref := range refs {
			if !chainPathMatches(node.FilePath, ref.FilePath) {
				continue
			}
			m, ok := extractAtTarget(ref)
			if !ok {
				continue
			}
			if node.Evidence != "" && strings.TrimSpace(node.Evidence) != strings.TrimSpace(m.quote) {
				continue
			}
			matches = append(matches, m)
			distinctFiles[ref.FilePath] = true
			if cleanNodePath != "" && cleanNodePath == cleanValidatedAgentFilePath(ref.FilePath) {
				exactMatches = append(exactMatches, m)
			}
		}
		if len(distinctFiles) > 1 {
			if len(exactMatches) == 0 {
				return false
			}
			exactFiles := map[string]bool{}
			for _, m := range exactMatches {
				exactFiles[m.ref.FilePath] = true
			}
			if len(exactFiles) != 1 {
				return false
			}
			matches = exactMatches
		}
		if len(matches) == 0 {
			return false
		}
		chosen := matches[0]
		node.EvidenceID = sourceEvidenceID(chosen.ref)
		node.FilePath = chosen.ref.FilePath
		node.Line = targetLine
		node.Evidence = chosen.quote
		node.EvidenceOffset = chosen.offset
		return true
	}

	trimmedEvidence := strings.TrimSpace(node.Evidence)
	if len(trimmedEvidence) < 12 {
		return false
	}
	var uniqueMatches []candidateMatch
	seenIDs := map[string]bool{}
	for _, ref := range refs {
		m, ok := extractAtTarget(ref)
		if !ok || strings.TrimSpace(m.quote) != trimmedEvidence {
			continue
		}
		id := sourceEvidenceID(ref)
		if seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		uniqueMatches = append(uniqueMatches, m)
	}
	if len(uniqueMatches) != 1 {
		return false
	}
	chosen := uniqueMatches[0]
	node.EvidenceID = sourceEvidenceID(chosen.ref)
	node.FilePath = chosen.ref.FilePath
	node.Line = targetLine
	node.Evidence = chosen.quote
	node.EvidenceOffset = chosen.offset
	return true
}

const evidenceIDInstruction = ` Source snippets carry host evidence_id. Prefer evidence nodes {"evidence_id":"src_...","evidence_line":123,"role":"proof or counterexample role"}; copy evidence_line directly from the ORIGINAL_LINE printed beside the chosen nonblank source statement, within that reference's line..end_line. The example 123 is a placeholder, never a default. The host reconstructs exact file, original line and source; omit redundant file_path/line/evidence. Legacy evidence_offset is a zero-based snippet offset, NOT ORIGINAL_LINE; use only one coordinate form. Never cite an empty line as evidence. An ID proves only source identity. Explain the operation, binding and proof/counterexample relationship in the check reason; missing facts remain unknown.`

// ID-only replies previously received no actionable repair hint, because the
// legacy diagnostic required file_path and line. Describe the bound interval
// without guessing which statement proves the model's claim.
func evidenceNodeCoordinateHint(node FindingChainNode, refs []RepositorySourceReference) string {
	if node.EvidenceID == "" {
		return ""
	}
	for _, ref := range refs {
		if sourceEvidenceID(ref) != node.EvidenceID || ref.Truncated || ref.Line < 1 {
			continue
		}
		count := len(strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n"))
		if ref.EndLine > 0 {
			count = min(count, ref.EndLine-ref.Line+1)
		}
		if count < 1 {
			return ""
		}
		hint := fmt.Sprintf("; host_id_interval: evidence_id=%s file=%s evidence_line=%d..%d (ORIGINAL_LINE), legacy evidence_offset=0..%d; received evidence_line=%d evidence_offset=%d. Re-read this snippet and select a nonblank statement; do not reinterpret an invalid offset as an original line automatically", node.EvidenceID, ref.FilePath, ref.Line, ref.Line+count-1, count-1, node.EvidenceLine, node.EvidenceOffset)
		// Only an explicit original line may select another page. A legacy
		// offset is relative to this ID, never a guessed absolute coordinate.
		if node.EvidenceLine > 0 && (node.FilePath == "" || node.FilePath == ref.FilePath) {
			if coordinates := businessChainCoordinateHints(ref.FilePath, node.EvidenceLine, "", refs); coordinates != "" {
				return hint + coordinates
			}
			if node.EvidenceLine < ref.Line || node.EvidenceLine >= ref.Line+count {
				raw, _ := json.Marshal(EvidenceRequest{Kind: "source", FilePath: ref.FilePath, Line: node.EvidenceLine, EndLine: node.EvidenceLine})
				return hint + "; host_missing_source_coordinate: requested line is not a usable nonblank statement in the current packet; keep the check unknown and request " + string(raw) + "; no proof has been reconstructed"
			}
		}
		return hint
	}
	firstPositiveLine := node.EvidenceLine
	if firstPositiveLine <= 0 {
		firstPositiveLine = node.Line
	}
	if coordinates := businessChainCoordinateHints(node.FilePath, firstPositiveLine, node.Evidence, refs); coordinates != "" {
		return "; evidence_id is absent from the current usable source packet; copy a current host ID, do not reuse an earlier source window's ID" + coordinates
	}
	return "; evidence_id is absent from the current usable source packet; copy a current host ID, do not reuse an earlier source window's ID"
}

type sourceCitationPage struct {
	ID      string `json:"evidence_id"`
	Line    int    `json:"line"`
	EndLine int    `json:"end_line"`
}

// Built from current immutable source only. Historical/trimmed pages cannot
// reappear in this navigation index and an index entry is never evidence.
func sourceCitationIndex(refs []RepositorySourceReference) map[string][]sourceCitationPage {
	index := map[string][]sourceCitationPage{}
	seen := map[string]bool{}
	for _, ref := range refs {
		id := sourceEvidenceID(ref)
		if ref.Truncated || ref.Line < 1 || strings.TrimSpace(ref.Code) == "" || seen[id] {
			continue
		}
		end := ref.Line + len(strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")) - 1
		if ref.EndLine > 0 {
			end = min(end, ref.EndLine)
		}
		if end < ref.Line {
			continue
		}
		seen[id] = true
		index[ref.FilePath] = append(index[ref.FilePath], sourceCitationPage{id, ref.Line, end})
	}
	return index
}

func resolveVerificationEvidenceIDs(f FindingInput, d findingVerificationDecision) findingVerificationDecision {
	var refs []RepositorySourceReference
	if f.RepositoryEvidence != nil {
		refs = f.RepositoryEvidence.References
	}
	d.ChainNodes = append([]FindingChainNode(nil), d.ChainNodes...)
	for i := range d.ChainNodes {
		if !resolveEvidenceNode(&d.ChainNodes[i], refs) && !healVerificationEvidenceNode(f, &d.ChainNodes[i]) {
			d.VerificationStatus = "needs_review"
			d.MissingEvidence = normalizeMissingEvidence(append(d.MissingEvidence, "invalid_evidence_id"))
		}
	}
	return d
}

func healVerificationEvidenceNode(f FindingInput, node *FindingChainNode) bool {
	if node == nil || f.RepositoryEvidence == nil || len(f.RepositoryEvidence.References) == 0 {
		return false
	}
	if node.Line > 0 && node.EvidenceLine > 0 && node.Line != node.EvidenceLine {
		return false
	}
	targetLine := node.Line
	if targetLine <= 0 {
		targetLine = node.EvidenceLine
	}
	if targetLine < 1 || strings.TrimSpace(node.FilePath) == "" {
		return false
	}
	normalizedEvidence := strings.TrimSpace(strings.ReplaceAll(node.Evidence, "\r\n", "\n"))
	if normalizedEvidence == "" || strings.Contains(normalizedEvidence, "\n") {
		return false
	}
	cleanedQuote := strings.TrimSpace(cleanChainQuote(normalizedEvidence))
	if cleanedQuote == "" {
		return false
	}

	type resolvedCandidate struct {
		ref    RepositorySourceReference
		lines  []string
		end    int
		offset int
		quote  string
	}
	var matched []resolvedCandidate
	seenIDs := map[string]bool{}
	for _, ref := range f.RepositoryEvidence.References {
		if !storageSameSourcePath(node.FilePath, ref.FilePath) || ref.Line < 1 {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
		refEnd := ref.Line + len(lines) - 1
		if ref.EndLine > 0 {
			refEnd = min(refEnd, ref.EndLine)
		}
		if targetLine < ref.Line || targetLine > refEnd {
			continue
		}
		offset := targetLine - ref.Line
		if offset < 0 || offset >= len(lines) {
			continue
		}
		sourceLine := strings.TrimSpace(lines[offset])
		if sourceLine == "" || (sourceLine != normalizedEvidence && sourceLine != cleanedQuote) {
			// A supplied reference covering this exact path/line disagrees with the quote.
			return false
		}
		if ref.Truncated {
			return false
		}
		id := sourceEvidenceID(ref)
		if seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		matched = append(matched, resolvedCandidate{
			ref:    ref,
			lines:  lines,
			end:    refEnd,
			offset: offset,
			quote:  lines[offset],
		})
	}
	if len(matched) == 0 {
		return false
	}
	if len(matched) > 1 {
		// Allow overlapping windows of the same file only when generated by
		// withConfirmationSource (host_source_batch) alongside at most one primary
		// reference and every overlapping line is identical; multiple distinct
		// primary references or any line conflict reject healing.
		primaryCount := 0
		for _, m := range matched {
			if m.ref.Kind != "host_source_batch" {
				primaryCount++
			}
		}
		if primaryCount > 1 || (primaryCount == 0 && len(matched) > 1) {
			return false
		}
		for i := 0; i < len(matched); i++ {
			for j := i + 1; j < len(matched); j++ {
				start := max(matched[i].ref.Line, matched[j].ref.Line)
				end := min(matched[i].end, matched[j].end)
				for ln := start; ln <= end; ln++ {
					if matched[i].lines[ln-matched[i].ref.Line] != matched[j].lines[ln-matched[j].ref.Line] {
						return false
					}
				}
			}
		}
	}
	chosen := matched[0]
	for _, m := range matched {
		if m.ref.Kind != "host_source_batch" {
			chosen = m
			break
		}
	}
	node.EvidenceID = sourceEvidenceID(chosen.ref)
	node.FilePath = chosen.ref.FilePath
	node.Line = targetLine
	node.Evidence = chosen.quote
	node.EvidenceOffset = chosen.offset
	node.EvidenceLine = 0
	return true
}

func resolveFindingEvidenceID(f *FindingInput, refs []RepositorySourceReference) bool {
	n := FindingChainNode{EvidenceID: f.EvidenceID, EvidenceOffset: f.EvidenceOffset, EvidenceLine: f.EvidenceLine, FilePath: f.FilePath, Line: f.LineNumber, Evidence: f.CodeSnippet}
	if !resolveEvidenceNode(&n, refs) {
		return false
	}
	f.FilePath, f.LineNumber, f.CodeSnippet = n.FilePath, n.Line, n.Evidence
	f.EvidenceOffset = n.EvidenceOffset
	return true
}

func findingEvidencePromptView(view, original FindingInput) FindingInput {
	if view.RepositoryEvidence == nil || original.RepositoryEvidence == nil {
		return view
	}
	packet := *view.RepositoryEvidence
	packet.References = append([]RepositorySourceReference(nil), packet.References...)
	originals := map[string]bool{}
	for _, ref := range original.RepositoryEvidence.References {
		if !ref.Truncated {
			originals[sourceEvidenceID(ref)] = true
		}
	}
	for i := range packet.References {
		ref := &packet.References[i]
		ref.EvidenceID = ""
		if !ref.Truncated && originals[sourceEvidenceID(*ref)] {
			ref.EvidenceID = sourceEvidenceID(*ref)
		}
	}
	view.RepositoryEvidence = &packet
	return view
}

const structuredLookupInstruction = `
STRUCTURED LOCAL DISCOVERY: before guessing a filename, use evidence_requests kind search_files (symbol is a filename/path fragment), search_declarations (symbol is an exact class/function identifier), search_schema (symbol is a real table name), or callers (symbol is an exact declared identifier). file_path scopes searches to an actual selected file/directory; omit an unknown path. The host returns actual_targets with real paths and original intervals. Select a target using kind source and its file_path,line,end_line. Search results and negative results are navigation only, never proof of safety or a vulnerability. If a search is partial, narrow its real directory or identifier. Do not invent Controller, WebSecurityConfig or migration filenames; repeated absent targets cannot close a check.
CALLER REQUEST CONTRACT: use the existing fields kind,symbol,file_path,line,end_line; there are no separate class_name/method_name fields. For a real Java/PHP declaration, a valid form is {"kind":"callers","symbol":"com.example.Service#save","file_path":"actual/Service.java"}; only use identities actually present in the host inventory. A unique fully qualified declaration may omit file_path. An unrelated path restricts caller scope and can legitimately produce no matches. declaration_targets locates declarations only, not call sites. diagnostic_code=declared_no_bound_callers means the declaration was found but static call binding was not; inspect real receivers, imports, proxies/registrations or dynamic invocation before concluding anything. If declaration_not_located_or_unindexed, use search_declarations with the actual class/method identifier, then retry callers with the selected identity. Do not count declaration discovery as completed caller evidence or repeated misses as proof of absence.
For ThinkPHP, kind thinkphp_route retrieves routes/groups and registered middleware bound to the candidate controller. Use global_auth_config for the selected app's middleware and route/app settings; a sibling app's protection is not evidence for this route. For ORM evidence use mapper_query or persistence_mapping targeting the actual DAO/model method. Follow real getModel/setModel declarations and supplied executor/bind source. where/select/raw API names alone prove neither executed SQL nor parameter binding; if framework implementation is absent, retain needs_review with the exact missing source.
`
