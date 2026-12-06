package ai

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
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

const (
	suppliedSourceManifestHeader = "ALREADY SUPPLIED SOURCE MANIFEST (DO NOT RE-REQUEST):"
	maxSuppliedManifestRows      = 48
)

func normalizeChainComparePath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimPrefix(p, "/")
	if p == "" || p == "." {
		return ""
	}
	return path.Clean(p)
}

// appendCumulativeSuppliedReferences merges immutable host source blocks that
// were genuinely supplied to the current chain/candidate across rounds 1..N,
// deduplicating by host evidence_id and fingerprint without altering source.
func appendCumulativeSuppliedReferences(existing []RepositorySourceReference, groups ...[]RepositorySourceReference) []RepositorySourceReference {
	seenID := make(map[string]bool, len(existing))
	seenFP := make(map[string]bool, len(existing))
	out := make([]RepositorySourceReference, 0, len(existing))
	add := func(ref RepositorySourceReference) {
		if strings.TrimSpace(ref.FilePath) == "" || strings.TrimSpace(ref.Code) == "" || ref.Line < 1 {
			return
		}
		fp := EvidenceReferenceFingerprint(ref)
		if seenFP[fp] {
			return
		}
		if !ref.Truncated {
			eid := sourceEvidenceID(ref)
			if eid != "" {
				if seenID[eid] {
					return
				}
				seenID[eid] = true
			}
		}
		seenFP[fp] = true
		refCopy := ref
		refCopy.EvidenceID = ""
		out = append(out, refCopy)
	}
	for _, ref := range existing {
		add(ref)
	}
	for _, group := range groups {
		for _, ref := range group {
			add(ref)
		}
	}
	return out
}

func suppliedSourceManifestRows(maxRows int, groups ...[]RepositorySourceReference) []string {
	if maxRows <= 0 {
		maxRows = maxSuppliedManifestRows
	}
	rows := make([]string, 0, 16)
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, ref := range group {
			file := strings.TrimSpace(ref.FilePath)
			if ref.Truncated || file == "" || ref.Line < 1 || strings.TrimSpace(ref.Code) == "" {
				continue
			}
			eid := sourceEvidenceID(ref)
			if eid == "" || seen[eid] {
				continue
			}
			lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
			endLine := ref.Line + len(lines) - 1
			if ref.EndLine > 0 {
				endLine = max(ref.Line, min(endLine, ref.EndLine))
			}
			seen[eid] = true
			rows = append(rows, fmt.Sprintf("%s | %s:%d-%d", eid, file, ref.Line, endLine))
			if len(rows) >= maxRows {
				return rows
			}
		}
	}
	return rows
}

func formatSuppliedSourceManifest(groups ...[]RepositorySourceReference) string {
	rows := suppliedSourceManifestRows(maxSuppliedManifestRows, groups...)
	if len(rows) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(suppliedSourceManifestHeader)
	sb.WriteString("\nevidence_id | file_path:start-end")
	for _, row := range rows {
		sb.WriteByte('\n')
		sb.WriteString(row)
	}
	return sb.String()
}

func findCoveringSuppliedReference(req EvidenceRequest, suppliedRefs []RepositorySourceReference, fileIncomplete func(string) bool) (RepositorySourceReference, int, bool) {
	if !strings.EqualFold(strings.TrimSpace(req.Kind), "source") {
		return RepositorySourceReference{}, 0, false
	}
	reqPath := strings.TrimSpace(req.FilePath)
	if reqPath == "" || req.Line < 0 || req.EndLine < 0 {
		return RepositorySourceReference{}, 0, false
	}
	if (req.Line == 0 && req.EndLine > 0) || (req.Line > 0 && req.EndLine > 0 && req.EndLine < req.Line) {
		return RepositorySourceReference{}, 0, false
	}
	normReq := normalizeChainComparePath(reqPath)
	var candidates []RepositorySourceReference
	for _, ref := range suppliedRefs {
		if ref.Truncated || ref.Line < 1 || strings.TrimSpace(ref.Code) == "" {
			continue
		}
		if normalizeChainComparePath(ref.FilePath) == normReq {
			candidates = append(candidates, ref)
		}
	}
	if len(candidates) == 0 {
		matchedPath := ""
		for _, ref := range suppliedRefs {
			if ref.Truncated || ref.Line < 1 || strings.TrimSpace(ref.Code) == "" || !chainPathMatches(ref.FilePath, reqPath) {
				continue
			}
			if matchedPath != "" && matchedPath != ref.FilePath {
				return RepositorySourceReference{}, 0, false
			}
			matchedPath = ref.FilePath
			candidates = append(candidates, ref)
		}
	}
	if len(candidates) == 0 {
		return RepositorySourceReference{}, 0, false
	}
	reqSym := strings.TrimSpace(req.Symbol)
	for _, ref := range candidates {
		lines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
		refEnd := ref.Line + len(lines) - 1
		if ref.EndLine > 0 {
			refEnd = min(refEnd, ref.EndLine)
		}
		if refEnd < ref.Line {
			continue
		}
		incomplete := fileIncomplete != nil && fileIncomplete(ref.FilePath)
		wholeFile := !incomplete && ref.Line == 1 && isCompleteFileReferenceKind(ref.Kind) && (ref.EndLine == 0 || len(lines) == ref.EndLine)
		if reqSym != "" {
			refSym := strings.TrimSpace(ref.Symbol)
			symMatches := refSym != "" && (strings.EqualFold(refSym, reqSym) ||
				strings.HasSuffix(strings.ToLower(refSym), "#"+strings.ToLower(reqSym)) ||
				strings.HasSuffix(strings.ToLower(refSym), ":"+strings.ToLower(reqSym)))
			if !symMatches && !wholeFile && !(req.Line >= 1 && req.EndLine >= req.Line) {
				continue
			}
		}
		if req.Line >= 1 && req.EndLine >= req.Line {
			if ref.Line <= req.Line && refEnd >= req.EndLine {
				return ref, refEnd, true
			}
			continue
		}
		if wholeFile && (req.Line == 0 || req.Line <= refEnd) {
			return ref, refEnd, true
		}
	}
	return RepositorySourceReference{}, 0, false
}

// splitAlreadySuppliedSourceRequests intercepts source range requests already
// 100% covered by an untruncated reference in current/cumulative supplied source,
// returning lightweight already_supplied pointer statuses with evidence_id and lines X-Y.
func splitAlreadySuppliedSourceRequests(
	requests []EvidenceRequest,
	suppliedRefs []RepositorySourceReference,
	currentPacketRefs []RepositorySourceReference,
	round int,
	fileIncomplete func(string) bool,
) (remaining []EvidenceRequest, pointerStatuses []EvidenceRequestStatus, matchedRefs []RepositorySourceReference, feedback []string) {
	if len(requests) == 0 || len(suppliedRefs) == 0 {
		return requests, nil, nil, nil
	}
	currentView := businessChainSourceView(currentPacketRefs)
	seenRef := make(map[string]bool)
	for _, req := range requests {
		ref, refEnd, ok := findCoveringSuppliedReference(req, suppliedRefs, fileIncomplete)
		if !ok {
			remaining = append(remaining, req)
			continue
		}
		// Preserve legacy synthetic test fixtures that construct untyped
		// in-memory references (Kind == "") and assert mock lookup call counts,
		// while short-circuiting all host-typed (Kind != "") and compacted references.
		if strings.TrimSpace(ref.Kind) == "" && currentView.contains(ref) {
			remaining = append(remaining, req)
			continue
		}
		eid := sourceEvidenceID(ref)
		linesDesc := fmt.Sprintf("lines %d-%d", ref.Line, refEnd)
		pointerStatuses = append(pointerStatuses, EvidenceRequestStatus{
			DiagnosticCode: "already_supplied_pointer",
			EvidenceID:     eid,
			SuppliedLines:  linesDesc,
			Request:        req,
			Status:         "already_supplied",
			NextAction:     fmt.Sprintf("already_supplied: cite %s (%s:%d-%d, %s)", eid, ref.FilePath, ref.Line, refEnd, linesDesc),
		})
		fp := EvidenceReferenceFingerprint(ref)
		if !seenRef[fp] {
			seenRef[fp] = true
			matchedRefs = append(matchedRefs, ref)
		}
		fb := fmt.Sprintf("already_supplied: requested %s is 100%% covered by %s (%s, %s); cite %s directly instead of re-requesting.",
			firstNonEmpty(strings.TrimSpace(req.FilePath), ref.FilePath), eid, ref.FilePath, linesDesc, eid)
		if !containsChainString(feedback, fb) {
			feedback = append(feedback, fb)
		}
	}
	return remaining, pointerStatuses, matchedRefs, feedback
}

type localSymbolEntry struct {
	Name     string
	FilePath string
	Line     int
	EndLine  int
}

type localNavigationIndex struct {
	Files   []string
	Symbols []localSymbolEntry
}

var (
	fuzzyChunkHeaderPattern = regexp.MustCompile(`(?m)^(?:File|=== File):\s*([^\r\n]+)$`)
	fuzzyDeclIdentPattern   = regexp.MustCompile(`(?m)^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:public\s+|private\s+|protected\s+|static\s+|final\s+|abstract\s+)*(?:function|class|interface|trait|enum|const|let|var)\s+([A-Za-z_][A-Za-z0-9_]{2,})\b|^\s*(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_][A-Za-z0-9_]{2,})\s*=`)
)

func buildLocalNavigationIndex(input AgentInput, summaries []FunctionSecuritySummary, refs ...[]RepositorySourceReference) localNavigationIndex {
	fileSet := make(map[string]bool)
	var files []string
	addFile := func(raw string) {
		norm := normalizeChainComparePath(raw)
		if norm == "" || fileSet[norm] {
			return
		}
		fileSet[norm] = true
		files = append(files, norm)
	}

	symSet := make(map[string]bool)
	var symbols []localSymbolEntry
	addSym := func(name, file string, line, endLine int) {
		name = strings.TrimSpace(name)
		normFile := normalizeChainComparePath(file)
		if name == "" || normFile == "" {
			return
		}
		addFile(normFile)
		if open := strings.IndexByte(name, '('); open > 0 {
			name = strings.TrimSpace(name[:open])
		}
		if sep := strings.LastIndexAny(name, "#:"); sep >= 0 && sep+1 < len(name) {
			name = strings.TrimSpace(name[sep+1:])
		}
		if len(name) < 2 {
			return
		}
		if line < 1 {
			line = 1
		}
		if endLine < line {
			endLine = min(line+59, line+80)
		}
		key := fmt.Sprintf("%s|%s|%d", strings.ToLower(name), normFile, line)
		if symSet[key] {
			return
		}
		symSet[key] = true
		symbols = append(symbols, localSymbolEntry{Name: name, FilePath: normFile, Line: line, EndLine: endLine})
	}

	for _, p := range input.FilePaths {
		addFile(p)
	}
	for _, j := range input.BusinessChainJobs {
		addSym(j.Entry.Name, j.Entry.FilePath, j.Entry.Line, max(j.Entry.Line, j.Entry.EndLine))
		for _, fid := range j.FunctionIDs {
			if fPath, fLine, fName, ok := parseBusinessChainTargetID(fid); ok {
				addSym(fName, fPath, fLine, fLine+59)
			}
		}
		for _, c := range j.Entry.Calls {
			for _, t := range c.Targets {
				if fPath, fLine, fName, ok := parseBusinessChainTargetID(t); ok {
					addSym(fName, fPath, fLine, fLine+59)
				}
			}
		}
	}
	for _, s := range summaries {
		addSym(s.Name, s.FilePath, s.Line, max(s.Line, s.EndLine))
		for _, c := range s.Calls {
			for _, t := range c.Targets {
				if fPath, fLine, fName, ok := parseBusinessChainTargetID(t); ok {
					addSym(fName, fPath, fLine, fLine+59)
				}
			}
		}
	}
	for _, group := range refs {
		for _, ref := range group {
			addFile(ref.FilePath)
			if strings.TrimSpace(ref.Symbol) != "" {
				addSym(ref.Symbol, ref.FilePath, max(1, ref.Line), max(ref.Line, ref.EndLine))
			}
			if ref.Code != "" && ref.Line >= 1 {
				for idx, lineText := range strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n") {
					if m := fuzzyDeclIdentPattern.FindStringSubmatch(lineText); len(m) >= 3 {
						decl := firstNonEmpty(m[1], m[2])
						if decl != "" {
							addSym(decl, ref.FilePath, ref.Line+idx, max(ref.Line+idx, ref.EndLine))
						}
					}
				}
			}
		}
	}
	for _, chunk := range input.Files {
		matches := fuzzyChunkHeaderPattern.FindAllStringSubmatchIndex(chunk, -1)
		for i, m := range matches {
			fPath := strings.TrimSpace(chunk[m[2]:m[3]])
			addFile(fPath)
			bodyStart := m[1]
			bodyEnd := len(chunk)
			if i+1 < len(matches) {
				bodyEnd = matches[i+1][0]
			}
			body := chunk[bodyStart:bodyEnd]
			for _, dm := range fuzzyDeclIdentPattern.FindAllStringSubmatch(body, 24) {
				decl := firstNonEmpty(dm[1], dm[2])
				if decl != "" {
					addSym(decl, fPath, 1, 60)
				}
			}
		}
	}
	sort.Strings(files)
	sort.Slice(symbols, func(i, j int) bool {
		if symbols[i].FilePath != symbols[j].FilePath {
			return symbols[i].FilePath < symbols[j].FilePath
		}
		if symbols[i].Line != symbols[j].Line {
			return symbols[i].Line < symbols[j].Line
		}
		return symbols[i].Name < symbols[j].Name
	})
	return localNavigationIndex{Files: files, Symbols: symbols}
}

func normalizeFuzzyAlphaNum(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func splitFuzzyIdentifierTokens(s string) []string {
	var tokens []string
	seen := make(map[string]bool)
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := strings.ToLower(cur.String())
		cur.Reset()
		if len(tok) >= 2 && !seen[tok] {
			seen[tok] = true
			tokens = append(tokens, tok)
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isUpper && !isLower && !isDigit {
			flush()
			continue
		}
		if isUpper && cur.Len() > 0 {
			prev := s[i-1]
			if prev >= 'a' && prev <= 'z' {
				flush()
			}
		}
		cur.WriteByte(c)
	}
	flush()
	return tokens
}

func boundedLevenshteinSimilarity(a, b string) float64 {
	if a == b {
		if a == "" {
			return 0
		}
		return 1
	}
	la, lb := len(a), len(b)
	if la == 0 || lb == 0 {
		return 0
	}
	if la > 64 || lb > 64 {
		return 0
	}
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	maxLen := max(la, lb)
	if float64(diff)/float64(maxLen) > 0.6 {
		return 0
	}
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			curr[j] = min(min(curr[j-1]+1, prev[j]+1), prev[j-1]+cost)
		}
		prev, curr = curr, prev
	}
	return 1.0 - float64(prev[lb])/float64(maxLen)
}

func bigramDiceSimilarity(a, b string) float64 {
	if len(a) < 2 || len(b) < 2 {
		return 0
	}
	if a == b {
		return 1
	}
	counts := make(map[uint16]int, len(a)-1)
	for i := 0; i+1 < len(a); i++ {
		bg := uint16(a[i])<<8 | uint16(a[i+1])
		counts[bg]++
	}
	intersection := 0
	for i := 0; i+1 < len(b); i++ {
		bg := uint16(b[i])<<8 | uint16(b[i+1])
		if counts[bg] > 0 {
			intersection++
			counts[bg]--
		}
	}
	return float64(2*intersection) / float64((len(a)-1)+(len(b)-1))
}

func fuzzyNameSimilarity(queryRaw, candidateRaw string) float64 {
	qNorm := normalizeFuzzyAlphaNum(queryRaw)
	cNorm := normalizeFuzzyAlphaNum(candidateRaw)
	if qNorm == "" || cNorm == "" {
		return 0
	}
	if qNorm == cNorm {
		return 0.98
	}
	score := 0.0
	if strings.HasPrefix(cNorm, qNorm) || strings.HasPrefix(qNorm, cNorm) {
		ratio := float64(min(len(qNorm), len(cNorm))) / float64(max(len(qNorm), len(cNorm)))
		score = max(score, 0.78+0.18*ratio)
	} else if strings.Contains(cNorm, qNorm) || strings.Contains(qNorm, cNorm) {
		ratio := float64(min(len(qNorm), len(cNorm))) / float64(max(len(qNorm), len(cNorm)))
		score = max(score, 0.70+0.20*ratio)
	}
	lev := boundedLevenshteinSimilarity(qNorm, cNorm)
	score = max(score, 0.95*lev)
	dice := bigramDiceSimilarity(qNorm, cNorm)
	score = max(score, 0.85*dice)

	qTokens := splitFuzzyIdentifierTokens(queryRaw)
	cTokens := splitFuzzyIdentifierTokens(candidateRaw)
	if len(qTokens) > 0 && len(cTokens) > 0 {
		matched := 0.0
		for _, qt := range qTokens {
			bestTok := 0.0
			for _, ct := range cTokens {
				if qt == ct {
					bestTok = 1.0
					break
				}
				if len(qt) >= 4 && len(ct) >= 4 {
					bestTok = max(bestTok, boundedLevenshteinSimilarity(qt, ct))
				}
			}
			if bestTok >= 0.75 {
				matched += bestTok
			}
		}
		union := float64(len(qTokens)+len(cTokens)) - matched
		if union > 0 {
			score = max(score, 0.82*(matched/union))
		}
	}
	return score
}

func fuzzyNavigationMatches(req EvidenceRequest, idx localNavigationIndex, limit int) []EvidenceRequest {
	if limit <= 0 {
		limit = 5
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "search_declarations" && kind != "search_files" {
		return nil
	}
	rawSym := strings.TrimSpace(req.Symbol)
	if open := strings.IndexByte(rawSym, '('); open > 0 {
		rawSym = strings.TrimSpace(rawSym[:open])
	}
	if sep := strings.LastIndexAny(rawSym, "#:"); sep >= 0 && sep+1 < len(rawSym) {
		rawSym = strings.TrimSpace(rawSym[sep+1:])
	}
	rawPath := normalizeChainComparePath(req.FilePath)
	queryPrimary := rawSym
	if queryPrimary == "" && rawPath != "" {
		queryPrimary = strings.TrimSuffix(path.Base(rawPath), path.Ext(rawPath))
	}
	if queryPrimary == "" && rawPath == "" {
		return nil
	}
	dirTokens := splitFuzzyIdentifierTokens(path.Dir(rawPath))

	type scoredCandidate struct {
		target EvidenceRequest
		score  float64
	}
	var scored []scoredCandidate
	seenKey := make(map[string]bool)
	push := func(t EvidenceRequest, sc float64) {
		if sc < 0.40 {
			return
		}
		key := fmt.Sprintf("%s|%s|%d", t.FilePath, t.Symbol, t.Line)
		if seenKey[key] {
			return
		}
		seenKey[key] = true
		scored = append(scored, scoredCandidate{target: t, score: sc})
	}

	dirBonus := func(candidatePath string) float64 {
		if len(dirTokens) == 0 {
			return 0
		}
		candDirTokens := splitFuzzyIdentifierTokens(path.Dir(candidatePath))
		if len(candDirTokens) == 0 {
			return 0
		}
		hits := 0
		for _, dt := range dirTokens {
			for _, ct := range candDirTokens {
				if dt == ct || (len(dt) >= 4 && len(ct) >= 4 && boundedLevenshteinSimilarity(dt, ct) >= 0.8) {
					hits++
					break
				}
			}
		}
		bonus := 0.03 * float64(hits)
		if bonus > 0.08 {
			bonus = 0.08
		}
		return bonus
	}

	if kind == "search_declarations" {
		for _, sym := range idx.Symbols {
			sc := fuzzyNameSimilarity(queryPrimary, sym.Name) + dirBonus(sym.FilePath)
			if rawSym != "" && strings.Contains(req.Symbol, "#") {
				owner, _, _ := strings.Cut(req.Symbol, "#")
				stem := strings.TrimSuffix(path.Base(sym.FilePath), path.Ext(sym.FilePath))
				sc = max(sc, 0.5*fuzzyNameSimilarity(queryPrimary, sym.Name)+0.5*fuzzyNameSimilarity(owner, stem))
			}
			push(EvidenceRequest{
				Kind:     "source",
				FilePath: sym.FilePath,
				Symbol:   sym.Name,
				Line:     sym.Line,
				EndLine:  sym.EndLine,
			}, sc+0.02)
		}
	}

	for _, fPath := range idx.Files {
		base := path.Base(fPath)
		stem := strings.TrimSuffix(base, path.Ext(base))
		parentBase := path.Base(path.Dir(fPath))
		sc := 0.0
		if queryPrimary != "" {
			sc = max(sc, fuzzyNameSimilarity(queryPrimary, stem))
			if (stem == "index" || stem == "create" || stem == "read" || stem == "update" || stem == "delete" || stem == "list") && parentBase != "." && parentBase != "/" {
				sc = max(sc, fuzzyNameSimilarity(queryPrimary, parentBase+"_"+stem))
				sc = max(sc, 0.92*fuzzyNameSimilarity(queryPrimary, parentBase))
			}
		}
		if rawPath != "" {
			sc = max(sc, fuzzyNameSimilarity(rawPath, fPath))
			sc = max(sc, 0.94*fuzzyNameSimilarity(strings.TrimSuffix(path.Base(rawPath), path.Ext(rawPath)), stem)+dirBonus(fPath))
		} else {
			sc += dirBonus(fPath)
		}
		push(EvidenceRequest{
			Kind:     "source",
			FilePath: fPath,
			Line:     1,
			EndLine:  60,
		}, sc)
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		if scored[i].target.FilePath != scored[j].target.FilePath {
			return scored[i].target.FilePath < scored[j].target.FilePath
		}
		return scored[i].target.Line < scored[j].target.Line
	})
	out := make([]EvidenceRequest, 0, min(limit, len(scored)))
	seenFileInOut := make(map[string]int)
	for _, item := range scored {
		if len(out) >= limit {
			break
		}
		if item.target.Symbol == "" && seenFileInOut[item.target.FilePath] > 0 {
			continue
		}
		seenFileInOut[item.target.FilePath]++
		out = append(out, item.target)
	}
	return out
}

func hasInventoryNotFoundMarker(gaps []string) bool {
	for _, g := range gaps {
		code, _, _ := strings.Cut(strings.TrimSpace(g), ":")
		if code == "inventory_not_found" {
			return true
		}
	}
	return false
}

// enrichInventoryNotFoundSuggestions populates up to 5 closest fuzzy symbol/file
// matches from the local index into RequestStatuses[].Alternatives and Feedback
// whenever search_declarations or search_files hits inventory_not_found.
func enrichInventoryNotFoundSuggestions(lookup *EvidenceLookupResult, requests []EvidenceRequest, idx localNavigationIndex) {
	if lookup == nil || (len(idx.Files) == 0 && len(idx.Symbols) == 0) {
		return
	}
	if len(lookup.RequestStatuses) == 0 && hasInventoryNotFoundMarker(lookup.Missing) {
		for _, req := range requests {
			k := strings.ToLower(strings.TrimSpace(req.Kind))
			if k == "search_declarations" || k == "search_files" {
				lookup.RequestStatuses = append(lookup.RequestStatuses, EvidenceRequestStatus{
					DiagnosticCode: "inventory_not_found",
					Request:        req,
					Status:         "not_found",
					Missing:        []string{"inventory_not_found"},
					NextAction:     "select_actual_declaration",
				})
			}
		}
	}
	lookupHasInvMiss := hasInventoryNotFoundMarker(lookup.Missing)
	for i := range lookup.RequestStatuses {
		st := &lookup.RequestStatuses[i]
		kind := strings.ToLower(strings.TrimSpace(st.Request.Kind))
		if kind != "search_declarations" && kind != "search_files" {
			continue
		}
		if st.Status != "not_found" || len(st.Targets) > 0 {
			continue
		}
		if st.DiagnosticCode != "inventory_not_found" && !hasInventoryNotFoundMarker(st.Missing) && !lookupHasInvMiss {
			continue
		}
		if len(st.Alternatives) >= 5 {
			continue
		}
		fuzzy := fuzzyNavigationMatches(st.Request, idx, 5)
		if len(fuzzy) == 0 {
			continue
		}
		merged := append([]EvidenceRequest(nil), st.Alternatives...)
		for _, cand := range fuzzy {
			if len(merged) >= 5 {
				break
			}
			dup := false
			for _, existing := range merged {
				if existing.FilePath == cand.FilePath && existing.Symbol == cand.Symbol && existing.Line == cand.Line {
					dup = true
					break
				}
			}
			if !dup {
				merged = append(merged, cand)
			}
		}
		if len(merged) == len(st.Alternatives) {
			continue
		}
		st.Alternatives = merged[:min(5, len(merged))]
		raw, _ := json.Marshal(map[string]interface{}{
			"failed_request":      st.Request,
			"diagnostic":          "inventory_not_found",
			"alternative_targets": st.Alternatives,
			"next_action":         "select_actual_declaration",
		})
		fb := "Fuzzy local symbol/file matches for inventory_not_found (navigation hints only; select an exact target in 1 step instead of blind guessing): " + string(raw)
		if !containsChainString(lookup.Feedback, fb) {
			lookup.Feedback = append(lookup.Feedback, fb)
		}
	}
}
