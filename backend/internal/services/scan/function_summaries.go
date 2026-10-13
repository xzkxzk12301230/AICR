package scan

import (
	"fmt"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/services/ai"
)

// Function taint summaries: for each parameter of a function, which sinks of
// the security model library it reaches inside the function (with or without
// a category sanitizer on the way) and whether it reaches a return statement.
// A summary is computed once per function and scan and reused by every
// candidate whose function calls it. Production scans spent most evidence
// rounds on the model asking for one callee at a time; the prefetcher now
// supplies callees whose parameters reach a sink or the return value, with
// the summary as a located hint. Summaries are intra-procedural and
// name-resolved: hints for the reviewer, never proof.
const functionSummaryVersion = "function-summary-v1"

const (
	maxSummaryCallees = 3
	maxSummaryFlows   = 8
)

type functionTaintFlow struct {
	Parameter string   `json:"parameter"`
	To        string   `json:"to"` // sink:<category> | return
	Line      int      `json:"line"`
	Sanitized []string `json:"sanitized,omitempty"`
}

type functionTaintSummary struct {
	Function   string              `json:"function"`
	File       string              `json:"file"`
	Line       int                 `json:"line"`
	EndLine    int                 `json:"end_line"`
	Parameters []string            `json:"parameters"`
	Flows      []functionTaintFlow `json:"flows"`
}

func (s functionTaintSummary) render() string {
	if len(s.Flows) == 0 {
		return ""
	}
	var parts []string
	for _, flow := range s.Flows {
		target := "the return value"
		if category, ok := strings.CutPrefix(flow.To, "sink:"); ok {
			target = category + " sink"
		}
		text := fmt.Sprintf("parameter %s reaches %s at line %d", flow.Parameter, target, flow.Line)
		if len(flow.Sanitized) > 0 {
			text += " through sanitizer " + strings.Join(flow.Sanitized, ",")
		} else if flow.To != "return" {
			text += " with no category sanitizer"
		}
		parts = append(parts, text)
	}
	return fmt.Sprintf("host-derived summary of %s (%s, intra-procedural, name-resolved; verify the call binds here): %s", s.Function, functionSummaryVersion, strings.Join(parts, "; "))
}

// summaryParameters extracts parameter names from a function header: name
// first for Go/TypeScript/Python/Rust/Kotlin ("name type", "name: type"),
// name last for Java/C#/C/PHP ("Type name").
func summaryParameters(file, header string) []string {
	language := securityModelLanguage(file)
	open := strings.Index(header, "(")
	if language == "go" && strings.HasPrefix(strings.TrimSpace(header), "func (") {
		// Skip the method receiver: func (s *S) Name(params) ...
		if receiverEnd := strings.Index(header, ")"); receiverEnd > open {
			if next := strings.Index(header[receiverEnd+1:], "("); next >= 0 {
				open = receiverEnd + 1 + next
			}
		}
	}
	close := matchingParen(header, open)
	if open < 0 || close <= open {
		return nil
	}
	var names []string
	depth, start := 0, open+1
	segments := []string{}
	for i := open + 1; i < close; i++ {
		switch header[i] {
		case '(', '<', '[', '{':
			depth++
		case ')', '>', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				segments = append(segments, header[start:i])
				start = i + 1
			}
		}
	}
	segments = append(segments, header[start:close])
	for _, segment := range segments {
		segment = strings.TrimSpace(strings.SplitN(segment, "=", 2)[0])
		identifiers := chainIdentifierPattern.FindAllString(segment, -1)
		var filtered []string
		for _, identifier := range identifiers {
			switch identifier {
			case "final", "const", "mut", "ref", "out", "in", "params", "this", "self", "cls", "readonly", "public", "private", "protected", "var", "let", "val":
				continue
			}
			filtered = append(filtered, identifier)
		}
		if len(filtered) == 0 {
			continue
		}
		name := filtered[len(filtered)-1]
		switch {
		case strings.Contains(segment, ":") && language != "php":
			name = filtered[0]
		case language == "go" || language == "python" || language == "ruby":
			name = filtered[0]
		}
		names = append(names, strings.TrimLeft(name, "$&*"))
	}
	return names
}

func matchingParen(text string, open int) int {
	if open < 0 {
		return -1
	}
	depth := 0
	for i := open; i < len(text); i++ {
		switch text[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// summarizeFunction walks the body statement by statement per parameter and,
// for sinks, once per sink category so category sanitizers applied in an
// earlier assignment (safe = basename(name)) are honored.
func summarizeFunction(checker *chainProofChecker, file string, start, end int, name string) functionTaintSummary {
	summary := functionTaintSummary{Function: name, File: file, Line: start, EndLine: end}
	lines, ok := checker.lines(file)
	if !ok || start < 1 || end > len(lines) || end < start {
		return summary
	}
	// The header ends where the parameter list closes.
	headerEnd, depth, opened := start, 0, false
	for ; headerEnd <= end; headerEnd++ {
		for _, c := range lines[headerEnd-1] {
			switch c {
			case '(':
				depth++
				opened = true
			case ')':
				depth--
			}
		}
		if opened && depth <= 0 {
			break
		}
	}
	if headerEnd > end {
		return summary
	}
	summary.Parameters = summaryParameters(file, strings.Join(lines[start-1:headerEnd], " "))
	sinkCategories := map[int][]string{}
	var categories []string
	for number := headerEnd + 1; number <= end; number++ {
		if checker.library == nil || isCommentOnlySourceLine(lines[number-1]) {
			continue
		}
		for _, category := range checker.library.matchingSinks(file, lines[number-1]) {
			sinkCategories[number] = append(sinkCategories[number], category)
			if !stringSliceContainsFold(categories, category) {
				categories = append(categories, category)
			}
		}
	}
	for _, parameter := range summary.Parameters {
		// Return flow: plain propagation.
		state := &chainTaintState{tainted: map[string]bool{}, sanitized: map[string]bool{}}
		state.add(parameter)
		for number := headerEnd + 1; number <= end; number++ {
			trimmed := strings.TrimSpace(lines[number-1])
			if (strings.HasPrefix(trimmed, "return ") || strings.HasPrefix(trimmed, "return(")) && chainUsesTaint(trimmed, state.tainted) {
				summary.Flows = append(summary.Flows, functionTaintFlow{Parameter: parameter, To: "return", Line: number})
				break
			}
			checker.step(file, "", lines[number-1], state)
		}
		// Sink flows: one category-aware walk per sink category.
		for _, category := range categories {
			state := &chainTaintState{tainted: map[string]bool{}, sanitized: map[string]bool{}}
			state.add(parameter)
			for number := headerEnd + 1; number <= end && len(summary.Flows) < maxSummaryFlows; number++ {
				line := lines[number-1]
				if stringSliceContainsFold(sinkCategories[number], category) {
					stripped, sanitizers := checker.stripSanitizedCalls(file, category, line)
					if chainUsesTaint(stripped, state.tainted) {
						summary.Flows = append(summary.Flows, functionTaintFlow{Parameter: parameter, To: "sink:" + category, Line: number})
						break
					}
					if chainUsesTaint(line, state.tainted) || chainUsesTaint(line, state.sanitized) {
						for _, id := range state.sanitizers {
							sanitizers = appendUniqueString(sanitizers, id)
						}
						summary.Flows = append(summary.Flows, functionTaintFlow{Parameter: parameter, To: "sink:" + category, Line: number, Sanitized: sanitizers})
						break
					}
				}
				checker.step(file, category, line, state)
			}
		}
	}
	if len(summary.Flows) > maxSummaryFlows {
		summary.Flows = summary.Flows[:maxSummaryFlows]
	}
	return summary
}

// calleeSummarizer resolves callees by name and caches their summaries.
type calleeSummarizer struct {
	mu        sync.Mutex
	builder   *entrySliceBuilder
	checker   *chainProofChecker
	summaries map[string]functionTaintSummary
}

func newCalleeSummarizer(root string, files []string, library *securityModelLibrary) *calleeSummarizer {
	checker := newChainProofChecker(root, library)
	return &calleeSummarizer{builder: newEntrySliceBuilder(root, files, nil), checker: checker, summaries: map[string]functionTaintSummary{}}
}

// calleeReferences returns source references for callees of function whose
// parameters reach a sink or the return value.
func (s *calleeSummarizer) calleeReferences(file string, function FunctionSource) []ai.RepositorySourceReference {
	switch securityModelLanguage(file) {
	case "java", "kotlin", "php", "":
		return nil // the typed semantic index already supplies these
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var refs []ai.RepositorySourceReference
	seen := map[string]bool{}
	for _, match := range prefetchCallPattern.FindAllStringSubmatch(sinkCodeMask(function.Code), -1) {
		if len(refs) >= maxSummaryCallees {
			break
		}
		name := match[1]
		if len(name) < 3 || prefetchKeyword(name) || name == function.Name || seen[name] {
			continue
		}
		seen[name] = true
		callee, ok := s.builder.resolveByName(name, file)
		if !ok || callee.start < 1 {
			continue
		}
		key := fmt.Sprintf("%s:%d", callee.file, callee.start)
		summary, cached := s.summaries[key]
		if !cached {
			summary = summarizeFunction(s.checker, callee.file, callee.start, callee.end, firstNonEmpty(callee.name, name))
			s.summaries[key] = summary
		}
		text := summary.render()
		if text == "" {
			continue
		}
		refs = append(refs, ai.RepositorySourceReference{Kind: "prefetch_callee_source", Symbol: name, FilePath: callee.file, Line: callee.start, EndLine: callee.end, Code: callee.code, Applicability: text})
	}
	return refs
}

func (s *calleeSummarizer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.summaries)
}
