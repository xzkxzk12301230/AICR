package scan

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// Deterministic evidence prefetch: a host-side "round zero" of evidence
// recovery before the Analyzer is asked anything. Production scans showed most
// unresolved candidates hit the recovery round limit because the model asked
// for the enclosing function, the caller, the node functions or the global
// auth configuration one request at a time. Those are predictable from the
// candidate itself, so they are fetched up front; the model only requests what
// is still missing.
const (
	evidencePrefetchVersion       = "evidence-prefetch-v1"
	maxPrefetchReferences         = 12
	maxPrefetchCallers            = 3
	maxPrefetchReferenceLines     = 120
	maxPrefetchCallSitesPerSymbol = 64
)

type prefetchCallSite struct {
	path string
	line int
}

type evidencePrefetcher struct {
	root     string
	files    []string
	resolver *repositoryEvidenceResolver
	profile  ai.DefenseProfile
	// summaries supplies callees whose parameters reach a sink or the return
	// value (nil disables callee prefetch).
	summaries *calleeSummarizer

	callOnce  sync.Once
	callSites map[string][]prefetchCallSite
	cache     sync.Map // finding key -> []ai.RepositorySourceReference
	stats     struct {
		sync.Mutex
		findings, references int
	}
}

func newEvidencePrefetcher(root string, files []string, resolver *repositoryEvidenceResolver, profile ai.DefenseProfile) *evidencePrefetcher {
	return &evidencePrefetcher{root: root, files: files, resolver: resolver, profile: profile}
}

var prefetchCallPattern = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\(`)

// buildCallSites indexes call sites for languages without the Java/PHP
// semantic index (JS/TS, Python, Go, C#, Ruby).
func (p *evidencePrefetcher) buildCallSites() {
	p.callSites = map[string][]prefetchCallSite{}
	for _, file := range p.files {
		rel := relativeDisplayPath(p.root, file)
		switch securityModelLanguage(rel) {
		case "javascript", "python", "go", "csharp", "ruby":
		default:
			continue
		}
		if ai.IsNonProductionPath(rel) || isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		raw, reason := readAuditableSource(file)
		if reason != "" || len(raw) > 2<<20 {
			continue
		}
		masked := strings.Split(sinkCodeMask(string(raw)), "\n")
		for number, line := range masked {
			for _, match := range prefetchCallPattern.FindAllStringSubmatch(line, -1) {
				name := match[1]
				if len(name) < 3 || prefetchKeyword(name) {
					continue
				}
				if sites := p.callSites[name]; len(sites) < maxPrefetchCallSitesPerSymbol {
					p.callSites[name] = append(sites, prefetchCallSite{path: rel, line: number + 1})
				}
			}
		}
	}
}

func prefetchKeyword(name string) bool {
	switch name {
	case "if", "for", "while", "switch", "catch", "function", "return", "typeof", "require", "import", "print", "len", "make", "append", "func", "super", "this", "new":
		return true
	}
	return false
}

func prefetchFindingKey(f ai.FindingInput) string {
	return fmt.Sprintf("%s|%d|%s|%s|%d", normalizeRelativePath(f.FilePath), f.LineNumber, f.CWE, f.Title, len(f.ChainNodes))
}

// prefetch merges standard evidence into each finding. It runs after the
// semantic-index preparation, which rebuilds RepositoryEvidence from scratch.
func (p *evidencePrefetcher) prefetch(ctx context.Context, findings []ai.FindingInput) []ai.FindingInput {
	for i := range findings {
		if ctx.Err() != nil {
			break
		}
		key := prefetchFindingKey(findings[i])
		var refs []ai.RepositorySourceReference
		if cached, ok := p.cache.Load(key); ok {
			refs = cached.([]ai.RepositorySourceReference)
		} else {
			refs = p.referencesFor(ctx, findings[i])
			p.cache.Store(key, refs)
			p.stats.Lock()
			if len(refs) > 0 {
				p.stats.findings++
				p.stats.references += len(refs)
			}
			p.stats.Unlock()
		}
		findings[i].RepositoryEvidence = mergePrefetchedReferences(findings[i].RepositoryEvidence, refs)
	}
	return findings
}

func mergePrefetchedReferences(evidence *ai.RepositoryEvidence, refs []ai.RepositorySourceReference) *ai.RepositoryEvidence {
	if len(refs) == 0 {
		return evidence
	}
	if evidence == nil {
		evidence = &ai.RepositoryEvidence{Version: evidencePrefetchVersion}
	} else {
		copyEvidence := *evidence
		copyEvidence.References = append([]ai.RepositorySourceReference(nil), evidence.References...)
		evidence = &copyEvidence
	}
	seen := map[string]bool{}
	for _, ref := range evidence.References {
		seen[ai.EvidenceReferenceFingerprint(ref)] = true
	}
	for _, ref := range refs {
		if key := ai.EvidenceReferenceFingerprint(ref); !seen[key] {
			seen[key] = true
			evidence.References = append(evidence.References, ref)
		}
	}
	return evidence
}

func (p *evidencePrefetcher) referencesFor(ctx context.Context, f ai.FindingInput) []ai.RepositorySourceReference {
	var refs []ai.RepositorySourceReference
	add := func(items ...ai.RepositorySourceReference) {
		for _, ref := range items {
			if len(refs) >= maxPrefetchReferences {
				return
			}
			if strings.TrimSpace(ref.Code) == "" || ref.Line < 1 {
				continue
			}
			refs = append(refs, ref)
		}
	}
	category := securityModelCategoryForFinding(models.Finding{CWE: f.CWE, Title: f.Title, Category: f.Category, VulnerabilityType: f.VulnerabilityType, Description: f.Description})
	// 1. Enclosing function of the candidate and of every chain node.
	locations := []prefetchCallSite{{path: normalizeRelativePath(f.FilePath), line: f.LineNumber}}
	for _, node := range f.ChainNodes {
		if node.Line > 0 {
			locations = append(locations, prefetchCallSite{path: normalizeRelativePath(firstNonEmpty(node.FilePath, f.FilePath)), line: node.Line})
		}
	}
	seenFunctions := map[string]bool{}
	var primary FunctionSource
	for index, location := range locations {
		function, ok := p.enclosingFunction(location.path, location.line)
		if !ok {
			continue
		}
		key := fmt.Sprintf("%s:%d", location.path, function.StartLine)
		if seenFunctions[key] {
			continue
		}
		seenFunctions[key] = true
		if index == 0 {
			primary = function
		}
		add(ai.RepositorySourceReference{Kind: "prefetch_function_source", Symbol: function.Name, FilePath: location.path, Line: function.StartLine, EndLine: function.EndLine, FocusLine: location.line, Code: function.Code, Applicability: "host-prefetched enclosing function of the candidate or a cited chain node; verify the exact statements"})
	}
	// 2. Callers of the candidate's function (languages without the semantic index).
	if primary.Name != "" && securityModelLanguage(f.FilePath) != "java" && securityModelLanguage(f.FilePath) != "php" {
		add(p.callerReferences(primary)...)
	}
	// 2b. Callees whose parameters reach a sink or the return value, with a
	// host-derived taint summary (computed once per function and scan).
	if p.summaries != nil && primary.Code != "" {
		add(p.summaries.calleeReferences(normalizeRelativePath(f.FilePath), primary)...)
	}
	// 3. Category-specific configuration through the existing resolver.
	if p.resolver != nil {
		var requests []ai.EvidenceRequest
		switch category {
		case "authorization", "object_authorization", "function_authorization", "authentication", "role_escalation":
			requests = append(requests, ai.EvidenceRequest{Kind: "global_auth_config"}, ai.EvidenceRequest{Kind: "tenant_plugin"})
		case "sql_injection":
			if primary.Name != "" && securityModelLanguage(f.FilePath) == "java" {
				requests = append(requests, ai.EvidenceRequest{Kind: "mapper_query", Symbol: primary.Name})
			}
		}
		if len(requests) > 0 {
			result := p.resolver.resolve(ctx, f, requests)
			for _, ref := range result.References {
				ref.Applicability = firstNonEmpty(ref.Applicability, "host-prefetched configuration; verify it covers this route/statement")
				add(ref)
			}
		}
	}
	// 4. Located defense-profile facts for this category, as source references
	// a reviewer can cite exactly.
	add(p.defenseReferences(category)...)
	return refs
}

func (p *evidencePrefetcher) lines(path string) ([]string, bool) {
	if p.resolver != nil {
		source := p.resolver.source(path)
		if source.reason == "" && source.code != "" {
			return strings.Split(strings.ReplaceAll(source.code, "\r\n", "\n"), "\n"), true
		}
		return nil, false
	}
	file, ok := resolveFindingPath(p.root, path)
	if !ok {
		return nil, false
	}
	raw, reason := readAuditableSource(file)
	if reason != "" {
		return nil, false
	}
	return strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n"), true
}

func (p *evidencePrefetcher) enclosingFunction(path string, line int) (FunctionSource, bool) {
	if line < 1 {
		return FunctionSource{}, false
	}
	lines, ok := p.lines(path)
	if !ok || line > len(lines) {
		return FunctionSource{}, false
	}
	function := extractCompleteFunctionSource(path, strings.Join(lines, "\n"), 1, line, true)
	if function.Status != "complete" || function.StartLine < 1 {
		return FunctionSource{}, false
	}
	codeLines := strings.Split(function.Code, "\n")
	if function.EndLine < function.StartLine {
		function.EndLine = function.StartLine + len(codeLines) - 1
	}
	if len(codeLines) > maxPrefetchReferenceLines {
		// Keep a window around the focus instead of an unbounded function.
		start := max(0, line-function.StartLine-maxPrefetchReferenceLines/2)
		end := min(len(codeLines), start+maxPrefetchReferenceLines)
		function.Code = strings.Join(codeLines[start:end], "\n")
		function.StartLine += start
		function.EndLine = function.StartLine + (end - start) - 1
	}
	if function.Name == "" {
		function.Name = inferredCallName(codeLines[0])
	}
	if idx := strings.LastIndexAny(function.Name, ".:"); idx >= 0 {
		function.Name = function.Name[idx+1:]
	}
	return function, true
}

func (p *evidencePrefetcher) callerReferences(function FunctionSource) []ai.RepositorySourceReference {
	p.callOnce.Do(p.buildCallSites)
	var refs []ai.RepositorySourceReference
	for _, site := range p.callSites[function.Name] {
		if len(refs) >= maxPrefetchCallers {
			break
		}
		lines, ok := p.lines(site.path)
		if !ok || site.line > len(lines) {
			continue
		}
		// Skip the declaration itself.
		if looksLikeFunctionDeclaration(lines[site.line-1]) || strings.Contains(lines[site.line-1], "function "+function.Name) || strings.Contains(lines[site.line-1], "def "+function.Name) || strings.Contains(lines[site.line-1], "func "+function.Name) {
			continue
		}
		caller, ok := p.enclosingFunction(site.path, site.line)
		if !ok {
			start := max(1, site.line-8)
			end := min(len(lines), site.line+8)
			caller = FunctionSource{Code: strings.Join(lines[start-1:end], "\n"), StartLine: start, EndLine: end}
		}
		refs = append(refs, ai.RepositorySourceReference{Kind: "prefetch_caller_source", Symbol: function.Name, FilePath: site.path, Line: caller.StartLine, EndLine: caller.EndLine, FocusLine: site.line, Code: caller.Code, Applicability: "host-prefetched call site of the candidate function (name match); verify the receiver/import binds to this function"})
	}
	return refs
}

var prefetchEvidenceLocation = regexp.MustCompile(`^(.+?):(\d+):`)

func (p *evidencePrefetcher) defenseReferences(category string) []ai.RepositorySourceReference {
	if category == "" || len(p.profile.Facts) == 0 {
		return nil
	}
	var refs []ai.RepositorySourceReference
	for _, fact := range p.profile.Facts {
		if fact.Kind != "defense" && fact.Kind != "disabled_defense" {
			continue
		}
		relevant := false
		for _, item := range fact.Categories {
			if item == category || (category == "object_authorization" && item == "authorization") {
				relevant = true
			}
		}
		if !relevant {
			continue
		}
		for _, evidence := range fact.Evidence {
			match := prefetchEvidenceLocation.FindStringSubmatch(evidence)
			if match == nil {
				continue
			}
			line, _ := strconv.Atoi(match[2])
			lines, ok := p.lines(match[1])
			if !ok || line < 1 || line > len(lines) {
				continue
			}
			start, end := max(1, line-3), min(len(lines), line+6)
			refs = append(refs, ai.RepositorySourceReference{Kind: "global_defense", Symbol: fact.ID, FilePath: match[1], Line: start, EndLine: end, FocusLine: line, Code: strings.Join(lines[start-1:end], "\n"), Applicability: "project-wide " + fact.Kind + " located by the defense profile; applies only if its registration covers this path"})
			if len(refs) >= 3 {
				return refs
			}
		}
	}
	return refs
}

func (p *evidencePrefetcher) withCalleeSummaries(library *securityModelLibrary) *evidencePrefetcher {
	p.summaries = newCalleeSummarizer(p.root, p.files, library)
	return p
}

func (p *evidencePrefetcher) Stats() map[string]int {
	p.stats.Lock()
	defer p.stats.Unlock()
	stats := map[string]int{"findings_enriched": p.stats.findings, "references_added": p.stats.references}
	if p.summaries != nil {
		stats["function_summaries"] = p.summaries.count()
	}
	return stats
}

// composeFindingEvidencePreparers runs preparers in order (index first).
func composeFindingEvidencePreparers(preparers ...func(context.Context, []ai.FindingInput) []ai.FindingInput) func(context.Context, []ai.FindingInput) []ai.FindingInput {
	return func(ctx context.Context, findings []ai.FindingInput) []ai.FindingInput {
		for _, prepare := range preparers {
			if prepare == nil {
				continue
			}
			prepared := prepare(ctx, findings)
			if len(prepared) == len(findings) {
				findings = prepared
			}
		}
		return findings
	}
}
