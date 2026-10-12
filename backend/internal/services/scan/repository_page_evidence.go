package scan

import (
	"context"
	"path"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

const vueURLReviewInstruction = "Vue escapes text interpolations, not URL protocols. A dynamic :href/:src is not itself a vulnerability: trace the exact value from its producer to an actual navigation/HTML sink. For Inertia props inspect the matching Inertia::render controller and ViewHelper; named route() URLs or fixed local links are not arbitrary attacker-controlled schemes unless source proves an override. An axios.get URL is a request target, not an executable href sink. Do not invent a template sink from a script-only excerpt. Text escaping alone does not neutralize a genuinely attacker-controlled javascript: link; retain real persistent URL-to-navigation flows for verification."

func configurationScopeLabel(symbol string) bool {
	switch strings.ToLower(strings.TrimSpace(symbol)) {
	case "", "auth", "authorization", "authentication", "permission", "permissions", "security", "tenant", "middleware":
		return true
	}
	return false
}

func jsHasModuleExport(code string) bool {
	t, _ := lexSemanticSource(code)
	for i := 0; i+3 < len(t); i++ {
		if t[i].text == "module" && t[i+1].text == "." && t[i+2].text == "exports" && t[i+3].text == "=" {
			return true
		}
	}
	return false
}

// Only an exact unique basename within the SAME resources/js tree can
// correct a component path. Ambiguity and unrelated apps stay unresolved.
func (r *repositoryEvidenceResolver) correctSelectedComponentRequest(q ai.EvidenceRequest) (ai.EvidenceRequest, bool) {
	p := normalizeRelativePath(q.FilePath)
	if q.Kind != "source" || !strings.EqualFold(path.Ext(p), ".vue") || strings.Contains(p, "..") {
		return q, false
	}
	if _, exists := r.allowed[p]; exists {
		return q, false
	}
	prefix, _, ok := strings.Cut(p, "/resources/js/")
	if !ok {
		return q, false
	}
	var found string
	for actual := range r.allowed {
		if strings.HasPrefix(actual, prefix+"/resources/js/") && strings.EqualFold(path.Base(p), path.Base(actual)) {
			if found != "" {
				return q, false
			}
			found = actual
		}
	}
	if found == "" {
		return q, false
	}
	q.FilePath, q.Symbol, q.Line, q.EndLine = found, "", 0, 0
	return q, true
}

// Cache a literal page->server-method index once per immutable scan. No
// guessed controller names or global scans per candidate, and no promise
// that a rendered prop is safe merely because it came from the server.
func (r *repositoryEvidenceResolver) inertiaPageMethods(ctx context.Context) map[string][]string {
	if cached, ok := r.cache.Load("@inertia_page_methods"); ok {
		return cached.(map[string][]string)
	}
	pages := map[string][]string{}
	for _, m := range r.index.sortedMethods() {
		if ctx.Err() != nil {
			return nil
		}
		if m.class.source.language != "php" || m.body < 0 {
			continue
		}
		s, t := m.class.source, m.class.source.tokens
		for i := m.body + 1; i+4 < m.end; i++ {
			// Inertia facade aliases are resolved through actual PHP use imports.
			if t[i].kind != "identifier" || t[i+1].text != "::" || t[i+2].text != "render" || t[i+3].text != "(" || t[i+4].kind != "literal" {
				continue
			}
			if r.index.qualifyType(s, t[i].text) != "Inertia\\Inertia" {
				continue
			}
			literal := t[i+4].text
			if len(literal) < 2 || strings.ContainsAny(literal, "$\\") {
				continue
			}
			component := literal[1 : len(literal)-1]
			if component == "" || strings.Contains(component, "..") || strings.HasPrefix(component, "/") {
				continue
			}
			// A component must actually be selected in this Laravel application.
			prefix, _, ok := strings.Cut(s.path, "/app/")
			if !ok {
				if !strings.HasPrefix(s.path, "app/") {
					continue
				}
				prefix = ""
			}
			p := path.Join(prefix, "resources/js/Pages", component+".vue")
			if _, selected := r.allowed[p]; selected {
				pages[p] = appendUniqueString(pages[p], m.id)
			}
		}
	}
	actual, _ := r.cache.LoadOrStore("@inertia_page_methods", pages)
	return actual.(map[string][]string)
}

func (r *repositoryEvidenceResolver) inertiaPageEvidence(ctx context.Context, page string) []ai.RepositorySourceReference {
	page = normalizeRelativePath(page)
	if !strings.HasSuffix(page, ".vue") {
		return nil
	}
	var refs []ai.RepositorySourceReference
	for _, id := range r.inertiaPageMethods(ctx)[page] {
		m := r.index.methods[id]
		if m == nil {
			continue
		}
		refs = append(refs, ai.RepositorySourceReference{Kind: "inertia_page_producer", Symbol: m.id, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, Code: semanticMethodSource(m), Applicability: "literal Inertia page rendering source; verify prop keys, route-generated URLs, overrides and actual data provenance; not a safety verdict"})
		if e := r.index.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line}); e != nil {
			refs = append(refs, e.References...)
		}
	}
	return refs
}

// Anonymous Java members are deliberately not call-graph targets. They are
// nevertheless readable source. Resolve an exact unique declaration within
// the requested file without claiming that an anonymous instance is invoked.
func (r *repositoryEvidenceResolver) unindexedDeclarationSource(q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if q.Kind != "service_callee" || q.Symbol == "" {
		return nil
	}
	p := normalizeRelativePath(q.FilePath)
	s := r.index.sources[p]
	if s == nil || s.language != "java" {
		return nil
	}
	for _, m := range r.index.methodsByFile[p] {
		if evidenceSymbolMatches(q.Symbol, m) {
			return nil
		}
	}
	t := s.tokens
	var refs []ai.RepositorySourceReference
	for i := 1; i+1 < len(t); i++ {
		if t[i].text != q.Symbol || t[i].kind != "identifier" || t[i-1].kind != "identifier" || t[i-1].text == "new" || t[i-1].text == "return" || t[i+1].text != "(" || t[i+1].pair < 0 {
			continue
		}
		after := t[i+1].pair + 1
		if after < len(t) && t[after].text == "throws" {
			for after < len(t) && t[after].text != "{" && t[after].text != ";" {
				after++
			}
		}
		if after >= len(t) || t[after].text != "{" || t[after].pair <= after {
			continue
		}
		start := i - 1
		for start > 0 && t[start-1].text != ";" && t[start-1].text != "{" && t[start-1].text != "}" {
			start--
		}
		end := t[after].pair
		lines := strings.Split(s.code, "\n")
		refs = append(refs, ai.RepositorySourceReference{Kind: "unindexed_declaration_source", Symbol: q.Symbol, FilePath: p, Line: t[start].line, EndLine: t[end].line, Code: strings.Join(lines[t[start].line-1:t[end].line], "\n"), Applicability: "exact unique local declaration source only; nested/anonymous receiver and runtime invocation remain unresolved, not a proven call-graph edge or active defense"})
	}
	if len(refs) != 1 {
		return nil
	}
	return refs
}
