package scan

import (
	"context"
	"path"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Correct only an exact unique declared symbol. Never fuzzy-match a guessed
// filename or escape the immutable selection based on model instructions.
func (r *repositoryEvidenceResolver) correctMissingRequest(q ai.EvidenceRequest) (ai.EvidenceRequest, bool) {
	if strings.TrimSpace(q.FilePath) == "" {
		return q, false
	}
	p := normalizeRelativePath(q.FilePath)
	if p == "" || q.Symbol == "" || strings.HasPrefix(p, "../") || strings.Contains(p, ":") || strings.HasPrefix(p, "/") {
		return q, false
	}
	if _, ok := r.allowed[p]; ok {
		// An unqualified source symbol names something in this exact file.
		// A same-named service method must not replace a requested controller;
		// return the file's real declaration inventory when the label is wrong.
		if q.Kind == "source" {
			return q, false
		}
		if strings.EqualFold(path.Ext(p), ".xml") && (q.Kind == "mapper_query" || q.Kind == "persistence_mapping") {
			return q, false // XML statement scope must not redirect to another mapper's Java declaration.
		}
		for _, m := range r.index.methodsByFile[p] {
			if evidenceSymbolMatches(q.Symbol, m) {
				return q, false
			}
		}
		for _, b := range r.index.bindings {
			if b.path == p && b.symbol == q.Symbol {
				return q, false
			}
		}
	}
	paths := map[string]bool{}
	for _, m := range r.index.sortedMethods() {
		if logicModuleForPath(p) != logicModuleForPath(m.class.source.path) {
			continue
		}
		if evidenceSymbolMatches(q.Symbol, m) || q.Symbol == m.class.qualified {
			paths[m.class.source.path] = true
		}
	}
	if len(paths) != 1 {
		return q, false
	}
	for actual := range paths {
		if _, ok := r.allowed[actual]; ok {
			q.FilePath = actual
			q.Line, q.EndLine = 0, 0 // the guessed file's coordinates do not apply
			return q, true
		}
	}
	return q, false
}

// On an invented endpoint path return actual module-local routing/config
// sources. Absence from the inventory is not an authorization defense.
func (r *repositoryEvidenceResolver) missingPathContext(ctx context.Context, f ai.FindingInput, add func(ai.RepositorySourceReference)) {
	p := normalizeRelativePath(f.FilePath)
	module := path.Dir(p) + "/"
	if module == "./" {
		module = ""
	}
	if i := strings.Index(p, "/src/"); i >= 0 {
		module = p[:i+1]
	}
	var paths []string
	for p := range r.allowed {
		if !strings.HasPrefix(p, module) {
			continue
		}
		base := strings.ToLower(path.Base(p))
		if base == "pom.xml" || strings.HasPrefix(base, "application.") || strings.HasPrefix(base, "application-") || strings.HasSuffix(base, "securityconfig.java") || strings.HasSuffix(base, "filter.java") || strings.HasSuffix(base, "interceptor.java") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for i, p := range paths {
		if i >= 6 || ctx.Err() != nil {
			break
		}
		s := r.source(p)
		if s.reason != "" {
			continue
		}
		lines := strings.Split(s.code, "\n")
		focus := 0
		for n, line := range lines {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "h2") || strings.Contains(lower, "@requestmapping") || strings.Contains(lower, "@getmapping") || strings.Contains(lower, "permitall") {
				focus = n
				break
			}
		}
		start, end := max(0, focus-8), min(len(lines), focus+100)
		add(ai.RepositorySourceReference{Kind: "inventory_recovery_context", FilePath: p, Line: start + 1, EndLine: end, FocusLine: focus + 1, Code: strings.Join(lines[start:end], "\n"), Truncated: start > 0 || end < len(lines), Applicability: "actual selected module source; independently check route activation, method authorization and sensitive effect; not evidence that an absent guessed controller is safe"})
	}
}
