package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Locate an exact qualified declaration or inherited member. Never substitute
// an unrelated same-named method, and never select one overload arbitrarily.
func (r *repositoryEvidenceResolver) qualifiedDeclarationRequest(q ai.EvidenceRequest) ai.EvidenceRequest {
	if q.Kind == "laravel_route" || q.Kind == "thinkphp_route" || q.Kind == "mapper_query" || q.Kind == "persistence_mapping" {
		return q
	}
	if q.Symbol == "" {
		return q
	}
	if q.Line > 0 && q.EndLine >= q.Line {
		return q
	}
	symbol := strings.ReplaceAll(q.Symbol, "::", "#")
	sep := strings.LastIndex(symbol, "#")
	className, method := symbol, ""
	if sep >= 0 {
		className, method = symbol[:sep], symbol[sep+1:]
	}
	if sep < 0 && q.FilePath != "" && evidenceIdentifierSymbol(symbol) {
		if source := r.index.sources[normalizeRelativePath(q.FilePath)]; source != nil && len(source.classes) == 1 {
			c := source.classes[0]
			if symbol != c.name && symbol != c.qualified {
				className, method = c.qualified, symbol
			}
		}
	}
	var classes []*semanticClass
	for name, values := range r.index.classes {
		for _, c := range values {
			if strings.EqualFold(name, className) || strings.EqualFold(c.name, className) && (q.FilePath == "" || normalizeRelativePath(q.FilePath) == c.source.path) {
				classes = append(classes, c)
			}
		}
	}
	if len(classes) == 0 && q.FilePath != "" {
		if _, exists := r.allowed[normalizeRelativePath(q.FilePath)]; !exists {
			simple := className
			if i := strings.LastIndexAny(simple, ".\\"); i >= 0 {
				simple = simple[i+1:]
			}
			for _, values := range r.index.classes {
				for _, c := range values {
					if strings.EqualFold(c.name, simple) && logicModuleForPath(q.FilePath) == logicModuleForPath(c.source.path) {
						classes = append(classes, c)
					}
				}
			}
		}
	}
	if len(classes) > 1 && q.FilePath != "" {
		// JavaSecurity declares de.dominikschadow.javasecurity.WebSecurityConfig
		// in every module. On 2026-10-14 a chain asked three times for that
		// header in one exact file and got only its methods.
		var inFile []*semanticClass
		for _, c := range classes {
			if c.source.path == normalizeRelativePath(q.FilePath) {
				inFile = append(inFile, c)
			}
		}
		if len(inFile) == 1 {
			classes = inFile
		}
	}
	if len(classes) != 1 {
		return q
	}
	if method == "" {
		q.FilePath, q.Symbol = classes[0].source.path, ""
		q.Line, q.EndLine = 0, 0 // class scope, not a stale interval in the guessed file
		return q
	}
	var matches []*semanticMethod
	unresolvedTraits := false
	visited := map[string]bool{}
	var walk func(*semanticClass, int)
	walk = func(c *semanticClass, depth int) {
		if depth > 8 || visited[c.qualified] {
			return
		}
		visited[c.qualified] = true
		local := false
		for _, m := range c.methods {
			if strings.EqualFold(m.name, method) {
				matches = append(matches, m)
				local = true
			}
		}
		if local {
			return
		}
		if c.traitAdapted {
			unresolvedTraits = true
			return
		} // aliases/insteadof need their own binding proof
		beforeTraits := len(matches)
		for _, trait := range c.traits {
			values := r.index.classes[r.index.qualifyType(c.source, trait)]
			if len(values) != 1 {
				unresolvedTraits = true
				return
			}
			walk(values[0], depth+1)
		}
		if len(matches) > beforeTraits {
			return
		} // PHP trait methods precede parents
		for _, parent := range c.parents {
			parents := r.index.classes[r.index.qualifyType(c.source, parent)]
			if len(parents) != 1 {
				continue
			}
			walk(parents[0], depth+1)
		}
	}
	walk(classes[0], 0)
	if len(matches) == 1 && matches[0].body >= 0 && !unresolvedTraits {
		q.FilePath, q.Symbol, q.Line = matches[0].class.source.path, matches[0].id, matches[0].line
		q.EndLine = 0
	}
	return q
}
