package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Model gap summaries sometimes lowercase identifiers or put a filename in
// symbol. Resolve only exact selected paths or a unique declared identifier;
// prose, ambiguous names and nonexistent paths are never evidence.
func (r *repositoryEvidenceResolver) canonicalEvidenceRequest(q ai.EvidenceRequest) ai.EvidenceRequest {
	q.Symbol = strings.TrimSpace(q.Symbol)
	q.FilePath = strings.TrimSpace(q.FilePath)
	for _, placeholder := range []string{"unknown", "n/a", "null", "未提供", "未知"} {
		if strings.EqualFold(q.Symbol, placeholder) {
			q.Symbol = ""
		}
		if strings.EqualFold(q.FilePath, placeholder) {
			q.FilePath = ""
		}
	}
	if q.Kind == "route_middleware" || q.Kind == "middleware_registration" {
		q.Kind = "global_auth_config"
	}
	// A host continuation is an exact source interval. A repeated class label
	// must not reset its start to zero during declaration resolution.
	if q.Kind == "source" && q.Line > 0 && q.EndLine >= q.Line {
		q.Symbol = ""
		return q
	}
	q.Symbol = strings.TrimSuffix(q.Symbol, "()")
	// A descriptive configuration label is not a declaration. For an exact
	// selected configuration scope retrieve its source; do not search for a
	// fictitious method named e.g. "Fortify 路由中间件配置".
	if q.FilePath != "" && (q.Kind == "global_auth_config" || q.Kind == "tenant_plugin") && strings.ContainsAny(q.Symbol, " \t\r\n") {
		q.Symbol = ""
	}
	if q.FilePath != "" && q.Symbol != "" {
		p := normalizeRelativePath(q.FilePath)
		if _, ok := r.allowed[p]; ok && (q.Symbol == q.FilePath || strings.HasSuffix(p, "/"+q.Symbol)) {
			q.Symbol = ""
		}
		// A source request with an original line is a location lookup, not a
		// requirement that a variable expression (for example obj.callback)
		// be declared as a method. Preserve the line and retrieve its context.
		if _, ok := r.allowed[p]; ok && q.Kind == "source" && q.Line > 0 {
			declared := false
			for _, m := range r.index.methodsByFile[p] {
				declared = declared || evidenceSymbolMatches(q.Symbol, m)
			}
			// Without end_line the line is only a hint when a real symbol is
			// named. Do not turn buildQuery:59 into the neighbouring method.
			if !declared && r.qualifiedDeclarationRequest(q) == q {
				if jsEvidenceFile(p) && jsEvidenceMember.MatchString(q.Symbol) {
					code := sourceDeclarationRegions(p, r.source(p).code)
					if first, last := jsEvidenceDeclarationSpan(code, q.Symbol); first > 0 {
						q.Line, q.EndLine, q.Symbol = first, last, ""
						return q
					}
				}
				if s := r.index.sources[p]; s != nil && evidenceIdentifierSymbol(q.Symbol) &&
					(strings.Contains(q.Symbol, "#") || strings.Contains(q.Symbol, "::") || symbolOccurrence(q.Symbol).MatchString(s.code)) {
					return q // resolve the actual member or deliver its use with an explicit declaration gap
				}
				q.Symbol = ""
				if q.Line == 1 {
					q.Line = 0 // module/prop labels at line 1 ask for source, not a fictitious method
				}
			}
		}
	}
	if q.Symbol == "" {
		return q
	}
	// Models frequently report receiver.method while already pointing at the
	// implementation file. That spelling is a call expression, not the indexed
	// declaration. Use the method only when exactly one declaration with the
	// same terminal name exists in that exact selected file.
	if q.Kind == "service_callee" && q.FilePath != "" && !strings.ContainsAny(q.Symbol, "#:") {
		p := normalizeRelativePath(q.FilePath)
		if _, selected := r.allowed[p]; selected {
			name := q.Symbol[strings.LastIndexAny(q.Symbol, ".#")+1:]
			if name != q.Symbol {
				var match *semanticMethod
				ambiguous := false
				for _, method := range r.index.methodsByFile[p] {
					if method.name != name {
						continue
					}
					if match != nil {
						ambiguous = true
						break
					}
					match = method
				}
				if match != nil && !ambiguous {
					q.Symbol = match.id
					return q
				}
			}
		}
	}
	var candidates []*semanticMethod
	path := normalizeRelativePath(q.FilePath)
	methods := r.index.methodsByFile[path]
	if _, selected := r.allowed[path]; !selected {
		methods = r.index.sortedMethods()
	}
	for _, m := range methods {
		if evidenceSymbolMatches(q.Symbol, m) {
			return q
		}
		for _, spelling := range []string{m.id, m.name, m.class.name + "#" + m.name, m.class.qualified + "#" + m.name, m.class.name + "." + m.name, m.class.name + "::" + m.name} {
			if strings.EqualFold(spelling, q.Symbol) {
				candidates = append(candidates, m)
				break
			}
		}
	}
	if len(candidates) == 1 {
		q.Symbol = candidates[0].id
	}
	return q
}
