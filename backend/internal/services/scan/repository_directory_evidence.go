package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// A directory is an explicit selected-source scope, not an unreadable file.
// Only declarations inside that scope may satisfy a type/symbol query. Finding
// a SecurityFilterChain factory does not prove the bean is active on a route.
func (r *repositoryEvidenceResolver) directoryDeclarationEvidence(q ai.EvidenceRequest) ([]ai.RepositorySourceReference, bool) {
	switch q.Kind {
	case "source", "service_callee", "policy", "global_auth_config":
	default:
		return nil, false // preserve specialized migration/constraint resolvers
	}
	if configurationScopeLabel(q.Symbol) {
		return nil, false
	}
	path := normalizeRelativePath(q.FilePath)
	if path == "" || q.Symbol == "" || strings.Contains(path, "..") || strings.Contains(path, ":") {
		return nil, false
	}
	if _, exact := r.allowed[path]; exact {
		return nil, false
	}
	prefix := strings.TrimSuffix(path, "/") + "/"
	directory := false
	for p := range r.allowed {
		if strings.HasPrefix(p, prefix) {
			directory = true
			break
		}
	}
	if !directory {
		return nil, false
	}
	var refs []ai.RepositorySourceReference
	for _, m := range r.index.sortedMethods() {
		if !strings.HasPrefix(m.class.source.path, prefix) {
			continue
		}
		match := evidenceSymbolMatches(q.Symbol, m)
		if q.Kind == "policy" || q.Kind == "global_auth_config" {
			typ := semanticSimpleType(q.Symbol)
			match = match || (typ == "SecurityFilterChain" || typ == "SecurityWebFilterChain") && semanticSimpleType(m.returnType) == typ
		}
		if match {
			refs = append(refs, ai.RepositorySourceReference{Kind: "requested_symbol", Symbol: m.id, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, Code: semanticMethodSource(m), Applicability: "declaration in requested directory; inspect exact runtime activation and route scope"})
		}
	}
	return refs, len(refs) > 0
}
