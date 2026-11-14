package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// A generic middleware inventory can use the application's actual registration
// entry. It must not substitute another file for an explicitly requested class,
// a Kernel that exists outside the selection, or another application's config.
func (r *repositoryEvidenceResolver) laravelBootstrapRequest(q ai.EvidenceRequest) (ai.EvidenceRequest, bool) {
	if q.Kind != "global_auth_config" || !configurationScopeLabel(q.Symbol) {
		return q, false
	}
	p := normalizeRelativePath(q.FilePath)
	const suffix = "app/Http/Kernel.php"
	if p != suffix && !strings.HasSuffix(p, "/"+suffix) {
		return q, false
	}
	if _, exists := r.allowed[p]; exists || r.uploadedPathState(p) != "absent" {
		return q, false
	}
	bootstrap := strings.TrimSuffix(p, suffix) + "bootstrap/app.php"
	s := r.index.sources[bootstrap]
	if s == nil || s.language != "php" {
		return q, false
	}
	configured, middleware := false, false
	for i := 0; i+3 < len(s.tokens); i++ {
		t := s.tokens
		if s.imports[t[i].text] == `Illuminate\Foundation\Application` && t[i+1].text == "::" && t[i+2].text == "configure" && t[i+3].text == "(" {
			configured = true
		}
		if t[i].text == "->" && t[i+1].text == "withMiddleware" && t[i+2].text == "(" {
			middleware = true
		}
	}
	if !configured || !middleware {
		return q, false
	}
	q.Kind, q.FilePath, q.Symbol, q.Line, q.EndLine = "source", bootstrap, "", 0, 0
	return q, true
}
