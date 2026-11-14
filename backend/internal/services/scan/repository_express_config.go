package scan

import (
	"github.com/aicr/platform/internal/services/ai"
	"path"
	"strings"
)

// appApi/coreApi are often filenames exporting a router, not declarations.
// For this precise inventory query, return the actual module registration.
func (r *repositoryEvidenceResolver) expressModuleConfigRequest(q ai.EvidenceRequest) (ai.EvidenceRequest, bool) {
	p := normalizeRelativePath(q.FilePath)
	if q.Kind != "global_auth_config" || path.Ext(p) != ".js" || q.Symbol != strings.TrimSuffix(path.Base(p), ".js") {
		return q, false
	}
	s := r.source(p)
	if s.reason != "" {
		return q, false
	}
	t, gaps := lexJavaScriptSource(s.code)
	if len(gaps) > 0 {
		return q, false
	}
	express, router, exported := "", "", false
	for i := 0; i+4 < len(t); i++ {
		if i+5 < len(t) && t[i].kind == "identifier" && t[i+1].text == "=" && t[i+2].text == "require" && t[i+3].text == "(" && strings.Trim(t[i+4].text, "\"'") == "express" && t[i+5].text == ")" {
			express = t[i].text
		}
		if i+5 < len(t) && express != "" && t[i].kind == "identifier" && t[i+1].text == "=" && t[i+2].text == express && t[i+3].text == "." && t[i+4].text == "Router" && t[i+5].text == "(" {
			router = t[i].text
		}
		if router != "" && t[i].text == "module" && t[i+1].text == "." && t[i+2].text == "exports" && t[i+3].text == "=" && t[i+4].text == router {
			exported = true
		}
	}
	if !exported {
		return q, false
	}
	q.Kind, q.Symbol, q.Line, q.EndLine = "source", "", 0, 0
	return q, true
}
