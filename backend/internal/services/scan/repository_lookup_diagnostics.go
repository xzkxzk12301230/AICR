package scan

import (
	"github.com/aicr/platform/internal/services/ai"
	"strings"
)

func (r *repositoryEvidenceResolver) lookupBatchMetrics(requests []ai.EvidenceRequest, processed, deferred int) ai.EvidenceLookupBatch {
	out := ai.EvidenceLookupBatch{Requested: len(requests), Processed: processed, Deferred: deferred}
	seen := map[ai.EvidenceRequest]bool{}
	for _, q := range requests {
		if seen[q] {
			out.DuplicateRequests++
		}
		seen[q] = true
		if strings.TrimSpace(q.FilePath) == "" {
			out.UnspecifiedPathRequests++
			continue
		}
		p := normalizeRelativePath(q.FilePath)
		if _, ok := r.allowed[p]; ok || r.rootedRequestPath(p) != "" {
			out.SelectedPathRequests++
		} else {
			out.UnselectedPathRequests++
		}
	}
	return out
}

// Diagnostic declarations are deliberately separate from actual_targets.
// They never satisfy a caller request or trigger source delivery/completion.
func (r *repositoryEvidenceResolver) describeLookupDiagnostic(s *ai.EvidenceRequestStatus) {
	for _, gap := range s.Missing {
		missing, ok := strings.CutPrefix(gap, "outside_scan_selection:")
		if !ok {
			missing, ok = strings.CutPrefix(gap, "inventory_not_found:")
		}
		if ok {
			s.DiagnosticCode = "related_target_outside_selection"
			if normalizeRelativePath(missing) == normalizeRelativePath(s.Request.FilePath) {
				s.DiagnosticCode = "requested_path_not_selected"
				if scope := s.SourceScope; scope != nil {
					if scope.Selected {
						s.DiagnosticCode = "selected_path_rejected"
					} else if scope.UploadedState == "absent" {
						s.DiagnosticCode = "requested_path_absent"
					} else if scope.UploadedState == "present" {
						s.DiagnosticCode = "uploaded_path_excluded"
					}
				}
			}
			return
		}
	}
	if s.Request.Kind != "callers" {
		return
	}
	q := s.Request
	symbol := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(q.Symbol), "()"), `\`)
	path := normalizeRelativePath(q.FilePath)
	if rooted := r.rootedRequestPath(q.FilePath); rooted != "" {
		path = rooted
	}
	var methods []*semanticMethod
	for _, m := range r.index.sortedMethods() {
		if callerMethodIdentityMatches(symbol, m) || path == m.class.source.path && symbol == m.name {
			methods = append(methods, m)
		}
	}
	if len(methods) > 1 {
		var local []*semanticMethod
		for _, m := range methods {
			if path == m.class.source.path {
				local = append(local, m)
			}
		}
		if len(local) > 0 {
			methods = local
		}
	}
	if len(methods) > 1 && q.Line > 0 {
		var at []*semanticMethod
		for _, m := range methods {
			if path == m.class.source.path && q.Line >= m.line && q.Line <= m.endLine && (q.EndLine == 0 || q.EndLine >= q.Line && q.EndLine <= m.endLine) {
				at = append(at, m)
			}
		}
		if len(at) == 1 {
			methods = at
		}
	}
	if len(methods) == 1 {
		m := methods[0]
		s.DeclarationTargets = []ai.EvidenceRequest{{Kind: "source", FilePath: m.class.source.path, Symbol: m.id, Line: m.line, EndLine: m.endLine}}
	}
	if len(methods) == 0 {
		var classes []*semanticClass
		for _, values := range r.index.classes {
			for _, c := range values {
				if symbol == c.qualified || symbol == c.name && (q.FilePath == "" || path == c.source.path) {
					classes = append(classes, c)
				}
			}
		}
		if len(classes) == 1 {
			c := classes[0]
			s.DeclarationTargets = []ai.EvidenceRequest{{Kind: "source", FilePath: c.source.path, Symbol: c.qualified}}
		}
	}
	switch s.Status {
	case "not_found":
		s.DiagnosticCode = "declaration_not_located_or_unindexed"
		if len(s.DeclarationTargets) > 0 {
			s.DiagnosticCode = "declared_no_bound_callers"
		}
	case "ambiguous":
		s.DiagnosticCode = "call_binding_or_declaration_ambiguous"
	case "supplied", "already_supplied", "partial":
		s.DiagnosticCode = "caller_navigation_requires_binding_review"
	}
}
