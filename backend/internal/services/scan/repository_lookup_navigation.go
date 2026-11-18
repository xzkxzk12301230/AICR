package scan

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// A bare statement name can be qualified only by an exact XML namespace/ID
// containing the candidate. Never substitute a similarly named operation,
// another mapper, or a sibling project just to obtain callers.
func (r *repositoryEvidenceResolver) anchorMapperCaller(f ai.FindingInput, q ai.EvidenceRequest) ai.EvidenceRequest {
	if q.Kind != "callers" || !evidenceIdentifierSymbol(q.Symbol) || strings.ContainsAny(q.Symbol, ".#\\:") {
		return q
	}
	identity := ""
	for _, b := range r.index.bindings {
		if b.kind != "mybatis_statement" || b.path != normalizeRelativePath(f.FilePath) || f.LineNumber < b.line || f.LineNumber > b.endLine {
			continue
		}
		_, name, ok := strings.Cut(b.symbol, "#")
		if !ok || name != q.Symbol {
			continue
		}
		if identity != "" && identity != b.symbol {
			return q
		}
		identity = b.symbol
	}
	if identity != "" {
		q.Symbol = identity
		if normalizeRelativePath(q.FilePath) == normalizeRelativePath(f.FilePath) {
			q.FilePath = ""
		}
	}
	return q
}

// Negative lookup feedback names the exact searched scope and real local
// declarations/registrations. Dependencies are manifest facts only; a missing
// method is not automatically a framework method or a security conclusion.
func (r *repositoryEvidenceResolver) declarationMissNavigation(ctx context.Context, q ai.EvidenceRequest, candidatePath ...string) ([]ai.EvidenceRequest, string) {
	if q.Symbol == "" || ctx.Err() != nil {
		return nil, ""
	}
	scope := strings.TrimSuffix(normalizeRelativePath(q.FilePath), "/")
	if rooted := r.rootedRequestPath(q.FilePath); rooted != "" {
		scope = rooted
	}
	if scope == "." {
		scope = ""
	}
	selected := 0
	for p := range r.allowed {
		if scope == "" || callerPathMatches(p, scope) {
			selected++
		}
	}
	var alternatives []ai.EvidenceRequest
	// A request for the old Kernel class remains unresolved, but a verified
	// modern bootstrap is a useful next lookup. Do not silently substitute it
	// for that class or suggest an excluded/sibling application's source.
	if q.Kind == "global_auth_config" {
		inventory := q
		inventory.Symbol = "middleware"
		if actual, ok := r.laravelBootstrapRequest(inventory); ok {
			actual.Line = 1
			actual.EndLine = len(strings.Split(r.index.sources[actual.FilePath].code, "\n"))
			alternatives = append(alternatives, actual)
		}
	}
	// Rank the requested overloads before unrelated early declarations in a
	// large file. These are retry choices, never automatically followed or
	// promoted to resolved call edges.
	if q.Kind == "callers" {
		symbol := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(q.Symbol), "()"), `\`)
		for _, m := range r.index.sortedMethods() {
			if scope != "" && scope != m.class.source.path {
				continue
			}
			if callerMethodIdentityMatches(symbol, m) || scope == m.class.source.path && symbol == m.name {
				alternatives = append(alternatives, ai.EvidenceRequest{Kind: "callers", FilePath: m.class.source.path, Symbol: m.id, Line: m.line, EndLine: m.endLine})
			}
		}
	}
	if _, exact := r.allowed[scope]; exact {
		for _, m := range r.index.methodsByFile[scope] {
			alternatives = append(alternatives, ai.EvidenceRequest{Kind: "source", FilePath: scope, Symbol: m.id, Line: m.line, EndLine: m.endLine})
		}
		for _, b := range r.index.bindings {
			if b.path == scope {
				alternatives = append(alternatives, ai.EvidenceRequest{Kind: "source", FilePath: scope, Symbol: b.symbol, Line: b.line, EndLine: b.endLine})
			}
		}
	}
	if len(alternatives) == 0 && scope != "" {
		for _, b := range r.index.bindings {
			if !callerPathMatches(b.path, scope) {
				continue
			}
			if b.kind == "gate_registration" || b.kind == "middleware_alias" || strings.Contains(b.kind, "route") {
				alternatives = append(alternatives, ai.EvidenceRequest{Kind: "source", FilePath: b.path, Line: b.line, EndLine: b.endLine})
			}
		}
	}
	sort.Slice(alternatives, func(i, j int) bool {
		if (alternatives[i].Kind == "callers") != (alternatives[j].Kind == "callers") {
			return alternatives[i].Kind == "callers"
		}
		if alternatives[i].FilePath != alternatives[j].FilePath {
			return alternatives[i].FilePath < alternatives[j].FilePath
		}
		if alternatives[i].Line != alternatives[j].Line {
			return alternatives[i].Line < alternatives[j].Line
		}
		return alternatives[i].Symbol < alternatives[j].Symbol
	})
	partial := len(alternatives) > 12
	if partial {
		alternatives = alternatives[:12]
	}
	imports := map[string]string{}
	if source := r.index.sources[scope]; source != nil {
		class := strings.FieldsFunc(q.Symbol, func(c rune) bool { return c == ':' || c == '#' || c == '.' })
		if len(class) > 0 {
			if target := source.imports[class[0]]; target != "" {
				imports[class[0]] = target
			}
		}
	}
	factScope := scope
	if factScope == "" && len(candidatePath) > 0 {
		factScope = candidatePath[0]
	}
	var facts []ai.RepositoryDependencyFact
	if factScope != "" {
		facts = r.dependencyFacts(factScope)
	}
	unindexedSuper := r.unindexedSuperclasses(scope, factScope, q.Symbol)
	payload := map[string]interface{}{
		"request": q, "searched_scope": scope, "selected_files_in_scope": selected,
		"result": "requested_declaration_unresolved", "actual_local_declarations": alternatives,
		"alternatives_partial": partial, "matching_imports": imports,
		"scoped_dependency_manifests": facts,
		"next_action":                 "Inspect actual declarations, imports, registrations and local overrides; dependency manifests do not prove method ownership or behavior. When unindexed_superclasses lists an external framework base class (e.g. MyBatis-Plus ServiceImpl/BaseMapper or ThinkPHP BaseDao/Model), do not re-query the missing inherited CRUD helper locally. If required implementation/runtime facts are unavailable, retain unknown with that exact gap. Do not repeat this identical target or infer not_applicable/safety from absence.",
	}
	if len(unindexedSuper) > 0 {
		payload["unindexed_superclasses"] = unindexedSuper
	}
	raw, _ := json.Marshal(payload)
	return alternatives, "Scoped declaration lookup (navigation only; no absence-of-vulnerability conclusion): " + string(raw)
}

func (r *repositoryEvidenceResolver) unindexedSuperclasses(scope, factScope, symbol string) []string {
	if r == nil || r.index == nil {
		return nil
	}
	var candidateClasses []*semanticClass
	for _, path := range []string{scope, factScope} {
		if path == "" {
			continue
		}
		if src := r.index.sources[path]; src != nil {
			candidateClasses = append(candidateClasses, src.classes...)
		}
	}
	parts := strings.FieldsFunc(strings.TrimPrefix(symbol, `\`), func(c rune) bool { return c == ':' || c == '#' || c == '.' })
	if len(parts) > 1 {
		owner := parts[0]
		for _, list := range r.index.classes {
			for _, cls := range list {
				if cls.name == owner || cls.qualified == owner {
					candidateClasses = append(candidateClasses, cls)
				}
			}
		}
	}
	seen := map[string]bool{}
	var result []string
	for _, cls := range candidateClasses {
		if cls == nil {
			continue
		}
		supers := append(append([]string(nil), cls.parents...), cls.traits...)
		for _, rawParent := range supers {
			base := strings.TrimSpace(rawParent)
			if idx := strings.IndexByte(base, '<'); idx >= 0 {
				base = strings.TrimSpace(base[:idx])
			}
			if base == "" || strings.ContainsAny(base, "<>,(){}[]") {
				continue
			}
			qualified := base
			if cls.source != nil {
				if imp := cls.source.imports[base]; imp != "" {
					qualified = imp
				}
			}
			if r.hasIndexedClass(base, qualified) {
				continue
			}
			if !seen[qualified] {
				seen[qualified] = true
				result = append(result, qualified)
			}
		}
	}
	sort.Strings(result)
	return result
}

func (r *repositoryEvidenceResolver) hasIndexedClass(shortName, qualified string) bool {
	if len(r.index.classes[qualified]) > 0 || len(r.index.classes[shortName]) > 0 {
		return true
	}
	for _, list := range r.index.classes {
		for _, cls := range list {
			if cls.name == shortName || cls.qualified == qualified {
				return true
			}
		}
	}
	return false
}
