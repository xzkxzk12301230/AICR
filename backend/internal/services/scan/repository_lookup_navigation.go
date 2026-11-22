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
	controllerActionAbsent := r.isAbsentPHPControllerAction(scope, q.Symbol, unindexedSuper)
	if controllerActionAbsent && len(alternatives) == 0 {
		if src := r.index.sources[scope]; src != nil && len(src.classes) == 1 {
			cls := src.classes[0]
			if cls.declaration >= 0 && cls.declaration < len(src.tokens) && cls.close >= 0 && cls.close < len(src.tokens) {
				alternatives = append(alternatives, ai.EvidenceRequest{
					Kind:     "source",
					FilePath: scope,
					Symbol:   cls.qualified,
					Line:     src.tokens[cls.declaration].line,
					EndLine:  src.tokens[cls.close].line,
				})
			}
		}
	}
	nextAction := "Inspect actual declarations, imports, registrations and local overrides; dependency manifests do not prove method ownership or behavior. When unindexed_superclasses lists an external framework base class (e.g. MyBatis-Plus ServiceImpl/BaseMapper or ThinkPHP BaseDao/Model), do not re-query the missing inherited CRUD helper locally. If required implementation/runtime facts are unavailable, retain unknown with that exact gap. Do not repeat this identical target or infer not_applicable/safety from absence."
	if controllerActionAbsent {
		nextAction = "The target PHP controller class hierarchy in searched_scope was completely parsed with zero unindexed superclasses, zero __call magic handlers, and no declaration of the requested action method. Do not repeat this identical lookup; you may cite the controller class source in scope and mark this nonexistent controller action (e.g. an unimplemented Laravel Route::resource action) as not_applicable. Do not infer not_applicable or safety for existing implemented actions."
	}
	payload := map[string]interface{}{
		"request": q, "searched_scope": scope, "selected_files_in_scope": selected,
		"result": "requested_declaration_unresolved", "actual_local_declarations": alternatives,
		"alternatives_partial": partial, "matching_imports": imports,
		"scoped_dependency_manifests": facts,
		"next_action":                 nextAction,
	}
	if controllerActionAbsent {
		payload["controller_action_absent_in_class"] = true
	}
	if len(unindexedSuper) > 0 {
		payload["unindexed_superclasses"] = unindexedSuper
	}
	raw, _ := json.Marshal(payload)
	return alternatives, "Scoped declaration lookup (navigation only; no absence-of-vulnerability conclusion): " + string(raw)
}

func (r *repositoryEvidenceResolver) isAbsentPHPControllerAction(scope, rawSymbol string, unindexedSuper []string) bool {
	if r == nil || r.index == nil || scope == "" || len(unindexedSuper) > 0 {
		return false
	}
	if _, exact := r.allowed[scope]; !exact {
		return false
	}
	src := r.index.sources[scope]
	if src == nil || src.language != "php" || len(src.parseGaps) > 0 || len(src.classes) != 1 {
		return false
	}
	cls := src.classes[0]
	if cls == nil || cls.traitAdapted {
		return false
	}
	lowerScope := strings.ToLower(scope)
	if !strings.Contains(lowerScope, "controller") && !strings.HasSuffix(strings.ToLower(cls.name), "controller") {
		return false
	}
	actionName, ok := extractPHPControllerActionName(rawSymbol, cls)
	if !ok {
		return false
	}
	for _, m := range r.index.methodsByFile[scope] {
		if strings.EqualFold(m.name, actionName) || strings.EqualFold(m.name, "__call") || strings.EqualFold(m.name, "__callStatic") {
			return false
		}
	}
	return !r.phpHierarchyHasMethodOrUnindexedAncestor(cls, actionName)
}

func extractPHPControllerActionName(rawSymbol string, cls *semanticClass) (string, bool) {
	sym := strings.TrimSpace(rawSymbol)
	if sym == "" || cls == nil {
		return "", false
	}
	if open := strings.IndexByte(sym, '('); open >= 0 && strings.HasSuffix(sym, ")") {
		sym = strings.TrimSpace(sym[:open])
	}
	sym = strings.ReplaceAll(sym, "::", "#")
	sym = strings.ReplaceAll(sym, ".", "#")
	method := sym
	if sep := strings.LastIndex(sym, "#"); sep >= 0 {
		owner := strings.TrimPrefix(strings.TrimSpace(sym[:sep]), `\`)
		method = strings.TrimSpace(sym[sep+1:])
		if owner != "" {
			matchesOwner := strings.EqualFold(owner, cls.name) ||
				strings.EqualFold(owner, cls.qualified) ||
				(strings.Contains(owner, `\`) && strings.HasSuffix(strings.ToLower(cls.qualified), `\`+strings.ToLower(owner)))
			if !matchesOwner {
				return "", false
			}
		}
	} else if strings.Contains(sym, `\`) {
		return "", false
	}
	if method == "" || !evidenceIdentifierSymbol(method) || strings.ContainsAny(method, ".#:\\") || strings.EqualFold(method, cls.name) {
		return "", false
	}
	return method, true
}

// phpHierarchyHasMethodOrUnindexedAncestor returns true either when the target
// method / magic handler exists anywhere in the hierarchy OR when completeness
// cannot be proven (missing source, ancestor parse gaps, trait adaptation,
// depth limit exceeded, or an unindexed transitive superclass/trait).
func (r *repositoryEvidenceResolver) phpHierarchyHasMethodOrUnindexedAncestor(root *semanticClass, actionName string) bool {
	visited := map[*semanticClass]bool{}
	var walk func(*semanticClass, int) bool
	walk = func(c *semanticClass, depth int) bool {
		if c == nil || depth > 8 || c.source == nil || len(c.source.parseGaps) > 0 || c.traitAdapted {
			return true
		}
		if visited[c] {
			return false
		}
		visited[c] = true
		for _, m := range c.methods {
			if strings.EqualFold(m.name, actionName) || strings.EqualFold(m.name, "__call") || strings.EqualFold(m.name, "__callStatic") {
				return true
			}
		}
		for _, trait := range c.traits {
			if strings.TrimSpace(trait) == "" {
				continue
			}
			candidates := r.index.classes[r.index.qualifyType(c.source, trait)]
			if len(candidates) == 0 {
				return true
			}
			for _, candidate := range candidates {
				if walk(candidate, depth+1) {
					return true
				}
			}
		}
		for _, parent := range c.parents {
			if strings.TrimSpace(parent) == "" {
				continue
			}
			candidates := r.index.classes[r.index.qualifyType(c.source, parent)]
			if len(candidates) == 0 {
				return true
			}
			for _, candidate := range candidates {
				if walk(candidate, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(root, 0)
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
