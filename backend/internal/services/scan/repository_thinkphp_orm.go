package scan

import (
	"context"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// These are retrieval roles, never injection/safety classifications. In
// particular raw/whereRaw construct expressions; where/select do not establish
// the SQL structure, execution, or parameter binding of a particular query.
func thinkPHPORMRole(name string) string {
	switch strings.ToLower(name) {
	case "query", "execute", "exec", "pdoquery", "pdoexecute":
		return "thinkphp_orm_sql_call"
	case "raw", "whereraw", "fieldraw", "orderraw", "havingraw", "buildsql":
		return "thinkphp_orm_expression"
	case "bind", "bindparam", "bindvalue", "bindparams", "getbind", "parsevalue", "parsewhereitem", "parsewhere":
		return "thinkphp_orm_binding"
	case "where", "wherein", "wherelike", "field", "order", "table", "name", "join", "select", "find", "value", "column", "count", "sum", "insert", "insertall", "update", "delete", "save", "search", "withsearch", "prepare":
		return "thinkphp_orm_query_path"
	}
	return ""
}

func thinkPHPORMType(name string) bool {
	name = strings.ToLower(strings.TrimPrefix(name, "\\"))
	return name == "think\\model" || name == "think\\db" || name == "think\\dbmanager" || name == "think\\facade\\db" || strings.HasPrefix(name, "think\\db\\") || strings.HasPrefix(name, "think\\model\\")
}

// Follow a declared parent or trait only, preserving overrides and ambiguity.
func (x *repositorySemanticIndex) thinkPHPMethod(c *semanticClass, name string, seen map[string]bool) []*semanticMethod {
	if c == nil || seen[c.qualified] || len(seen) >= 12 {
		return nil
	}
	seen[c.qualified] = true
	var methods []*semanticMethod
	for _, m := range c.methods {
		if strings.EqualFold(m.name, name) {
			methods = append(methods, m)
		}
	}
	if len(methods) > 0 {
		return methods
	}
	for _, typ := range x.thinkPHPParentTypes(c) {
		if parents := x.classes[typ]; len(parents) == 1 {
			methods = append(methods, x.thinkPHPMethod(parents[0], name, seen)...)
		}
	}
	return methods
}

func (x *repositorySemanticIndex) thinkPHPParentTypes(c *semanticClass) []string {
	var types []string
	for _, parent := range c.parents {
		types = appendUniqueString(types, x.qualifyType(c.source, parent))
	}
	// PHP trait use is inside the class, not a namespace import. Only simple
	// declarations are followed; adaptation blocks remain a retrieval gap.
	t := c.source.tokens
	for i := c.open + 1; i < c.close; i++ {
		if t[i].text == "{" && t[i].pair > i {
			i = t[i].pair
			continue
		}
		if t[i].text != "use" {
			continue
		}
		end := i + 1
		for end < c.close && t[end].text != ";" && t[end].text != "{" {
			end++
		}
		if end >= c.close || t[end].text != ";" {
			continue
		}
		start := i + 1
		for j := start; j <= end; j++ {
			if j == end || t[j].text == "," {
				if typ := semanticClassReference(c.source, start, j); typ != "" {
					types = appendUniqueString(types, x.qualifyType(c.source, typ))
				}
				start = j + 1
			}
		}
		i = end
	}
	return types
}

// A CRMEB DAO's setModel() returns a real class literal. This is a navigation
// link, not a proven dynamic call edge or a guessed model based on its filename.
func (x *repositorySemanticIndex) thinkPHPModelTypes(c *semanticClass) ([]string, []*semanticMethod) {
	methods := x.thinkPHPMethod(c, "setModel", map[string]bool{})
	var types []string
	if len(methods) != 1 {
		return nil, methods
	}
	m := methods[0]
	t := m.class.source.tokens
	for i := max(m.body+1, 0); i+3 < m.end; i++ {
		if t[i].text != "return" {
			continue
		}
		for j := i + 2; j+2 < m.end; j++ {
			if t[j].text == "::" && t[j+1].text == "class" && t[j+2].text == ";" {
				name := semanticClassReference(m.class.source, i+1, j)
				if name != "" && strings.ReplaceAll(m.class.source.span(i+1, j-1), " ", "") == name {
					types = appendUniqueString(types, x.qualifyType(m.class.source, name))
				}
				break
			}
			if t[j].text == ";" || t[j].text == "{" {
				break
			}
		}
	}
	return types, methods
}

// Call after request path/symbol canonicalization and before generic MyBatis
// fallback. The caller must add every missing item and mark Complete=false.
// Framework source must be in the scanned index; never load installed vendor
// code or equate a known framework API with safe binding.
func (r *repositoryEvidenceResolver) thinkPHPORMEvidence(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) (refs []ai.RepositorySourceReference, missing []string, handled bool) {
	if r.index == nil || q.Kind != "mapper_query" && q.Kind != "persistence_mapping" {
		return nil, nil, false
	}
	x := r.index
	p := normalizeRelativePath(firstNonEmpty(q.FilePath, f.FilePath))
	s := x.sources[p]
	if s == nil || s.language != "php" {
		return nil, nil, false
	}
	var seeds []*semanticMethod
	var anchor *semanticClass
	for _, c := range s.classes {
		for _, m := range c.methods {
			if q.Symbol != "" && evidenceSymbolMatches(q.Symbol, m) || q.Symbol == "" && (q.Line > 0 && m.line <= q.Line && q.Line <= m.endLine || q.Line == 0 && p == f.FilePath && m.line <= f.LineNumber && f.LineNumber <= m.endLine) {
				seeds = append(seeds, m)
				anchor = c
			}
		}
	}
	if len(s.classes) == 1 && len(seeds) == 0 {
		c := s.classes[0]
		name := q.Symbol
		for _, sep := range []string{"#", "::", "."} {
			if i := strings.LastIndex(name, sep); i >= 0 {
				name = name[i+len(sep):]
			}
		}
		seeds = x.thinkPHPMethod(c, name, map[string]bool{})
		anchor = c
	}
	if anchor == nil || len(seeds) == 0 {
		return nil, nil, false
	}
	modelTypes, modelMethods := x.thinkPHPModelTypes(anchor)
	// An inherited BaseDao method can be requested at its declaration. Use
	// only existing typed incoming calls to identify concrete DAO overrides.
	// Never search every *Dao or pick a model from its filename.
	var concreteDAOs []*semanticClass
	if len(modelTypes) == 0 {
		for _, seed := range seeds {
			for _, call := range x.incoming[seed.id] {
				typ := x.qualifyType(call.caller.class.source, call.receiverType)
				values := x.classes[typ]
				if len(values) != 1 || values[0] == anchor || !x.extendsClass(values[0], anchor.qualified, map[string]bool{}) {
					continue
				}
				types, methods := x.thinkPHPModelTypes(values[0])
				if len(types) == 0 {
					continue
				}
				concreteDAOs = append(concreteDAOs, values[0])
				modelMethods = append(modelMethods, methods...)
				modelMethods = append(modelMethods, call.caller)
				for _, typ := range types {
					modelTypes = appendUniqueString(modelTypes, typ)
				}
			}
		}
	}
	var relevant func(*semanticClass, map[string]bool) bool
	relevant = func(c *semanticClass, seen map[string]bool) bool {
		if c == nil || seen[c.qualified] || len(seen) >= 12 {
			return false
		}
		seen[c.qualified] = true
		if thinkPHPORMType(c.qualified) {
			return true
		}
		for _, typ := range x.thinkPHPParentTypes(c) {
			if thinkPHPORMType(typ) || len(x.classes[typ]) == 1 && relevant(x.classes[typ][0], seen) {
				return true
			}
		}
		for _, typ := range c.source.imports {
			if thinkPHPORMType(typ) {
				return true
			}
		}
		return false
	}
	handled = relevant(anchor, map[string]bool{})
	for _, typ := range modelTypes {
		if len(x.classes[typ]) == 1 && relevant(x.classes[typ][0], map[string]bool{}) {
			handled = true
		}
	}
	if !handled {
		return nil, nil, false
	}
	for _, seed := range seeds {
		if seed.class != seeds[0].class {
			return nil, []string{"thinkphp_orm_ambiguous_declaration:" + q.Symbol}, true
		}
	}
	addMissing := func(gap string) { missing = appendUniqueString(missing, gap) }
	seenRefs := map[string]bool{}
	add := func(ref ai.RepositorySourceReference) {
		key := ai.EvidenceReferenceFingerprint(ref)
		if !seenRefs[key] {
			seenRefs[key] = true
			refs = append(refs, ref)
		}
	}
	queue := append(append([]*semanticMethod(nil), seeds...), modelMethods...)
	classes := map[string]*semanticClass{}
	var addClass func(string)
	addClass = func(typ string) {
		if _, exists := classes[typ]; exists {
			return
		}
		if len(classes) >= 24 {
			addMissing("thinkphp_orm_class_window")
			return
		}
		classes[typ] = nil
		values := x.classes[typ]
		if len(values) != 1 {
			addMissing("thinkphp_orm_missing_or_ambiguous_type:" + typ)
			return
		}
		c := values[0]
		classes[typ] = c
		add(ai.RepositorySourceReference{Kind: "thinkphp_orm_model_mapping", FilePath: c.source.path, Line: 1, EndLine: c.source.tokens[c.open].line, Code: strings.Join(strings.Split(c.source.code, "\n")[:c.source.tokens[c.open].line], "\n"), Symbol: c.qualified, Applicability: "declared namespace/import/inheritance only; verify this model's actual table, connection and dynamic dispatch; not SQL execution or safe binding"})
		for _, parent := range x.thinkPHPParentTypes(c) {
			addClass(parent)
		}
		if thinkPHPORMType(typ) {
			for _, name := range []string{"__call", "__callStatic", "db", "buildQuery", "getFacadeClass"} {
				queue = append(queue, x.thinkPHPMethod(c, name, map[string]bool{})...)
			}
		}
	}
	addClass(anchor.qualified)
	for _, c := range concreteDAOs {
		addClass(c.qualified)
	}
	for _, typ := range modelTypes {
		addClass(typ)
	}
	if len(modelTypes) > 1 {
		addMissing("thinkphp_orm_model_mapping_ambiguous")
	}
	visited := map[string]bool{}
	wanted := map[string]bool{}
	prepareSource, executeSource, bindingSource, rawPDOSource := false, false, false, false
	for len(queue) > 0 {
		if ctx.Err() != nil {
			addMissing("lookup_cancelled")
			break
		}
		m := queue[0]
		queue = queue[1:]
		if visited[m.id] {
			continue
		}
		if len(visited) >= 32 {
			addMissing("thinkphp_orm_method_window")
			break
		}
		visited[m.id] = true
		role := firstNonEmpty(thinkPHPORMRole(m.name), "thinkphp_orm_method")
		add(ai.RepositorySourceReference{Kind: role, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, Code: semanticMethodSource(m), Symbol: m.id, Applicability: "actual selected method source; trace SQL argument separately from bound values and verify receiver/dispatch. Expression builders and placeholders alone establish neither execution nor safety"})
		for _, gap := range m.class.source.parseGaps {
			addMissing("thinkphp_orm_parse_gap:" + m.class.source.path + ":" + gap)
		}
		if m.body < 0 {
			addMissing("thinkphp_orm_declaration_only:" + m.id)
		}
		preparedReceivers := map[string]bool{}
		for _, call := range m.calls {
			if thinkPHPORMType(m.class.qualified) {
				switch strings.ToLower(call.name) {
				case "prepare":
					prepareSource = true
					if call.assigned != "" {
						preparedReceivers[call.assigned] = true
					}
				case "execute":
					executeSource = true
					// PDOStatement::execute($values) is a binding path too, but
					// execute($sql) on an unrelated receiver is not that evidence.
					bindingSource = bindingSource || preparedReceivers[call.receiver] && len(call.args) == 1
				case "bindvalue", "bindparam":
					bindingSource = true
				case "query", "exec":
					typ := x.qualifyType(m.class.source, call.receiverType)
					rawPDOSource = rawPDOSource || strings.EqualFold(typ, "PDO")
				}
			}
			if thinkPHPORMRole(call.name) != "" {
				wanted[strings.ToLower(call.name)] = true
			}
			if len(call.targets) == 1 {
				queue = append(queue, call.targets[0])
			} else if len(call.targets) > 1 {
				addMissing("thinkphp_orm_ambiguous_call:" + m.id + "#" + call.name)
			}
			typ := x.qualifyType(m.class.source, call.receiverType)
			if thinkPHPORMType(typ) {
				addClass(typ)
			}
		}
		if typ := x.qualifyType(m.class.source, m.returnType); thinkPHPORMType(typ) {
			addClass(typ)
		}
		// Named methods on a source-backed model/Query hierarchy are navigation
		// candidates for PHP magic dispatch, not synthesized resolved call edges.
		var names, types []string
		for name := range wanted {
			names = append(names, name)
		}
		for typ := range classes {
			types = append(types, typ)
		}
		sort.Strings(names)
		sort.Strings(types)
		for _, typ := range types {
			c := classes[typ]
			if c == nil {
				continue
			}
			for _, name := range names {
				queue = append(queue, x.thinkPHPMethod(c, name, map[string]bool{})...)
			}
		}
	}
	if !rawPDOSource && (!prepareSource || !executeSource) {
		addMissing("thinkphp_orm_execution_source_missing")
	}
	if !rawPDOSource && !bindingSource {
		addMissing("thinkphp_orm_binding_source_missing")
	}
	return refs, missing, true
}
