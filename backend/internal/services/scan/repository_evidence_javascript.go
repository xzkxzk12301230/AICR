package scan

import (
	"context"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// These edges locate source, not prove invocation or middleware applicability.
// Only literal imports and declared package aliases are supported; never guess
// an npm package, dynamic require or an alias from a matching filename.
type jsEvidenceEdge struct{ target, binding, imported string }

var jsEvidenceImports = regexp.MustCompile(`(?:\b(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*['"]([^'"\r\n]+)['"]\s*\)|\bimport\s+([\w$]+)\s+from\s*['"]([^'"\r\n]+)['"]|\brequire\(\s*['"]([^'"\r\n]+)['"]\s*\)|\b(?:import|export)\s+[^;\r\n]*?\bfrom\s*['"]([^'"\r\n]+)['"])`)

var jsNamedEvidenceImports = regexp.MustCompile(`\bimport\s*\{([^}]+)\}\s*from\s*['"]([^'"\r\n]+)['"]`)
var jsNamedEvidenceBinding = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)(?:\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*))?$`)
var jsDestructuredEvidenceImports = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"]([^'"\r\n]+)['"]\s*\)`)
var jsDestructuredEvidenceBinding = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?$`)

func jsEvidenceFile(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".vue":
		return true
	}
	return false
}

func (r *repositoryEvidenceResolver) jsModuleTarget(importer, spec string) string {
	target := ""
	if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
		target = path.Join(path.Dir(importer), spec)
	} else {
		for dir := path.Dir(importer); ; dir = path.Dir(dir) {
			pkgPath := path.Join(dir, "package.json")
			if _, ok := r.allowed[pkgPath]; !ok {
				if dir == "." || dir == "/" {
					break
				}
				continue
			}
			var pkg struct {
				Aliases map[string]string `json:"_moduleAliases"`
			}
			if json.Unmarshal([]byte(r.source(pkgPath).code), &pkg) == nil {
				keys := make([]string, 0, len(pkg.Aliases))
				for k := range pkg.Aliases {
					keys = append(keys, k)
				}
				sort.Slice(keys, func(i, j int) bool {
					if len(keys[i]) == len(keys[j]) {
						return keys[i] < keys[j]
					}
					return len(keys[i]) > len(keys[j])
				})
				for _, k := range keys {
					v := pkg.Aliases[k]
					if k != "" && (spec == k || strings.HasPrefix(spec, k+"/")) && !path.IsAbs(v) && !strings.Contains(v, ":") && !strings.Contains(v, "\\") {
						target = path.Join(dir, v, strings.TrimPrefix(strings.TrimPrefix(spec, k), "/"))
						break
					}
				}
			}
			if target == "" {
				target = r.jsDeclaredAliasTarget(dir, spec)
			}
			break // nearest package owns resolution; no parent alias guessing
		}
	}
	if target == "" {
		return ""
	}
	for _, suffix := range []string{"", ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".vue", "/index.js", "/index.ts"} {
		p := target + suffix
		if _, ok := r.allowed[p]; ok && jsEvidenceFile(p) {
			return p
		}
	}
	return ""
}

var jsViteAliasResolve = regexp.MustCompile(`['"]?([@~$][\w-]*)['"]?\s*:\s*(?:path\.)?resolve\(\s*__dirname\s*,\s*['"]([^'"\r\n]+)['"]\s*\)`)
var jsViteAliasURL = regexp.MustCompile(`['"]?([@~$][\w-]*)['"]?\s*:\s*fileURLToPath\(\s*new\s+URL\(\s*['"]([^'"\r\n]+)['"]\s*,\s*import\.meta\.url\s*\)\s*\)`)
var jsonLineComment = regexp.MustCompile(`(?m)^\s*//.*$`)

// jsDeclaredAliasTarget resolves spec through aliases the package declares
// for its editor or bundler: jsconfig/tsconfig compilerOptions.paths, and Vite
// resolve.alias entries written as path.resolve(__dirname, dir) or
// fileURLToPath(new URL(dir, import.meta.url)). On 2026-10-14 every idurar
// frontend import used "@/", so the import graph had no frontend edges and
// the caller of `request` in redux/adavancedCrud/actions.js stayed unresolved.
// Nothing is inferred from file names.
func (r *repositoryEvidenceResolver) jsDeclaredAliasTarget(dir, spec string) string {
	safe := func(value string) bool {
		return value != "" && !path.IsAbs(value) && !strings.Contains(value, ":") && !strings.Contains(value, "\\")
	}
	for _, name := range []string{"jsconfig.json", "tsconfig.json"} {
		p := path.Join(dir, name)
		if _, ok := r.allowed[p]; !ok {
			continue
		}
		var cfg struct {
			CompilerOptions struct {
				BaseURL string              `json:"baseUrl"`
				Paths   map[string][]string `json:"paths"`
			} `json:"compilerOptions"`
		}
		if json.Unmarshal([]byte(jsonLineComment.ReplaceAllString(r.source(p).code, "")), &cfg) != nil {
			continue
		}
		base := path.Join(dir, cfg.CompilerOptions.BaseURL)
		keys := make([]string, 0, len(cfg.CompilerOptions.Paths))
		for key := range cfg.CompilerOptions.Paths {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			return len(keys[i]) > len(keys[j]) || len(keys[i]) == len(keys[j]) && keys[i] < keys[j]
		})
		for _, key := range keys {
			values := cfg.CompilerOptions.Paths[key]
			if len(values) == 0 || !safe(values[0]) {
				continue
			}
			if prefix, wildcard := strings.CutSuffix(key, "*"); wildcard && strings.HasPrefix(spec, prefix) && prefix != "" {
				return path.Join(base, strings.Replace(values[0], "*", strings.TrimPrefix(spec, prefix), 1))
			}
			if spec == key {
				return path.Join(base, values[0])
			}
		}
	}
	for _, name := range []string{"vite.config.js", "vite.config.ts", "vite.config.mjs", "vite.config.cjs"} {
		p := path.Join(dir, name)
		if _, ok := r.allowed[p]; !ok {
			continue
		}
		code := r.source(p).code
		for _, pattern := range []*regexp.Regexp{jsViteAliasResolve, jsViteAliasURL} {
			for _, m := range pattern.FindAllStringSubmatch(code, -1) {
				if key, value := m[1], m[2]; safe(value) && (spec == key || strings.HasPrefix(spec, key+"/")) {
					return path.Join(dir, value, strings.TrimPrefix(strings.TrimPrefix(spec, key), "/"))
				}
			}
		}
	}
	return ""
}

func (r *repositoryEvidenceResolver) jsEvidenceGraph(ctx context.Context) map[string][]jsEvidenceEdge {
	if cached, ok := r.cache.Load("@javascript_import_graph"); ok {
		return cached.(map[string][]jsEvidenceEdge)
	}
	graph := map[string][]jsEvidenceEdge{}
	paths := make([]string, 0)
	for p := range r.allowed {
		if jsEvidenceFile(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		if ctx.Err() != nil {
			return nil
		}
		s := r.source(p)
		if s.reason != "" {
			continue
		}
		// The semantic lexer preserves strings and removes comments. Match only
		// at a token boundary, so a quoted example cannot create an import edge.
		tokens, _ := lexJavaScriptSource(s.code)
		starts := map[int]bool{}
		masked := []byte(strings.Repeat(" ", len(s.code)))
		for _, tok := range tokens {
			copy(masked[tok.start:tok.end], s.code[tok.start:tok.end])
			starts[tok.start] = true
		}
		for _, loc := range jsEvidenceImports.FindAllStringSubmatchIndex(string(masked), -1) {
			if !starts[loc[0]] {
				continue
			}
			get := func(n int) string {
				if loc[n*2] < 0 {
					return ""
				}
				return string(masked[loc[n*2]:loc[n*2+1]])
			}
			spec, binding := firstNonEmpty(get(2), get(4), get(5), get(6)), firstNonEmpty(get(1), get(3))
			if target := r.jsModuleTarget(p, spec); target != "" {
				graph[p] = append(graph[p], jsEvidenceEdge{target: target, binding: binding})
			}
		}
		for _, loc := range jsNamedEvidenceImports.FindAllStringSubmatchIndex(string(masked), -1) {
			if !starts[loc[0]] {
				continue
			}
			target := r.jsModuleTarget(p, string(masked[loc[4]:loc[5]]))
			if target == "" {
				continue
			}
			for _, entry := range strings.Split(string(masked[loc[2]:loc[3]]), ",") {
				binding := jsNamedEvidenceBinding.FindStringSubmatch(strings.TrimSpace(entry))
				if len(binding) > 0 {
					graph[p] = append(graph[p], jsEvidenceEdge{target: target, binding: firstNonEmpty(binding[2], binding[1]), imported: binding[1]})
				}
			}
		}
		for _, loc := range jsDestructuredEvidenceImports.FindAllStringSubmatchIndex(string(masked), -1) {
			if !starts[loc[0]] {
				continue
			}
			target := r.jsModuleTarget(p, string(masked[loc[4]:loc[5]]))
			if target == "" {
				continue
			}
			for _, entry := range strings.Split(string(masked[loc[2]:loc[3]]), ",") {
				binding := jsDestructuredEvidenceBinding.FindStringSubmatch(strings.TrimSpace(entry))
				if len(binding) > 0 {
					graph[p] = append(graph[p], jsEvidenceEdge{target: target, binding: firstNonEmpty(binding[2], binding[1]), imported: binding[1]})
				}
			}
		}
	}
	actual, _ := r.cache.LoadOrStore("@javascript_import_graph", graph)
	return actual.(map[string][]jsEvidenceEdge)
}

func (r *repositoryEvidenceResolver) javascriptEvidence(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	anchor := normalizeRelativePath(firstNonEmpty(q.FilePath, f.FilePath))
	if !jsEvidenceFile(anchor) {
		return nil
	}
	switch q.Kind {
	case "source", "service_callee", "global_auth_config", "policy", "binding_allowlist", "persistence_mapping", "model_scope", "database_constraint", "tenant_plugin":
	default:
		return nil
	}
	graph := r.jsEvidenceGraph(ctx)
	if ctx.Err() != nil {
		return nil
	}
	selected := map[string]bool{}
	mountOwners := map[string]bool{}
	if q.Kind == "database_constraint" || q.Kind == "model_scope" || q.Kind == "tenant_plugin" || q.Kind == "persistence_mapping" || q.Kind == "binding_allowlist" {
		for _, p := range r.jsRegisteredModelSources(ctx, anchor) {
			selected[p] = true
		}
	}
	if q.Symbol != "" {
		binding := strings.SplitN(q.Symbol, ".", 2)[0]
		// A symbol denotes a local import binding, not a global fuzzy match.
		for _, e := range graph[anchor] {
			if strings.EqualFold(e.binding, binding) {
				selected[e.target] = true
				if jsHasMountBinding(r.source(anchor).code, binding) {
					selected[anchor], mountOwners[anchor] = true, true
				}
			}
		}
		if len(selected) == 0 && jsDeclaresEvidenceSymbol(r.source(anchor).code, q.Symbol) {
			selected[anchor] = true
		}
		if len(selected) == 0 && strings.EqualFold(path.Base(anchor), "index.js") && q.Symbol == path.Base(path.Dir(anchor)) && jsHasModuleExport(r.source(anchor).code) {
			// A factory-exported index module is often requested by its directory
			// name. Read the actual module/imports, without inventing a declaration.
			selected[anchor] = true
			for _, e := range graph[anchor] {
				selected[e.target] = true
			}
		}
		if len(selected) == 0 {
			if prefix, _, ok := strings.Cut(anchor, "/src/"); ok {
				candidates := map[string]bool{}
				owners := map[string]bool{}
				for p, edges := range graph {
					if !strings.HasPrefix(p, prefix+"/src/") {
						continue
					}
					for _, e := range edges {
						if strings.EqualFold(e.binding, binding) && e.binding != "" {
							candidates[e.target] = true
							owners[p] = true
						}
					}
				}
				if len(candidates) == 1 {
					for p := range candidates {
						selected[p] = true
					}
					// Keep real importing/mounting source too; a unique binding
					// target is not proof of middleware activation by itself.
					for p := range owners {
						selected[p] = true
						mountOwners[p] = true
					}
				}
			}
		}
		if strings.Contains(q.Symbol, ".") {
			member := q.Symbol[strings.LastIndex(q.Symbol, ".")+1:]
			var members []string
			for p := range selected {
				for _, e := range graph[p] {
					if strings.EqualFold(e.binding, member) {
						members = append(members, e.target)
					}
				}
			}
			for _, p := range members {
				selected[p] = true
			}
		}
		// Prefer the imported definition for import bindings. Otherwise the
		// caller can request a declaration in this exact file.
		if len(selected) == 0 && jsDeclaresEvidenceSymbol(r.source(anchor).code, q.Symbol) {
			selected[anchor] = true
		}
		needFactory := len(selected) == 0
		if strings.Contains(q.Symbol, ".") {
			needFactory = true
			member := jsStripCallableSuffix(q.Symbol[strings.LastIndex(q.Symbol, ".")+1:])
			for p := range selected {
				code := r.source(p).code
				if jsDeclaresEvidenceSymbol(code, q.Symbol) || jsDeclaresEvidenceSymbol(code, member) {
					needFactory = false
					break
				}
			}
		}
		if needFactory && jsEvidenceMember.MatchString(jsStripCallableSuffix(q.Symbol)) {
			// A factory-exported object is not a function named "object.member".
			// Supply its actual module and literal factory imports as context;
			// this locates source, it does not prove a runtime property binding.
			cleaned := jsStripCallableSuffix(q.Symbol)
			member := cleaned[strings.LastIndex(cleaned, ".")+1:]
			frontier := []string{anchor}
			for p := range selected {
				frontier = append(frontier, p)
			}
			visited := map[string]bool{}
			for depth := 0; depth < 3; depth++ {
				var next []string
				for _, p := range frontier {
					if visited[p] {
						continue
					}
					visited[p] = true
					code := r.source(p).code
					if jsDeclaresEvidenceSymbol(code, cleaned) || jsDeclaresEvidenceSymbol(code, member) || p == anchor && jsDeclaresEvidenceSymbol(code, binding) {
						selected[p] = true
					}
					for _, e := range graph[p] {
						next = append(next, e.target)
					}
				}
				frontier = next
			}
			if len(selected) > 0 {
				selected[anchor] = true
			}
		}
	} else if q.Kind == "global_auth_config" || q.Kind == "policy" || q.Kind == "tenant_plugin" {
		selectJSAuthAncestors(graph, anchor, selected)
		// Dynamic controller registries can break literal reverse edges. Use
		// the nearest selected package's real entrypoints, not guessed routes.
		for dir := path.Dir(anchor); ; dir = path.Dir(dir) {
			if _, ok := r.allowed[path.Join(dir, "package.json")]; ok {
				for _, name := range []string{"src/app.js", "src/server.js", "app.js", "server.js"} {
					entry := path.Join(dir, name)
					if _, ok := r.allowed[entry]; !ok {
						continue
					}
					selected[entry] = true
					for _, e := range graph[entry] {
						selected[e.target] = true
					}
				}
				break
			}
			if dir == "." || dir == "/" {
				break
			}
		}
	} else {
		// Two hops of real imports supply route/controller and parent mounting
		// context without pulling every unrelated authorization file into a case.
		frontier := []string{anchor}
		visited := map[string]bool{anchor: true}
		for depth := 0; depth < 2; depth++ {
			next := []string{}
			for _, p := range frontier {
				for _, e := range graph[p] {
					if !visited[e.target] {
						visited[e.target] = true
						selected[e.target] = true
						next = append(next, e.target)
					}
				}
				if q.Kind == "global_auth_config" || q.Kind == "policy" {
					for parent, edges := range graph {
						for _, e := range edges {
							if e.target == p && !visited[parent] {
								visited[parent] = true
								selected[parent] = true
								next = append(next, parent)
							}
						}
					}
				}
			}
			sort.Strings(next)
			frontier = next
		}
	}
	// A router's imported implementation does not contain the app.use guard.
	// Preserve the actual mounting statement and follow only middleware bindings
	// used in that same call, including factory-exported members.
	for owner := range mountOwners {
		for _, member := range jsMountedMembers(r.source(owner).code, strings.SplitN(q.Symbol, ".", 2)[0]) {
			for _, edge := range graph[owner] {
				if edge.binding == member[0] {
					selected[edge.target] = true
					for _, p := range r.jsMemberSourcePaths(graph, edge.target, member[1], 3, map[string]bool{}) {
						selected[p] = true
					}
				}
			}
		}
	}
	callerPaths := map[string]bool{}
	if q.Kind == "source" || q.Kind == "service_callee" {
		declarations := make([]string, 0, len(selected))
		for p := range selected {
			declarations = append(declarations, p)
		}
		sort.Strings(declarations)
		for _, p := range declarations {
			for _, ref := range r.javascriptCallerEvidence(ctx, f, p, q.Symbol) {
				if !selected[ref.FilePath] {
					callerPaths[ref.FilePath] = true
				}
				selected[ref.FilePath], mountOwners[ref.FilePath] = true, true
			}
		}
	}
	paths := make([]string, 0, len(selected))
	for p := range selected {
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool {
		if callerPaths[paths[i]] != callerPaths[paths[j]] {
			return !callerPaths[paths[i]]
		}
		return paths[i] < paths[j]
	})
	refs := []ai.RepositorySourceReference{}
	var priorRefs []ai.RepositorySourceReference
	delivered := map[string]bool{}
	if f.EvidenceRecovery != nil {
		for _, key := range f.EvidenceRecovery.Seen {
			delivered[key] = true
		}
	}
	for _, p := range paths {
		if ctx.Err() != nil {
			break
		}
		s := r.source(p)
		if s.reason != "" {
			continue
		}
		lines := strings.Split(s.code, "\n")
		start, end := 1, len(lines)
		applicability := "exact local declaration, literal import or declared package alias; inspect actual route mount order, middleware, export and invocation; source proximity is not proof of authorization or reachability"
		if !mountOwners[p] {
			symbol := jsStripCallableSuffix(q.Symbol)
			if strings.Contains(symbol, ".") {
				if first, last := jsQualifiedDeclarationSpan(s.code, symbol); first > 0 {
					start, end = first, last
				} else {
					member := symbol[strings.LastIndex(symbol, ".")+1:]
					if first, last := jsUniqueUnqualifiedMemberFallbackSpan(s.code, member, p != anchor); first > 0 {
						start, end = first, last
					} else if !callerPaths[p] {
						applicability = "disambiguation_pending: qualified member " + symbol + " has no unique static declaration or has multi-object ambiguity in " + p + "; whole-file source paging retained rather than substituting another object's member; " + applicability
					}
				}
			} else if first, last := jsEvidenceDeclarationSpan(s.code, symbol); first > 0 {
				start, end = first, last
			}
		}
		// A matching declaration after line 240 must not be represented by an
		// unrelated module header. Whole-module fallbacks retain an explicit
		// full interval and are paged by the resolver with that same scope.
		ref := ai.RepositorySourceReference{Kind: "javascript_module_source", FilePath: p, Line: start, EndLine: end, Code: strings.Join(lines[start-1:end], "\n"), Applicability: applicability}
		if callerPaths[p] {
			ref.Kind = "javascript_caller_source"
		}
		if delivered[ai.EvidenceReferenceFingerprint(ref)] {
			// Keep it for the resolver to recognize resolution, without letting
			// already delivered entries occupy the fresh-reference window.
			priorRefs = append(priorRefs, ref)
			continue
		}
		refs = append(refs, ref)
		if len(refs) == 25 {
			break
		} // resolver records its 24-reference limit
	}
	return append(refs, priorRefs...)
}

// Read real tokenized call arguments, not comments, strings or nearby routers.
func jsHasMountBinding(code, binding string) bool {
	matched, _ := jsMountContext(code, binding)
	return matched
}

func jsMountedMembers(code, router string) [][2]string {
	_, members := jsMountContext(code, router)
	return members
}

func jsMountContext(code, router string) (bool, [][2]string) {
	if router == "" {
		return false, nil
	}
	tokens, _ := lexJavaScriptSource(code)
	var result [][2]string
	found := false
	for i := 2; i+1 < len(tokens); i++ {
		if tokens[i].text != "use" || tokens[i-1].text != "." || tokens[i+1].text != "(" || tokens[i+1].pair <= i+1 {
			continue
		}
		end := tokens[i+1].pair
		matched := false
		for j := i + 2; j < end; j++ {
			if tokens[j].kind != "literal" && tokens[j].text == router {
				matched = true
			}
		}
		if !matched {
			continue
		}
		found = true
		for j := i + 2; j+2 < end; j++ {
			if tokens[j].kind != "literal" && tokens[j+1].text == "." && tokens[j+2].kind != "literal" {
				result = append(result, [2]string{tokens[j].text, tokens[j+2].text})
			}
		}
	}
	return found, result
}

func (r *repositoryEvidenceResolver) jsMemberSourcePaths(graph map[string][]jsEvidenceEdge, source, member string, depth int, visited map[string]bool) []string {
	if depth < 0 || visited[source] {
		return nil
	}
	visited[source] = true
	var paths []string
	if jsDeclaresEvidenceSymbol(r.source(source).code, member) {
		paths = append(paths, source)
	}
	for _, edge := range graph[source] {
		child := r.jsMemberSourcePaths(graph, edge.target, member, depth-1, visited)
		if len(child) > 0 {
			paths = append(paths, source)
			paths = append(paths, child...)
		}
	}
	return paths
}

var jsModelRead = regexp.MustCompile(`\bmongoose\.model\s*\(\s*['"]([^'"]+)['"]\s*\)`)
var jsEvidenceMember = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)

func jsStripCallableSuffix(symbol string) string {
	symbol = strings.TrimSpace(symbol)
	if idx := strings.IndexByte(symbol, '('); idx >= 0 && strings.HasSuffix(symbol, ")") {
		symbol = strings.TrimSpace(symbol[:idx])
	}
	return symbol
}

func jsTokenChainMatches(tokens []semanticToken, start int, parts []string) bool {
	if start < 0 || len(parts) == 0 || start+2*len(parts)-2 >= len(tokens) {
		return false
	}
	for idx, part := range parts {
		tok := tokens[start+idx*2]
		if tok.kind == "literal" || tok.text != part {
			return false
		}
		if idx > 0 && tokens[start+idx*2-1].text != "." {
			return false
		}
	}
	return true
}

func jsOperatorContinuesExpr(tok string) bool {
	switch tok {
	case "+", "-", "*", "/", "%", ".", ",", "?", ":", "=", "=>", "&&", "||", "??", "==", "===", "!=", "!==", "<", ">", "<=", ">=", "(", "[", "{", "!", "~":
		return true
	}
	return false
}

func jsTokenContinuesExpr(tok string) bool {
	switch tok {
	case ".", "(", "[", "?", ":", "+", "-", "&&", "||", "??", "==", "===", "!=", "!==", ";":
		return true
	}
	return false
}

func jsAssignmentFunctionSpan(tokens []semanticToken, startTok, rhsIdx, limit int) (int, int) {
	if rhsIdx < 0 || rhsIdx >= limit || startTok < 0 || startTok >= rhsIdx {
		return 0, 0
	}
	j := rhsIdx
	if tokens[j].text == "async" {
		j++
		if j >= limit {
			return 0, 0
		}
	}
	if tokens[j].text == "function" {
		j++
		if j < limit && tokens[j].text == "*" {
			j++
		}
		if j < limit && tokens[j].kind == "identifier" {
			j++
		}
		if j >= limit || tokens[j].text != "(" || tokens[j].pair <= j || tokens[j].pair >= limit {
			return 0, 0
		}
		body := tokens[j].pair + 1
		if body >= limit || tokens[body].text != "{" || tokens[body].pair <= body || tokens[body].pair >= limit {
			return 0, 0
		}
		return tokens[startTok].line, tokens[tokens[body].pair].line
	}
	arrowIdx := -1
	if tokens[j].text == "(" && tokens[j].pair > j && tokens[j].pair+1 < limit && tokens[tokens[j].pair+1].text == "=>" {
		arrowIdx = tokens[j].pair + 1
	} else if tokens[j].kind == "identifier" && j+1 < limit && tokens[j+1].text == "=>" {
		arrowIdx = j + 1
	}
	if arrowIdx < 0 || arrowIdx+1 >= limit {
		return 0, 0
	}
	bodyStart := arrowIdx + 1
	if tokens[bodyStart].text == "{" && tokens[bodyStart].pair > bodyStart && tokens[bodyStart].pair < limit {
		return tokens[startTok].line, tokens[tokens[bodyStart].pair].line
	}
	for k := bodyStart; k < limit; k++ {
		if (tokens[k].text == "(" || tokens[k].text == "[" || tokens[k].text == "{") && tokens[k].pair > k && tokens[k].pair < limit {
			k = tokens[k].pair
			continue
		}
		if tokens[k].text == ";" {
			return tokens[startTok].line, tokens[k].line
		}
		if tokens[k].text == "}" || tokens[k].text == ")" || tokens[k].text == "]" {
			if k > bodyStart {
				return tokens[startTok].line, tokens[k-1].line
			}
			return 0, 0
		}
		if k > bodyStart && tokens[k].line > tokens[k-1].line && !jsOperatorContinuesExpr(tokens[k-1].text) && !jsTokenContinuesExpr(tokens[k].text) {
			return tokens[startTok].line, tokens[k-1].line
		}
	}
	return tokens[startTok].line, tokens[limit-1].line
}

func jsCollectQualifiedInContainer(tokens []semanticToken, openIdx, closeIdx int, remaining []string, record func(int, int, int)) {
	if len(remaining) == 0 || openIdx < 0 || closeIdx <= openIdx || closeIdx >= len(tokens) {
		return
	}
	target := remaining[0]
	if len(remaining) == 1 {
		for j := openIdx + 1; j < closeIdx; j++ {
			if tokens[j].kind != "literal" && tokens[j].text == target && jsObjectMethodAt(tokens, j) {
				if first, last := jsObjectMethodSpan(tokens, j); first > 0 {
					record(j, first, last)
				}
			}
			if (tokens[j].text == "{" || tokens[j].text == "(" || tokens[j].text == "[") && tokens[j].pair > j && tokens[j].pair < closeIdx {
				j = tokens[j].pair
			}
		}
		return
	}
	for j := openIdx + 1; j < closeIdx; j++ {
		if tokens[j].kind != "literal" && tokens[j].text == target &&
			(j == openIdx+1 || tokens[j-1].text == "," || tokens[j-1].text == "{") &&
			j+2 < closeIdx && tokens[j+1].text == ":" && tokens[j+2].text == "{" &&
			tokens[j+2].pair > j+2 && tokens[j+2].pair < closeIdx {
			jsCollectQualifiedInContainer(tokens, j+2, tokens[j+2].pair, remaining[1:], record)
			j = tokens[j+2].pair
			continue
		}
		if (tokens[j].text == "{" || tokens[j].text == "(" || tokens[j].text == "[") && tokens[j].pair > j && tokens[j].pair < closeIdx {
			j = tokens[j].pair
		}
	}
}

// jsQualifiedDeclarationSpan locates the unique static member declaration span
// (1-based firstLine, lastLine) for a dot-qualified JS symbol such as
// "nodeAnalyse.set" or "translate.nodeAnalyse.set". Returns (0, 0) when the
// symbol is unqualified, absent, or ambiguous across/within containers.
func jsQualifiedDeclarationSpan(code, symbol string) (int, int) {
	cleaned := jsStripCallableSuffix(symbol)
	if !strings.Contains(cleaned, ".") || !jsEvidenceMember.MatchString(cleaned) {
		return 0, 0
	}
	parts := strings.Split(cleaned, ".")
	tokens, _ := lexJavaScriptSource(code)
	if len(tokens) == 0 {
		return 0, 0
	}
	matches := map[int][2]int{}
	record := func(tokIdx, firstLine, lastLine int) {
		if tokIdx < 0 || tokIdx >= len(tokens) || firstLine <= 0 || lastLine < firstLine {
			return
		}
		matches[tokens[tokIdx].start] = [2]int{firstLine, lastLine}
	}

	chainLen := len(parts)
	chainTokWidth := 2*chainLen - 1
	for i := 0; i+chainTokWidth+1 < len(tokens); i++ {
		if !jsTokenChainMatches(tokens, i, parts) {
			continue
		}
		eqIdx := i + chainTokWidth
		if tokens[eqIdx].text != "=" {
			continue
		}
		if first, last := jsAssignmentFunctionSpan(tokens, i, eqIdx+1, len(tokens)); first > 0 {
			record(eqIdx-1, first, last)
		}
	}

	for i := 0; i < len(tokens); i++ {
		if chainLen == 2 && i > 0 && tokens[i-1].text == "class" && (i == 1 || tokens[i-2].text != ".") && tokens[i].kind != "literal" && tokens[i].text == parts[0] {
			open := i + 1
			for open < len(tokens) && tokens[open].text != "{" && tokens[open].text != ";" {
				open++
			}
			if open < len(tokens) && tokens[open].text == "{" && tokens[open].pair > open {
				jsCollectQualifiedInContainer(tokens, open, tokens[open].pair, parts[1:], record)
			}
			continue
		}
		for prefixLen := 1; prefixLen < chainLen; prefixLen++ {
			tokWidth := 2*prefixLen - 1
			if i+tokWidth+1 >= len(tokens) {
				continue
			}
			if !jsTokenChainMatches(tokens, i, parts[:prefixLen]) {
				continue
			}
			sepIdx := i + tokWidth
			openIdx := sepIdx + 1
			if tokens[openIdx].text != "{" || tokens[openIdx].pair <= openIdx {
				continue
			}
			isAssign := tokens[sepIdx].text == "="
			isPropKey := prefixLen == 1 && tokens[sepIdx].text == ":" && (i == 0 || tokens[i-1].text == "{" || tokens[i-1].text == ",")
			if isAssign || isPropKey {
				jsCollectQualifiedInContainer(tokens, openIdx, tokens[openIdx].pair, parts[prefixLen:], record)
			}
		}
	}

	if len(matches) != 1 {
		return 0, 0
	}
	for _, span := range matches {
		return span[0], span[1]
	}
	return 0, 0
}

func jsUniqueUnqualifiedMemberFallbackSpan(code, member string, allowNamedObjectMethod bool) (int, int) {
	if member == "" || strings.Contains(member, ".") || !jsEvidenceMember.MatchString(member) {
		return 0, 0
	}
	tokens, _ := lexJavaScriptSource(code)
	declOffsets := map[int]bool{}
	isNamedOwner := false
	var braceStack []int
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.text == "{" && tok.pair > i {
			braceStack = append(braceStack, i)
		} else if tok.text == "}" && len(braceStack) > 0 && tokens[braceStack[len(braceStack)-1]].pair == i {
			braceStack = braceStack[:len(braceStack)-1]
		}
		if tok.kind == "literal" || tok.text != member || i == 0 {
			continue
		}
		switch tokens[i-1].text {
		case "function", "class", "const", "let", "var":
			declOffsets[tok.start] = true
			continue
		}
		if tokens[i-1].text == "*" && i >= 2 && tokens[i-2].text == "function" {
			declOffsets[tok.start] = true
			continue
		}
		if tokens[i-1].text == "." && i+1 < len(tokens) && tokens[i+1].text == "=" {
			if first, _ := jsAssignmentFunctionSpan(tokens, i, i+2, len(tokens)); first > 0 {
				declOffsets[tok.start] = true
				if !(i >= 2 && tokens[i-2].text == "exports") {
					isNamedOwner = true
				}
				continue
			}
			if i >= 2 && tokens[i-2].text == "exports" {
				declOffsets[tok.start] = true
				continue
			}
		}
		if jsObjectMethodAt(tokens, i) {
			declOffsets[tok.start] = true
			if len(braceStack) > 0 {
				open := braceStack[len(braceStack)-1]
				if open > 0 && tokens[open-1].text == ":" {
					isNamedOwner = true
				} else if open > 0 && tokens[open-1].text == "=" && !(open >= 2 && tokens[open-2].text == "exports") {
					isNamedOwner = true
				}
			}
		}
	}
	if len(declOffsets) != 1 {
		return 0, 0
	}
	if isNamedOwner && !allowNamedObjectMethod {
		return 0, 0
	}
	return jsEvidenceDeclarationSpan(code, member)
}

func jsEvidenceDeclarationSpan(code, symbol string) (int, int) {
	cleaned := jsStripCallableSuffix(symbol)
	if cleaned == "" {
		return 0, 0
	}
	tokens, _ := lexJavaScriptSource(code)
	if owner, member, ok := strings.Cut(cleaned, ".prototype."); ok {
		start, end := 0, 0
		for i := 0; i+7 < len(tokens); i++ {
			if tokens[i].text != owner || tokens[i+1].text != "." || tokens[i+2].text != "prototype" ||
				tokens[i+3].text != "." || tokens[i+4].text != member || tokens[i+5].text != "=" || tokens[i+6].text != "function" {
				continue
			}
			args := i + 7
			if tokens[args].kind == "identifier" {
				args++
			}
			if args >= len(tokens) || tokens[args].text != "(" || tokens[args].pair <= args {
				continue
			}
			body := tokens[args].pair + 1
			if body >= len(tokens) || tokens[body].text != "{" || tokens[body].pair <= body {
				continue
			}
			if start != 0 {
				return 0, 0
			}
			start, end = tokens[i].line, tokens[tokens[body].pair].line
		}
		if start > 0 {
			return start, end
		}
		return jsQualifiedDeclarationSpan(code, cleaned)
	}
	if strings.Contains(cleaned, ".") {
		return jsQualifiedDeclarationSpan(code, cleaned)
	}
	symbol = cleaned
	declarations := 0
	for i := 1; i < len(tokens); i++ {
		if tokens[i].text != symbol || tokens[i].kind == "literal" {
			continue
		}
		switch tokens[i-1].text {
		case "function", "class", "const", "let", "var":
			declarations++
		}
	}
	if declarations == 0 {
		// An object or class member, when it is the only one of that name.
		member := -1
		for i := 1; i < len(tokens); i++ {
			if tokens[i].text == symbol && jsObjectMethodAt(tokens, i) {
				if member >= 0 {
					return 0, 0
				}
				member = i
			}
		}
		if member >= 0 {
			return jsObjectMethodSpan(tokens, member)
		}
	}
	if declarations != 1 {
		return 0, 0
	} // include the module for ambiguous scopes
	for i := 1; i < len(tokens); i++ {
		if tokens[i].text != symbol || tokens[i].kind == "literal" {
			continue
		}
		kind := tokens[i-1].text
		if kind != "function" && kind != "class" && kind != "const" && kind != "let" && kind != "var" {
			continue
		}
		for j := i + 1; j < len(tokens); j++ {
			if tokens[j].text == ";" {
				return tokens[i-1].line, tokens[j].line
			}
			if tokens[j].pair > j {
				if tokens[j].text == "{" && (kind == "function" || kind == "class") {
					return tokens[i-1].line, tokens[tokens[j].pair].line
				}
				j = tokens[j].pair
			}
		}
		// No trustworthy statement boundary (e.g. ASI): return the module.
		return 0, 0
	}
	return 0, 0
}

func (r *repositoryEvidenceResolver) jsRegisteredModelSources(ctx context.Context, anchor string) []string {
	code := r.source(anchor).code
	tokens, _ := lexJavaScriptSource(code)
	starts := map[int]bool{}
	for _, tok := range tokens {
		starts[tok.start] = tok.kind != "literal"
	}
	var paths []string
	for _, loc := range jsModelRead.FindAllStringSubmatchIndex(code, -1) {
		if !starts[loc[0]] {
			continue
		}
		model := code[loc[2]:loc[3]]
		// The same selected src tree owns the Mongoose registry. Use the
		// existing unique declaration resolver; the guessed intermediate path
		// is never opened or treated as a declaration.
		if prefix, _, ok := strings.Cut(anchor, "/src/"); ok {
			q := ai.EvidenceRequest{Kind: "model_scope", FilePath: prefix + "/src/models/" + model + ".js", Symbol: model}
			if corrected, ok := r.correctModelDeclaration(ctx, q); ok {
				paths = append(paths, corrected.FilePath)
			} else if _, ok := r.allowed[q.FilePath]; ok {
				paths = append(paths, q.FilePath)
			}
		}
	}
	return paths
}

func jsDeclaresEvidenceSymbol(code, symbol string) bool {
	cleaned := jsStripCallableSuffix(symbol)
	if strings.Contains(cleaned, ".") {
		first, _ := jsEvidenceDeclarationSpan(code, cleaned)
		return first > 0
	}
	if !regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`).MatchString(cleaned) {
		return false
	}
	tokens, _ := lexJavaScriptSource(code)
	for i := 1; i < len(tokens); i++ {
		if tokens[i].text != cleaned || tokens[i].kind == "literal" {
			continue
		}
		switch tokens[i-1].text {
		case "function", "class", "const", "let", "var":
			return true
		}
		if i >= 2 && tokens[i-1].text == "." && tokens[i-2].text == "exports" && i+1 < len(tokens) && tokens[i+1].text == "=" {
			return true
		}
		if jsObjectMethodAt(tokens, i) {
			return true
		}
	}
	return false
}

// jsObjectMethodAt reports a function-valued object or class member named by
// tokens[i]: "name: async (…) => …", "name: function …", "name(…) {…}". On
// 2026-10-16 idurar request.js declared "delete: async ({ entity, id }) =>"
// in its exported object; the lookup did not count it as a declaration,
// told the model the name was not resolvable, and never delivered line 102.
func jsObjectMethodAt(tokens []semanticToken, i int) bool {
	if i < 1 || i+1 >= len(tokens) || tokens[i].kind == "literal" {
		return false
	}
	before := tokens[i-1].text
	if tokens[i+1].text == ":" && (before == "{" || before == ",") && i+2 < len(tokens) {
		value := tokens[i+2]
		switch {
		case value.text == "async" || value.text == "function":
			return true
		case value.text == "(" && value.pair > i+2 && value.pair+1 < len(tokens) && tokens[value.pair+1].text == "=>":
			return true
		case value.kind != "literal" && i+3 < len(tokens) && tokens[i+3].text == "=>":
			return true
		}
		return false
	}
	switch before {
	case "{", ",", "}", ";", "async", "static", "get", "set":
	default:
		return false
	}
	open := tokens[i+1]
	return open.text == "(" && open.pair > i+1 && open.pair+1 < len(tokens) && tokens[open.pair+1].text == "{"
}

// jsObjectMethodSpan returns the lines of the member declared at tokens[i]:
// up to the end of its body, or of its value when it has no block body.
func jsObjectMethodSpan(tokens []semanticToken, i int) (int, int) {
	for j := i + 1; j < len(tokens); j++ {
		switch {
		case (tokens[j].text == "(" || tokens[j].text == "[") && tokens[j].pair > j:
			j = tokens[j].pair
		case tokens[j].text == "{" && tokens[j].pair > j:
			return tokens[i].line, tokens[tokens[j].pair].line
		case tokens[j].text == "}" && j > i && tokens[j-1].line >= tokens[i].line:
			return tokens[i].line, tokens[j-1].line
		case tokens[j].text == "," || tokens[j].text == "}" || tokens[j].text == ";":
			return tokens[i].line, tokens[j].line
		}
	}
	return 0, 0
}

func selectJSAuthAncestors(graph map[string][]jsEvidenceEdge, anchor string, selected map[string]bool) {
	// Follow mounting ancestry before guard imports, not sibling CRUD modules.
	parents := map[string][]string{}
	for parent, edges := range graph {
		for _, edge := range edges {
			parents[edge.target] = append(parents[edge.target], parent)
		}
	}
	frontier := []string{anchor}
	visited := map[string]bool{anchor: true}
	for depth := 0; depth < 8; depth++ {
		var next []string
		for _, p := range frontier {
			for _, parent := range parents[p] {
				if !visited[parent] {
					visited[parent], selected[parent] = true, true
					next = append(next, parent)
				}
			}
		}
		sort.Strings(next)
		frontier = next
	}
	for p := range visited {
		for _, edge := range graph[p] {
			lower := strings.ToLower(edge.target + " " + edge.binding)
			if strings.Contains(lower, "auth") || strings.Contains(lower, "middleware") || strings.Contains(lower, "policy") {
				selected[edge.target] = true
			}
		}
	}
}
