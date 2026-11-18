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
			member := q.Symbol[strings.LastIndex(q.Symbol, ".")+1:]
			for p := range selected {
				if jsDeclaresEvidenceSymbol(r.source(p).code, member) {
					needFactory = false
					break
				}
			}
		}
		if needFactory && jsEvidenceMember.MatchString(q.Symbol) {
			// A factory-exported object is not a function named "object.member".
			// Supply its actual module and literal factory imports as context;
			// this locates source, it does not prove a runtime property binding.
			member := q.Symbol[strings.LastIndex(q.Symbol, ".")+1:]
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
					if jsDeclaresEvidenceSymbol(code, member) || p == anchor && jsDeclaresEvidenceSymbol(code, binding) {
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
		member := q.Symbol[strings.LastIndex(q.Symbol, ".")+1:]
		if first, last := jsEvidenceDeclarationSpan(s.code, member); first > 0 && !mountOwners[p] {
			start, end = first, last
		}
		// A matching declaration after line 240 must not be represented by an
		// unrelated module header. Whole-module fallbacks retain an explicit
		// full interval and are paged by the resolver with that same scope.
		ref := ai.RepositorySourceReference{Kind: "javascript_module_source", FilePath: p, Line: start, EndLine: end, Code: strings.Join(lines[start-1:end], "\n"), Applicability: "exact local declaration, literal import or declared package alias; inspect actual route mount order, middleware, export and invocation; source proximity is not proof of authorization or reachability"}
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

func jsEvidenceDeclarationSpan(code, symbol string) (int, int) {
	if symbol == "" {
		return 0, 0
	}
	tokens, _ := lexJavaScriptSource(code)
	if owner, member, ok := strings.Cut(symbol, ".prototype."); ok {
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
		return start, end
	}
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
	if !regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`).MatchString(symbol) {
		return false
	}
	tokens, _ := lexJavaScriptSource(code)
	for i := 1; i < len(tokens); i++ {
		if tokens[i].text != symbol || tokens[i].kind == "literal" {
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
		case tokens[j].text == "(" && tokens[j].pair > j:
			j = tokens[j].pair
		case tokens[j].text == "{" && tokens[j].pair > j:
			return tokens[i].line, tokens[tokens[j].pair].line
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
