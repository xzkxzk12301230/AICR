package scan

import (
	"context"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// A receiver-qualified call is not a declaration in the controller file.
// Use only the index's actual unique type-bound callee, never a name guess.
func (r *repositoryEvidenceResolver) resolveBoundCallRequest(f ai.FindingInput, q ai.EvidenceRequest) ai.EvidenceRequest {
	if q.Kind != "service_callee" || q.Symbol == "" {
		return q
	}
	p := normalizeRelativePath(firstNonEmpty(q.FilePath, f.FilePath))
	targets := map[string]*semanticMethod{}
	ambiguous := false
	for _, m := range r.index.methodsByFile[p] {
		for _, c := range m.calls {
			if q.Symbol != c.receiver+"."+c.name && q.Symbol != c.receiver+"->"+c.name {
				continue
			}
			if len(c.targets) == 1 {
				targets[c.targets[0].id] = c.targets[0]
			} else {
				ambiguous = true
			}
		}
	}
	if len(targets) == 1 && !ambiguous {
		for _, m := range targets {
			q.FilePath, q.Symbol, q.Line = m.class.source.path, m.id, m.line
			q.EndLine = 0
		}
	}
	return q
}

var mongooseDeclaration = regexp.MustCompile(`\bmongoose\.model\s*\(\s*['"]([^'"]+)['"]\s*,`)

// The language-neutral lexer leaves JS regular expressions as ordinary
// tokens. Mask regex data before looking for executable model registrations;
// strings remain available only as the literal model-name argument.
func javaScriptDeclarationMask(source string) (string, map[int]bool) {
	tokens, _ := lexSemanticSource(source)
	starts := map[int]bool{}
	masked := []byte(strings.Repeat(" ", len(source)))
	regexEnd := 0
	for i, tok := range tokens {
		if tok.start < regexEnd {
			continue
		}
		if tok.text == "/" {
			previous := ""
			if i > 0 {
				previous = tokens[i-1].text
			}
			regexStart := false
			switch previous {
			case "", "=", "(", "[", "{", "}", ",", ":", ";", "return", "throw", "case", "void", "typeof", "delete", "yield", "await", "in", "of", "instanceof", "=>", "!", "~", "?", "&&", "||", "??", "==", "===", "!=", "!==", "+", "-", "*", "%", "&", "|", "^", "+=", "-=", "*=", "/=":
				regexStart = true
			case ")":
				if open := tokens[i-1].pair; open > 0 {
					switch tokens[open-1].text {
					case "if", "while", "for", "with", "switch", "catch":
						regexStart = true
					}
				}
			}
			if regexStart {
				inClass, escaped := false, false
				regexEnd = tok.end
				for regexEnd < len(source) && source[regexEnd] != '\n' && source[regexEnd] != '\r' {
					c := source[regexEnd]
					regexEnd++
					if escaped {
						escaped = false
					} else if c == '\\' {
						escaped = true
					} else if c == '[' {
						inClass = true
					} else if c == ']' {
						inClass = false
					} else if c == '/' && !inClass {
						break
					}
				}
				continue
			}
		}
		copy(masked[tok.start:tok.end], source[tok.start:tok.end])
		starts[tok.start] = tok.kind != "literal"
	}
	return string(masked), starts
}

func (r *repositoryEvidenceResolver) correctModelDeclaration(ctx context.Context, q ai.EvidenceRequest) (ai.EvidenceRequest, bool) {
	if q.Kind != "database_constraint" && q.Kind != "model_scope" && q.Kind != "source" && q.Kind != "mapper_query" && q.Kind != "persistence_mapping" {
		return q, false
	}
	_, exactPath := r.allowed[normalizeRelativePath(q.FilePath)]
	// Exact source continuations are already bound to the selected file. A
	// model registration in that file must not reset a later page to its head.
	if exactPath && q.Kind == "source" && (q.Line > 1 || q.Line > 0 && q.EndLine >= q.Line) {
		return q, false
	}
	modelDirectory := strings.HasSuffix(strings.TrimSuffix(normalizeRelativePath(q.FilePath), "/"), "/models") && q.Symbol != ""
	if path.Ext(q.FilePath) != ".js" && !modelDirectory {
		return q, false
	}
	model := firstNonEmpty(q.Symbol, strings.TrimSuffix(path.Base(q.FilePath), ".js"))
	if base := strings.TrimSuffix(path.Base(q.FilePath), ".js"); strings.EqualFold(model, base+"Schema") {
		model = base
	}
	// Do not redirect an invented path into an unrelated application's model.
	modelRoot, _, hasModelRoot := strings.Cut(normalizeRelativePath(q.FilePath), "/models/")
	if modelDirectory {
		modelRoot, hasModelRoot = strings.TrimSuffix(strings.TrimSuffix(normalizeRelativePath(q.FilePath), "/"), "/models"), true
	}
	if !hasModelRoot {
		return q, false
	}
	var matches []string
	for p := range r.allowed {
		if exactPath && p != normalizeRelativePath(q.FilePath) {
			continue
		}
		if ctx.Err() != nil {
			return q, false
		}
		if (!exactPath && !strings.EqualFold(path.Base(p), model+".js")) || !strings.HasPrefix(p, modelRoot+"/models/") {
			continue
		}
		source := r.source(p)
		if source.reason != "" {
			continue
		}
		masked, starts := javaScriptDeclarationMask(source.code)
		for _, loc := range mongooseDeclaration.FindAllStringSubmatchIndex(masked, -1) {
			if starts[loc[0]] && strings.EqualFold(string(masked[loc[2]:loc[3]]), model) {
				matches = append(matches, p)
				break
			}
		}
	}
	if len(matches) != 1 {
		return q, false
	}
	q.FilePath, q.Symbol, q.Line = matches[0], "", 0 // inspect complete actual schema
	q.EndLine = 0
	return q, true
}

// Configuration keys and Gate abilities are not Java/PHP method identifiers.
// Return exact selected source spans for them, without claiming activation.
func (r *repositoryEvidenceResolver) typedConfigurationEvidence(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if q.Symbol == "" {
		return nil
	}
	if refs := r.configurationBeanEvidence(ctx, q); len(refs) > 0 {
		return refs
	}
	if refs := r.configurationKeyEvidence(ctx, q); len(refs) > 0 {
		return refs
	}
	if ability := requestedGateAbility(q.Symbol); (q.Kind == "policy" || q.Kind == "global_auth_config") && ability != "" {
		var refs []ai.RepositorySourceReference
		for _, b := range r.index.bindings {
			if b.kind == "gate_registration" && b.symbol == ability {
				refs = append(refs, ai.RepositorySourceReference{Kind: b.kind, Symbol: b.symbol, FilePath: b.path, Line: b.line, EndLine: b.endLine, Code: b.code, Applicability: b.applicability})
			}
		}
		if q.FilePath != "" {
			refs = append(refs, r.exactConfigurationText(ctx, q.FilePath, q.Symbol)...)
		}
		return refs
	}
	if q.Kind != "global_auth_config" && q.Kind != "source" && q.Kind != "tenant_plugin" {
		return nil
	}
	if q.FilePath == "" {
		return nil
	}
	// Real function/import declarations are resolved by the typed/indexed paths.
	if jsEvidenceFile(q.FilePath) {
		return nil
	}
	if q.Kind == "source" {
		if source := r.index.sources[normalizeRelativePath(q.FilePath)]; source != nil && (source.language == "java" || source.language == "php") {
			_, callable := parseJavaEvidenceCallable(q.Symbol)
			if callable || evidenceIdentifierSymbol(q.Symbol) {
				// A call site or comment containing a method name is not its
				// declaration. Leave it to member/method resolution and the
				// unresolved-declaration inventory, not substring configuration.
				return nil
			}
		}
	}
	for _, m := range r.index.methodsByFile[normalizeRelativePath(q.FilePath)] {
		if evidenceSymbolMatches(q.Symbol, m) {
			return nil
		}
	}
	return r.exactConfigurationText(ctx, q.FilePath, q.Symbol)
}

var gateRequest = regexp.MustCompile(`Gate::define\s*\(\s*['"]([^'"]+)['"]`)

func requestedGateAbility(symbol string) string {
	if strings.HasPrefix(symbol, "can:") {
		return strings.SplitN(strings.TrimPrefix(symbol, "can:"), ",", 2)[0]
	}
	if match := gateRequest.FindStringSubmatch(symbol); len(match) > 1 {
		return match[1]
	}
	// Some models qualify an ability with its policy class. It is still an
	// ability only if an exact real Gate registration is found below.
	if _, ability, ok := strings.Cut(symbol, "#"); ok && strings.Contains(ability, "-") {
		return ability
	}
	return ""
}

func (r *repositoryEvidenceResolver) selectedModuleRequest(q ai.EvidenceRequest) ai.EvidenceRequest {
	p := normalizeRelativePath(q.FilePath)
	if p == "" || path.Ext(p) != "" {
		return q
	}
	if _, exists := r.allowed[p]; exists {
		return q
	}
	var matches []string
	for _, suffix := range []string{"/index.js", "/index.ts"} {
		if _, exists := r.allowed[p+suffix]; exists {
			matches = append(matches, p+suffix)
		}
	}
	if len(matches) == 1 {
		q.FilePath = matches[0]
	}
	return q
}

func (r *repositoryEvidenceResolver) registeredMiddlewareContext(q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if q.Kind != "global_auth_config" || q.Symbol == "" {
		return nil
	}
	var refs []ai.RepositorySourceReference
	for _, b := range r.index.bindings {
		if b.kind != "middleware_alias" {
			continue
		}
		_, class, ok := strings.Cut(b.symbol, "=>")
		if !ok {
			continue
		}
		simple := class[strings.LastIndex(class, "\\")+1:]
		if q.Symbol != class && q.Symbol != simple {
			continue
		}
		refs = append(refs, ai.RepositorySourceReference{Kind: b.kind, Symbol: b.symbol, FilePath: b.path, Line: b.line, EndLine: b.endLine, Code: b.code, Applicability: "actual middleware alias registration only; requested implementation remains unavailable; never infer behavior from class name"})
	}
	return refs
}

func (r *repositoryEvidenceResolver) exactConfigurationText(ctx context.Context, file, symbol string) []ai.RepositorySourceReference {
	p := normalizeRelativePath(file)
	if _, ok := r.allowed[p]; !ok || ctx.Err() != nil {
		return nil
	}
	code := r.source(p)
	if code.reason != "" {
		return nil
	}
	lines := strings.Split(code.code, "\n")
	var matches []int
	for n, line := range lines {
		// Exact expressions only; no substring terms from arbitrary prose.
		if strings.Contains(line, symbol) {
			matches = append(matches, n)
		}
	}
	if len(matches) == 0 {
		return nil
	}
	sort.Ints(matches)
	refs := []ai.RepositorySourceReference{}
	for _, n := range matches {
		if len(refs) == 4 {
			break
		}
		start, end := max(0, n-12), min(len(lines), n+35)
		refs = append(refs, ai.RepositorySourceReference{Kind: "requested_configuration", Symbol: symbol, FilePath: p, Line: start + 1, EndLine: end, FocusLine: n + 1, Code: strings.Join(lines[start:end], "\n"), Truncated: start > 0 || end < len(lines), Applicability: "exact configuration/expression occurrence only; independently verify registration, active profile, route and effect"})
	}
	return refs
}
