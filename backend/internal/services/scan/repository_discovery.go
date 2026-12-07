package scan

import (
	"context"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

func isDiscoveryRequest(kind string) bool {
	return kind == "search_files" || kind == "search_declarations" || kind == "search_schema"
}

// Discovery is bounded navigation over the immutable selection. It does not
// silently change a guessed path into a different security-relevant declaration.
// Returned intervals still pass through the normal source loader and validator.
func (r *repositoryEvidenceResolver) discoverEvidenceTargets(ctx context.Context, q ai.EvidenceRequest) ([]ai.EvidenceRequest, []string) {
	scope := strings.TrimSuffix(normalizeRelativePath(q.FilePath), "/")
	if scope == "." {
		scope = ""
	}
	var paths []string
	for p := range r.allowed {
		if scope == "" || p == scope || strings.HasPrefix(p, scope+"/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	targets := make([]ai.EvidenceRequest, 0)
	var gaps []string
	symbol := strings.TrimSpace(q.Symbol)
	maxTargets := 24
	if q.Kind == "search_files" && symbol != "" {
		maxTargets = 8
	}
	// A filename extension is an inventory filter. A directory named ".java"
	// or a servlet name in a template is not an implementation file.
	if q.Kind == "search_files" && discoveryFileExtension.MatchString(symbol) {
		extension := strings.TrimPrefix(symbol, "*")
		for _, p := range paths {
			if ctx.Err() != nil {
				return nil, []string{"lookup_cancelled"}
			}
			if strings.EqualFold(path.Ext(p), extension) {
				if len(targets) == maxTargets {
					return targets, []string{"inventory_partial"}
				}
				targets = append(targets, ai.EvidenceRequest{Kind: "source", FilePath: p, Line: 1, EndLine: 60})
			}
		}
		if len(targets) == 0 {
			gaps = []string{"inventory_not_found"}
			if scope != "" && len(paths) == 0 && r.sourceTreeAbsent(scope) {
				gaps = append(gaps, "source_not_in_scan:"+scope)
			} else if scope != "" && len(paths) > 0 && paths[0] != scope {
				gaps = append(gaps, "selected_extension_absent:"+path.Join(scope, "*"+extension))
			}
		}
		return targets, gaps
	}
	// Named framework registrations (e.g. Laravel's vault-viewer Gate) are
	// declarations too. Only exact indexed registrations may satisfy them;
	// matching an authorization invocation or a comment is not sufficient.
	registration := q.Kind == "search_declarations" && discoveryRegistrationName.MatchString(symbol)
	if q.Kind == "search_declarations" || q.Kind == "search_files" {
		if match := discoveryDeclarationLabel.FindStringSubmatch(symbol); len(match) == 2 {
			symbol = match[1]
		}
	}
	cleanSymbol := strings.TrimSpace(strings.TrimPrefix(symbol, "@"))
	if q.Kind != "search_files" && !evidenceIdentifierSymbol(cleanSymbol) && !registration {
		return targets, []string{"invalid_discovery_symbol"}
	}
	add := func(p, name string, line, end int) {
		target := ai.EvidenceRequest{Kind: "source", FilePath: p, Symbol: name, Line: line, EndLine: end}
		for _, old := range targets {
			if old == target {
				return
			}
		}
		if len(targets) < maxTargets {
			targets = append(targets, target)
		} else {
			gaps = appendUniqueString(gaps, "inventory_partial")
		}
	}
	// SQL and Laravel schema declarations; an actual table literal is required.
	table := strings.TrimSuffix(strings.TrimPrefix(cleanSymbol, "create_"), "_table")
	schema := regexp.MustCompile(`(?i)(?:\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?["` + "`" + `]?|\bSchema\s*::\s*(?:create|table)\s*\(\s*['"])([A-Za-z_][A-Za-z0-9_]*)`)
	// CommonJS exports (exports.SendInvoice = ...) are declarations too.
	// They are not represented by the Java/PHP method index.
	declarationSymbol := cleanSymbol
	if declarationSymbol == "" {
		declarationSymbol = symbol
	}
	declaration := regexp.MustCompile(`(?i)\b(?:function|class|interface|trait|enum|const|let|var)\s+` + regexp.QuoteMeta(declarationSymbol) + `\b|\b(?:module\s*\.\s*)?exports\s*\.\s*` + regexp.QuoteMeta(declarationSymbol) + `\s*=`)
	var annotation *regexp.Regexp
	if evidenceIdentifierSymbol(cleanSymbol) {
		annotation = regexp.MustCompile(`(?i)@` + regexp.QuoteMeta(cleanSymbol) + `\b`)
	}
	registrations := map[string][]semanticFrameworkBinding{}
	if q.Kind == "search_declarations" || (q.Kind == "search_files" && symbol != "") {
		for _, binding := range r.index.bindings {
			name := binding.symbol
			if binding.kind == "middleware_alias" {
				name, _, _ = strings.Cut(name, "=>")
			}
			ability := strings.TrimPrefix(symbol, "can:")
			if binding.kind == "gate_registration" && (name == ability || symbol == "Gate::define") || binding.kind == "middleware_alias" && (name == symbol || name == cleanSymbol) {
				registrations[binding.path] = append(registrations[binding.path], binding)
			}
		}
	}
	commonTopPrefix := ""
	if q.Kind == "search_files" && scope == "" {
		commonTopPrefix = commonRepositoryTopPrefix(r.allowed)
	}
	for _, p := range paths {
		if ctx.Err() != nil {
			gaps = appendUniqueString(gaps, "lookup_cancelled")
			break
		}
		if q.Kind == "search_files" {
			matchTarget := strings.ToLower(searchableDiscoverySubpathWithTop(p, scope, commonTopPrefix))
			if symbol == "" || strings.Contains(matchTarget, strings.ToLower(symbol)) || (cleanSymbol != "" && strings.Contains(matchTarget, strings.ToLower(cleanSymbol))) {
				add(p, "", 1, 60)
			}
			continue
		}
		if q.Kind == "search_declarations" {
			for _, binding := range registrations[p] {
				add(p, "", binding.line, binding.endLine)
			}
			for _, m := range r.index.methodsByFile[p] {
				if evidenceSymbolMatches(symbol, m) || (cleanSymbol != symbol && evidenceSymbolMatches(cleanSymbol, m)) {
					add(p, m.id, m.line, m.endLine)
				}
			}
		}
		if q.Kind == "search_schema" && path.Ext(p) != ".sql" && path.Ext(p) != ".php" {
			continue
		}
		source := r.source(p)
		if source.reason != "" {
			gaps = appendUniqueString(gaps, source.reason+":"+p)
			continue
		}
		lines := strings.Split(source.code, "\n")
		if q.Kind == "search_declarations" {
			declarationSource := source.code
			var tokenStarts map[int]bool
			if jsEvidenceFile(p) {
				declarationSource, tokenStarts = javaScriptDeclarationMask(source.code)
			}
			for _, loc := range declaration.FindAllStringIndex(declarationSource, -1) {
				if tokenStarts != nil && !tokenStarts[loc[0]] {
					continue // comments, strings and regex examples are not declarations
				}
				line := strings.Count(source.code[:loc[0]], "\n") + 1
				add(p, declarationSymbol, line, min(len(lines), line+59))
			}
			if annotation != nil {
				for _, loc := range annotation.FindAllStringIndex(declarationSource, -1) {
					if tokenStarts != nil && !tokenStarts[loc[0]] {
						continue
					}
					line := strings.Count(source.code[:loc[0]], "\n") + 1
					add(p, cleanSymbol, line, min(len(lines), line+59))
				}
			}
		}
		for i, line := range lines {
			if q.Kind == "search_schema" {
				for _, match := range schema.FindAllStringSubmatch(line, -1) {
					if strings.EqualFold(match[1], table) {
						add(p, match[1], i+1, min(len(lines), i+60))
					}
				}
			}
		}
	}
	// For interface/base-class declaration searches (e.g. ImportVCardResource),
	// also discover concrete implementors/subclasses within scope so callers do
	// not loop on interface method stubs alone.
	if q.Kind == "search_declarations" && r.index != nil && cleanSymbol != "" {
		targetQualified := map[string]bool{}
		normSymbol := strings.TrimPrefix(symbol, "\\")
		normClean := strings.TrimPrefix(cleanSymbol, "\\")
		for qualified, list := range r.index.classes {
			for _, c := range list {
				if c.name == normClean || c.name == normSymbol || c.qualified == normClean || c.qualified == normSymbol {
					targetQualified[qualified] = true
				}
			}
		}
		if len(targetQualified) > 0 {
			for _, p := range paths {
				if ctx.Err() != nil {
					gaps = appendUniqueString(gaps, "lookup_cancelled")
					break
				}
				src := r.index.sources[p]
				if src == nil || len(src.classes) == 0 {
					continue
				}
				lines := strings.Split(src.code, "\n")
				for _, c := range src.classes {
					if targetQualified[c.qualified] {
						continue
					}
					for target := range targetQualified {
						if r.index.extendsClass(c, target, map[string]bool{}) {
							line := 1
							if c.declaration >= 0 && c.declaration < len(src.tokens) {
								line = src.tokens[c.declaration].line
							}
							add(p, c.name, line, min(len(lines), line+59))
							break
						}
					}
				}
			}
		}
	}
	// Models frequently issue search_files with a declaration, method, or
	// route-annotation symbol (e.g. "PatchMapping" or "@PatchMapping") when
	// looking for the declaring file. Fall back to declaration/annotation
	// matching only when no file path matched the symbol.
	if q.Kind == "search_files" && len(targets) == 0 && cleanSymbol != "" {
		for _, p := range paths {
			if ctx.Err() != nil {
				gaps = appendUniqueString(gaps, "lookup_cancelled")
				break
			}
			for _, binding := range registrations[p] {
				add(p, "", binding.line, binding.endLine)
			}
			for _, m := range r.index.methodsByFile[p] {
				if evidenceSymbolMatches(symbol, m) || (cleanSymbol != symbol && evidenceSymbolMatches(cleanSymbol, m)) {
					add(p, m.id, m.line, m.endLine)
				}
			}
			source := r.source(p)
			if source.reason != "" {
				continue
			}
			lines := strings.Split(source.code, "\n")
			declarationSource := source.code
			var tokenStarts map[int]bool
			if jsEvidenceFile(p) {
				declarationSource, tokenStarts = javaScriptDeclarationMask(source.code)
			}
			if evidenceIdentifierSymbol(declarationSymbol) {
				for _, loc := range declaration.FindAllStringIndex(declarationSource, -1) {
					if tokenStarts != nil && !tokenStarts[loc[0]] {
						continue
					}
					line := strings.Count(source.code[:loc[0]], "\n") + 1
					add(p, declarationSymbol, line, min(len(lines), line+59))
				}
			}
			if annotation != nil {
				for _, loc := range annotation.FindAllStringIndex(declarationSource, -1) {
					if tokenStarts != nil && !tokenStarts[loc[0]] {
						continue
					}
					line := strings.Count(source.code[:loc[0]], "\n") + 1
					add(p, cleanSymbol, line, min(len(lines), line+59))
				}
			}
		}
	}
	if len(targets) == 0 && len(gaps) == 0 {
		gaps = append(gaps, "inventory_not_found")
		if scope != "" && len(paths) == 0 && r.sourceTreeAbsent(scope) {
			gaps = append(gaps, "source_not_in_scan:"+scope)
		}
	}
	return targets, gaps
}

var discoveryRegistrationName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]*$`)
var discoveryFileExtension = regexp.MustCompile(`(?i)^\*?\.(java|kt|php|py|go|js|jsx|ts|tsx|cs|rb|rs|xml|sql|jsp)$`)
var discoveryDeclarationLabel = regexp.MustCompile(`^(?:class|interface|trait|enum|function)\s+([A-Za-z_][A-Za-z0-9_]*)$`)

// An unsuccessful name filter is not an empty directory. Return nearby real
// files as alternatives so the model can select the route/configuration file
// that uses a different filename. Keep the original lookup unresolved.
func (r *repositoryEvidenceResolver) discoveryAlternatives(ctx context.Context, request ai.EvidenceRequest) []ai.EvidenceRequest {
	scope := strings.TrimSuffix(normalizeRelativePath(request.FilePath), "/")
	if scope == "" || scope == "." || scope == "/" {
		return nil // never replace a scoped miss with a repository-wide listing
	}
	targets, _ := r.discoverEvidenceTargets(ctx, ai.EvidenceRequest{Kind: "search_files", FilePath: scope})
	if len(targets) > 0 {
		return targets[:min(8, len(targets))]
	}
	return r.missingPathAlternatives(ctx, path.Join(scope, "__missing_source__"))
}

func (r *repositoryEvidenceResolver) missingPathAlternatives(ctx context.Context, requested string) []ai.EvidenceRequest {
	scope := path.Dir(normalizeRelativePath(requested))
	// Do not climb above the requested top-level module to suggest a different
	// application in a multi-project scan.
	for scope != "." && scope != "/" && scope != "" {
		found := false
		for p := range r.allowed {
			if strings.HasPrefix(p, scope+"/") {
				found = true
				break
			}
		}
		if found {
			targets, _ := r.discoverEvidenceTargets(ctx, ai.EvidenceRequest{Kind: "search_files", FilePath: scope})
			return targets[:min(8, len(targets))]
		}
		scope = path.Dir(scope)
	}
	return nil
}

func commonRepositoryTopPrefix[V any](allAllowed map[string]V) string {
	if len(allAllowed) == 0 {
		return ""
	}
	common := ""
	for p := range allAllowed {
		norm := strings.TrimPrefix(normalizeRelativePath(p), "/")
		slash := strings.IndexByte(norm, '/')
		if slash <= 0 {
			return ""
		}
		top := norm[:slash]
		if common == "" {
			common = top
		} else if common != top {
			return ""
		}
	}
	return common
}

func searchableDiscoverySubpath[V any](p, scope string, allAllowed map[string]V) string {
	top := ""
	if strings.Trim(normalizeRelativePath(scope), "/") == "" || strings.Trim(normalizeRelativePath(scope), "/") == "." {
		top = commonRepositoryTopPrefix(allAllowed)
	}
	return searchableDiscoverySubpathWithTop(p, scope, top)
}

func searchableDiscoverySubpathWithTop(p, scope, commonTopPrefix string) string {
	normP := strings.TrimPrefix(normalizeRelativePath(p), "/")
	normScope := strings.Trim(normalizeRelativePath(scope), "/")
	if normScope == "." {
		normScope = ""
	}
	if normScope != "" {
		if normP == normScope {
			return path.Base(normP)
		}
		if strings.HasPrefix(normP, normScope+"/") {
			return strings.TrimPrefix(normP, normScope+"/")
		}
		return normP
	}
	if commonTopPrefix != "" && strings.HasPrefix(normP, commonTopPrefix+"/") {
		return strings.TrimPrefix(normP, commonTopPrefix+"/")
	}
	return normP
}
