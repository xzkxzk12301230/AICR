package scan

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Interpret a package-relative request only within the candidate's nearest
// actual selected package. Never suffix-match across applications/workspaces.
func (r *repositoryEvidenceResolver) candidateModuleRequest(f ai.FindingInput, q ai.EvidenceRequest) ai.EvidenceRequest {
	if strings.TrimSpace(q.FilePath) == "" {
		return q
	}
	p := normalizeRelativePath(q.FilePath)
	if p == "" || p == "." || strings.Contains(p, "..") || strings.Contains(p, ":") || strings.HasPrefix(p, "/") {
		return q
	}
	resolveExtension := func(base string) string {
		for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", "/index.js", "/index.ts"} {
			if _, ok := r.allowed[base+ext]; ok {
				return base + ext
			}
		}
		return ""
	}
	if resolved := resolveExtension(p); resolved != "" {
		q.FilePath = resolved
		return q
	}
	selected := func(p string) bool {
		if _, ok := r.allowed[p]; ok {
			return true
		}
		for file := range r.allowed {
			if strings.HasPrefix(file, strings.TrimSuffix(p, "/")+"/") {
				return true
			}
		}
		return false
	}
	if selected(p) {
		return q
	}
	anchor := normalizeRelativePath(f.FilePath)
	if _, ok := r.allowed[anchor]; !ok {
		return q
	}
	for dir := path.Dir(anchor); ; dir = path.Dir(dir) {
		if _, ok := r.allowed[path.Join(dir, "package.json")]; ok {
			actual := path.Join(dir, p)
			if resolved := resolveExtension(actual); resolved != "" {
				q.FilePath = resolved
				break
			}
			if selected(actual) {
				q.FilePath = actual
			}
			break
		}
		if dir == "." || dir == "/" {
			break
		}
	}
	return q
}

func (r *repositoryEvidenceResolver) directoryJavaScriptEvidence(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if strings.TrimSpace(q.FilePath) == "" {
		return nil
	}
	switch q.Kind {
	case "source", "service_callee", "policy", "global_auth_config", "tenant_plugin", "model_scope", "persistence_mapping", "binding_allowlist":
	default:
		return nil
	}
	p := normalizeRelativePath(q.FilePath)
	if p == "" || p == "." || strings.Contains(p, "..") || strings.Contains(p, ":") || strings.HasPrefix(p, "/") {
		return nil
	}
	if _, exact := r.allowed[p]; exact {
		return nil
	}
	var files []string
	for file := range r.allowed {
		if strings.HasPrefix(file, strings.TrimSuffix(p, "/")+"/") && jsEvidenceFile(file) {
			files = append(files, file)
		}
	}
	sort.Strings(files)
	var refs []ai.RepositorySourceReference
	var prior []ai.RepositorySourceReference
	delivered := javascriptDeliveredReferences(f)
	// Generic CRUD code often calls mongoose.model(model), so "Model" is a
	// local receiver rather than the name of one registered schema. A directory
	// query must show the selected definitions without choosing one by guess.
	symbol := q.Symbol
	if q.Kind == "model_scope" && (symbol == "Model" || symbol == "model") {
		symbol = ""
	}
	for _, file := range files {
		if ctx.Err() != nil {
			break
		}
		source := r.source(file)
		if source.reason != "" {
			continue
		}
		if symbol != "" && !jsDeclaresEvidenceSymbol(source.code, symbol) && !jsSourceContainsEvidenceSymbol(source.code, symbol) {
			continue
		}
		lines := strings.Split(source.code, "\n")
		// Retain route registrations as well as the router declaration. The
		// resolver pages large modules; a declaration is not an auth defense.
		ref := ai.RepositorySourceReference{Kind: "javascript_directory_source", Symbol: q.Symbol, FilePath: file, Line: 1, EndLine: len(lines), Code: source.code, Applicability: "actual selected module in requested directory; inspect registration and invocation; no claim of reachability or safety"}
		if r.javascriptReferenceDelivered(ref, delivered) {
			if len(prior) < 4 {
				prior = append(prior, ref)
			}
			continue
		}
		refs = append(refs, ref)
		if len(refs) >= 25 {
			break
		} // outer resolver records its 24-source cap
	}
	if len(refs) == 0 && len(prior) == 0 && len(files) > 0 {
		for _, file := range files {
			if ctx.Err() != nil {
				break
			}
			source := r.source(file)
			if source.reason != "" {
				continue
			}
			lines := strings.Split(source.code, "\n")
			refs = append(refs, ai.RepositorySourceReference{Kind: "javascript_directory_source", Symbol: q.Symbol, FilePath: file, Line: 1, EndLine: len(lines), Code: source.code, Applicability: "actual selected module in requested directory; inspect registration and invocation; no claim of reachability or safety"})
			if len(refs) >= 3 {
				break
			}
		}
	}
	return append(refs, prior...)
}

func jsSourceContainsEvidenceSymbol(code, symbol string) bool {
	if !jsEvidenceMember.MatchString(symbol) {
		return false
	}
	tokens, _ := lexJavaScriptSource(code)
	parts := strings.Split(symbol, ".")
	for i, token := range tokens {
		if token.kind == "literal" || token.text != parts[0] {
			continue
		}
		matched := true
		for n := 1; n < len(parts); n++ {
			j := i + n*2
			if j >= len(tokens) || tokens[j-1].text != "." || tokens[j].kind == "literal" || tokens[j].text != parts[n] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func javascriptDeliveredReferences(f ai.FindingInput) map[string]bool {
	delivered := map[string]bool{}
	if f.EvidenceRecovery != nil {
		for _, key := range f.EvidenceRecovery.Seen {
			delivered[key] = true
		}
	}
	return delivered
}

func (r *repositoryEvidenceResolver) javascriptReferenceDelivered(ref ai.RepositorySourceReference, delivered map[string]bool) bool {
	if delivered[ai.EvidenceReferenceFingerprint(ref)] {
		return true
	}
	if ref.Truncated || len(ref.Code) > 12000 || ref.EndLine-ref.Line >= 240 {
		pages, complete := r.evidencePages(ref, delivered, nil)
		if !complete {
			return false
		}
		for _, page := range pages {
			if !delivered[ai.EvidenceReferenceFingerprint(page)] {
				return false
			}
		}
		return len(pages) > 0
	}
	return false
}

// Return real importing modules so the reviewer can inspect factory arguments
// and invocation. An import is navigation evidence, never proof of reachability.
func (r *repositoryEvidenceResolver) javascriptCallerEvidence(ctx context.Context, f ai.FindingInput, file, symbol string) []ai.RepositorySourceReference {
	if !jsEvidenceFile(file) || !jsDeclaresEvidenceSymbol(r.source(file).code, symbol) {
		return nil
	}
	graph := r.jsEvidenceGraph(ctx)
	parents := map[string]bool{}
	frontier := map[string]bool{file: true}
	for depth := 0; depth < 2; depth++ {
		next := map[string]bool{}
		for parent, edges := range graph {
			if parent == file || parents[parent] {
				continue
			}
			for _, edge := range edges {
				if frontier[edge.target] {
					parents[parent], next[parent] = true, true
					break
				}
			}
		}
		frontier = next
	}
	paths := make([]string, 0, len(parents))
	for p := range parents {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	vueConsumerTotal := 0
	vueConsumerCapped := false
	if isVueMixinPath(file) {
		var nonVue, vuePaths []string
		for _, p := range paths {
			if isVueConsumerPath(p) {
				vuePaths = append(vuePaths, p)
			} else {
				nonVue = append(nonVue, p)
			}
		}
		if len(vuePaths) > vueMixinMaxVueConsumers {
			vueConsumerTotal = len(vuePaths)
			vueConsumerCapped = true
			paths = append(nonVue, vuePaths[:vueMixinMaxVueConsumers]...)
		}
	}
	var refs []ai.RepositorySourceReference
	var prior []ai.RepositorySourceReference
	delivered := javascriptDeliveredReferences(f)
	for _, p := range paths {
		if ctx.Err() != nil {
			break
		}
		source := r.source(p)
		if source.reason != "" {
			continue
		}
		applicability := "actual literal importer/caller context; inspect arguments, exports and invocation; import alone does not prove runtime reachability or safety"
		if vueConsumerCapped && isVueConsumerPath(p) {
			applicability = fmt.Sprintf("representative Vue Mixin consumer sample (%d of %d .vue consumers); evaluate mixin boundary without requesting all isomorphic .vue files; ", vueMixinMaxVueConsumers, vueConsumerTotal) + applicability
		}
		ref := ai.RepositorySourceReference{Kind: "javascript_caller_source", FilePath: p, Line: 1, EndLine: len(strings.Split(source.code, "\n")), Code: source.code, Applicability: applicability}
		if r.javascriptReferenceDelivered(ref, delivered) {
			if len(prior) < 4 {
				prior = append(prior, ref)
			}
			continue
		}
		refs = append(refs, ref)
		if len(refs) >= 25 {
			break // outer resolver reports its reference window
		}
	}
	return append(refs, prior...)
}

func (r *repositoryEvidenceResolver) missingJavaScriptPathContext(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if strings.TrimSpace(q.FilePath) == "" {
		return nil
	}
	p := normalizeRelativePath(q.FilePath)
	if p == "" || strings.Contains(p, "..") || strings.Contains(p, ":") || strings.HasPrefix(p, "/") || !jsEvidenceFile(f.FilePath) {
		return nil
	}
	if _, ok := r.allowed[normalizeRelativePath(f.FilePath)]; !ok {
		return nil
	}
	// A missing data/template resource is not a request for the Vue/JS
	// anchor's imports. Returning a logo or stylesheet here falsely spends
	// source windows and makes an unavailable resource look like progress.
	if ext := path.Ext(p); ext != "" && !jsEvidenceFile(p) {
		return nil
	}
	switch q.Kind {
	case "source", "service_callee", "global_auth_config", "policy", "tenant_plugin":
		// Use the real candidate as the anchor, not the invented filename or
		// symbol. The original request remains unresolved until re-evaluated.
		return r.javascriptEvidence(ctx, f, ai.EvidenceRequest{Kind: "global_auth_config", FilePath: f.FilePath})
	}
	return nil
}
