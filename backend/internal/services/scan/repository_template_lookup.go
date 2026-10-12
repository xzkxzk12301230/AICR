package scan

import (
	"context"
	"path"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

func selectedTemplateFile(file string) bool { return strings.EqualFold(path.Ext(file), ".pug") }

// Only locate selected templates in the candidate's own src tree. An absent
// requested file remains a gap; an arbitrary same basename in another project
// or an excluded file can never become its evidence.
func templateRequestScope(f ai.FindingInput, q ai.EvidenceRequest) (string, bool) {
	requested := normalizeRelativePath(q.FilePath)
	anchor := normalizeRelativePath(f.FilePath)
	if q.Kind != "source" || !selectedTemplateFile(requested) || strings.Contains(requested, "..") || strings.Contains(requested, ":") || strings.HasPrefix(requested, "/") {
		return "", false
	}
	prefix, _, ok := strings.Cut(anchor, "/src/")
	if !ok {
		return "", false
	}
	if !strings.HasPrefix(requested, prefix+"/src/") {
		return "", false
	}
	return prefix + "/src/", true
}

func (r *repositoryEvidenceResolver) correctSelectedTemplateRequest(f ai.FindingInput, q ai.EvidenceRequest) (ai.EvidenceRequest, bool) {
	requested := normalizeRelativePath(q.FilePath)
	if _, exists := r.allowed[requested]; exists {
		return q, false
	}
	scope, ok := templateRequestScope(f, q)
	if !ok {
		return q, false
	}
	if _, selected := r.allowed[normalizeRelativePath(f.FilePath)]; !selected {
		return q, false
	}
	found := ""
	for actual := range r.allowed {
		if strings.HasPrefix(actual, scope) && selectedTemplateFile(actual) && strings.EqualFold(path.Base(actual), path.Base(requested)) {
			if found != "" {
				return q, false
			}
			found = actual
		}
	}
	if found == "" {
		return q, false
	}
	q.FilePath = found
	return q, true
}

func (r *repositoryEvidenceResolver) selectedTemplateInventory(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	scope, ok := templateRequestScope(f, q)
	if !ok {
		return nil
	}
	if _, selected := r.allowed[normalizeRelativePath(f.FilePath)]; !selected {
		return nil
	}
	var files []string
	for actual := range r.allowed {
		if strings.HasPrefix(actual, scope) && selectedTemplateFile(actual) {
			files = append(files, actual)
		}
	}
	sort.Strings(files)
	var refs []ai.RepositorySourceReference
	for _, file := range files {
		if ctx.Err() != nil || len(refs) >= 8 {
			break
		}
		source := r.source(file)
		if source.reason != "" {
			continue
		}
		lines := strings.Split(source.code, "\n")
		refs = append(refs, ai.RepositorySourceReference{Kind: "selected_template_context", FilePath: file, Line: 1, EndLine: len(lines), Code: source.code, Applicability: "actual selected template only; missing requested path remains unresolved, verify the renderer's path and value producer independently"})
	}
	return refs
}
