package scan

import (
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// Configuration discovery is scoped to the actual project/app represented by
// the candidate and its bound routes. A sibling app's middleware is not a guard
// for this app, and a registration alone does not establish runtime activation.
func (r *repositoryEvidenceResolver) thinkPHPConfigurationPaths(f ai.FindingInput) map[string]bool {
	paths := map[string]bool{}
	anchors := []string{normalizeRelativePath(f.FilePath)}
	if local := r.candidateLookupContext(f); local != nil {
		for _, ref := range local.References {
			if ref.Kind == "thinkphp_route" || ref.Kind == "thinkphp_route_group" {
				anchors = append(anchors, normalizeRelativePath(ref.FilePath))
			}
		}
	}
	for _, anchor := range anchors {
		root, app, ok := thinkPHPConfigurationScope(anchor)
		if !ok || !r.hasThinkPHPSource(root) {
			continue
		}
		candidates := []string{root + "app/middleware.php", root + "config/middleware.php", root + "config/route.php", root + "config/app.php"}
		if app != "" {
			prefix := root + "app/" + app + "/"
			candidates = append(candidates, prefix+"middleware.php", prefix+"config/middleware.php", prefix+"config/route.php", prefix+"config/app.php")
		}
		for _, p := range candidates {
			if _, selected := r.allowed[p]; selected {
				paths[p] = true
			}
		}
	}
	return paths
}

func thinkPHPConfigurationScope(p string) (root, app string, ok bool) {
	parts := strings.Split(p, "/")
	for i := len(parts) - 2; i >= 0; i-- {
		if parts[i] != "app" {
			continue
		}
		if i > 0 {
			root = strings.Join(parts[:i], "/") + "/"
		}
		if len(parts) > i+3 {
			switch parts[i+2] {
			case "controller", "route", "config", "middleware":
				app = parts[i+1]
			}
		} else if len(parts) == i+3 && parts[i+2] == "middleware.php" {
			app = parts[i+1]
		}
		return root, app, true
	}
	return "", "", false
}

func (r *repositoryEvidenceResolver) hasThinkPHPSource(root string) bool {
	for p, s := range r.index.sources {
		if !strings.HasPrefix(p, root+"app/") || s.language != "php" {
			continue
		}
		for _, name := range s.imports {
			if strings.HasPrefix(strings.ToLower(strings.TrimPrefix(name, "\\")), "think\\") {
				return true
			}
		}
		for _, c := range s.classes {
			for _, parent := range c.parents {
				if strings.HasPrefix(strings.ToLower(r.index.qualifyType(s, parent)), "think\\") {
					return true
				}
			}
		}
		for i := 0; i+1 < len(s.tokens); i++ {
			if s.tokens[i+1].text == "::" {
				if _, recognized := thinkPHPRouteReceiver(s, i); recognized {
					return true
				}
			}
		}
	}
	return false
}

// Only exact class constants from selected middleware configuration are used
// for navigation. Alias definitions remain declarations, not active protection.
func (r *repositoryEvidenceResolver) thinkPHPConfiguredMiddleware(p string) ([]ai.RepositorySourceReference, []string) {
	if !strings.HasSuffix(p, "/middleware.php") && p != "middleware.php" {
		return nil, nil
	}
	s := r.index.sources[p]
	if s == nil {
		return nil, nil
	}
	var refs []ai.RepositorySourceReference
	var missing []string
	seen := map[string]bool{}
	for i := 1; i+1 < len(s.tokens); i++ {
		if s.tokens[i].text != "::" || s.tokens[i+1].text != "class" {
			continue
		}
		start := i - 1
		for start > 1 && s.tokens[start-1].text == "\\" && s.tokens[start-2].kind == "identifier" && s.tokens[start-2].end == s.tokens[start-1].start {
			start -= 2
		}
		if start > 0 && s.tokens[start-1].text == "\\" {
			start--
		}
		name := r.index.qualifyType(s, strings.ReplaceAll(s.span(start, i-1), " ", ""))
		if seen[name] {
			continue
		}
		seen[name] = true
		classes := r.index.classes[name]
		if len(classes) != 1 {
			missing = append(missing, "local_lookup_unresolved:thinkphp_middleware:"+name+":"+p)
			continue
		}
		found := false
		for _, m := range classes[0].methods {
			if m.name != "handle" && m.name != "__construct" {
				continue
			}
			found = found || m.name == "handle"
			refs = append(refs, ai.RepositorySourceReference{Kind: "thinkphp_middleware", Symbol: m.id, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, Code: semanticMethodSource(m), Applicability: "class explicitly named in selected ThinkPHP middleware configuration; inspect alias use, app activation, order and exclusions before claiming protection"})
		}
		if !found {
			missing = append(missing, "local_lookup_unresolved:thinkphp_middleware:"+name+"#handle:"+p)
		}
	}
	return refs, missing
}
