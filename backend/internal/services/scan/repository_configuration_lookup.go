package scan

import (
	"context"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/aicr/platform/internal/services/ai"
	"gopkg.in/yaml.v3"
)

var propertyGetter = regexp.MustCompile(`\.get([A-Z][A-Za-z0-9_]*)(?:\(\))?`)
var configurationPrefix = regexp.MustCompile(`@ConfigurationProperties\s*\(\s*(?:(?:prefix|value)\s*=\s*)?["']([^"']+)["']`)

func propertyKey(key string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) || unicode.IsDigit(c) || c == '.' {
			return unicode.ToLower(c)
		}
		return -1
	}, key)
}

// Getter expressions frequently refer to Lombok-generated methods. Locate the
// real property bean, its defaults, and matching keys rather than searching for
// a nonexistent getAuth().getUrlPermission().getEnable() declaration.
func (r *repositoryEvidenceResolver) configurationBeanEvidence(ctx context.Context, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if q.Kind != "global_auth_config" || ctx.Err() != nil {
		return nil
	}
	p := normalizeRelativePath(q.FilePath)
	if p != "" && !strings.EqualFold(path.Ext(p), ".java") {
		return nil
	}
	symbol := strings.TrimSuffix(propertyGetter.ReplaceAllString(q.Symbol, ".$1"), "()")
	if !jsEvidenceMember.MatchString(symbol) {
		return nil
	}
	base, rest, _ := strings.Cut(symbol, ".")
	var matches []*semanticClass
	for _, classes := range r.index.classes {
		for _, c := range classes {
			if strings.EqualFold(base, c.name) && (p == "" || p == c.source.path) {
				header := c.source.span(semanticDeclarationStart(c.source, c.declaration), c.open)
				if configurationPrefix.MatchString(header) {
					matches = append(matches, c)
				}
			}
		}
	}
	if len(matches) != 1 {
		return nil
	}
	c := matches[0]
	header := c.source.span(semanticDeclarationStart(c.source, c.declaration), c.open)
	boundKey := configurationPrefix.FindStringSubmatch(header)[1]
	if rest != "" {
		boundKey += "." + rest
	}
	cacheKey := "@property-bean:" + c.qualified + ":" + c.source.path + ":" + propertyKey(rest)
	if cached, ok := r.cache.Load(cacheKey); ok {
		return cached.([]ai.RepositorySourceReference)
	}
	start := semanticDeclarationStart(c.source, c.declaration)
	refs := []ai.RepositorySourceReference{{Kind: "property_bean_defaults", FilePath: c.source.path, Symbol: c.qualified, Line: c.source.tokens[start].line, EndLine: c.source.tokens[c.close].line, Code: c.source.span(start, c.close), Applicability: "actual @ConfigurationProperties bean defaults and nested fields; defaults are not proof of deployed values; inspect matching profiles and environment/remote overrides"}}
	var paths []string
	for candidate := range r.allowed {
		ext := strings.ToLower(path.Ext(candidate))
		if ext == ".yaml" || ext == ".yml" || ext == ".properties" {
			paths = append(paths, candidate)
		}
	}
	sort.Strings(paths)
	for _, candidate := range paths {
		if ctx.Err() != nil {
			return refs
		}
		refs = append(refs, r.configurationKeyEvidence(ctx, ai.EvidenceRequest{Kind: q.Kind, FilePath: candidate, Symbol: boundKey})...)
	}
	r.cache.LoadOrStore(cacheKey, refs)
	return refs
}

// Resolve actual YAML/property paths, and a Java property-bean prefix only
// when @ConfigurationProperties explicitly declares it in selected source.
func (r *repositoryEvidenceResolver) configurationKeyEvidence(ctx context.Context, q ai.EvidenceRequest) []ai.RepositorySourceReference {
	p := normalizeRelativePath(q.FilePath)
	if q.Kind != "global_auth_config" || q.Symbol == "" || ctx.Err() != nil {
		return nil
	}
	if _, ok := r.allowed[p]; !ok {
		return nil
	}
	ext := strings.ToLower(path.Ext(p))
	if ext != ".yml" && ext != ".yaml" && ext != ".properties" {
		return nil
	}
	symbol := propertyGetter.ReplaceAllString(q.Symbol, ".$1")
	symbol = strings.TrimSuffix(symbol, "()")
	if !regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$`).MatchString(symbol) {
		return nil
	}
	keys := map[string]bool{propertyKey(symbol): true}
	base, rest, _ := strings.Cut(symbol, ".")
	for _, classes := range r.index.classes {
		for _, c := range classes {
			if !strings.EqualFold(base, c.name) {
				continue
			}
			header := c.source.span(semanticDeclarationStart(c.source, c.declaration), c.open)
			if match := configurationPrefix.FindStringSubmatch(header); len(match) > 1 {
				key := match[1]
				if rest != "" {
					key += "." + rest
				}
				keys[propertyKey(key)] = true
			}
		}
	}
	s := r.source(p)
	if s.reason != "" {
		return nil
	}
	lines := strings.Split(s.code, "\n")
	var refs []ai.RepositorySourceReference
	add := func(key string, start, end int) {
		if !keys[propertyKey(key)] || start < 1 || end > len(lines) {
			return
		}
		refs = append(refs, ai.RepositorySourceReference{Kind: "requested_configuration_key", Symbol: key, FilePath: p, Line: start, EndLine: end, Code: strings.Join(lines[start-1:end], "\n"), Applicability: "actual configuration key source; active profile, environment overrides and property-bean use must be verified independently"})
	}
	if ext == ".properties" {
		for i, line := range lines {
			trim := strings.TrimSpace(line)
			if strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "!") {
				continue
			}
			if key, _, ok := strings.Cut(trim, "="); ok {
				add(strings.TrimSpace(key), i+1, i+1)
			}
		}
		return refs
	}
	var lastLine func(*yaml.Node) int
	lastLine = func(n *yaml.Node) int {
		line := n.Line
		for _, child := range n.Content {
			line = max(line, lastLine(child))
		}
		return line
	}
	var walk func(*yaml.Node, string)
	walk = func(n *yaml.Node, prefix string) {
		if n.Kind == yaml.DocumentNode {
			for _, child := range n.Content {
				walk(child, prefix)
			}
			return
		}
		if n.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			name := key.Value
			if prefix != "" {
				name = prefix + "." + name
			}
			add(name, key.Line, lastLine(value))
			walk(value, name)
		}
	}
	decoder := yaml.NewDecoder(strings.NewReader(s.code))
	for {
		var doc yaml.Node
		if err := decoder.Decode(&doc); err != nil {
			if err == io.EOF {
				break
			}
			return nil // malformed YAML is not evidence of a default value
		}
		before := len(refs)
		walk(&doc, "")
		if len(refs) > before {
			// Preserve the profile/import selector belonging to THIS document,
			// not a selector from another YAML document or a deployed assumption.
			originalKeys := keys
			keys = map[string]bool{"spring.profiles": true, "spring.profiles.active": true, "spring.config.activate.onprofile": true, "spring.config.import": true}
			walk(&doc, "")
			keys = originalKeys
		}
	}
	return refs
}
