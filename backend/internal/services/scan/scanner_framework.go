package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type frameworkProfile struct {
	Frameworks []string          `json:"frameworks"`
	Languages  []string          `json:"languages"`
	Security   map[string]string `json:"security_defaults"`
}

func detectFrameworkProfile(rootPath string, files []string) frameworkProfile {
	seenFrameworks := map[string]bool{}
	seenLanguages := map[string]bool{}
	security := map[string]string{}
	for _, file := range files {
		rel := strings.ToLower(filepath.ToSlash(relativeDisplayPath(rootPath, file)))
		base := filepath.Base(rel)
		switch {
		case base == "pom.xml" || base == "build.gradle":
			seenLanguages["java"] = true
			if fileContainsAny(file, "spring-boot", "org.springframework") {
				seenFrameworks["spring"] = true
				security["spring"] = "Check Spring Security filter chain, @PreAuthorize, CSRF defaults, and parameter binding before confirming findings."
			}
		case base == "requirements.txt" || strings.HasSuffix(rel, "settings.py"):
			seenLanguages["python"] = true
			if fileContainsAny(file, "django", "INSTALLED_APPS") || strings.HasSuffix(rel, "settings.py") {
				seenFrameworks["django"] = true
				security["django"] = "Django templates auto-escape by default; confirm mark_safe, safe filter, raw SQL, and custom middleware."
			}
			if fileContainsAny(file, "flask") {
				seenFrameworks["flask"] = true
				security["flask"] = "Check Jinja escaping, route decorators, request input, and custom auth middleware."
			}
			if fileContainsAny(file, "fastapi") {
				seenFrameworks["fastapi"] = true
				security["fastapi"] = "Distinguish Pydantic validation from authorization; inspect Depends chains, async database sessions, response models, and route-level ownership checks."
			}
		case base == "package.json":
			seenLanguages["javascript"] = true
			if fileContainsAny(file, "typescript") {
				seenLanguages["typescript"] = true
			}
			if fileContainsAny(file, "\"express\"", "express") {
				seenFrameworks["express"] = true
				security["express"] = "Check middleware order, validators, helmet, template escaping, and route-level authorization."
			}
			if fileContainsAny(file, "\"react\"", "react") {
				seenFrameworks["react"] = true
				security["react"] = "React escapes text by default; XSS usually needs dangerouslySetInnerHTML, DOM sinks, or unsafe third-party rendering."
			}
			if fileContainsAny(file, "\"next\"", "next") {
				seenFrameworks["nextjs"] = true
				security["nextjs"] = "Treat server actions and route handlers as server entry points; verify server-side authorization, validation, cache scope, redirects, and raw HTML boundaries."
			}
			if fileContainsAny(file, "@nestjs/core") {
				seenFrameworks["nestjs"] = true
				security["nestjs"] = "Inspect global and route guards, DTO validation pipes, interceptors, serialization, and tenant authorization rather than assuming decorators enforce policy."
			}
			if fileContainsAny(file, "\"vue\"", "vue") {
				seenFrameworks["vue"] = true
				security["vue"] = vueURLReviewInstruction
			}
		case base == "go.mod":
			seenLanguages["go"] = true
			if fileContainsAny(file, "gin-gonic/gin") {
				seenFrameworks["gin"] = true
				security["gin"] = "Check binding/validation tags, middleware chain, and context-derived user input."
			}
		case base == "composer.json":
			seenLanguages["php"] = true
			if fileContainsAny(file, "laravel/framework") {
				seenFrameworks["laravel"] = true
				security["laravel"] = "Blade escapes by default; confirm raw output, route middleware, policies, and query builder parameterization."
			}
		}
	}
	return frameworkProfile{
		Frameworks: mapKeysSorted(seenFrameworks),
		Languages:  mapKeysSorted(seenLanguages),
		Security:   security,
	}
}

func frameworkProfileJSON(profile frameworkProfile) string {
	raw, err := json.Marshal(profile)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func fileContainsAny(file string, needles ...string) bool {
	raw, err := os.ReadFile(file)
	if err != nil || len(raw) == 0 || len(raw) > maxFileSizeBytes() {
		return false
	}
	text := strings.ToLower(string(raw))
	for _, needle := range needles {
		if strings.Contains(text, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

func mapKeysSorted(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
