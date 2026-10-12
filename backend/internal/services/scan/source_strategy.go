package scan

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Restrict this classification to recognizable browser-library assets in
// distribution directories. Server-side upload handlers and application JS
// integrations still need source review; secrets/dependencies are separate.
func bundledBrowserLibrary(path string) bool {
	p := "/" + strings.Trim(strings.ToLower(filepath.ToSlash(path)), "/") + "/"
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".mjs", ".cjs", ".css", ".map":
	default:
		return false
	}
	if !textContainsAny(p, "/public/", "/static/", "/third-party/", "/thirdparty/", "/cdn/") {
		return false
	}
	return textContainsAny(p, "/ueditor/", "/codemirror/", "/highcharts/", "/video-js/", "/luckysheet/", "/jquery-ui/", "/monaco-editor/")
}

var hashedReleaseChunk = regexp.MustCompile(`(?i)^chunk-[a-f0-9]{6,}\.[a-f0-9]{8,}\.(?:js|css)$`)

func generatedFrontendReleaseChunk(path string) bool {
	p := "/" + strings.Trim(strings.ToLower(filepath.ToSlash(path)), "/") + "/"
	return strings.Contains(p, "/release/html/") && hashedReleaseChunk.MatchString(filepath.Base(path))
}

func generatedAPIDocumentation(path string) bool {
	p := "/" + strings.Trim(strings.ToLower(filepath.ToSlash(path)), "/") + "/"
	return (strings.Contains(p, "/javadoc/") || strings.Contains(p, "/apidocs/")) &&
		textContainsAny(strings.ToLower(filepath.Ext(path)), ".html", ".htm", ".js", ".css")
}

func executableSinkPattern(path, cwe, line, maskedLine string, pattern *regexp.Regexp) bool {
	ext := strings.ToLower(filepath.Ext(path))
	// SQL dumps and JSON/configuration strings are not executing JS/Java/PHP.
	// Keep them available to mapper/constraint/secret and dependency analysis.
	switch ext {
	case ".sql", ".json", ".yml", ".yaml", ".properties":
		if cwe != "CWE-89" {
			return false
		}
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".java", ".go", ".cs", ".kt", ".c", ".cpp":
		// This lightweight mask is not an interpolation/template parser.
		// Retain discovery hints in executable template expressions and DOM
		// property access rather than misclassifying those as plain strings.
		if strings.Contains(line, "${") || strings.Contains(line, `$"`) ||
			cwe == "CWE-79" && (bracketDOMSink.MatchString(line) || strings.Contains(line, "v-html")) {
			return pattern.MatchString(line)
		}
		return pattern.MatchString(maskedLine)
	}
	return pattern.MatchString(line)
}

var bracketDOMSink = regexp.MustCompile(`\[\s*["'](?:innerHTML|dangerouslySetInnerHTML)["']\s*\]`)

// Only discard conventional HTTP/result status constants, not arbitrary
// result.setStatus(orderState) business writes. Remove just that call so an
// actual order transition on the same source line remains discoverable.
var responseStateAssignment = regexp.MustCompile(`\b(?:result|response|res|jsonResult|jsonResponse|httpResponse)\s*\.\s*set(?:Status|State)\s*\(\s*(?:(?:[A-Za-z_$][\w$]*\.)*(?:STATUS_SUCCESS|STATUS_ERROR|SUCCESS|ERROR|FAILURE|FAILED|DONE|OK)|[1-5][0-9]{2})\s*\)`)

func logicPatternMatches(pattern *regexp.Regexp, line string) bool {
	if pattern == logicStatusEffect {
		line = responseStateAssignment.ReplaceAllString(line, "")
	}
	return pattern.MatchString(line)
}
