package scan

import (
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

var vueExpressionAttribute = regexp.MustCompile(`(?s)(?:\bv-[\w:.-]+|[@:][\w:.\[\]-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
var vueInterpolation = regexp.MustCompile(`(?s)\{\{(.*?)\}\}`)

// Preserve original byte/line positions, but distinguish executable Vue
// expressions from documentation, CSS and literal template text. Unknown
// preprocessors or malformed input stay unfiltered, never evidence of safety.
func sourceExecutionRegions(path, source string) string {
	return vueSourceRegions(path, source, true)
}

func vueTemplateTagLine(source, tag string) int {
	z := html.NewTokenizer(strings.NewReader(source))
	line, depth := 1, 0
	for {
		kind := z.Next()
		start := line
		line += strings.Count(string(z.Raw()), "\n")
		switch kind {
		case html.ErrorToken:
			return 0
		case html.StartTagToken, html.SelfClosingTagToken:
			name, _ := z.TagName()
			if depth > 0 && strings.EqualFold(string(name), tag) {
				return start
			}
			if kind == html.StartTagToken && string(name) == "template" {
				depth++
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if string(name) == "template" && depth > 0 {
				depth--
			}
		}
	}
}

// Template expressions remain available to sink scanners, but must never
// become function declarations or independent business-chain entries.
func sourceDeclarationRegions(path, source string) string {
	if !strings.EqualFold(filepath.Ext(path), ".vue") {
		return source
	}
	result := blankSourceRegion(source)
	z := html.NewTokenizer(strings.NewReader(source))
	offset, script := 0, false
	for {
		tt := z.Next()
		raw := string(z.Raw())
		start := offset
		offset += len(raw)
		if tt == html.ErrorToken {
			return string(result)
		}
		switch tt {
		case html.StartTagToken:
			script = z.Token().Data == "script" || script
		case html.EndTagToken:
			if z.Token().Data == "script" {
				script = false
			}
		case html.TextToken:
			if script {
				copy(result[start:offset], raw)
			}
		}
	}
}

func vueSourceRegions(path, source string, unwrapExpressions bool) string {
	if !strings.EqualFold(filepath.Ext(path), ".vue") {
		return source
	}
	result := blankSourceRegion(source)
	z := html.NewTokenizer(strings.NewReader(source))
	offset, script, style := 0, false, false
	for {
		tt := z.Next()
		raw := string(z.Raw())
		start := offset
		offset += len(raw)
		if tt == html.ErrorToken {
			if z.Err() != io.EOF {
				return source
			}
			break
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			token := z.Token()
			if token.Data == "template" {
				for _, attr := range token.Attr {
					if attr.Key == "lang" && attr.Val != "" && attr.Val != "html" {
						return source
					}
				}
			}
			if token.Data == "script" {
				script = tt != html.SelfClosingTagToken
			} else if token.Data == "style" {
				style = tt != html.SelfClosingTagToken
			} else if !style {
				for _, loc := range vueExpressionAttribute.FindAllStringSubmatchIndex(raw, -1) {
					// Retain the directive name (e.g. v-html), but remove its
					// HTML quotes so the JS literal mask can see the expression.
					copy(result[start+loc[0]:start+loc[1]], raw[loc[0]:loc[1]])
					valueStart, valueEnd := loc[2], loc[3]
					if valueStart < 0 {
						valueStart, valueEnd = loc[4], loc[5]
					}
					if unwrapExpressions && valueStart >= 0 {
						result[start+valueStart-1], result[start+valueEnd] = ' ', ' '
					}
				}
			}
		case html.EndTagToken:
			token := z.Token()
			if token.Data == "script" {
				script = false
			} else if token.Data == "style" {
				style = false
			}
		case html.TextToken:
			if script {
				copy(result[start:offset], raw)
			} else if !style {
				for _, loc := range vueInterpolation.FindAllStringSubmatchIndex(raw, -1) {
					lo, hi := loc[2], loc[3]
					if !unwrapExpressions {
						lo, hi = loc[0], loc[1]
					}
					copy(result[start+lo:start+hi], raw[lo:hi])
				}
			}
		}
	}
	return string(result)
}

func blankSourceRegion(source string) []byte {
	result := []byte(source)
	for i, c := range result {
		if c != '\n' && c != '\r' {
			result[i] = ' '
		}
	}
	return result
}

var nonNetworkURLConstructor = regexp.MustCompile(`^new\s+URL[A-Za-z_$][\w$]*\s*\(`)
var urlLookalikeConstructors = regexp.MustCompile(`\bnew\s+URL[A-Za-z_$][\w$]*\s*\(`)
var browserOpenReceiver = regexp.MustCompile(`(?:^|[^\w$.])((?:window|(?:layui\.)?layer)\s*\.\s*)open\s*\($`)
var layerOptions = regexp.MustCompile(`(?s)^\s*\{\s*(?:["']?(?:title|content|type|btn|icon|area|skin|shade|id)["']?)\s*:`)

func isJavaScriptSource(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue":
		return true
	}
	return false
}

// Exclude only established non-filesystem APIs. Unknown receivers and Node /
// Electron filesystem calls must still reach interprocedural verification.
func nonFilesystemOpen(path, source string, openStart int) bool {
	if !isJavaScriptSource(path) || openStart < 0 || openStart >= len(source) {
		return false
	}
	end := strings.IndexByte(source[openStart:], '(')
	if end < 0 {
		return false
	}
	end += openStart + 1
	match := browserOpenReceiver.FindStringSubmatch(source[max(0, openStart-100):end])
	if len(match) == 0 {
		return false
	}
	if strings.HasPrefix(strings.TrimSpace(match[1]), "window") {
		return true
	}
	return layerOptions.MatchString(source[end:])
}

// Also protect existing database-stored regex rules: a corrected seed regex
// alone would leave already-deployed rules matching URLParameterDialog.
func nonExecutableRuleMatch(path, source, executable string, cwe string, start int) bool {
	if start < 0 || start >= len(source) {
		return false
	}
	switch cwe {
	case "CWE-89", "CWE-78", "CWE-918", "CWE-22", "CWE-79", "CWE-502", "CWE-611", "CWE-601":
	default:
		return false // secrets/configuration legitimately live in literal data
	}
	if source[start] != executable[start] {
		return true
	}
	if cwe == "CWE-918" && nonNetworkURLConstructor.MatchString(source[start:]) {
		return true
	}
	return cwe == "CWE-22" && nonFilesystemOpen(path, source, start)
}

func ruleOperationRegions(path, source, vueRegions, cwe string) string {
	switch cwe {
	case "CWE-89", "CWE-78", "CWE-918", "CWE-22", "CWE-79", "CWE-502", "CWE-611", "CWE-601":
	default:
		return source
	}
	var excluded [][]int
	if cwe == "CWE-918" {
		excluded = urlLookalikeConstructors.FindAllStringIndex(vueRegions, -1)
	}
	if cwe == "CWE-22" && isJavaScriptSource(path) {
		for _, loc := range filesystemOpenCall.FindAllStringIndex(vueRegions, -1) {
			if nonFilesystemOpen(path, source, loc[0]) {
				excluded = append(excluded, loc)
			}
		}
	}
	if len(excluded) == 0 {
		return vueRegions
	}
	result := []byte(vueRegions)
	for _, loc := range excluded {
		copy(result[loc[0]:loc[1]], blankSourceRegion(vueRegions[loc[0]:loc[1]]))
	}
	return string(result)
}
