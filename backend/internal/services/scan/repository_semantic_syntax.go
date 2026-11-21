package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// This is a balanced-token, declaration-level index, not a Java/PHP compiler.
// It deliberately exposes unresolved/ambiguous calls rather than choosing a
// same-named method elsewhere in the repository. All spans refer to original
// source bytes and lines; comments and string contents cannot create symbols.
type semanticToken struct {
	text, kind             string
	start, end, line, pair int
}

type semanticSource struct {
	path, language, code, namespace    string
	tokens                             []semanticToken
	imports                            map[string]string
	wildcardImports                    []string
	classes                            []*semanticClass
	mapperHeaderStart, mapperHeaderEnd int
	parseGaps                          []string
}

type semanticClass struct {
	name, qualified          string
	parents                  []string
	traits                   []string
	traitAdapted             bool
	fields                   map[string]string
	methods                  []*semanticMethod
	source                   *semanticSource
	open, close, declaration int
}

type semanticParameter struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

type semanticMethod struct {
	id, name, returnType                     string
	class                                    *semanticClass
	params                                   []semanticParameter
	variables                                map[string]string
	start, body, end, line, endLine, minArgs int
	variadic                                 bool
	calls                                    []*semanticCall
	excludedSpans                            [][2]int
}

type semanticCall struct {
	caller                                 *semanticMethod
	name, receiver, receiverType, assigned string
	args                                   []string
	argTypes                               []string
	start, end, line, endLine              int
	targets                                []*semanticMethod
	resolution                             string
}

// lexOptions adapts the shared lexer to a language family. The zero value is
// the historical behavior used by Java/PHP/Go callers.
type lexOptions struct {
	// javaScript enables regex literals (/"/g is not a string) and treats #
	// as a private-name prefix instead of a comment (except a #! shebang).
	javaScript bool
}

func lexSemanticSource(source string) ([]semanticToken, []string) {
	return lexSemanticSourceWith(source, lexOptions{})
}

// lexSourceForPath picks lexer options from the file extension.
func lexSourceForPath(path, source string) ([]semanticToken, []string) {
	return lexSemanticSourceWith(source, lexOptions{javaScript: isJavaScriptLikePath(path)})
}

func lexJavaScriptSource(source string) ([]semanticToken, []string) {
	return lexSemanticSourceWith(source, lexOptions{javaScript: true})
}

func isJavaScriptLikePath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue":
		return true
	}
	return false
}

// Tokens after which a "/" starts a regex literal rather than a division.
var regexPrecedingKeywords = map[string]bool{"return": true, "typeof": true, "instanceof": true, "in": true, "of": true, "new": true, "delete": true, "void": true, "throw": true, "case": true, "do": true, "else": true, "yield": true, "await": true}

func regexAllowedAfter(tokens []semanticToken) bool {
	if len(tokens) == 0 {
		return true
	}
	last := tokens[len(tokens)-1]
	switch last.kind {
	case "literal":
		return false
	case "identifier":
		return regexPrecedingKeywords[last.text]
	}
	switch last.text {
	// "<" excluded: in JSX/TSX "</" is a closing tag, not a regex.
	case ")", "]", "}", "<":
		return false
	}
	return true
}

// scanRegexLiteral returns the end of a regex literal starting at start ("/"),
// or -1 when the line ends first (then "/" is an operator).
func scanRegexLiteral(source string, start int) int {
	inClass := false
	for i := start + 1; i < len(source); i++ {
		switch source[i] {
		case '\n':
			return -1
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				i++
				for i < len(source) && (source[i] >= 'a' && source[i] <= 'z' || source[i] >= 'A' && source[i] <= 'Z') {
					i++
				}
				return i
			}
		}
	}
	return -1
}

func lexSemanticSourceWith(source string, options lexOptions) ([]semanticToken, []string) {
	var tokens []semanticToken
	var gaps []string
	line := 1
	for i := 0; i < len(source); {
		c := source[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c <= ' ' {
			i++
			continue
		}
		hashComment := c == '#' && !(i+1 < len(source) && source[i+1] == '[')
		if options.javaScript && c == '#' {
			hashComment = i == 0 && strings.HasPrefix(source, "#!")
		}
		if options.javaScript && c == '/' && i+1 < len(source) && source[i+1] != '/' && source[i+1] != '*' && regexAllowedAfter(tokens) {
			if end := scanRegexLiteral(source, i); end > i {
				tokens = append(tokens, semanticToken{text: source[i:end], kind: "literal", start: i, end: end, line: line, pair: -1})
				i = end
				continue
			}
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '/' || hashComment {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(source) && source[i+1] == '*' {
			startLine := line
			i += 2
			closed := false
			for i < len(source) {
				if source[i] == '\n' {
					line++
				}
				if i+1 < len(source) && source[i:i+2] == "*/" {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				gaps = append(gaps, fmt.Sprintf("unterminated_comment:%d", startLine))
			}
			continue
		}
		start, firstLine, kind := i, line, "symbol"
		if strings.HasPrefix(source[i:], "<<<") {
			// PHP heredoc/nowdoc contents are data, never declarations/calls.
			end, ok := semanticHeredocEnd(source, i)
			if !ok {
				gaps = append(gaps, fmt.Sprintf("unresolved_heredoc:%d", line))
			}
			i = end
			line += strings.Count(source[start:i], "\n")
			kind = "literal"
		} else if c == '\'' || c == '"' || c == '`' {
			kind = "literal"
			quote := string(c)
			if c == '"' && strings.HasPrefix(source[i:], `"""`) {
				quote = `"""`
			}
			i += len(quote)
			closed := false
			for i < len(source) {
				if source[i] == '\\' && i+1 < len(source) {
					if source[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if strings.HasPrefix(source[i:], quote) {
					i += len(quote)
					closed = true
					break
				}
				if source[i] == '\n' {
					line++
				}
				i++
			}
			if !closed {
				gaps = append(gaps, fmt.Sprintf("unterminated_literal:%d", firstLine))
			}
		} else if semanticIdentifierByte(c) || c >= 128 {
			kind = "identifier"
			i++
			for i < len(source) && (semanticIdentifierByte(source[i]) || source[i] >= 128) {
				i++
			}
		} else {
			i++
			for _, operator := range []string{"?->", "...", "===", "!==", "->", "::", "=>", "==", "!=", ">=", "<=", "&&", "||", "+=", "-=", ".=", "*=", "/=", "??"} {
				if strings.HasPrefix(source[start:], operator) {
					i = start + len(operator)
					break
				}
			}
		}
		tokens = append(tokens, semanticToken{text: source[start:i], kind: kind, start: start, end: i, line: firstLine, pair: -1})
	}
	var stack []int
	for i := range tokens {
		t := tokens[i].text
		if t == "(" || t == "[" || t == "{" {
			stack = append(stack, i)
			continue
		}
		if t != ")" && t != "]" && t != "}" {
			continue
		}
		if len(stack) == 0 {
			gaps = append(gaps, fmt.Sprintf("unmatched_delimiter:%d", tokens[i].line))
			continue
		}
		open := stack[len(stack)-1]
		if tokens[open].text+t != "()" && tokens[open].text+t != "[]" && tokens[open].text+t != "{}" {
			gaps = append(gaps, fmt.Sprintf("mismatched_delimiter:%d", tokens[i].line))
			continue
		}
		stack = stack[:len(stack)-1]
		tokens[open].pair, tokens[i].pair = i, open
	}
	for _, i := range stack {
		gaps = append(gaps, fmt.Sprintf("unclosed_delimiter:%d", tokens[i].line))
	}
	return tokens, gaps
}

func semanticIdentifierByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
}

func semanticHeredocEnd(source string, start int) (int, bool) {
	newline := strings.IndexByte(source[start:], '\n')
	if newline < 0 {
		return len(source), false
	}
	headerEnd := start + newline
	label := strings.Trim(strings.TrimSpace(source[start+3:headerEnd]), "\"'")
	if label == "" {
		return len(source), false
	}
	for _, c := range []byte(label) {
		if !semanticIdentifierByte(c) {
			return len(source), false
		}
	}
	for at := headerEnd + 1; at < len(source); {
		end := strings.IndexByte(source[at:], '\n')
		if end < 0 {
			end = len(source)
		} else {
			end += at
		}
		line := strings.TrimLeft(source[at:end], " \t")
		if strings.HasPrefix(line, label) && (len(line) == len(label) || !semanticIdentifierByte(line[len(label)])) {
			return at + (end - at - len(line)) + len(label), true
		}
		at = end + 1
	}
	return len(source), false
}

func (s *semanticSource) span(start, end int) string {
	if start < 0 || end < start || end >= len(s.tokens) {
		return ""
	}
	return s.code[s.tokens[start].start:s.tokens[end].end]
}

func parseSemanticSource(path, code string) *semanticSource {
	language := "java"
	if strings.EqualFold(filepath.Ext(path), ".php") {
		language = "php"
	}
	s := &semanticSource{path: path, language: language, code: code, imports: map[string]string{}}
	s.tokens, s.parseGaps = lexSemanticSource(code)
	t := s.tokens
	for i := 0; i < len(t); i++ {
		switch t[i].text {
		case "package", "namespace", "import", "use":
			kind, end := t[i].text, i+1
			for end < len(t) && t[end].text != ";" && t[end].text != "{" {
				end++
			}
			if end >= len(t) || t[end].text != ";" {
				if language == "php" {
					s.parseGaps = appendUniqueString(s.parseGaps, fmt.Sprintf("unsupported_namespace_or_group_import:%d", t[i].line))
				}
				continue
			}
			parts := make([]string, 0, end-i)
			for j := i + 1; j < end; j++ {
				parts = append(parts, t[j].text)
			}
			name := strings.Join(parts, "")
			if kind == "package" || kind == "namespace" {
				s.namespace = name
			} else {
				alias := semanticSimpleType(name)
				for j := i + 1; j < end; j++ {
					if t[j].text == "as" && j+1 < end {
						alias = t[j+1].text
						name = strings.ReplaceAll(s.span(i+1, j-1), " ", "")
						break
					}
				}
				if strings.HasSuffix(name, ".*") && !strings.HasPrefix(name, "static") {
					if pkg := strings.TrimSuffix(name, ".*"); pkg != "" {
						s.wildcardImports = append(s.wildcardImports, pkg)
					}
				} else if !strings.Contains(name, "*") && !strings.HasPrefix(name, "static") {
					s.imports[alias] = name
				}
			}
			i = end
		case "class", "interface", "trait", "enum", "record":
			// Foo::class and anonymous new class do not name declarations.
			if i > 0 && (t[i-1].text == "::" || t[i-1].text == "new") || i+1 >= len(t) || t[i+1].kind != "identifier" {
				continue
			}
			open := i + 2
			for open < len(t) && t[open].text != "{" && t[open].text != ";" {
				open++
			}
			if open >= len(t) || t[open].pair < 0 {
				continue
			}
			c := &semanticClass{name: t[i+1].text, fields: map[string]string{}, source: s, open: open, close: t[open].pair, declaration: i}
			separator := "."
			if language == "php" {
				separator = "\\"
			}
			c.qualified = c.name
			if s.namespace != "" {
				c.qualified = s.namespace + separator + c.name
			}
			for j := i + 2; j < open; j++ {
				if t[j].text == "extends" || t[j].text == "implements" {
					start := j + 1
					angleDepth := 0
					for k := start; k <= open; k++ {
						if k < open {
							for _, ch := range t[k].text {
								if ch == '<' {
									angleDepth++
								} else if ch == '>' && angleDepth > 0 {
									angleDepth--
								}
							}
						}
						if k == open || angleDepth == 0 && (t[k].text == "," || t[k].text == "implements") {
							if k > start {
								c.parents = append(c.parents, strings.ReplaceAll(s.span(start, k-1), " ", ""))
							}
							start = k + 1
							if k < open && t[k].text == "implements" {
								j = k
							}
						}
					}
					break
				}
			}
			parseSemanticMembers(c)
			s.classes = append(s.classes, c)
			i = c.close
		}
	}
	for _, c := range s.classes {
		for _, m := range c.methods {
			parseSemanticCalls(m)
		}
	}
	return s
}

func parseSemanticMembers(c *semanticClass) {
	s, t := c.source, c.source.tokens
	segment := c.open + 1
	for i := segment; i < c.close; i++ {
		if end := semanticAnnotationEnd(t, i, c.close); end >= i {
			// Keep annotations in the method's source span, but not in the
			// declaration grammar (including qualified/nested annotations).
			i = end
			continue
		}
		if s.language == "php" && t[i].text == "use" {
			start := i + 1
			for i++; i < c.close; i++ {
				if t[i].text == "," || t[i].text == ";" || t[i].text == "{" {
					if i > start {
						c.traits = append(c.traits, strings.ReplaceAll(s.span(start, i-1), " ", ""))
					}
					start = i + 1
					if t[i].text == "{" {
						c.traitAdapted = true
						if t[i].pair > i {
							i = t[i].pair
						}
						break
					}
					if t[i].text == ";" {
						break
					}
				}
			}
			segment = i + 1
			continue
		}
		if t[i].text == "class" || t[i].text == "interface" || t[i].text == "trait" || t[i].text == "record" {
			if i > 0 && (t[i-1].text == "::" || t[i-1].text == ".") {
				continue
			}
			s.parseGaps = appendUniqueString(s.parseGaps, fmt.Sprintf("nested_type_not_indexed:%d", t[i].line))
			for i < c.close && t[i].text != "{" {
				i++
			}
			if i < c.close && t[i].pair > i {
				i = t[i].pair
			}
			segment = i + 1
			continue
		}
		if t[i].text == ";" {
			semanticField(c, segment, i-1)
			segment = i + 1
			continue
		}
		if t[i].text == "{" && t[i].pair > i {
			i = t[i].pair
			segment = i + 1
			continue
		}
		if t[i].text != "(" || t[i].pair < 0 || i == 0 || t[i-1].kind != "identifier" {
			continue
		}
		close := t[i].pair
		after := close + 1
		// Annotation arguments must not be confused with method parameters.
		if i >= 2 && t[i-2].text == "@" {
			i = close
			continue
		}
		if s.language == "php" {
			if !semanticContains(t[segment:i], "function") {
				i = close
				continue
			}
			if after < c.close && t[after].text == ":" {
				after++
				for after < c.close && t[after].text != "{" && t[after].text != ";" {
					after++
				}
			}
		} else if after < c.close && t[after].text == "throws" {
			for after < c.close && t[after].text != "{" && t[after].text != ";" {
				after++
			}
		}
		if after >= c.close || t[after].text != "{" && t[after].text != ";" || semanticDeclarationAssignment(t, segment, i) >= 0 {
			i = close
			continue
		}
		if s.language == "java" && i-1 == segment && t[i-1].text != c.name {
			i = close
			continue
		}
		end := after
		if t[after].text == "{" {
			end = t[after].pair
			if end < 0 {
				continue
			}
		}
		m := &semanticMethod{name: t[i-1].text, class: c, start: segment, body: after, end: end, line: t[segment].line, endLine: t[end].line, variables: map[string]string{}}
		if t[after].text == ";" {
			m.body = -1
		}
		for _, bounds := range semanticTokenArguments(t, i+1, close, true) {
			param := semanticParseParameter(s, bounds[0], bounds[1])
			if param.Name == "" {
				continue
			}
			m.params = append(m.params, param)
			m.variables[param.Name] = param.Type
			if semanticDeclarationAssignment(t, bounds[0], bounds[1]) < 0 && !semanticContains(t[bounds[0]:bounds[1]], "...") {
				m.minArgs++
			}
			if semanticContains(t[bounds[0]:bounds[1]], "...") {
				m.variadic = true
			}
			if s.language == "php" && m.name == "__construct" && (semanticContains(t[bounds[0]:bounds[1]], "public") || semanticContains(t[bounds[0]:bounds[1]], "protected") || semanticContains(t[bounds[0]:bounds[1]], "private")) {
				c.fields[strings.TrimPrefix(param.Name, "$")] = param.Type
			}
		}
		if s.language == "java" && i >= 2 {
			m.returnType = semanticReturnType(s, segment, i-1)
		} else if close+2 < after && t[close+1].text == ":" {
			m.returnType = s.span(close+2, after-1)
		}
		var signature []string
		for _, p := range m.params {
			signature = append(signature, p.Type)
		}
		m.id = fmt.Sprintf("%s#%s(%s)@%s:%d", c.qualified, m.name, strings.Join(signature, ","), s.path, m.line)
		c.methods = append(c.methods, m)
		i = end
		segment = end + 1
	}
}

func semanticContains(tokens []semanticToken, value string) bool {
	for _, t := range tokens {
		if t.text == value {
			return true
		}
	}
	return false
}

func semanticTokenArguments(t []semanticToken, start, end int, generic bool) [][2]int {
	var result [][2]int
	begin, angle := start, 0
	for i := start; i < end; i++ {
		if t[i].pair > i {
			i = t[i].pair
			continue
		}
		if generic && t[i].text == "<" {
			angle++
		}
		if generic && t[i].text == ">" && angle > 0 {
			angle--
		}
		if t[i].text == "," && angle == 0 {
			if i > begin {
				result = append(result, [2]int{begin, i})
			}
			begin = i + 1
		}
	}
	if begin < end {
		result = append(result, [2]int{begin, end})
	}
	return result
}

func semanticParseParameter(s *semanticSource, start, end int) semanticParameter {
	t := s.tokens
	name := -1
	for i := start; i < end; i++ {
		if last := semanticAnnotationEnd(t, i, end); last >= i {
			i = last
			continue
		}
		if t[i].text == "=" {
			break
		}
		if s.language == "php" && strings.HasPrefix(t[i].text, "$") {
			name = i
			break
		}
		if s.language == "java" && t[i].kind == "identifier" {
			name = i
		}
	}
	if name < 0 {
		return semanticParameter{}
	}
	return semanticParameter{Name: t[name].text, Type: semanticReturnType(s, start, name)}
}

func semanticReturnType(s *semanticSource, start, end int) string {
	t := s.tokens
	var parts []string
	for i := start; i < end; i++ {
		if t[i].text == "@" {
			i++
			for i+1 < end && t[i+1].text == "." {
				i += 2
			}
			if i+1 < end && t[i+1].text == "(" && t[i+1].pair >= 0 {
				i = t[i+1].pair
			}
			continue
		}
		switch t[i].text {
		case "public", "private", "protected", "static", "final", "abstract", "synchronized", "default", "readonly", "function", "?", "&", "...":
			continue
		}
		parts = append(parts, t[i].text)
	}
	return strings.Join(parts, "")
}

func semanticField(c *semanticClass, start, end int) {
	if end < start {
		return
	}
	t := c.source.tokens
	if i := semanticDeclarationAssignment(t, start, end+1); i >= 0 {
		end = i - 1
	}
	p := semanticParseParameter(c.source, start, end+1)
	if p.Name != "" && p.Type != "" {
		c.fields[strings.TrimPrefix(p.Name, "$")] = p.Type
	}
}

// Annotation arguments are metadata, not parameter defaults or field
// initializers. In particular @Transactional(value=..., rollbackFor=X.class)
// must not remove an entire service method from the call graph.
func semanticAnnotationEnd(t []semanticToken, start, end int) int {
	if start >= end || t[start].text != "@" || start+1 >= end || t[start+1].text == "interface" {
		return -1
	}
	i := start + 1
	if t[i].kind != "identifier" {
		return -1
	}
	for i+2 < end && t[i+1].text == "." && t[i+2].kind == "identifier" {
		i += 2
	}
	if i+1 < end && t[i+1].text == "(" && t[i+1].pair > i+1 && t[i+1].pair < end {
		i = t[i+1].pair
	}
	return i
}

func semanticDeclarationAssignment(t []semanticToken, start, end int) int {
	for i := start; i < end; i++ {
		if last := semanticAnnotationEnd(t, i, end); last >= i {
			i = last
			continue
		}
		if t[i].text == "=" {
			return i
		}
	}
	return -1
}

func semanticSimpleType(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.Index(name, "<"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimSuffix(name, "[]")
	if i := strings.LastIndexAny(name, ".\\"); i >= 0 {
		name = name[i+1:]
	}
	return name
}

func parseSemanticCalls(m *semanticMethod) {
	if m.body < 0 {
		return
	}
	s, t := m.class.source, m.class.source.tokens
	m.excludedSpans = nil
	m.variables = map[string]string{}
	for _, p := range m.params {
		m.variables[p.Name] = p.Type
	}
	for k, v := range m.class.fields {
		m.variables[k] = v
		m.variables["this."+k] = v
		m.variables["$this->"+k] = v
	}
	if s.language == "php" {
		// /** @var X $x */ docblocks type locals whose value comes from a
		// container, factory or untyped helper. Receiver typing only.
		for name, typ := range semanticPHPDocVariables(s.code[t[m.body].start:t[m.end].end]) {
			if m.variables[name] == "" {
				m.variables[name] = typ
			}
		}
	}
	for i := m.body + 1; i < m.end; i++ {
		if end := semanticNestedBodyEnd(m, i); end > i {
			m.excludedSpans = append(m.excludedSpans, [2]int{t[i].line, t[end].line})
			s.parseGaps = appendUniqueString(s.parseGaps, fmt.Sprintf("nested_execution_scope_not_resolved:%d", t[i].line))
			i = end
			continue
		}
		// Local declarations and constructor field assignments supply receiver
		// types. These are not taint facts and never imply a security defense.
		if t[i].text == "=" && i > m.body+1 && i+1 < m.end {
			left := t[i-1].text
			if i >= 3 && (t[i-2].text == "." || t[i-2].text == "->") {
				left = t[i-3].text + t[i-2].text + left
			}
			if t[i+1].text == "new" && i+2 < m.end {
				if ref := semanticClassReference(s, i+2, m.end); ref != "" && ref != "class" && !strings.HasPrefix(ref, "$") {
					m.variables[left] = ref
				}
			} else if s.language == "php" && t[i+1].text == "(" && t[i+1].pair > i+1 && t[i+1].pair < m.end {
				// $svc = (new Foo($a)); only when not chained directly into ->method().
				closeParen := t[i+1].pair
				nextTok := ""
				if closeParen+1 < m.end {
					nextTok = t[closeParen+1].text
				}
				if nextTok == ";" || nextTok == "," || nextTok == ")" {
					if ref := semanticParenthesizedNewClass(s, i+1, closeParen); ref != "" {
						m.variables[left] = ref
					}
				}
			} else if typ := m.variables[t[i+1].text]; typ != "" && i+2 < m.end && (t[i+2].text == ";" || t[i+2].text == "," || t[i+2].text == ")") {
				m.variables[left] = typ
			} else if s.language == "php" {
				// $x = app(X::class); $x = resolve(X::class);
				// $x = app()->make(X::class); Container::getInstance()->make(X::class)
				if typ := semanticPHPContainerAssignmentType(s, i+1, m.end); typ != "" {
					m.variables[left] = typ
				}
			}
		}
		if s.language == "java" && t[i].kind == "identifier" {
			if i+2 < m.end && t[i+1].kind == "identifier" && (t[i+2].text == "=" || t[i+2].text == ";" || t[i+2].text == ":") {
				m.variables[t[i+1].text] = t[i].text
			} else if i+4 < m.end && t[i+1].text == "[" && t[i+2].text == "]" && t[i+3].kind == "identifier" && (t[i+4].text == "=" || t[i+4].text == ";") {
				m.variables[t[i+3].text] = t[i].text + "[]"
			} else if i+4 < m.end && t[i+1].kind == "identifier" && t[i+2].text == "[" && t[i+3].text == "]" && (t[i+4].text == "=" || t[i+4].text == ";") {
				m.variables[t[i+1].text] = t[i].text + "[]"
			}
		}
		if t[i].text != "(" || i < 1 || t[i].pair < 0 || t[i].pair > m.end || t[i-1].kind != "identifier" {
			continue
		}
		name := t[i-1].text
		switch name {
		case "if", "elseif", "else", "for", "foreach", "while", "switch", "catch", "try", "synchronized", "function", "isset", "empty", "array", "return", "unset", "list", "echo", "print":
			continue
		}
		call := &semanticCall{caller: m, name: name, start: i - 1, end: t[i].pair, line: t[i-1].line, endLine: t[t[i].pair].line}
		if i >= 3 && (t[i-2].text == "." || t[i-2].text == "->" || t[i-2].text == "?->" || t[i-2].text == "::") {
			r := i - 3
			call.start = r
			call.receiver = t[r].text
			if t[r].text == ")" && t[r].pair >= 0 {
				open := t[r].pair
				call.start = open
				call.receiver = s.span(open, r)
				if open > 0 && (t[open-1].text == "app" || t[open-1].text == "resolve") {
					call.start = open - 1
					if open >= 2 && t[open-2].text == "\\" {
						call.start = open - 2
					}
					call.receiver = s.span(call.start, r)
					if typ := semanticClassConstantArgument(s, open, r); typ != "" {
						call.receiverType = typ
					} else if ref := semanticClassReference(s, open+1, r); ref != "" && !strings.HasPrefix(ref, "$") {
						call.receiverType = ref
					}
				}
				if call.receiverType == "" {
					if ref := semanticParenthesizedNewClass(s, open, r); ref != "" {
						call.receiverType = ref
					}
				}
				// PHP 8.4 / Java direct constructor chaining: new Foo($a)->execute()
				if call.receiverType == "" && open >= 2 && t[open-1].kind == "identifier" {
					refStart := semanticQualifiedRefStart(t, open-1)
					if refStart >= 1 && t[refStart-1].text == "new" {
						ref := semanticClassReference(s, refStart, open)
						if ref != "" && ref != "class" && !strings.HasPrefix(ref, "$") {
							call.start = refStart - 1
							call.receiver = s.span(call.start, r)
							call.receiverType = ref
						}
					}
				}
				// app()->make(X::class)->m(), Container::getInstance()->make(X::class)->m(),
				// App::make(X::class)->m(): the container returns an X instance.
				if call.receiverType == "" && s.language == "php" && open >= 2 && t[open-1].text == "make" && (t[open-2].text == "->" || t[open-2].text == "::") {
					if typ := semanticClassConstantArgument(s, open, r); typ != "" {
						call.receiverType = typ
					}
				}
			} else if s.language == "php" && t[i-2].text == "::" && t[r].kind == "identifier" {
				refStart := semanticQualifiedRefStart(t, r)
				call.start = refStart
				call.receiver = strings.ReplaceAll(s.span(refStart, r), " ", "")
			} else if r >= 2 && (t[r-1].text == "." || t[r-1].text == "->") {
				call.start = r - 2
				call.receiver = s.span(r-2, r)
				if s.language == "java" && t[r-1].text == "." && t[r].kind == "identifier" && len(t[r].text) > 0 && unicode.IsUpper(rune(t[r].text[0])) {
					refStart := semanticQualifiedRefStart(t, r)
					if refStart < call.start {
						call.start = refStart
						call.receiver = strings.ReplaceAll(s.span(refStart, r), " ", "")
					}
				}
			}
			if call.receiverType == "" {
				call.receiverType = m.variables[call.receiver]
			}
			if call.receiverType == "" {
				if t[i-2].text == "::" && !strings.HasPrefix(call.receiver, "$") {
					call.receiverType = call.receiver
				} else if s.language == "java" && len(call.receiver) > 0 {
					simple := semanticSimpleType(call.receiver)
					firstSeg := strings.SplitN(call.receiver, ".", 2)[0]
					if unicode.IsUpper(rune(call.receiver[0])) || (len(simple) > 0 && unicode.IsUpper(rune(simple[0])) && firstSeg != "this" && m.variables[firstSeg] == "") {
						call.receiverType = call.receiver
					}
				}
			}
		} else if refStart := semanticQualifiedRefStart(t, i-1); refStart >= 1 && t[refStart-1].text == "new" {
			call.start = refStart - 1
			call.receiverType = strings.ReplaceAll(s.span(refStart, i-1), " ", "")
			call.name = "<constructor>"
		} else if s.language != "php" {
			call.receiverType = m.class.qualified
		}
		if call.receiver == "this" || call.receiver == "$this" || call.receiver == "self" || call.receiver == "static" {
			call.receiverType = m.class.qualified
		}
		if call.receiver == "super" || call.receiver == "parent" {
			if len(m.class.parents) == 1 {
				call.receiverType = m.class.parents[0]
			}
		}
		argBounds := semanticTokenArguments(t, i+1, t[i].pair, false)
		for _, bounds := range argBounds {
			arg := s.span(bounds[0], bounds[1]-1)
			call.args = append(call.args, arg)
			call.argTypes = append(call.argTypes, semanticExpressionType(m, bounds[0], bounds[1]))
		}
		// Laravel dispatch(new Job(...)) / Bus::dispatch(new Job(...)) / dispatch($job)
		if s.language == "php" && (strings.EqualFold(call.name, "dispatch") || strings.EqualFold(call.name, "dispatchSync") || strings.EqualFold(call.name, "dispatchNow")) {
			if (call.receiver == "" || semanticSimpleType(call.receiver) == "Bus") && len(argBounds) > 0 {
				a := argBounds[0]
				if a[0] < a[1] && t[a[0]].text == "new" {
					if ref := semanticClassReference(s, a[0]+1, a[1]); ref != "" && ref != "class" && !strings.HasPrefix(ref, "$") {
						call.receiverType = ref
					}
				} else if a[0] < a[1] && t[a[0]].text == "(" && t[a[0]].pair > a[0] && t[a[0]].pair < a[1] {
					if ref := semanticParenthesizedNewClass(s, a[0], t[a[0]].pair); ref != "" {
						call.receiverType = ref
					}
				} else if a[0]+1 == a[1] && strings.HasPrefix(t[a[0]].text, "$") {
					if typ := m.variables[t[a[0]].text]; typ != "" && !strings.HasPrefix(typ, "$") {
						call.receiverType = typ
					}
				}
			}
		}
		if call.start >= 2 && t[call.start-1].text == "=" {
			call.assigned = t[call.start-2].text
		}
		m.calls = append(m.calls, call)
	}
}

func semanticQualifiedRefStart(t []semanticToken, end int) int {
	start := end
	for start >= 2 && (t[start-1].text == "\\" || t[start-1].text == ".") && t[start-2].kind == "identifier" {
		start -= 2
	}
	if start >= 1 && t[start-1].text == "\\" {
		start--
	}
	return start
}

// semanticParenthesizedNewClass returns the class reference inside (new Foo) or
// (new \Ns\Foo($a)), stripping redundant outer parentheses. Dynamic variable
// instantiations (new $cls) and anonymous classes (new class {}) return "".
func semanticParenthesizedNewClass(s *semanticSource, open, close int) string {
	t := s.tokens
	for open+1 < close && t[open].text == "(" && t[open].pair == close {
		open++
		close--
	}
	if open >= close || t[open].text != "new" {
		return ""
	}
	ref := semanticClassReference(s, open+1, close+1)
	if ref == "" || ref == "class" || strings.HasPrefix(ref, "$") {
		return ""
	}
	return ref
}

func semanticClassReference(s *semanticSource, start, end int) string {
	var parts []string
	for i := start; i < end; i++ {
		if s.tokens[i].kind == "identifier" || s.tokens[i].text == "\\" || s.tokens[i].text == "." {
			parts = append(parts, s.tokens[i].text)
		} else {
			break
		}
	}
	return strings.Join(parts, "")
}

func semanticExpressionType(m *semanticMethod, start, end int) string {
	t := m.class.source.tokens
	if start >= end {
		return ""
	}
	if end-start == 1 {
		if t[start].kind == "literal" {
			return "String"
		}
		if t[start].text == "true" || t[start].text == "false" {
			return "boolean"
		}
		if t[start].text[0] >= '0' && t[start].text[0] <= '9' {
			return "int"
		}
		return m.variables[t[start].text]
	}
	if t[start].text == "new" && start+1 < end {
		return t[start+1].text
	}
	if start+2 < end && t[start].kind == "identifier" && t[start+1].text == "[" && t[start+1].pair == end-1 {
		if arrType := m.variables[t[start].text]; strings.HasSuffix(arrType, "[]") {
			return strings.TrimSuffix(arrType, "[]")
		}
	}
	return ""
}

// semanticClassConstantArgument returns X when the first argument of the call
// whose parentheses are open..close is the class constant X::class.
func semanticClassConstantArgument(s *semanticSource, open, close int) string {
	t := s.tokens
	args := semanticTokenArguments(t, open+1, close, false)
	if len(args) == 0 {
		return ""
	}
	a := args[0]
	if a[1]-a[0] < 3 || t[a[1]-2].text != "::" || !strings.EqualFold(t[a[1]-1].text, "class") {
		return ""
	}
	ref := semanticClassReference(s, a[0], a[1]-2)
	if ref == "" || strings.ReplaceAll(s.span(a[0], a[1]-3), " ", "") != ref {
		return ""
	}
	return ref
}

// semanticPHPContainerAssignmentType types the right-hand side of a PHP
// assignment that is exactly a container resolution of X::class.
func semanticPHPContainerAssignmentType(s *semanticSource, start, limit int) string {
	t := s.tokens
	end := start
	for end < limit && t[end].text != ";" {
		if t[end].pair > end {
			end = t[end].pair
		}
		end++
	}
	last := end - 1
	if end >= limit || last <= start || t[last].text != ")" || t[last].pair <= start {
		return ""
	}
	open := t[last].pair
	switch t[open-1].text {
	case "app", "resolve":
		if open-1 != start && !(open-2 >= start && t[open-2].text == "\\" && open-2 == start) {
			return ""
		}
		return semanticClassConstantArgument(s, open, last)
	case "make":
		if open >= 2 && (t[open-2].text == "->" || t[open-2].text == "::") {
			return semanticClassConstantArgument(s, open, last)
		}
	}
	return ""
}

var semanticPHPDocVar = regexp.MustCompile(`@var\s+(\??\\?[A-Za-z_][\w\\]*)(?:\|[\w\\]+)*\s+(\$[A-Za-z_]\w*)`)
var semanticPHPDocVarReversed = regexp.MustCompile(`@var\s+(\$[A-Za-z_]\w*)\s+(\??\\?[A-Za-z_][\w\\]*)`)

// semanticPHPDocVariables reads inline /** @var Type $name */ annotations.
// Scalar/pseudo types are not receiver types.
func semanticPHPDocVariables(code string) map[string]string {
	result := map[string]string{}
	add := func(typ, name string) {
		typ = strings.TrimPrefix(typ, "?")
		switch strings.ToLower(strings.TrimPrefix(typ, "\\")) {
		case "", "int", "integer", "string", "bool", "boolean", "float", "double", "array", "mixed", "object", "callable", "iterable", "null", "void", "false", "true", "self", "static", "resource":
			return
		}
		if _, exists := result[name]; !exists {
			result[name] = typ
		}
	}
	for _, m := range semanticPHPDocVar.FindAllStringSubmatch(code, -1) {
		add(m[1], m[2])
	}
	for _, m := range semanticPHPDocVarReversed.FindAllStringSubmatch(code, -1) {
		add(m[2], m[1])
	}
	return result
}

var semanticPHPDocProperty = regexp.MustCompile(`@var\s+(\??\\?[A-Za-z_][\w\\]*)(?:\|[\w\\]+)*[^*]*\*+/\s*(?:(?:public|protected|private|static|var|readonly)\s+)+(\$[A-Za-z_]\w*)`)

// semanticPHPDocProperties reads /** @var Type */ annotations on untyped
// class properties (keyed without the leading $).
func semanticPHPDocProperties(code string) map[string]string {
	result := map[string]string{}
	for _, m := range semanticPHPDocProperty.FindAllStringSubmatch(code, -1) {
		typ := strings.TrimPrefix(m[1], "?")
		docs := semanticPHPDocVariables("@var " + typ + " " + m[2])
		if docs[m[2]] != "" {
			result[strings.TrimPrefix(m[2], "$")] = docs[m[2]]
		}
	}
	return result
}
