package ai

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// Declaration envelopes for sources outside the JavaScript contract parser
// (Java, Go, C#, PHP, typed TS/JSX fallbacks, Python). Like the structured
// checks, they establish declaration identity and completeness, not
// compilation or semantic equivalence.

type remediationBraceBlock struct {
	start, open, close int
	header             string // tokenized declaration before the body
	callable           bool   // a parameter list precedes the body; control statements excluded
	classDecl          bool   // a class/interface/trait/enum declaration
}

var (
	remediationControlHeader = regexp.MustCompile(`^(?:if|for|while|switch|catch|try|else|do|return)\b`)
	remediationClassHeader   = regexp.MustCompile(`\b(?:class|interface|trait|enum)\b`)
)

func remediationConfigurationPath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".yaml", ".yml", ".xml", ".env", ".toml", ".ini", ".properties", ".conf":
		return true
	}
	return false
}

// remediationGenericSource reports whether a source is validated by the
// declaration envelope below rather than the JavaScript or configuration checks.
func remediationGenericSource(path, source string) bool {
	if remediationConfigurationPath(path) {
		return false
	}
	if !remediationStructuredLanguage(path) {
		return true
	}
	_, _, handled := remediationStructuredSourceSignature(path, source)
	return !handled
}

// remediationBraceBlocks splits brace-language code into consecutive top-level
// "header { body }" declarations. Comments and literals cannot delimit them.
func remediationBraceBlocks(code string) ([]remediationBraceBlock, string) {
	mask := storageExecutionMask(code)
	var blocks []remediationBraceBlock
	for at := 0; ; {
		for at < len(mask) && (mask[at] <= ' ' || mask[at] == ';' && len(blocks) > 0) {
			at++
		}
		if at >= len(mask) {
			return blocks, ""
		}
		paren, bracket, open := 0, 0, -1
		for i := at; i < len(mask) && open < 0; i++ {
			switch mask[i] {
			case '(':
				paren++
			case ')':
				paren--
			case '[':
				bracket++
			case ']':
				bracket--
			case '{':
				if paren == 0 && bracket == 0 {
					open = i
				}
			}
			if paren < 0 || bracket < 0 {
				return blocks, "替换代码的括号不平衡，函数声明或函数体不完整。"
			}
		}
		if open < 0 {
			if len(blocks) == 0 {
				return blocks, "替换代码缺少带花括号的完整函数体。"
			}
			return blocks, "原函数之后只允许追加完整的辅助函数，不能包含说明文字或其他语句。"
		}
		depth, close := 0, -1
		for i := open; i < len(mask) && close < 0; i++ {
			if mask[i] == '{' {
				depth++
			}
			if mask[i] == '}' {
				depth--
				if depth == 0 {
					close = i
				}
			}
		}
		if close < 0 {
			return blocks, "替换代码的花括号未闭合，函数体不完整。"
		}
		visible := strings.TrimSpace(string(mask[at:open]))
		beforeParams, _, hasParams := strings.Cut(visible, "(")
		callable := hasParams && strings.Contains(visible, ")") && !remediationControlHeader.MatchString(strings.TrimSpace(beforeParams))
		classDecl := remediationClassHeader.MatchString(visible) && !remediationControlHeader.MatchString(visible)
		blocks = append(blocks, remediationBraceBlock{start: at, open: open, close: close, header: remediationCodeTokens(code[at:open]), callable: callable, classDecl: classDecl})
		at = close + 1
	}
}

// The original declaration must come first and stay token-identical. Complete
// helper declarations may follow it: replacing the original range with them is
// still a valid class-member or top-level edit.
func remediationBraceReplacementReason(original, replacement string) string {
	sourceBlocks, problem := remediationBraceBlocks(original)
	if problem != "" || len(sourceBlocks) != 1 || !(sourceBlocks[0].callable || sourceBlocks[0].classDecl) {
		return "原始源码未包含完整函数边界。"
	}
	want := sourceBlocks[0]
	blocks, problem := remediationBraceBlocks(replacement)
	if problem != "" {
		return problem
	}
	main := blocks[0]
	if (!main.callable && !main.classDecl) || main.header != want.header {
		for _, block := range blocks[1:] {
			if block.header == want.header {
				return "替换代码应以原函数声明开头；新增的辅助函数请放在原函数之后。"
			}
		}
		return "替换代码必须以与原始源码一致的函数声明开头（不得修改函数名、参数、返回类型或注解，也不要用类、命名空间或说明文字包裹）；原始声明为：" + remediationDeclarationPreview(original[want.start:want.open])
	}
	for _, helper := range blocks[1:] {
		if helper.header == want.header {
			return "替换代码重复声明了原函数。"
		}
		if (!helper.callable && !helper.classDecl) || remediationHasNonASCII(storageExecutionMask(replacement[helper.start:helper.open])) {
			return "原函数之后只允许追加完整的辅助函数，不能包含说明文字或其他语句。"
		}
	}
	if remediationCodeTokens(replacement[main.start:main.close+1]) == remediationCodeTokens(original[want.start:want.close+1]) {
		return "替换代码未实际修改原函数，仅追加了辅助代码。"
	}
	return ""
}

func remediationHasNonASCII(text []byte) bool {
	for _, c := range text {
		if c >= 0x80 {
			return true
		}
	}
	return false
}

func remediationDeclarationPreview(header string) string {
	preview := strings.Join(strings.Fields(header), " ")
	if runes := []rune(preview); len(runes) > 240 {
		preview = string(runes[:240]) + "…"
	}
	return preview
}

var remediationPythonDef = regexp.MustCompile(`^(?:async\s+)?def\s+\w+\s*\(`)

// remediationPythonCode drops a trailing comment and, for structure, string
// contents. Triple-quoted strings are not tracked across lines.
func remediationPythonCode(line string) (code, structure string) {
	var shape strings.Builder
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
				shape.WriteByte(c)
			}
		case c == '#':
			return line[:i], shape.String()
		case c == '\'' || c == '"':
			quote = c
			shape.WriteByte(c)
		default:
			shape.WriteByte(c)
		}
	}
	return line, shape.String()
}

// remediationPythonHeader finds decorators and a complete, possibly multi-line
// def signature after leading blank and comment lines.
func remediationPythonHeader(lines []string) (first, def, end int, ok bool) {
	first, def, depth := -1, -1, 0
	for index, line := range lines {
		_, structure := remediationPythonCode(line)
		structure = strings.TrimSpace(structure)
		if depth == 0 && def < 0 {
			if structure == "" {
				continue
			}
			if first < 0 {
				first = index
			}
			if !strings.HasPrefix(structure, "@") {
				if !remediationPythonDef.MatchString(structure) {
					return 0, 0, 0, false
				}
				def = index
			}
		}
		depth += strings.Count(structure, "(") + strings.Count(structure, "[") + strings.Count(structure, "{") - strings.Count(structure, ")") - strings.Count(structure, "]") - strings.Count(structure, "}")
		if depth < 0 {
			return 0, 0, 0, false
		}
		if def >= 0 && depth == 0 && strings.HasSuffix(structure, ":") {
			return first, def, index, index+1 < len(lines)
		}
	}
	return 0, 0, 0, false
}

func remediationIndent(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}

// remediationPythonSignature tokenizes decorators and the def header without
// comments, so only declaration changes count as signature changes.
func remediationPythonSignature(lines []string, first, end int) string {
	var parts []string
	for _, line := range lines[first : end+1] {
		if code, _ := remediationPythonCode(line); strings.TrimSpace(code) != "" {
			parts = append(parts, code)
		}
	}
	return remediationCodeTokens(strings.Join(parts, "\n"))
}

// remediationPythonContinuations marks lines that begin inside a triple-quoted
// string: their indentation is string content (often SQL), not block structure.
func remediationPythonContinuations(lines []string) []bool {
	inside, delimiter := make([]bool, len(lines)), ""
	for index, line := range lines {
		inside[index] = delimiter != ""
		for at := 0; at < len(line); at++ {
			if delimiter != "" {
				if line[at] == '\\' {
					at++
				} else if strings.HasPrefix(line[at:], delimiter) {
					at, delimiter = at+2, ""
				}
				continue
			}
			if line[at] == '#' {
				break
			}
			if strings.HasPrefix(line[at:], `"""`) || strings.HasPrefix(line[at:], "'''") {
				delimiter, at = line[at:at+3], at+2
			} else if quote := line[at]; quote == '"' || quote == '\'' {
				for at++; at < len(line) && line[at] != quote; at++ {
					if line[at] == '\\' {
						at++
					}
				}
			}
		}
	}
	return inside
}

// remediationPythonBody returns the first statement line of the body and the
// end of the function's indentation block.
func remediationPythonBody(lines []string, def, end int) (statement, unitEnd int) {
	indent, statement, unitEnd := remediationIndent(lines[def]), -1, len(lines)
	inside := remediationPythonContinuations(lines)
	for index := end + 1; index < len(lines); index++ {
		_, structure := remediationPythonCode(lines[index])
		if inside[index] || strings.TrimSpace(structure) == "" {
			continue
		}
		if remediationIndent(lines[index]) <= indent {
			unitEnd = index
			break
		}
		if statement < 0 {
			statement = index
		}
	}
	return statement, unitEnd
}

func remediationPythonSourceSignature(code string) (string, bool) {
	lines := strings.Split(code, "\n")
	first, def, end, ok := remediationPythonHeader(lines)
	if !ok {
		return "", false
	}
	statement, _ := remediationPythonBody(lines, def, end)
	if statement < 0 || strings.TrimSpace(strings.Join(lines[end+1:], "\n")) == "pass" {
		return "", false
	}
	return remediationPythonSignature(lines, first, end), true
}

// Trailing helper functions remain accepted, as before; the original
// declaration must come first and its own body must change.
func remediationPythonReplacementReason(original, replacement string) string {
	sourceLines := strings.Split(original, "\n")
	sourceFirst, sourceDef, sourceEnd, ok := remediationPythonHeader(sourceLines)
	if !ok {
		return "原始源码未包含完整函数边界。"
	}
	lines := strings.Split(replacement, "\n")
	first, def, end, ok := remediationPythonHeader(lines)
	if !ok || remediationPythonSignature(lines, first, end) != remediationPythonSignature(sourceLines, sourceFirst, sourceEnd) {
		return "替换代码必须以与原始源码一致的装饰器和函数声明开头（不得修改函数名或参数，导入语句请写在修复说明中）；原始声明为：" + remediationDeclarationPreview(strings.Join(sourceLines[sourceFirst:sourceEnd+1], "\n"))
	}
	statement, unitEnd := remediationPythonBody(lines, def, end)
	if statement < 0 || strings.TrimSpace(strings.Join(lines[end+1:unitEnd], "\n")) == "pass" {
		return "替换代码的函数体缺失或缩进不正确。"
	}
	_, sourceUnitEnd := remediationPythonBody(sourceLines, sourceDef, sourceEnd)
	if remediationMaterialTokens(".py", strings.Join(lines[first:unitEnd], "\n")) == remediationMaterialTokens(".py", strings.Join(sourceLines[sourceFirst:sourceUnitEnd], "\n")) {
		return "替换代码未实际修改原函数，仅追加了辅助代码。"
	}
	return ""
}

// remediationGenericReplacementReason gives the retry and the user a specific
// reason instead of one generic signature failure.
func remediationGenericReplacementReason(path, original, replacement string) string {
	if remediationConfigurationPath(path) {
		before, validSource := remediationCodeSignature(path, original)
		after, validReplacement := remediationCodeSignature(path, replacement)
		switch {
		case !validSource:
			return "原始配置不是完整且可解析的文档。"
		case !validReplacement:
			return "替换配置不是完整且可解析的文档。"
		case before != after:
			return "替换配置改变了原文档的顶层结构或键集合。"
		}
		return ""
	}
	if strings.EqualFold(filepath.Ext(path), ".py") {
		return remediationPythonReplacementReason(original, replacement)
	}
	return remediationBraceReplacementReason(original, replacement)
}

// remediationGenericEnvelope lets the model return only the body of a single
// declaration; the host restores the scanned declaration bytes verbatim.
func remediationGenericEnvelope(path, source string) (prefix, body, suffix string, ok bool) {
	if !remediationGenericSource(path, source) {
		return "", "", "", false
	}
	if _, valid := remediationCodeSignature(path, source); !valid {
		return "", "", "", false
	}
	if strings.EqualFold(filepath.Ext(path), ".py") {
		lines := strings.Split(source, "\n")
		_, _, end, valid := remediationPythonHeader(lines)
		if !valid {
			return "", "", "", false
		}
		offset := len(strings.Join(lines[:end+1], "\n")) + 1
		return source[:offset], source[offset:], "", true
	}
	blocks, problem := remediationBraceBlocks(source)
	if problem != "" || len(blocks) != 1 || !(blocks[0].callable || blocks[0].classDecl) {
		return "", "", "", false
	}
	block := blocks[0]
	return source[:block.open+1], source[block.open+1 : block.close], source[block.close:], true
}

// remediationPythonIndentBody shifts an under-indented body to the original
// body indentation; relative indentation and string contents are preserved.
func remediationPythonIndentBody(original, body string) string {
	want := -1
	for _, line := range strings.Split(original, "\n") {
		if strings.TrimSpace(line) != "" {
			want = remediationIndent(line)
			break
		}
	}
	lines := strings.Split(body, "\n")
	inside := remediationPythonContinuations(lines)
	have := -1
	for index, line := range lines {
		if !inside[index] && strings.TrimSpace(line) != "" && (have < 0 || remediationIndent(line) < have) {
			have = remediationIndent(line)
		}
	}
	if want <= 0 || have < 0 || have >= want {
		return body
	}
	pad := strings.Repeat(" ", want-have)
	for index, line := range lines {
		if !inside[index] && strings.TrimSpace(line) != "" {
			lines[index] = pad + line
		}
	}
	return strings.Join(lines, "\n")
}

var remediationModuleLine = regexp.MustCompile(`^(?:import\b|from\s+[\w.]+\s+import\b|using\s+(?:static\s+)?[\w.]+(?:\s*=\s*[\w.<>]+)?\s*;|use\s+[\w\\:{}, ]+(?:\s+as\s+\w+)?\s*;|#\s*include\b)`)
var remediationFileHeaderLine = regexp.MustCompile(`^(?:package\s+[\w.]+\s*;?|<\?php)\s*$`)

// splitRemediationModuleHeader moves import lines a model placed before the
// declaration out of the replacement: pasted at the function's location they
// would not compile. Package and <?php lines already exist in the file.
func splitRemediationModuleHeader(path, original, replacement string) (string, []string) {
	if !remediationGenericSource(path, original) {
		return replacement, nil
	}
	if _, imports, _ := remediationModuleHeader(original); len(imports) > 0 {
		return replacement, nil
	}
	rest, imports, cut := remediationModuleHeader(replacement)
	if !cut {
		return replacement, nil
	}
	return rest, imports
}

func remediationModuleHeader(code string) (rest string, imports []string, cut bool) {
	lines := strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n")
	start := 0
	for index := 0; index < len(lines); index++ {
		trimmed := strings.TrimSpace(lines[index])
		switch {
		case remediationFileHeaderLine.MatchString(trimmed):
			start, cut = index+1, true
		case remediationModuleLine.MatchString(trimmed):
			statement := []string{lines[index]}
			depth := remediationBracketDepth(trimmed)
			for depth > 0 && index+1 < len(lines) {
				index++
				statement = append(statement, lines[index])
				depth += remediationBracketDepth(lines[index])
			}
			imports = append(imports, strings.TrimSpace(strings.Join(statement, "\n")))
			start, cut = index+1, true
		case trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*"):
		default:
			return strings.Join(lines[start:], "\n"), imports, cut
		}
	}
	return strings.Join(lines[start:], "\n"), imports, cut
}

func remediationBracketDepth(line string) int {
	return strings.Count(line, "(") + strings.Count(line, "{") + strings.Count(line, "[") - strings.Count(line, ")") - strings.Count(line, "}") - strings.Count(line, "]")
}

func remediationDescriptionWithImports(description string, imports []string) string {
	var missing []string
	for _, statement := range imports {
		if !strings.Contains(description, statement) {
			missing = append(missing, statement)
		}
	}
	if len(missing) == 0 {
		return description
	}
	note := fmt.Sprintf("需要在文件顶部补充以下导入（已从可复制代码中移出）：\n%s", strings.Join(missing, "\n"))
	if strings.TrimSpace(description) == "" {
		return note
	}
	return strings.TrimRight(description, "\n") + "\n\n" + note
}
