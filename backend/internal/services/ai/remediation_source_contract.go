package ai

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
)

// These checks establish a declaration/module envelope and observable callable
// identity, not JavaScript compilation or semantic equivalence. Imports, export
// statements, destructuring and default values are not function body delimiters.
type remediationJSToken struct {
	text, kind   string
	start, end   int
	pair, parent int
}

type remediationJSCallable struct {
	start, body, end    int
	identity, signature string
	returns, generator  bool
	parent              int
}

type remediationJSContract struct {
	tokens                     []remediationJSToken
	callables                  []remediationJSCallable
	bindings, exports, entries []string
}

func remediationStructuredLanguage(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		return true
	}
	return false
}

func remediationStructuredSourceSignature(path, code string) (signature string, valid bool, handled bool) {
	if !remediationStructuredLanguage(path) {
		return "", false, false
	}
	contract, ok := parseRemediationJSContract(code)
	if !ok {
		if remediationTypedOrJSXSource(path) {
			return "", false, false
		}
		return "", false, true
	}
	var identities []string
	for _, callable := range contract.callables {
		identities = append(identities, callable.identity+":"+callable.signature)
	}
	sort.Strings(identities)
	raw, _ := json.Marshal([]interface{}{identities, contract.bindings, contract.exports, contract.entries})
	return string(raw), true, true
}

func validateRemediationStructuredReplacement(path, original, replacement string) (reason string, handled bool) {
	if !remediationStructuredLanguage(path) {
		return "", false
	}
	before, validBefore := parseRemediationJSContract(original)
	if !validBefore {
		if remediationTypedOrJSXSource(path) {
			return "", false
		}
		return "原始源码未包含完整且可识别的函数或模块边界。", true
	}
	after, validAfter := parseRemediationJSContract(replacement)
	if !validAfter {
		return "替换代码的函数或模块边界不完整。", true
	}
	remaining := make(map[string][]remediationJSCallable)
	for _, callable := range after.callables {
		key := callable.identity + "\x00" + callable.signature
		remaining[key] = append(remaining[key], callable)
	}
	for _, callable := range before.callables {
		key := callable.identity + "\x00" + callable.signature
		candidates := remaining[key]
		matched := -1
		for index, candidate := range candidates {
			if (!callable.returns || candidate.returns) && (!callable.generator || candidate.generator) {
				matched = index
				break
			}
		}
		if matched < 0 {
			return "替换代码缺少原函数，或修改了函数名、参数、async/generator 或可观察的返回契约。", true
		}
		remaining[key] = append(candidates[:matched], candidates[matched+1:]...)
	}
	if !remediationContractContains(after.bindings, before.bindings) {
		return "替换代码缺少原模块的顶层声明或入口绑定。", true
	}
	if !remediationContractContains(after.exports, before.exports) {
		return "替换代码删除或改变了原模块的导出接口。", true
	}
	if !remediationEntriesContain(after.entries, before.entries) {
		return "替换代码缺少原模块的调用或路由入口。", true
	}
	return "", true
}

// This envelope lexer is not a TypeScript/JSX compiler. Preserve the previous
// exact-header validation for typed/JSX constructs it cannot identify.
func remediationTypedOrJSXSource(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ts", ".tsx", ".mts", ".cts", ".jsx":
		return true
	}
	return false
}

// Adding a source-backed authentication middleware must not change the route
// contract. Existing callee and arguments stay in order; extra arguments may
// be inserted. Changing/deleting the route or its existing handler is rejected.
func remediationEntriesContain(after, before []string) bool {
	used := make([]bool, len(after))
	for _, original := range before {
		wanted := strings.Split(original, "\x00")
		found := false
		for index, replacement := range after {
			if used[index] {
				continue
			}
			actual := strings.Split(replacement, "\x00")
			cursor, prefix := 0, true
			for _, token := range actual {
				if cursor == len(wanted) {
					break
				}
				if token == wanted[cursor] {
					cursor++
					if token == "(" {
						prefix = false
					}
				} else if prefix {
					break
				}
			}
			if cursor == len(wanted) {
				found, used[index] = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func remediationContractContains(after, before []string) bool {
	counts := make(map[string]int)
	for _, value := range after {
		counts[value]++
	}
	for _, value := range before {
		if counts[value] == 0 {
			return false
		}
		counts[value]--
	}
	return true
}

// Envelope bytes are copied verbatim from the host source. Only a single root
// callable with no surrounding module declarations is eligible for body-only
// generation. Nested functions remain part of its complete body. Sources the
// JavaScript contract cannot parse use the declaration envelope instead.
func remediationFunctionEnvelope(path, source string) (prefix, body, suffix string, ok bool) {
	if remediationGenericSource(path, source) {
		return remediationGenericEnvelope(path, source)
	}
	if !remediationStructuredLanguage(path) {
		return "", "", "", false
	}
	contract, valid := parseRemediationJSContract(source)
	if !valid {
		return "", "", "", false
	}
	root := -1
	for index, callable := range contract.callables {
		if callable.parent < 0 {
			if root >= 0 {
				return "", "", "", false
			}
			root = index
		}
	}
	if root < 0 {
		return "", "", "", false
	}
	callable := contract.callables[root]
	if callable.start != 0 || contract.tokens[callable.body].text != "{" {
		return "", "", "", false
	}
	for _, token := range contract.tokens[callable.end+1:] {
		if token.text != ";" {
			return "", "", "", false
		}
	}
	open, close := contract.tokens[callable.body], contract.tokens[callable.end]
	return source[:open.end], source[open.end:close.start], source[close.start:], true
}

func parseRemediationJSContract(code string) (remediationJSContract, bool) {
	var contract remediationJSContract
	if strings.TrimSpace(code) == "" || len(code) > 256<<10 {
		return contract, false
	}
	tokens, ok := lexRemediationJS(code, 0)
	if !ok || len(tokens) == 0 {
		return contract, false
	}
	contract.tokens = tokens
	last := tokens[len(tokens)-1].text
	switch last {
	case "=", "=>", ".", "?.", ",", ":", "+", "-", "*", "/", "&&", "||", "??", "return", "throw", "const", "let", "var", "function", "import", "export", "...":
		return contract, false
	}
	for index, token := range tokens {
		if token.text == "function" {
			at, generator := index+1, false
			if at < len(tokens) && tokens[at].text == "*" {
				generator, at = true, at+1
			}
			name := ""
			if at < len(tokens) && tokens[at].kind == "identifier" {
				name, at = tokens[at].text, at+1
			}
			if at >= len(tokens) || tokens[at].text != "(" || tokens[at].pair < 0 {
				return contract, false
			}
			body := tokens[at].pair + 1
			if body >= len(tokens) || tokens[body].text != "{" || tokens[body].pair < 0 {
				return contract, false
			}
			start := remediationJSDeclarationStart(tokens, index)
			identity := remediationJSCallableBinding(tokens, start, index, name)
			async := index > 0 && tokens[index-1].text == "async"
			contract.callables = append(contract.callables, remediationJSCallable{start: start, body: body, end: tokens[body].pair, identity: identity, signature: remediationJSSignature(tokens, at, tokens[at].pair, async, generator), generator: generator, parent: -1})
		}
		if token.text == "=>" {
			paramsEnd := index - 1
			if paramsEnd < 0 {
				return contract, false
			}
			paramsStart := paramsEnd
			if tokens[paramsEnd].text == ")" {
				paramsStart = tokens[paramsEnd].pair
			} else if tokens[paramsEnd].kind != "identifier" {
				return contract, false
			}
			if paramsStart < 0 || index+1 >= len(tokens) {
				return contract, false
			}
			body, end := index+1, index+1
			if tokens[body].text == "{" {
				end = tokens[body].pair
			} else {
				end = remediationJSExpressionEnd(tokens, body, tokens[index].parent)
			}
			if end < body {
				return contract, false
			}
			start := remediationJSDeclarationStart(tokens, paramsStart)
			async := paramsStart > 0 && tokens[paramsStart-1].text == "async"
			contract.callables = append(contract.callables, remediationJSCallable{start: start, body: body, end: end, identity: remediationJSCallableBinding(tokens, start, paramsStart, ""), signature: remediationJSSignature(tokens, paramsStart, paramsEnd, async, false), returns: tokens[body].text != "{", parent: -1})
		}
		// Object/class shorthand methods have a parameter list immediately before
		// their body. Control statements and ordinary calls are not declarations.
		if token.text == "{" && index > 0 && tokens[index-1].text == ")" {
			params := tokens[index-1].pair
			if params <= 0 || tokens[params-1].kind != "identifier" || remediationJSControlWord(tokens[params-1].text) {
				continue
			}
			name := tokens[params-1].text
			if params >= 2 && tokens[params-2].text == "function" || params >= 3 && tokens[params-2].text == "*" && tokens[params-3].text == "function" {
				continue
			}
			start := remediationJSDeclarationStart(tokens, params-1)
			prefix := remediationJSTokens(tokens, start, params-1)
			if strings.Contains(prefix, "=") || strings.Contains(prefix, ".") || strings.Contains(prefix, "return") || strings.Contains(prefix, "new") {
				continue
			}
			async := params >= 2 && tokens[params-2].text == "async"
			generator := params >= 2 && tokens[params-2].text == "*"
			contract.callables = append(contract.callables, remediationJSCallable{start: start, body: index, end: token.pair, identity: "method:" + name, signature: remediationJSSignature(tokens, params, index-1, async, generator), generator: generator, parent: -1})
		}
	}
	sort.Slice(contract.callables, func(i, j int) bool { return contract.callables[i].body < contract.callables[j].body })
	for index := range contract.callables {
		callable := &contract.callables[index]
		for parent := index - 1; parent >= 0; parent-- {
			candidate := contract.callables[parent]
			if candidate.body < callable.body && candidate.end > callable.end {
				callable.parent = parent
				callable.identity = candidate.identity + "/" + callable.identity
				break
			}
		}
		if tokens[callable.body].text == "{" {
			for at := callable.body + 1; at < callable.end; at++ {
				insideChild := false
				for _, child := range contract.callables[index+1:] {
					if child.body < at && child.end >= at {
						insideChild = true
						break
					}
				}
				if !insideChild && tokens[at].text == "return" {
					callable.returns = true
				}
			}
		}
	}
	for index, token := range tokens {
		if token.parent >= 0 {
			continue
		}
		if token.text == "return" || token.text == "else" || token.text == "catch" || token.text == "finally" {
			return contract, false
		}
		if token.text == "const" || token.text == "let" || token.text == "var" || token.text == "class" {
			end := index + 1
			for end < len(tokens) && tokens[end].text != "=" && tokens[end].text != ";" && tokens[end].text != "{" {
				if tokens[end].pair > end {
					end = tokens[end].pair + 1
				} else {
					end++
				}
			}
			if token.text != "class" && end < len(tokens) && tokens[end].text == "{" && end == index+1 {
				end = tokens[end].pair + 1
			}
			if end > index+1 {
				contract.bindings = append(contract.bindings, "binding:"+remediationJSTokens(tokens, index+1, end-1))
			}
		}
		if token.text == "function" {
			at := index + 1
			if at < len(tokens) && tokens[at].text == "*" {
				at++
			}
			if at < len(tokens) && tokens[at].kind == "identifier" {
				contract.bindings = append(contract.bindings, "binding:"+tokens[at].text)
			}
		}
		if token.text == "module" && index+2 < len(tokens) && tokens[index+1].text == "." && tokens[index+2].text == "exports" || token.text == "exports" {
			end := remediationJSExpressionEnd(tokens, index, -1)
			if end >= index {
				contract.exports = append(contract.exports, remediationJSModuleSkeleton(tokens, contract.callables, index, end))
			}
		}
		if token.text == "export" {
			if index+1 < len(tokens) && (tokens[index+1].text == "const" || tokens[index+1].text == "let" || tokens[index+1].text == "var" || tokens[index+1].text == "function" || tokens[index+1].text == "async") {
				contract.exports = append(contract.exports, "export:"+remediationJSExportBinding(tokens, index+1))
			} else {
				end := remediationJSExpressionEnd(tokens, index, -1)
				contract.exports = append(contract.exports, remediationJSModuleSkeleton(tokens, contract.callables, index, end))
			}
		}
		// Standalone module calls carry stable entry identity, including route
		// literals and argument bindings; object option contents remain repairable.
		statementStart := index == 0 || tokens[index-1].text == ";" || tokens[index-1].text == "}"
		if statementStart && token.text == "from" && index > 0 && tokens[index-1].text == "}" {
			for at := tokens[index-1].pair - 1; at >= 0 && tokens[at].text != ";"; at-- {
				if tokens[at].text == "import" || tokens[at].text == "export" {
					statementStart = false
					break
				}
			}
		}
		if index > 0 && tokens[index-1].text == ")" && strings.Contains(code[tokens[index-1].end:token.start], "\n") {
			statementStart = true // semicolon insertion after a complete call
		}
		if token.kind == "identifier" && statementStart {
			at := index + 1
			for at+1 < len(tokens) && tokens[at].text == "." && tokens[at+1].kind == "identifier" {
				at += 2
			}
			// Source envelopes do not admit an explanatory paragraph after the
			// replacement. Non-declaration statements need an expression operator.
			declaration := false
			switch token.text {
			case "const", "let", "var", "function", "class", "import", "export", "async", "if", "for", "while", "switch", "try", "do", "throw", "await", "new", "interface", "type", "enum", "declare":
				declaration = true
			}
			if !declaration && (at >= len(tokens) || tokens[at].text != "(" && tokens[at].text != "=" && tokens[at].text != "[" && tokens[at].text != "?." && tokens[at].text != "++" && tokens[at].text != "--") {
				return contract, false
			}
			if at < len(tokens) && tokens[at].text == "(" && tokens[at].pair > at {
				contract.entries = append(contract.entries, remediationJSModuleSkeleton(tokens, contract.callables, index, tokens[at].pair))
			}
		}
	}
	if len(contract.callables) == 0 && len(contract.bindings) == 0 && len(contract.exports) == 0 {
		return contract, false
	}
	sort.Strings(contract.bindings)
	sort.Strings(contract.exports)
	sort.Strings(contract.entries)
	return contract, true
}

func remediationJSExportBinding(tokens []remediationJSToken, at int) string {
	for at < len(tokens) && (tokens[at].text == "const" || tokens[at].text == "let" || tokens[at].text == "var" || tokens[at].text == "async" || tokens[at].text == "function" || tokens[at].text == "*") {
		at++
	}
	if at < len(tokens) {
		return tokens[at].text
	}
	return ""
}

func remediationJSExpressionEnd(tokens []remediationJSToken, start, parent int) int {
	end := start - 1
	for at := start; at < len(tokens); at++ {
		if tokens[at].parent == parent && (tokens[at].text == ";" || tokens[at].text == ",") || tokens[at].parent < parent {
			break
		}
		if tokens[at].pair >= 0 && tokens[at].pair < at && tokens[at].pair == parent {
			break
		}
		if tokens[at].pair > at {
			at = tokens[at].pair
		}
		end = at
	}
	return end
}

func remediationJSDeclarationStart(tokens []remediationJSToken, at int) int {
	start := at
	for start > 0 {
		previous := tokens[start-1]
		if previous.text == ";" || previous.text == "{" || previous.text == "(" || previous.text == "," || previous.text == ":" {
			break
		}
		if previous.pair >= 0 && previous.pair < start-1 {
			start = previous.pair
		} else {
			start--
		}
	}
	return start
}

func remediationJSCallableBinding(tokens []remediationJSToken, start, marker int, name string) string {
	for at := marker - 1; at >= start; at-- {
		if tokens[at].text == "=" {
			left := start
			if tokens[left].text == "const" || tokens[left].text == "let" || tokens[left].text == "var" || tokens[left].text == "export" {
				left++
			}
			return "binding:" + remediationJSTokens(tokens, left, at-1)
		}
	}
	if name != "" {
		return "binding:" + name
	}
	if start > 0 && tokens[start-1].text == ":" && start >= 2 {
		return "property:" + tokens[start-2].text
	}
	if start < marker && tokens[start].text == "return" {
		return "returned"
	}
	parent := tokens[marker].parent
	if parent >= 0 && tokens[parent].text == "(" {
		callStart := parent - 1
		for callStart > 1 && tokens[callStart-1].text == "." {
			callStart -= 2
		}
		if callStart >= 0 {
			return "callback:" + remediationJSTokens(tokens, callStart, parent-1) + ":" + remediationJSTokens(tokens, parent+1, start-1)
		}
	}
	return "anonymous"
}

func remediationJSSignature(tokens []remediationJSToken, start, end int, async, generator bool) string {
	params := remediationJSTokens(tokens, start, end)
	if tokens[start].text != "(" {
		params = "(" + params + ")"
	}
	mode := "sync:"
	if async {
		mode = "async:"
	}
	if generator {
		mode += "generator:"
	}
	return mode + params
}

func remediationJSTokens(tokens []remediationJSToken, start, end int) string {
	if start < 0 || end < start || end >= len(tokens) {
		return ""
	}
	var parts []string
	for _, token := range tokens[start : end+1] {
		parts = append(parts, token.text)
	}
	return strings.Join(parts, "\x00")
}

func remediationJSModuleSkeleton(tokens []remediationJSToken, callables []remediationJSCallable, start, end int) string {
	var parts []string
	for at := start; at <= end && at < len(tokens); at++ {
		replaced := false
		for _, callable := range callables {
			if callable.start == at && callable.end <= end {
				parts = append(parts, "callable:"+callable.signature)
				at, replaced = callable.end, true
				break
			}
		}
		if replaced {
			continue
		}
		if tokens[at].text == "{" && tokens[at].pair > at {
			parts = append(parts, "{options}")
			at = tokens[at].pair
			continue
		}
		parts = append(parts, tokens[at].text)
	}
	return strings.Join(parts, "\x00")
}

func remediationJSControlWord(word string) bool {
	switch word {
	case "if", "for", "while", "switch", "catch", "with", "function":
		return true
	}
	return false
}

func lexRemediationJS(code string, depth int) ([]remediationJSToken, bool) {
	if depth > 32 {
		return nil, false
	}
	var tokens []remediationJSToken
	var stack []int
	for at := 0; at < len(code); {
		c := code[at]
		if c <= ' ' {
			at++
			continue
		}
		if c == '/' && at+1 < len(code) && code[at+1] == '/' {
			for at < len(code) && code[at] != '\n' {
				at++
			}
			continue
		}
		if c == '/' && at+1 < len(code) && code[at+1] == '*' {
			end := strings.Index(code[at+2:], "*/")
			if end < 0 {
				return nil, false
			}
			at += end + 4
			continue
		}
		start, kind := at, "symbol"
		if c == '\'' || c == '"' || c == '`' {
			end, ok := remediationJSQuotedEnd(code, at, depth)
			if !ok {
				return nil, false
			}
			at, kind = end, "literal"
		} else if c == '/' && remediationJSRegexAllowed(tokens) {
			end, ok := remediationJSRegexEnd(code, at)
			if !ok {
				return nil, false
			}
			at, kind = end, "literal"
		} else if remediationJSIdentifierByte(c) {
			kind = "identifier"
			at++
			for at < len(code) && (remediationJSIdentifierByte(code[at]) || code[at] >= '0' && code[at] <= '9') {
				at++
			}
		} else if c >= '0' && c <= '9' {
			kind = "number"
			at++
			for at < len(code) && (remediationJSIdentifierByte(code[at]) || code[at] >= '0' && code[at] <= '9' || code[at] == '.' || (code[at] == '+' || code[at] == '-') && at > start && (code[at-1] == 'e' || code[at-1] == 'E')) {
				at++
			}
		} else {
			at++
			for _, operator := range []string{"...", "===", "!==", ">>>", "**=", "=>", "==", "!=", ">=", "<=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "**", "<<", ">>"} {
				if strings.HasPrefix(code[start:], operator) {
					at = start + len(operator)
					break
				}
			}
		}
		parent := -1
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		token := remediationJSToken{text: code[start:at], kind: kind, start: start, end: at, pair: -1, parent: parent}
		index := len(tokens)
		tokens = append(tokens, token)
		if kind != "symbol" {
			continue
		}
		switch token.text {
		case "(", "[", "{":
			stack = append(stack, index)
		case ")", "]", "}":
			if len(stack) == 0 {
				return nil, false
			}
			open := stack[len(stack)-1]
			if tokens[open].text+token.text != "()" && tokens[open].text+token.text != "[]" && tokens[open].text+token.text != "{}" {
				return nil, false
			}
			tokens[open].pair, tokens[index].pair = index, open
			stack = stack[:len(stack)-1]
		}
	}
	return tokens, len(stack) == 0
}

func remediationJSIdentifierByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$' || c >= 128
}

func remediationJSRegexAllowed(tokens []remediationJSToken) bool {
	if len(tokens) == 0 {
		return true
	}
	switch tokens[len(tokens)-1].text {
	case "(", "[", "{", "=", ":", ",", ";", "return", "=>", "!", "~", "&&", "||", "??", "?", "case", "throw", "yield", "await", "void", "typeof", "delete", "in", "of", "instanceof", "==", "===", "!=", "!==", "+", "-", "*", "%", "&", "|", "^", "+=", "-=", "*=", "/=":
		return true
	case ")":
		open := tokens[len(tokens)-1].pair
		return open > 0 && remediationJSControlWord(tokens[open-1].text)
	}
	return false
}

func remediationJSRegexEnd(code string, at int) (int, bool) {
	class := false
	for at++; at < len(code); at++ {
		if code[at] == '\\' {
			at++
			continue
		}
		if code[at] == '\n' || code[at] == '\r' {
			return 0, false
		}
		if code[at] == '[' {
			class = true
		}
		if code[at] == ']' {
			class = false
		}
		if code[at] == '/' && !class {
			at++
			for at < len(code) && remediationJSIdentifierByte(code[at]) {
				at++
			}
			return at, true
		}
	}
	return 0, false
}

func remediationJSQuotedEnd(code string, start, depth int) (int, bool) {
	if depth > 32 {
		return 0, false
	}
	quote := code[start]
	for at := start + 1; at < len(code); at++ {
		if code[at] == '\\' {
			at++
			continue
		}
		if code[at] == quote {
			return at + 1, true
		}
		if quote != '`' && (code[at] == '\n' || code[at] == '\r') {
			return 0, false
		}
		if quote == '`' && code[at] == '$' && at+1 < len(code) && code[at+1] == '{' {
			end, ok := remediationJSTemplateExpressionEnd(code, at+2, depth+1)
			if !ok {
				return 0, false
			}
			at = end
		}
	}
	return 0, false
}

func remediationJSTemplateExpressionEnd(code string, start, depth int) (int, bool) {
	braces := 0
	for at := start; at < len(code); at++ {
		if code[at] == '\'' || code[at] == '"' || code[at] == '`' {
			end, ok := remediationJSQuotedEnd(code, at, depth)
			if !ok {
				return 0, false
			}
			at = end - 1
		} else if code[at] == '{' {
			braces++
		} else if code[at] == '}' {
			if braces == 0 {
				_, ok := lexRemediationJS(code[start:at], depth)
				return at, ok && strings.TrimSpace(code[start:at]) != ""
			}
			braces--
		}
	}
	return 0, false
}
