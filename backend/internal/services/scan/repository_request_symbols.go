package scan

import (
	"strings"
	"unicode"

	"github.com/aicr/platform/internal/services/ai"
)

// Run before canonicalEvidenceRequest: that compatibility normalizer may strip
// an unresolved source symbol at line 1. Missing entries must remain part of
// the lookup result even if surrounding file context can subsequently be read.
func (r *repositoryEvidenceResolver) normalizeEvidenceRequestSymbols(requests []ai.EvidenceRequest) (normalized []ai.EvidenceRequest, missing, feedback []string) {
	for _, request := range requests {
		if request.Kind == "source" && request.Line > 0 && request.EndLine >= request.Line {
			normalized = append(normalized, request)
			continue
		}
		parts, valid := splitEvidenceRequestSymbols(request.Symbol)
		if !valid {
			normalized = append(normalized, request)
			if r.javaEvidenceRequestScope(request, javaEvidenceCallable{}) {
				missing = appendUniqueString(missing, "invalid_request_symbols:"+request.Symbol)
			}
			continue
		}
		if len(parts) > 1 {
			methodList := true
			for _, part := range parts {
				_, callable := parseJavaEvidenceCallable(part)
				methodList = methodList && (callable || r.index != nil && r.index.methods[part] != nil)
			}
			if !methodList {
				// Framework abilities such as can:vault-editor,vault carry an
				// object argument. Their comma is not a list of method targets.
				normalized = append(normalized, request)
				continue
			}
		}
		for _, symbol := range parts {
			q := request
			q.Symbol = symbol
			if len(r.memberDeclarationEvidence(q)) > 0 {
				normalized = append(normalized, q)
				continue
			}
			bound, issue, note, handled := r.bindJavaEvidenceSymbol(q)
			if handled {
				if issue != "" {
					missing = appendUniqueString(missing, issue)
				} else {
					q = bound
					feedback = appendUniqueString(feedback, firstNonEmpty(note, "已按所选 Java 类与精确方法参数定位真实声明："+q.Symbol+"；声明定位不证明调用或防护有效。"))
				}
			}
			normalized = append(normalized, q)
		}
	}
	return
}

// Only commas between complete target expressions separate requests. Generic
// arguments and callable parameters are part of one declaration identity.
func splitEvidenceRequestSymbols(symbol string) ([]string, bool) {
	paren, bracket, angle, start := 0, 0, 0, 0
	var parts []string
	for i, ch := range symbol {
		switch ch {
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			bracket++
		case ']':
			bracket--
		case '<':
			angle++
		case '>':
			angle--
		case ',':
			if paren == 0 && bracket == 0 && angle == 0 {
				part := strings.TrimSpace(symbol[start:i])
				if part == "" {
					return []string{symbol}, false
				}
				parts = append(parts, part)
				start = i + 1
			}
		}
		if paren < 0 || bracket < 0 || angle < 0 {
			return []string{symbol}, false
		}
	}
	if paren != 0 || bracket != 0 || angle != 0 {
		return []string{symbol}, false
	}
	last := strings.TrimSpace(symbol[start:])
	if len(parts) > 0 && last == "" {
		return []string{symbol}, false
	}
	return append(parts, last), true
}

type javaEvidenceCallable struct {
	class, method string
	params        []string
	signature     bool
}

func parseJavaEvidenceCallable(symbol string) (javaEvidenceCallable, bool) {
	var callable javaEvidenceCallable
	symbol = strings.TrimSpace(symbol)
	if open := strings.IndexByte(symbol, '('); open >= 0 {
		if !strings.HasSuffix(symbol, ")") || strings.Contains(symbol[open+1:len(symbol)-1], "(") {
			return callable, false
		}
		parameters := symbol[open+1 : len(symbol)-1]
		if strings.TrimSpace(parameters) != "" {
			var valid bool
			callable.params, valid = splitEvidenceRequestSymbols(parameters)
			if !valid {
				return callable, false
			}
		}
		callable.signature = true
		symbol = strings.TrimSpace(symbol[:open])
	}
	separator, width := strings.LastIndexByte(symbol, '#'), 1
	if separator < 0 {
		separator = strings.LastIndex(symbol, "::")
		width = 2
	}
	if separator < 0 {
		separator = strings.LastIndexByte(symbol, '.')
		width = 1
	}
	if separator >= 0 {
		callable.class, callable.method = symbol[:separator], symbol[separator+width:]
	} else {
		callable.method = symbol
	}
	if !javaEvidenceIdentifier(callable.method) {
		return callable, false
	}
	for _, part := range strings.Split(callable.class, ".") {
		if callable.class != "" && !javaEvidenceIdentifier(part) {
			return callable, false
		}
	}
	return callable, true
}

func javaEvidenceIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for i, ch := range value {
		if ch != '_' && ch != '$' && !unicode.IsLetter(ch) && (i == 0 || !unicode.IsDigit(ch)) {
			return false
		}
	}
	return true
}

// bindJavaEvidenceSymbol returns the bound request, a gap, an optional note
// that replaces the default binding feedback, and whether it handled q.
func (r *repositoryEvidenceResolver) bindJavaEvidenceSymbol(q ai.EvidenceRequest) (ai.EvidenceRequest, string, string, bool) {
	if r == nil || r.index == nil || strings.TrimSpace(q.Symbol) == "" || (q.Kind == "source" && q.Line > 0 && q.EndLine >= q.Line) {
		return q, "", "", false // Host continuation scope is never reinterpreted.
	}
	scope := ""
	if strings.TrimSpace(q.FilePath) != "" {
		scope = normalizeRelativePath(q.FilePath)
	}
	selectedPath := func(path string) bool {
		if _, selected := r.allowed[normalizeRelativePath(path)]; !selected {
			return false
		}
		return scope == "" || path == scope || strings.HasPrefix(path, strings.TrimSuffix(scope, "/")+"/")
	}
	if _, selected := r.allowed[scope]; selected && (q.Symbol == q.FilePath || strings.HasSuffix(scope, "/"+q.Symbol) || scope == q.Symbol) {
		return q, "", "", false // A filename is a source scope, not a method name.
	}
	// Existing host IDs already contain exact class, signature and source path.
	if method := r.index.methods[q.Symbol]; method != nil && method.class.source.language == "java" && selectedPath(method.class.source.path) {
		q.FilePath = method.class.source.path
		q.Line, q.EndLine = 0, 0
		return q, "", "", true
	}
	callable, valid := parseJavaEvidenceCallable(q.Symbol)
	if !valid {
		if (q.Kind == "service_callee" || strings.Contains(q.Symbol, "#") || strings.Contains(q.Symbol, "::")) && r.javaEvidenceRequestScope(q, callable) {
			return q, "local_lookup_unresolved:" + q.Kind + ":" + q.Symbol + ":" + q.FilePath, "", true
		}
		return q, "", "", false
	}
	// A bare global name asks for all real selected declarations, not a unique
	// callable binding. Existing window/continuation logic owns that retrieval.
	_, exactSelectedPath := r.allowed[scope]
	if callable.class == "" && !callable.signature && (scope == "" || !exactSelectedPath && !strings.HasSuffix(strings.ToLower(scope), ".java")) {
		return q, "", "", false
	}
	if !r.javaEvidenceRequestScope(q, callable) {
		return q, "", "", false
	}
	if !callable.signature {
		for path, source := range r.index.sources {
			if source.language != "java" || !selectedPath(path) {
				continue
			}
			for _, class := range source.classes {
				if q.Symbol == class.name || q.Symbol == class.qualified {
					return q, "", "", false // Preserve existing whole-class evidence lookup.
				}
			}
		}
	}
	var methods, folded []*semanticMethod
	for _, method := range r.index.sortedMethods() {
		if method.class.source.language != "java" || !selectedPath(method.class.source.path) {
			continue
		}
		classExact := callable.class == "" || callable.class == method.class.name || callable.class == method.class.qualified
		classFolded := callable.class == "" || strings.EqualFold(callable.class, method.class.name) || strings.EqualFold(callable.class, method.class.qualified)
		if classExact && method.name == callable.method {
			methods = append(methods, method)
		}
		if classFolded && strings.EqualFold(method.name, callable.method) {
			folded = append(folded, method)
		}
	}
	if len(methods) == 0 && len(folded) == 0 && !callable.signature && !strings.Contains(q.Symbol, "#") && !strings.Contains(q.Symbol, "::") {
		// Bare names, receiver.member and class labels can still be corrected
		// by inherited/bound-call or same-module navigation, including exact
		// unindexed anonymous declarations. No unique binding is asserted here.
		return q, "", "", false
	}
	issue := "local_lookup_unresolved:" + q.Kind + ":" + q.Symbol + ":" + q.FilePath
	if len(methods) == 0 {
		// Case-insensitive spelling is a compatibility repair, never priority
		// over an exact declaration and never permission to pick a collision.
		spellings := map[string]bool{}
		for _, method := range folded {
			spellings[method.class.qualified+"#"+method.name] = true
		}
		if len(spellings) > 1 {
			return q, "ambiguous_java_declaration:" + q.Symbol + ":" + q.FilePath, "", true
		}
		methods = folded
	}
	if len(methods) == 0 {
		if class := r.implicitJavaConstructor(callable, selectedPath); class != nil {
			// JavaSecurity AES declares no constructor; on 2026-10-16
			// AES#AES() stayed "unresolved" although the class was delivered.
			q.Symbol, q.FilePath, q.Line, q.EndLine = class.qualified, class.source.path, 0, 0
			return q, "", class.qualified + " 没有显式声明构造方法：Java 使用隐式无参构造方法，构造时只执行字段初始化和初始化块；已提供该类源码。", true
		}
		return q, issue, "", true
	}
	classes := map[*semanticClass]bool{}
	for _, method := range methods {
		classes[method.class] = true
	}
	if len(classes) != 1 {
		return q, "ambiguous_java_declaration:" + q.Symbol + ":" + q.FilePath, "", true
	}
	var matches []*semanticMethod
	for _, method := range methods {
		if callable.signature && !javaEvidenceParametersMatch(callable.params, method) {
			continue
		}
		matches = append(matches, method)
	}
	note := ""
	if len(matches) == 0 && callable.signature && len(callable.params) == 0 && len(methods) == 1 {
		// "encrypt()" names the method, not a zero-argument overload, when the
		// class has only one encrypt (WebSecurityConfig#configureGlobal()).
		matches = methods
		note = "请求中的空括号按方法名处理：该类只有一个 " + methods[0].name + "，已定位真实声明：" + methods[0].id + "；声明定位不证明调用或防护有效。"
	}
	if len(matches) == 0 {
		return q, issue, "", true
	}
	if len(matches) != 1 {
		return q, "ambiguous_java_declaration:" + q.Symbol + ":" + q.FilePath, "", true
	}
	q.Symbol, q.FilePath = matches[0].id, matches[0].class.source.path
	q.Line, q.EndLine = 0, 0 // A method identity has its host-owned coordinates.
	return q, "", note, true
}

// implicitJavaConstructor is the one selected class a no-argument
// constructor request names when the class declares no constructor at all.
func (r *repositoryEvidenceResolver) implicitJavaConstructor(callable javaEvidenceCallable, selectedPath func(string) bool) *semanticClass {
	if len(callable.params) != 0 || callable.class == "" {
		return nil
	}
	var found *semanticClass
	for path, source := range r.index.sources {
		if source.language != "java" || !selectedPath(path) {
			continue
		}
		for _, class := range source.classes {
			if class.name != callable.method || callable.class != class.name && callable.class != class.qualified {
				continue
			}
			for _, method := range class.methods {
				if method.name == class.name {
					return nil // declared constructors are bound above
				}
			}
			if found != nil {
				return nil
			}
			found = class
		}
	}
	return found
}

// # and :: are shared by PHP/framework symbols. Java ownership needs an
// actual selected Java path/class, not punctuation alone. Unknown methods on
// that real Java scope still remain explicit gaps.
func (r *repositoryEvidenceResolver) javaEvidenceRequestScope(q ai.EvidenceRequest, callable javaEvidenceCallable) bool {
	if r == nil || r.index == nil {
		return false
	}
	scope := ""
	if strings.TrimSpace(q.FilePath) != "" {
		scope = normalizeRelativePath(q.FilePath)
		if source := r.index.sources[scope]; source != nil {
			return source.language == "java"
		}
		if strings.HasSuffix(strings.ToLower(scope), ".java") {
			return true // Unknown/unselected Java paths must not lose their target.
		}
	}
	class := callable.class
	if class == "" {
		prefix := strings.SplitN(q.Symbol, "(", 2)[0]
		if separator := strings.LastIndexAny(prefix, "#."); separator >= 0 {
			class = prefix[:separator]
		} else if separator = strings.LastIndex(prefix, "::"); separator >= 0 {
			class = prefix[:separator]
		}
	}
	// A same-named PHP declaration is not a Java target just because another
	// selected module also contains a Java class. Leave cross-language matches
	// to the original resolver rather than selecting one language arbitrarily.
	for path, source := range r.index.sources {
		if source.language == "java" || scope != "" && path != scope && !strings.HasPrefix(path, strings.TrimSuffix(scope, "/")+"/") {
			continue
		}
		if _, selected := r.allowed[path]; !selected {
			continue
		}
		for _, actual := range source.classes {
			if class != "" && !strings.EqualFold(class, actual.name) && !strings.EqualFold(class, actual.qualified) {
				continue
			}
			for _, method := range actual.methods {
				if strings.EqualFold(callable.method, method.name) {
					return false
				}
			}
		}
	}
	for path, source := range r.index.sources {
		if source.language != "java" || scope != "" && path != scope && !strings.HasPrefix(path, strings.TrimSuffix(scope, "/")+"/") {
			continue
		}
		if _, selected := r.allowed[path]; !selected {
			continue
		}
		for _, actual := range source.classes {
			if class != "" && (strings.EqualFold(class, actual.name) || strings.EqualFold(class, actual.qualified)) {
				return true
			}
			if class == "" {
				for _, method := range actual.methods {
					if strings.EqualFold(callable.method, method.name) {
						return true
					}
				}
			}
		}
	}
	return false
}

func javaEvidenceParametersMatch(parameters []string, method *semanticMethod) bool {
	if len(parameters) != len(method.params) {
		return false
	}
	for i, requested := range parameters {
		actual := javaEvidenceMethodParameterType(method, i)
		requestedType, requestedOK := javaEvidenceType(requested, method.class.source)
		actualType, actualOK := javaEvidenceType(actual, method.class.source)
		if !requestedOK || !actualOK || requestedType != actualType {
			return false
		}
	}
	return true
}

func javaEvidenceMethodParameterType(method *semanticMethod, parameter int) string {
	actual := method.params[parameter].Type
	tokens := method.class.source.tokens
	for i := method.start; i <= method.end && i < len(tokens)-1; i++ {
		if tokens[i].text != method.name || tokens[i+1].text != "(" || tokens[i+1].pair <= i+1 {
			continue
		}
		bounds := semanticTokenArguments(tokens, i+2, tokens[i+1].pair, true)
		if len(bounds) != len(method.params) {
			return "" // An incomplete parse cannot establish an exact signature.
		}
		b := bounds[parameter]
		name := -1
		for j := b[0]; j < b[1]; j++ {
			if tokens[j].text == method.params[parameter].Name {
				name = j
			}
		}
		if name < 0 {
			return ""
		}
		// Java also permits dimensions after the parameter identifier. The
		// shared index's Type omits these; preserve them for exact binding.
		for j := name + 1; j+1 < b[1] && tokens[j].text == "[" && tokens[j+1].text == "]"; j += 2 {
			actual += "[]"
		}
		if semanticContains(tokens[b[0]:b[1]], "...") {
			actual += "[]"
		}
		return actual
	}
	return ""
}

// Compare declaration types, not assignability. Array rank and generic shape
// are retained; a char parameter must never bind the char[] overload.
func javaEvidenceType(value string, source *semanticSource) (string, bool) {
	value = strings.Join(strings.Fields(value), "")
	value = strings.ReplaceAll(value, "...", "[]")
	dimensions := ""
	for strings.HasSuffix(value, "[]") {
		dimensions += "[]"
		value = strings.TrimSuffix(value, "[]")
	}
	generic := ""
	if open := strings.IndexByte(value, '<'); open >= 0 {
		if !strings.HasSuffix(value, ">") {
			return "", false
		}
		parts, valid := splitEvidenceRequestSymbols(value[open+1 : len(value)-1])
		if !valid {
			return "", false
		}
		for i, part := range parts {
			var ok bool
			parts[i], ok = javaEvidenceType(part, source)
			if !ok {
				return "", false
			}
		}
		generic = "<" + strings.Join(parts, ",") + ">"
		value = value[:open]
	}
	for _, part := range strings.Split(value, ".") {
		if !javaEvidenceIdentifier(part) {
			return "", false
		}
	}
	first := strings.SplitN(value, ".", 2)[0]
	if imported := source.imports[first]; imported != "" {
		value = imported + strings.TrimPrefix(value, first)
	} else if !strings.Contains(value, ".") {
		switch value {
		case "byte", "short", "int", "long", "float", "double", "char", "boolean", "void":
		case "String", "Object", "Boolean", "Byte", "Character", "Short", "Integer", "Long", "Float", "Double", "Number", "Class", "Exception", "Throwable":
			value = "java.lang." + value
		default:
			if source.namespace != "" {
				value = source.namespace + "." + value
			}
		}
	}
	return value + generic + dimensions, true
}
