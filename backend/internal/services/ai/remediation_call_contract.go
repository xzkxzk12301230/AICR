package ai

import "fmt"

// Reject newly invented bare helper calls. This is a source-bound presentation
// guard, not a type checker or proof that a dependency/patch compiles.
func remediationNewCallReason(source RemediationSource, replacement string) string {
	known := map[string]bool{}
	for _, code := range append([]string{source.Code}, source.SupportingCode...) {
		tokens, _ := lexRemediationJS(code, 0)
		for _, token := range tokens {
			if token.kind == "identifier" {
				known[token.text] = true
			}
		}
	}
	for _, name := range []string{"require", "Object", "Array", "String", "Number", "Boolean", "BigInt", "Symbol", "RegExp", "Date", "Error", "TypeError", "RangeError", "SyntaxError", "URIError", "ReferenceError", "AggregateError", "Set", "Map", "WeakSet", "WeakMap", "Promise", "Proxy", "URL", "URLSearchParams", "Buffer", "Uint8Array", "ArrayBuffer", "DataView", "parseInt", "parseFloat", "isNaN", "isFinite", "encodeURI", "encodeURIComponent", "decodeURI", "decodeURIComponent", "setTimeout", "clearTimeout", "setInterval", "clearInterval", "setImmediate", "clearImmediate", "queueMicrotask", "fetch", "AbortController", "AbortSignal", "Response", "Request", "Headers", "structuredClone"} {
		known[name] = true
	}
	contract, valid := parseRemediationJSContract(replacement)
	if !valid {
		return ""
	} // handled by the complete-envelope guard
	tokens := contract.tokens
	for _, callable := range contract.callables {
		// Parameters of new self-contained helper functions are local bindings.
		for at := callable.start; at < callable.body; at++ {
			if tokens[at].text == "=>" && at > 0 && tokens[at-1].kind == "identifier" {
				known[tokens[at-1].text] = true
			}
			if tokens[at].text == "(" && tokens[at].pair > at && tokens[at].pair < callable.body {
				for _, token := range tokens[at+1 : tokens[at].pair] {
					if token.kind == "identifier" {
						known[token.text] = true
					}
				}
			}
		}
	}
	for index, token := range tokens {
		switch token.text {
		case "function", "class":
			at := index + 1
			if at < len(tokens) && tokens[at].text == "*" {
				at++
			}
			if at < len(tokens) && tokens[at].kind == "identifier" {
				known[tokens[at].text] = true
			}
		case "import":
			for at := index + 1; at < len(tokens) && tokens[at].text != "from" && tokens[at].text != ";"; at++ {
				if tokens[at].kind == "identifier" {
					known[tokens[at].text] = true
				}
			}
		case "const", "let", "var":
			binding := true
			for at := index + 1; at < len(tokens); at++ {
				current := tokens[at]
				if current.parent == token.parent && current.text == ";" {
					break
				}
				if binding && current.kind == "identifier" {
					known[current.text] = true
					binding = false
				}
				if binding && (current.text == "{" || current.text == "[") && current.pair > at {
					for _, declared := range tokens[at+1 : current.pair] {
						if declared.kind == "identifier" {
							known[declared.text] = true
						}
					}
					binding = false
				}
				if current.pair > at {
					at = current.pair
				}
				if current.parent == token.parent && current.text == "," {
					binding = true
				}
			}
		}
	}
	for index, token := range tokens {
		if token.kind != "identifier" || index+1 >= len(tokens) || tokens[index+1].text != "(" || known[token.text] {
			continue
		}
		if index > 0 && (tokens[index-1].text == "." || tokens[index-1].text == "?.") {
			continue
		}
		if remediationJSControlWord(token.text) || token.text == "super" || token.text == "import" {
			continue
		}
		declaration := false
		for _, callable := range contract.callables {
			if callable.body == tokens[index+1].pair+1 {
				declaration = true
				break
			}
		}
		if !declaration {
			return fmt.Sprintf("新增调用 %s 未在扫描源码中找到，也未在替换代码中定义或导入；请提供自包含实现或补齐项目 API 源码。", token.text)
		}
	}
	return ""
}
