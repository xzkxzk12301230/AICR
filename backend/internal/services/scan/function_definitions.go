package scan

// Token-based function definitions for brace languages (JavaScript/TypeScript,
// Go, C#, Rust, C/C++, Java, PHP). Unlike per-line patterns, a definition whose
// signature spans several lines, carries annotations, or returns a Go tuple is
// still found, and nothing inside comments or strings can create one.
type braceDefinition struct {
	name                  string
	line                  int
	nameIndex             int
	paramsOpen, paramsEnd int // token indexes of ( and ), -1 when absent
	open, close           int // token indexes of the body braces
}

var braceDefinitionKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "function": true, "func": true,
	"fn": true, "fun": true, "else": true, "do": true, "try": true, "with": true, "using": true, "lock": true, "foreach": true,
	"synchronized": true, "new": true, "typeof": true, "sizeof": true, "match": true, "loop": true, "unsafe": true, "async": true,
}

// braceDefinitions finds:
//
//	name(params) [return type | throws ...] {        methods, Go/C/C#/Rust functions
//	name = [async] (params) [: type] => {            arrow functions
//	name = [async] function [name](params) {          function expressions
//	name: [async] function (params) {                 object members
func braceDefinitions(tokens []semanticToken) []braceDefinition {
	var definitions []braceDefinition
	for i := 0; i+1 < len(tokens); i++ {
		name := tokens[i]
		if name.kind != "identifier" || braceDefinitionKeywords[name.text] {
			continue
		}
		if i > 0 && noopDefinitionStopTokens[tokens[i-1].text] {
			continue
		}
		var definition braceDefinition
		switch next := tokens[i+1].text; {
		case next == "(" && tokens[i+1].pair > i+1:
			definition = braceDefinition{name: name.text, line: name.line, nameIndex: i, paramsOpen: i + 1, paramsEnd: tokens[i+1].pair, open: -1}
			definition.open = bodyAfterSignature(tokens, definition.paramsEnd)
		case next == "=" || next == ":":
			definition = assignedFunction(tokens, i)
		default:
			continue
		}
		if definition.open < 0 || tokens[definition.open].pair <= definition.open {
			continue
		}
		definition.close = tokens[definition.open].pair
		definitions = append(definitions, definition)
	}
	return definitions
}

// bodyAfterSignature returns the index of the body "{" after a parameter list,
// allowing a bounded return type / throws clause / Go result tuple.
func bodyAfterSignature(tokens []semanticToken, paramsEnd int) int {
	for j := paramsEnd + 1; j < len(tokens) && j <= paramsEnd+16; j++ {
		text := tokens[j].text
		if text == "{" {
			return j
		}
		if (text == "(" || text == "[") && tokens[j].pair > j {
			j = tokens[j].pair
			continue
		}
		if text == ";" || text == "}" || text == "=" || text == ")" || text == "=>" || tokens[j].kind == "literal" {
			return -1
		}
	}
	return -1
}

func assignedFunction(tokens []semanticToken, i int) braceDefinition {
	j := i + 2
	if j < len(tokens) && tokens[j].text == "async" {
		j++
	}
	if j >= len(tokens) {
		return braceDefinition{open: -1}
	}
	definition := braceDefinition{name: tokens[i].text, line: tokens[i].line, nameIndex: i, paramsOpen: -1, paramsEnd: -1, open: -1}
	if tokens[j].text == "function" {
		j++
		if j < len(tokens) && tokens[j].kind == "identifier" {
			j++
		}
		if j < len(tokens) && tokens[j].text == "(" && tokens[j].pair > j {
			definition.paramsOpen, definition.paramsEnd = j, tokens[j].pair
			definition.open = bodyAfterSignature(tokens, tokens[j].pair)
		}
		return definition
	}
	switch {
	case tokens[j].text == "(" && tokens[j].pair > j:
		definition.paramsOpen, definition.paramsEnd = j, tokens[j].pair
		j = tokens[j].pair + 1
	case tokens[j].kind == "identifier":
		j++
	default:
		return braceDefinition{open: -1}
	}
	// Optional TypeScript return type before the arrow.
	for guard := 0; j < len(tokens) && tokens[j].text != "=>" && guard < 8; guard++ {
		if tokens[j].text == "{" || tokens[j].text == ";" || tokens[j].text == "=" {
			return braceDefinition{open: -1}
		}
		j++
	}
	if j+1 < len(tokens) && tokens[j].text == "=>" && tokens[j+1].text == "{" {
		definition.open = j + 1
	}
	return definition
}
