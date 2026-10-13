package scan

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

// A project function named like a sanitizer or validator is no defense when
// its body hands the input back unchanged, or when a validator returns true on
// every path. Name-based sanitizer models (escapeHtml(, sanitizeFilename(,
// isSafeRedirect() would otherwise accept an attacker-written no-op as
// protection, and so would a model reading the call site only.
const noopSanitizerPolicy = "noop-sanitizer-v1"

const (
	noopKindIdentity   = "identity_return"
	noopKindAlwaysTrue = "always_true_check"
)

type noopSanitizerFact struct {
	Name string `json:"name"`
	File string `json:"file"`
	Line int    `json:"line"`
	Kind string `json:"kind"`
}

func (f noopSanitizerFact) location() string {
	return fmt.Sprintf("%s:%d", f.File, f.Line)
}

// noopSanitizerIndex keys by lower-case function name. A name with any
// non-trivial definition is ambiguous and never reported as a no-op.
type noopSanitizerIndex struct {
	noop      map[string]noopSanitizerFact
	effective map[string]bool
}

func (x *noopSanitizerIndex) lookup(name string) (noopSanitizerFact, bool) {
	if x == nil || name == "" {
		return noopSanitizerFact{}, false
	}
	key := strings.ToLower(strings.TrimLeft(name, "$"))
	if x.effective[key] {
		return noopSanitizerFact{}, false
	}
	fact, ok := x.noop[key]
	return fact, ok
}

func (x *noopSanitizerIndex) facts() []noopSanitizerFact {
	if x == nil {
		return nil
	}
	var facts []noopSanitizerFact
	for key, fact := range x.noop {
		if !x.effective[key] {
			facts = append(facts, fact)
		}
	}
	sort.Slice(facts, func(i, j int) bool {
		if facts[i].File != facts[j].File {
			return facts[i].File < facts[j].File
		}
		return facts[i].Line < facts[j].Line
	})
	return facts
}

func (x *noopSanitizerIndex) record(name string, fact noopSanitizerFact, trivial bool) {
	key := strings.ToLower(strings.TrimLeft(name, "$"))
	if !trivial {
		x.effective[key] = true
		return
	}
	if _, exists := x.noop[key]; !exists {
		x.noop[key] = fact
	}
}

var (
	sanitizerLikeName  = regexp.MustCompile(`(?i)(saniti[sz]|escape|encode|clean|filter|purif|strip|neutrali[sz]|quote|xss|safe|valid|allow|permit|whitelist|trusted|check|verify)`)
	identityCandidate  = regexp.MustCompile(`(?i)(saniti[sz]|escape|encode|clean|filter|purif|strip|neutrali[sz]|quote|xss|safe)`)
	alwaysTrueCandiate = regexp.MustCompile(`(?i)(valid|safe|allow|permit|authori[sz]|whitelist|trusted|check|verify)`)
	// const escapeHtml = (s) => s;   escape: s => s,   fun escape(s: String) = s   escape = lambda s: s
	arrowIdentityDefinition  = regexp.MustCompile(`(?:^|[\s,{;])([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s+)?(?:\(\s*([A-Za-z_$][\w$]*)\s*(?::\s*[^),=]+)?\s*\)|([A-Za-z_$][\w$]*))\s*(?::\s*[\w<>\[\]|. ]+\s*)?=>\s*([A-Za-z_$][\w$]*)\s*[;,]?\s*$`)
	kotlinIdentityDefinition = regexp.MustCompile(`\bfun\s+([A-Za-z_]\w*)\s*\(\s*([A-Za-z_]\w*)\s*:[^)]*\)\s*(?::\s*[\w?<>.]+\s*)?=\s*([A-Za-z_]\w*)\s*$`)
	pythonLambdaDefinition   = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=\s*lambda\s+([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*)\s*$`)
	pythonDefDefinition      = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:->\s*[^:]+)?:\s*(.*)$`)
)

var noopDefinitionStopTokens = map[string]bool{
	".": true, "->": true, "::": true, "?->": true, "new": true, "if": true, "while": true, "for": true, "switch": true,
	"return": true, "catch": true, "throw": true, "await": true, "typeof": true, "case": true, "else": true, "elif": true,
	"&&": true, "||": true, "!": true, "=": true, "==": true, "(": true, "?": true, "and": true, "or": true, "not": true,
}

// buildNoopSanitizerIndex scans production sources once per scan.
func buildNoopSanitizerIndex(rootPath string, files []string) *noopSanitizerIndex {
	index := &noopSanitizerIndex{noop: map[string]noopSanitizerFact{}, effective: map[string]bool{}}
	for _, file := range files {
		rel := relativeDisplayPath(rootPath, file)
		if ai.IsNonProductionPath(rel) || isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		language := securityModelLanguage(rel)
		if language == "" || language == "xml" || language == "template" {
			continue
		}
		raw, reason := readAuditableSource(file)
		if reason != "" || len(raw) > 1<<20 || !sanitizerLikeName.Match(raw) {
			continue
		}
		indexNoopDefinitions(index, rel, language, string(raw))
	}
	return index
}

func indexNoopDefinitions(index *noopSanitizerIndex, rel, language, source string) {
	source = strings.ReplaceAll(source, "\r\n", "\n")
	lines := strings.Split(source, "\n")
	for number, line := range lines {
		if match := arrowIdentityDefinition.FindStringSubmatch(line); match != nil && sanitizerLikeName.MatchString(match[1]) {
			parameter := firstNonEmpty(match[2], match[3])
			recordExpressionDefinition(index, rel, number+1, match[1], parameter, match[4])
		}
		if match := kotlinIdentityDefinition.FindStringSubmatch(line); match != nil && sanitizerLikeName.MatchString(match[1]) {
			recordExpressionDefinition(index, rel, number+1, match[1], match[2], match[3])
		}
	}
	if language == "python" {
		indexPythonNoopDefinitions(index, rel, lines)
		return
	}
	tokens, _ := lexSemanticSource(sourceExecutionRegions(rel, source))
	for i := 0; i+1 < len(tokens); i++ {
		name := tokens[i]
		if name.kind != "identifier" || tokens[i+1].text != "(" || tokens[i+1].pair < 0 || !sanitizerLikeName.MatchString(name.text) {
			continue
		}
		if i > 0 && noopDefinitionStopTokens[tokens[i-1].text] {
			continue
		}
		parametersEnd := tokens[i+1].pair
		open := -1
		for j := parametersEnd + 1; j < len(tokens) && j <= parametersEnd+12; j++ {
			text := tokens[j].text
			if text == "{" {
				open = j
				break
			}
			if text == "(" && tokens[j].pair > j {
				j = tokens[j].pair // Go multi-value results: (string, error)
				continue
			}
			if text == ";" || text == "}" || text == "=" || text == ")" || text == "=>" || tokens[j].kind == "literal" {
				break
			}
		}
		if open < 0 || tokens[open].pair <= open {
			continue
		}
		parameters := map[string]bool{}
		for j := i + 2; j < parametersEnd; j++ {
			if tokens[j].kind == "identifier" {
				parameters[strings.TrimLeft(tokens[j].text, "$")] = true
			}
		}
		trivial, kind := classifyNoopBody(tokens[open+1:tokens[open].pair], parameters, name.text)
		index.record(name.text, noopSanitizerFact{Name: name.text, File: rel, Line: name.line, Kind: kind}, trivial)
		i = open // definitions do not nest in a way that matters here
	}
}

func recordExpressionDefinition(index *noopSanitizerIndex, rel string, line int, name, parameter, body string) {
	fact := noopSanitizerFact{Name: name, File: rel, Line: line}
	switch {
	case body == parameter && identityCandidate.MatchString(name):
		fact.Kind = noopKindIdentity
		index.record(name, fact, true)
	case (body == "true" || body == "True") && alwaysTrueCandiate.MatchString(name):
		fact.Kind = noopKindAlwaysTrue
		index.record(name, fact, true)
	default:
		index.record(name, fact, false)
	}
}

// classifyNoopBody reports whether every return hands back a parameter
// unchanged (and no parameter is reassigned), or every return is literal true.
// Bodies without a return (validators that throw) and bodies with nested
// functions are treated as effective.
func classifyNoopBody(body []semanticToken, parameters map[string]bool, name string) (bool, string) {
	identityReturns, trueReturns, otherReturns := 0, 0, 0
	for j := 0; j < len(body); j++ {
		text := body[j].text
		switch text {
		case "function", "func", "fn", "lambda", "=>":
			return false, ""
		}
		if body[j].kind == "identifier" && parameters[strings.TrimLeft(text, "$")] && j+1 < len(body) {
			switch body[j+1].text {
			case "=", "+=", "-=", ".=", "??=", "||=", "&&=", "++", "--":
				return false, ""
			}
		}
		if text != "return" {
			continue
		}
		var expression []string
		depth := 0
		for k := j + 1; k < len(body); k++ {
			token := body[k].text
			if depth == 0 && (token == ";" || token == "}") {
				break
			}
			// Without semicolons a new line ends the statement unless it
			// continues the expression: return s\n  .replace(...)
			if depth == 0 && k > j+1 && body[k].line != body[k-1].line && !returnContinuationToken(token) {
				break
			}
			switch token {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
			expression = append(expression, token)
		}
		if len(expression) == 3 && expression[0] == "(" && expression[2] == ")" {
			expression = expression[1:2]
		}
		switch {
		case len(expression) == 1 && parameters[strings.TrimLeft(expression[0], "$")]:
			identityReturns++
		case len(expression) == 1 && (expression[0] == "true" || expression[0] == "True"):
			trueReturns++
		default:
			otherReturns++
		}
	}
	switch {
	case otherReturns > 0:
		return false, ""
	case identityReturns > 0 && trueReturns == 0 && identityCandidate.MatchString(name):
		return true, noopKindIdentity
	case trueReturns > 0 && identityReturns == 0 && alwaysTrueCandiate.MatchString(name):
		return true, noopKindAlwaysTrue
	}
	return false, ""
}

func returnContinuationToken(token string) bool {
	if strings.HasPrefix(token, ".") {
		return true
	}
	switch token {
	case "+", "-", "*", "/", "%", "?", ":", "&&", "||", "??", "(", "[", "->", "?->", "::", "|", "&", "^", "==", "!=", "===", "!==", "<", ">", "<=", ">=", "and", "or", "if", "else":
		return true
	}
	return false
}

func indexPythonNoopDefinitions(index *noopSanitizerIndex, rel string, lines []string) {
	for number, line := range lines {
		if match := pythonLambdaDefinition.FindStringSubmatch(line); match != nil && sanitizerLikeName.MatchString(match[1]) {
			recordExpressionDefinition(index, rel, number+1, match[1], match[2], match[3])
			continue
		}
		match := pythonDefDefinition.FindStringSubmatch(line)
		if match == nil || !sanitizerLikeName.MatchString(match[2]) {
			continue
		}
		indent, name := len(match[1]), match[2]
		parameters := map[string]bool{}
		for _, parameter := range strings.Split(match[3], ",") {
			parameter = strings.TrimSpace(parameter)
			parameter = strings.TrimLeft(parameter, "*")
			if cut := strings.IndexAny(parameter, ":="); cut >= 0 {
				parameter = strings.TrimSpace(parameter[:cut])
			}
			if parameter != "" && parameter != "self" && parameter != "cls" {
				parameters[parameter] = true
			}
		}
		body := []string{}
		if inline := strings.TrimSpace(match[4]); inline != "" && !strings.HasPrefix(inline, "#") {
			body = append(body, inline)
		} else {
			inDocstring := ""
			for _, next := range lines[number+1:] {
				trimmed := strings.TrimSpace(next)
				if trimmed == "" {
					continue
				}
				if len(next)-len(strings.TrimLeft(next, " \t")) <= indent {
					break
				}
				if inDocstring != "" {
					if strings.Contains(trimmed, inDocstring) {
						inDocstring = ""
					}
					continue
				}
				if strings.HasPrefix(trimmed, `"""`) || strings.HasPrefix(trimmed, `'''`) {
					quote := trimmed[:3]
					if strings.Count(trimmed, quote) < 2 {
						inDocstring = quote
					}
					continue
				}
				if strings.HasPrefix(trimmed, "#") {
					continue
				}
				body = append(body, trimmed)
			}
		}
		trivial, kind := classifyPythonNoopBody(body, parameters, name)
		index.record(name, noopSanitizerFact{Name: name, File: rel, Line: number + 1, Kind: kind}, trivial)
	}
}

var pythonReassignment = regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?:[+\-*/|&]?=)[^=]`)

func classifyPythonNoopBody(body []string, parameters map[string]bool, name string) (bool, string) {
	identityReturns, trueReturns := 0, 0
	for _, statement := range body {
		if cut := strings.Index(statement, " #"); cut >= 0 {
			statement = strings.TrimSpace(statement[:cut])
		}
		if strings.HasPrefix(statement, "def ") || strings.HasPrefix(statement, "async def ") || strings.Contains(statement, "lambda ") {
			return false, ""
		}
		if match := pythonReassignment.FindStringSubmatch(statement); match != nil && parameters[match[1]] {
			return false, ""
		}
		if statement != "return" && !strings.HasPrefix(statement, "return ") {
			continue
		}
		expression := strings.Trim(strings.TrimSpace(strings.TrimPrefix(statement, "return")), "()")
		switch {
		case parameters[expression]:
			identityReturns++
		case expression == "True":
			trueReturns++
		default:
			return false, ""
		}
	}
	switch {
	case identityReturns > 0 && trueReturns == 0 && identityCandidate.MatchString(name):
		return true, noopKindIdentity
	case trueReturns > 0 && identityReturns == 0 && alwaysTrueCandiate.MatchString(name):
		return true, noopKindAlwaysTrue
	}
	return false, ""
}

// noopSanitizerDefenseFacts exposes no-ops to the Analyzer/Confirmer through
// the defense profile: a located fact that the call is not a protection.
func noopSanitizerDefenseFacts(index *noopSanitizerIndex) []ai.DefenseProfileFact {
	var facts []ai.DefenseProfileFact
	for _, fact := range index.facts() {
		effect := "函数原样返回输入，不是净化/编码；调用它不能作为防御证据"
		if fact.Kind == noopKindAlwaysTrue {
			effect = "校验函数在所有路径都返回 true，不能作为校验或授权证据"
		}
		facts = append(facts, ai.DefenseProfileFact{ID: "noop:" + fact.Name, Kind: "noop_sanitizer", Effect: effect, Evidence: []string{fact.location()}})
		if len(facts) >= 20 {
			break
		}
	}
	return facts
}
