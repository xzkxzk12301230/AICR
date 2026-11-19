package scan

import (
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

var phpDocMethodAnnotation = regexp.MustCompile(`^\s*(?:/\*\*|\*)\s*@method\s+(?:[^\s(]+\s+)*([A-Za-z_]\w*)\s*\(`)

// A ThinkPHP registration can name a controller without resolving its runtime
// dispatch. Return its literal action from the requested application's route file.
func (r *repositoryEvidenceResolver) routeActionContext(q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if q.Kind != "thinkphp_route" || q.EndLine > 0 || !evidenceIdentifierSymbol(q.Symbol) {
		return nil
	}
	path := normalizeRelativePath(q.FilePath)
	src := r.index.sources[path]
	if _, _, scoped := thinkPHPApplicationScope(path); !scoped || src == nil {
		return nil
	}
	owner, method, member := strings.Cut(strings.ReplaceAll(q.Symbol, "::", "#"), "#")
	owner = owner[strings.LastIndexAny(owner, ".\\")+1:]
	var sites []symbolReferenceSite
	for _, statement := range thinkPHPRouteStatements(src) {
		if statement.verb == "group" {
			continue
		}
		tok, ok := statement.literalAction(src.tokens)
		if !ok {
			continue
		}
		action := thinkPHPAction.FindStringSubmatch(semanticUnquote(tok.text))
		if len(action) == 3 && action[1][strings.LastIndexByte(action[1], '.')+1:] == owner && (!member || action[2] == method) {
			sites = append(sites, symbolReferenceSite{path, tok.line})
			if len(sites) == 3 {
				break
			}
		}
	}
	refs, _ := r.referenceWindows(q.Symbol, sites)
	for i := range refs {
		refs[i].Kind = "route_action_context"
		refs[i].Applicability = "literal action in the selected route file; verify registration, dispatch and middleware independently"
	}
	return refs
}

// Names without a method ID can still identify a class header or a standalone
// PHP function. Use the parsed tokens in the requested file, so a call, comment
// or similarly named method in another class cannot stand in for a declaration.
func (r *repositoryEvidenceResolver) namedFileDeclaration(q ai.EvidenceRequest) (ai.RepositorySourceReference, bool) {
	var ref ai.RepositorySourceReference
	path := normalizeRelativePath(q.FilePath)
	s := r.index.sources[path]
	if s == nil || q.Symbol == "" || q.EndLine > 0 || !explicitIntervalKind(q.Kind) {
		return ref, false
	}
	first, last := 0, 0
	for _, c := range s.classes {
		if q.Symbol == c.name || strings.TrimPrefix(q.Symbol, "\\") == c.qualified {
			if first != 0 {
				return ref, false
			}
			first, last = s.tokens[c.declaration].line, s.tokens[c.open].line
		}
	}
	kind := "requested_class_header"
	if first == 0 && s.language == "xml" && s.mapperHeaderStart > 0 &&
		(q.Kind == "source" || q.Kind == "mapper_query" || q.Kind == "persistence_mapping") &&
		(q.Symbol == s.namespace || q.Symbol == semanticSimpleType(s.namespace)) {
		first, last, kind = s.mapperHeaderStart, s.mapperHeaderEnd, "requested_mapper_namespace"
	}
	if first == 0 && s.language == "java" && (q.Kind == "source" || q.Kind == "mapper_query" || q.Kind == "persistence_mapping") {
		// Generated MyBatis examples declare Criteria and Criterion inside their outer class.
		// Walk type bodies only; a word in a comment, method or initializer is not a member type.
		symbol := strings.ReplaceAll(q.Symbol, "$", ".")
		for _, c := range s.classes {
			var walk func(int, int, string)
			walk = func(lo, hi int, owner string) {
				for i := lo; i+2 < hi; i++ {
					tok := s.tokens[i]
					if tok.text == "{" && tok.pair > i {
						i = tok.pair
						continue
					}
					if tok.text != "class" && tok.text != "interface" && tok.text != "enum" && tok.text != "record" {
						continue
					}
					name := s.tokens[i+1]
					if name.kind != "identifier" {
						continue
					}
					j := i + 2
					for j < hi && s.tokens[j].text != "{" && s.tokens[j].text != ";" {
						j++
					}
					if j >= hi || s.tokens[j].text != "{" || s.tokens[j].pair <= j {
						continue
					}
					qualified := owner + "." + name.text
					if symbol == name.text || symbol == qualified || symbol == strings.TrimPrefix(qualified, s.namespace+".") {
						if first != 0 {
							first = -1
						} else {
							first, last = tok.line, s.tokens[j].line
						}
					}
					walk(j+1, s.tokens[j].pair, qualified)
					i = s.tokens[j].pair
				}
			}
			walk(c.open+1, c.close, c.qualified)
		}
		if first < 0 {
			return ref, false
		}
	}
	if first == 0 && s.language == "php" && (q.Kind == "source" || q.Kind == "service_callee") {
		kind = "requested_function"
		for i, token := range s.tokens {
			if token.text != "function" || i+2 >= len(s.tokens) || s.tokens[i+1].text != q.Symbol || s.tokens[i+2].text != "(" {
				continue
			}
			inClass := false
			for _, c := range s.classes {
				inClass = inClass || c.open < i && i < c.close
			}
			end := s.tokens[i+2].pair
			if inClass || end < i+2 {
				continue
			}
			for end++; end < len(s.tokens) && s.tokens[end].text != "{" && s.tokens[end].text != ";"; end++ {
			}
			if end >= len(s.tokens) || s.tokens[end].text != "{" || s.tokens[end].pair <= end {
				continue
			}
			if first != 0 {
				return ref, false
			}
			first, last = token.line, s.tokens[s.tokens[end].pair].line
		}
	}
	if first == 0 {
		return ref, false
	}
	lines := strings.Split(s.code, "\n")
	return ai.RepositorySourceReference{Kind: kind, FilePath: path, Symbol: q.Symbol, Line: first, EndLine: last, FocusLine: first, Code: strings.Join(lines[first-1:last], "\n"), Applicability: "declaration in the selected file; invocation and runtime scope require separate evidence"}, true
}

// Properties and constants are source declarations too. Only inspect direct
// class members in the explicitly selected file; method locals, comments and
// initializer strings cannot satisfy a member request.
func (r *repositoryEvidenceResolver) memberDeclarationEvidence(q ai.EvidenceRequest) []ai.RepositorySourceReference {
	if r == nil || r.index == nil {
		return nil
	}
	if q.Kind != "source" && q.Kind != "policy" && q.Kind != "model_scope" && q.Kind != "binding_allowlist" {
		return nil
	}
	p := normalizeRelativePath(q.FilePath)
	if _, selected := r.allowed[p]; !selected {
		return nil
	}
	s := r.index.sources[p]
	if s == nil || s.language != "java" && s.language != "php" || q.Symbol == "" || q.EndLine > 0 {
		return nil
	}
	symbol := strings.ReplaceAll(strings.TrimSpace(q.Symbol), "::", "#")
	owner, name := "", symbol
	if at := strings.LastIndexAny(symbol, "#."); at >= 0 {
		owner, name = symbol[:at], symbol[at+1:]
	}
	name = strings.TrimPrefix(name, "$")
	if !javaEvidenceIdentifier(name) {
		return nil
	}
	var refs []ai.RepositorySourceReference
	tokens := s.tokens
	lines := strings.Split(s.code, "\n")
	for _, class := range s.classes {
		if owner != "" && owner != class.name && owner != class.qualified {
			continue
		}
		methods := map[int]int{}
		for _, m := range class.methods {
			methods[m.start] = m.end
		}
		start := class.open + 1
		for i := start; i < class.close; i++ {
			if end, method := methods[i]; method {
				i, start = end, end+1
				continue
			}
			if (tokens[i].text == "(" || tokens[i].text == "[" || tokens[i].text == "{") && tokens[i].pair > i {
				end := tokens[i].pair
				if tokens[i].text == "{" && semanticDeclarationAssignment(tokens, start, i) < 0 {
					start = end + 1
				}
				i = end
				continue
			}
			if tokens[i].text != ";" {
				continue
			}
			end := i
			if assignment := semanticDeclarationAssignment(tokens, start, i); assignment >= 0 {
				end = assignment
			}
			member := semanticParseParameter(s, start, end)
			if strings.TrimPrefix(member.Name, "$") == name && (s.language == "java" && member.Type != "" || s.language == "php" && strings.HasPrefix(member.Name, "$")) {
				first, last := tokens[start].line, tokens[i].line
				refs = append(refs, ai.RepositorySourceReference{Kind: "requested_member", FilePath: p, Symbol: class.qualified + "#" + member.Name, Line: first, EndLine: last, Code: strings.Join(lines[first-1:last], "\n"), Applicability: "exact class member declaration; inspect uses, mutations and enforcement independently"})
			}
			start = i + 1
		}
	}
	if len(refs) != 1 {
		return nil // do not choose between same-named members in different classes
	}
	return refs
}

func (r *repositoryEvidenceResolver) unresolvedDeclarationInventory(q ai.EvidenceRequest) ([]ai.RepositorySourceReference, string) {
	p := normalizeRelativePath(q.FilePath)
	s := r.index.sources[p]
	if s == nil || s.language != "java" && s.language != "php" || q.Line > 0 || q.EndLine > 0 {
		return nil, ""
	}
	var names []string
	for _, m := range r.index.methodsByFile[p] {
		if len(names) < 24 {
			names = append(names, m.id)
		}
	}
	if len(names) == 0 {
		return nil, ""
	}
	note := "请求的声明未定位；该文件实际可检索的方法包括：" + strings.Join(names, "、") + "。请沿真实调用选择目标，不能将相似方法视为请求方法的替身或安全证明。"
	if q.Kind != "source" {
		return nil, note // a callee request cannot be satisfied by its caller's file
	}
	lines := strings.Split(s.code, "\n")
	end := len(lines)
	if end > 240 {
		end = 80
	}
	return []ai.RepositorySourceReference{{Kind: "unresolved_symbol_context", FilePath: p, Line: 1, EndLine: end, Code: strings.Join(lines[:end], "\n"), Applicability: "actual file context only; requested declaration remains unresolved; this interval is not whole-file coverage"}},
		note
}
