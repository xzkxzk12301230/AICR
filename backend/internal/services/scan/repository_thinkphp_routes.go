package scan

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// ThinkPHP routing is recognized from the imported/full facade identity, never
// from an arbitrary class named Route. Its action strings are navigation to a
// selected application/controller declaration, not proof of a deployed route.
func thinkPHPRouteReceiver(s *semanticSource, receiver int) (int, bool) {
	t := s.tokens
	start := receiver
	for start >= 2 && t[start-1].text == "\\" && t[start-2].kind == "identifier" && t[start-2].end == t[start-1].start && t[start-1].end == t[start].start {
		start -= 2
	}
	if start > 0 && t[start-1].text == "\\" && t[start-1].end == t[start].start {
		start--
	}
	name := strings.ReplaceAll(s.span(start, receiver), " ", "")
	name = strings.TrimPrefix(name, "\\")
	if imported := s.imports[name]; imported != "" {
		name = strings.TrimPrefix(imported, "\\")
	}
	return start, strings.EqualFold(name, "think\\facade\\Route") || strings.EqualFold(name, "think\\Route")
}

type thinkPHPRouteStatement struct {
	start, open, close, end int
	bodyOpen, bodyClose     int
	verb                    string
}

func thinkPHPApplicationScope(file string) (project, application string, ok bool) {
	parts := strings.Split(normalizeRelativePath(file), "/")
	for i := len(parts) - 4; i >= 0; i-- {
		if parts[i] == "app" && parts[i+2] == "route" && parts[i+1] != "" {
			return strings.Join(parts[:i], "/"), parts[i+1], true
		}
	}
	return "", "", false
}

var thinkPHPAction = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)/([A-Za-z_][A-Za-z0-9_]*)$`)
var thinkPHPClassName = regexp.MustCompile(`^\\?[A-Za-z_][A-Za-z0-9_]*(?:\\[A-Za-z_][A-Za-z0-9_]*)*$`)

func (x *repositorySemanticIndex) thinkPHPRouteGap(s *semanticSource, code string, line int) {
	gap := code + ":" + strconv.Itoa(line)
	s.parseGaps = appendUniqueString(s.parseGaps, gap)
	x.parseGaps = appendUniqueString(x.parseGaps, s.path+":"+gap)
}

func thinkPHPGapInRange(gap string, line, endLine int) bool {
	if !strings.HasPrefix(gap, "thinkphp_") {
		return false
	}
	separator := strings.LastIndexByte(gap, ':')
	if separator < 0 {
		return true // an unlocated gap cannot be silently dismissed
	}
	at, err := strconv.Atoi(gap[separator+1:])
	return err != nil || at >= line && at <= endLine
}

func thinkPHPRouteStatements(s *semanticSource) []thinkPHPRouteStatement {
	t := s.tokens
	var statements []thinkPHPRouteStatement
	for i := 0; i+3 < len(t); i++ {
		if t[i+1].text != "::" || t[i+3].text != "(" || t[i+3].pair <= i+3 {
			continue
		}
		start, facade := thinkPHPRouteReceiver(s, i)
		if !facade {
			continue
		}
		verb := strings.ToLower(t[i+2].text)
		switch verb {
		case "get", "post", "put", "patch", "delete", "head", "options", "any", "rule", "group":
		default:
			continue
		}
		statement := thinkPHPRouteStatement{start: start, open: i + 3, close: t[i+3].pair, bodyOpen: -1, bodyClose: -1, verb: verb}
		statement.end = statement.close
		for j := statement.close + 1; j < len(t); {
			if t[j].text == ";" {
				statement.end = j
				break
			}
			if j+2 >= len(t) || t[j].text != "->" || t[j+2].text != "(" || t[j+2].pair < j+2 {
				break
			}
			statement.end = t[j+2].pair
			j = statement.end + 1
		}
		if verb == "group" {
			// Only a lexical closure establishes which registrations belong to
			// the group; dynamic callbacks/includes remain unresolved source.
			for j := statement.open + 1; j < statement.close; j++ {
				if t[j].text != "function" {
					continue
				}
				for j++; j < statement.close; j++ {
					if t[j].text == "{" && t[j].pair > j {
						statement.bodyOpen, statement.bodyClose = j, t[j].pair
						break
					}
					if t[j].pair > j {
						j = t[j].pair
					}
				}
				break
			}
		}
		statements = append(statements, statement)
	}
	return statements
}

func (st thinkPHPRouteStatement) literalAction(tokens []semanticToken) (semanticToken, bool) {
	args := semanticTokenArguments(tokens, st.open+1, st.close, false)
	if len(args) < 2 || args[1][1]-args[1][0] != 1 || tokens[args[1][0]].kind != "literal" {
		return semanticToken{}, false
	}
	return tokens[args[1][0]], true
}

func (x *repositorySemanticIndex) bindThinkPHPRoutes(s *semanticSource) {
	t := s.tokens
	statements := thinkPHPRouteStatements(s)
	if len(statements) == 0 {
		return
	}
	project, application, scoped := thinkPHPApplicationScope(s.path)
	configuration, defaultMapping := x.thinkPHPRouteConfiguration(project, application)
	for _, statement := range statements {
		if statement.verb == "group" {
			continue
		}
		token, ok := statement.literalAction(t)
		if !ok {
			x.thinkPHPRouteGap(s, "thinkphp_route_target_unresolved", t[statement.start].line)
			continue
		}
		action := semanticUnquote(token.text)
		parts := thinkPHPAction.FindStringSubmatch(action)
		if !scoped || !defaultMapping || len(parts) != 3 {
			code := "thinkphp_route_target_unresolved"
			if !defaultMapping {
				code = "thinkphp_route_configuration_unresolved"
			}
			x.thinkPHPRouteGap(s, code, t[statement.start].line)
			continue
		}
		controllerPath := path.Join(project, "app", application, "controller", strings.ReplaceAll(parts[1], ".", "/")+".php")
		qualified := "app\\" + application + "\\controller\\" + strings.ReplaceAll(parts[1], ".", "\\")
		classes := x.classes[qualified]
		var targets []string
		if len(classes) == 1 && classes[0].source.path == controllerPath {
			targets = x.methodIDs(qualified, parts[2])
		}
		if len(targets) != 1 {
			x.thinkPHPRouteGap(s, "thinkphp_route_target_unresolved", t[statement.start].line)
			continue
		}
		symbol := qualified + "#" + parts[2]
		add := func(kind string, start, end int, applicability string) {
			x.bindings = append(x.bindings, semanticFrameworkBinding{kind: kind, path: s.path, line: t[start].line, endLine: t[end].line, code: s.span(start, end), symbol: symbol, targets: targets, applicability: applicability})
		}
		add("thinkphp_route", statement.start, statement.end, "ThinkPHP literal action bound to the exact selected application/controller namespace and method; declared route only, independently verify application selection, activation, middleware order and authorization")
		for _, config := range configuration {
			config.targets = targets
			x.bindings = append(x.bindings, config)
		}
		x.bindThinkPHPRouteMiddleware(s, statement, project, targets)
		for _, group := range statements {
			if group.verb != "group" || group.bodyOpen < 0 || !(group.bodyOpen < statement.start && statement.end < group.bodyClose) {
				continue
			}
			// Two exact original intervals preserve prefix and trailing group
			// options without fabricating a joined snippet or copying siblings.
			add("thinkphp_route_group", group.start, group.bodyOpen, "lexically enclosing ThinkPHP group prefix; only declared scope, inspect its trailing middleware/options and nested overrides")
			add("thinkphp_route_group", group.bodyClose, group.end, "lexically enclosing ThinkPHP group suffix; original middleware/options, not proof of activation or successful authorization")
			x.bindThinkPHPRouteMiddleware(s, group, project, targets)
		}
	}
}

// Default path mapping is unsafe when uploaded configuration changes the
// controller layer/suffix or namespace. Explicit non-default or dynamic values
// remain an unresolved configuration gap; never guess another application's
// class. The actual configuration is retained as source when mapping succeeds.
func (x *repositorySemanticIndex) thinkPHPRouteConfiguration(project, application string) ([]semanticFrameworkBinding, bool) {
	paths := []string{path.Join(project, "config", "route.php"), path.Join(project, "config", "app.php"), path.Join(project, "app", application, "config", "route.php"), path.Join(project, "app", application, "config", "app.php")}
	var refs []semanticFrameworkBinding
	valid := true
	for _, p := range paths {
		s := x.sources[p]
		if s == nil {
			if _, selected := x.selectedSourcePaths[p]; selected {
				valid = false // selected but unreadable/unparsed configuration
			}
			continue
		}
		t := s.tokens
		for i := 0; i+2 < len(t); i++ {
			if t[i].kind != "literal" || t[i+1].text != "=>" {
				continue
			}
			key := semanticUnquote(t[i].text)
			want := ""
			switch key {
			case "controller_layer":
				want = "controller"
			case "controller_suffix":
				want = "false"
			case "app_namespace", "namespace":
				want = "app"
			default:
				continue
			}
			literal := t[i+2].kind == "literal" || t[i+2].text == "false"
			if key == "controller_suffix" {
				literal = t[i+2].text == "false" // the string 'false' is not false
			}
			closed := i+3 < len(t) && (t[i+3].text == "," || t[i+3].text == "]")
			if !literal || !closed || semanticUnquote(t[i+2].text) != want {
				valid = false
			}
		}
		refs = append(refs, semanticFrameworkBinding{kind: "thinkphp_route", path: p, line: 1, endLine: strings.Count(s.code, "\n") + 1, code: s.code, symbol: "route_resolution_configuration", applicability: "uploaded ThinkPHP application/route configuration; verify active configuration and runtime overrides independently"})
	}
	return refs, valid
}

func (x *repositorySemanticIndex) bindThinkPHPRouteMiddleware(s *semanticSource, statement thinkPHPRouteStatement, project string, targets []string) {
	t := s.tokens
	for i := statement.close + 1; i+3 <= statement.end; {
		if t[i].text != "->" || t[i+2].text != "(" || t[i+2].pair <= i+2 {
			break
		}
		close := t[i+2].pair
		if strings.EqualFold(t[i+1].text, "middleware") {
			x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "thinkphp_middleware", path: s.path, line: t[i].line, endLine: t[close].line, code: s.span(i, close), symbol: "route_middleware", targets: targets, applicability: "middleware attached to this exact ThinkPHP route or lexical group; inspect ordering, arguments, exclusions and rejecting branches, not proof of effective authorization"})
			args := semanticTokenArguments(t, i+3, close, false)
			if len(args) > 0 {
				entries := args[:1] // later arguments are middleware parameters
				if t[args[0][0]].text == "[" && t[args[0][0]].pair == args[0][1]-1 {
					entries = semanticTokenArguments(t, args[0][0]+1, args[0][1]-1, false)
				}
				for _, entry := range entries {
					name := ""
					if entry[1]-entry[0] >= 3 && t[entry[1]-2].text == "::" && t[entry[1]-1].text == "class" {
						name = x.qualifyType(s, semanticClassReference(s, entry[0], entry[1]-2))
					} else if entry[1]-entry[0] == 1 && t[entry[0]].kind == "literal" {
						name = strings.ReplaceAll(semanticUnquote(t[entry[0]].text), "\\\\", "\\")
						name = strings.TrimPrefix(name, "\\")
						if !strings.Contains(name, "\\") {
							name = "" // a middleware alias needs its actual registration
						}
					}
					classes := x.classes[name]
					if !thinkPHPClassName.MatchString(name) || len(classes) != 1 || project != "" && !strings.HasPrefix(classes[0].source.path, project+"/") {
						x.thinkPHPRouteGap(s, "thinkphp_middleware_target_unresolved", t[entry[0]].line)
						continue
					}
					ids := x.methodIDs(name, "handle")
					if len(ids) != 1 {
						x.thinkPHPRouteGap(s, "thinkphp_middleware_target_unresolved", t[entry[0]].line)
						continue
					}
					m := x.methods[ids[0]]
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "thinkphp_middleware", path: m.class.source.path, line: m.line, endLine: m.endLine, code: semanticMethodSource(m), symbol: m.id, targets: targets, applicability: "exact handle implementation referenced by this route/group's explicit middleware class; independently verify activation, order, subject/object scope and rejecting control flow"})
				}
			}
		}
		i = close + 1
	}
}
