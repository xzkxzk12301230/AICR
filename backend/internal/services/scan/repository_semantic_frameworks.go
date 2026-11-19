package scan

import (
	"context"
	"encoding/xml"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var semanticSpringRoute = regexp.MustCompile(`@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b`)
var semanticSpringAuthorization = regexp.MustCompile(`@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b`)

func (x *repositorySemanticIndex) buildFrameworkBindings(ctx context.Context) {
	paths := make([]string, 0, len(x.sources))
	for path := range x.sources {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if ctx.Err() != nil {
			x.parseGaps = append(x.parseGaps, "framework_binding_interrupted")
			return
		}
		s := x.sources[path]
		if s.language == "xml" {
			x.bindMyBatis(s)
			continue
		}
		if s.language == "php" {
			x.bindThinkPHPRoutes(s)
			x.bindLaravelRoutes(s)
			x.bindLaravelRegistrations(s)
		}
		for _, c := range s.classes {
			classHeader := s.span(semanticDeclarationStart(s, c.declaration), c.open)
			for _, m := range c.methods {
				headerEnd := m.body
				if headerEnd < 0 {
					headerEnd = m.end
				}
				header := s.span(m.start, headerEnd)
				if s.language == "java" && semanticJavaGlobalControl(c, m, header, classHeader) {
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "java_global_control_configuration", path: path, line: m.line, endLine: m.endLine, code: semanticMethodSource(m), symbol: c.qualified + "#" + m.name, applicability: "available Filter/Interceptor/AOP/tenant configuration; verify registration, URL patterns, order, exclusions and authentication versus operation authorization; existence is not proof of protection"})
				}
				if s.language == "java" && semanticSpringRoute.MatchString(header) {
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "spring_route", path: path, line: m.line, endLine: s.tokens[headerEnd].line, code: header, symbol: c.qualified + "#" + m.name, targets: []string{m.id}, applicability: "declared_entry; HTTP parameter binding and deployed security chain require verification"})
					if strings.Contains(classHeader, "@") {
						x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "spring_controller_annotations", path: path, line: s.tokens[semanticDeclarationStart(s, c.declaration)].line, endLine: s.tokens[c.open].line, code: classHeader, symbol: c.qualified, targets: []string{m.id}, applicability: "class-level route/security declarations inherited by this method"})
					}
				}
				if s.language == "java" && semanticSpringAuthorization.MatchString(header) {
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "method_authorization", path: path, line: m.line, endLine: s.tokens[headerEnd].line, code: header, symbol: c.qualified + "#" + m.name, targets: []string{m.id}, applicability: "verify annotation activation and proxy/self-invocation semantics"})
				}
				if s.language == "java" && semanticSpringAuthorization.MatchString(classHeader) {
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "class_authorization", path: path, line: s.tokens[semanticDeclarationStart(s, c.declaration)].line, endLine: s.tokens[c.open].line, code: classHeader, symbol: c.qualified, targets: []string{m.id}, applicability: "class-level authorization declaration; verify activation, overrides and self-invocation for this exact method"})
				}
				if s.language == "java" && (strings.Contains(header, "SecurityFilterChain") || m.name == "configure" && strings.Contains(strings.Join(c.parents, ","), "WebSecurityConfigurerAdapter")) {
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "spring_security_configuration", path: path, line: m.line, endLine: m.endLine, code: semanticMethodSource(m), symbol: c.qualified, applicability: "configuration context only: match request path, chain order, profile and method-security activation; not proof for every route"})
				}
				if s.language == "php" && (strings.HasPrefix(m.name, "scope") || m.name == "booted" || m.name == "boot") && x.semanticIsModel(c) {
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "model_scope", path: path, line: m.line, endLine: m.endLine, code: semanticMethodSource(m), symbol: c.qualified, targets: []string{m.id}, applicability: "scope declaration only; check application, withoutGlobalScope(s), raw queries and tenant origin"})
				}
				if s.language == "php" && x.semanticIsModel(c) && (semanticSimpleType(m.returnType) == "Attribute" || m.name == "casts" || strings.HasPrefix(m.name, "set") && strings.HasSuffix(m.name, "Attribute")) {
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "model_attribute_transform", path: path, line: m.line, endLine: m.endLine, code: semanticMethodSource(m), symbol: c.qualified, targets: []string{m.id}, applicability: "Eloquent implicit persistence transform; inspect the exact field setter/encrypted cast and operation. Raw query-builder writes may bypass it; hidden only affects serialization, not encryption."})
				}
				for _, call := range m.calls {
					x.bindLaravelCall(call)
				}
			}
			if s.language == "php" && x.semanticIsModel(c) {
				for i := c.open + 1; i < c.close; i++ {
					if s.tokens[i].text != "$fillable" && s.tokens[i].text != "$guarded" && s.tokens[i].text != "$casts" {
						continue
					}
					end := i
					for end < c.close && s.tokens[end].text != ";" {
						if s.tokens[end].pair > end {
							end = s.tokens[end].pair
						}
						end++
					}
					if end < c.close {
						kind := "mass_assignment_configuration"
						if s.tokens[i].text == "$casts" {
							kind = "model_attribute_transform"
						}
						x.bindings = append(x.bindings, semanticFrameworkBinding{kind: kind, path: path, line: s.tokens[i].line, endLine: s.tokens[end].line, code: s.span(i, end), symbol: c.qualified, applicability: "model configuration only; verify actual create/update/fill/forceFill/unguard operation and sensitive fields"})
					}
				}
			}
		}
	}
	sort.SliceStable(x.bindings, func(i, j int) bool {
		a, b := x.bindings[i], x.bindings[j]
		if a.path != b.path {
			return a.path < b.path
		}
		if a.line != b.line {
			return a.line < b.line
		}
		return a.kind < b.kind
	})
}

func semanticDeclarationStart(s *semanticSource, index int) int {
	for index > 0 {
		previous := s.tokens[index-1]
		if previous.text == ";" || previous.text == "}" || previous.text == "{" {
			break
		}
		index--
	}
	return index
}

func (x *repositorySemanticIndex) semanticIsModel(c *semanticClass) bool {
	for _, p := range c.parents {
		if semanticSimpleType(p) == "Model" || strings.HasSuffix(x.qualifyType(c.source, p), "\\Eloquent\\Model") {
			return true
		}
	}
	return false
}

func (x *repositorySemanticIndex) bindMyBatis(s *semanticSource) {
	decoder := xml.NewDecoder(strings.NewReader(s.code))
	decoder.Strict = false
	var namespace string
	type block struct {
		name, id    string
		start, line int
	}
	var stack []block
	for {
		start := int(decoder.InputOffset())
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			x.parseGaps = append(x.parseGaps, s.path+":mapper_xml_parse_error")
			s.parseGaps = appendUniqueString(s.parseGaps, "mapper_xml_parse_error")
			break
		}
		switch t := token.(type) {
		case xml.StartElement:
			if t.Name.Local == "mapper" {
				for _, a := range t.Attr {
					if a.Name.Local == "namespace" {
						namespace = a.Value
						s.namespace = namespace
						s.mapperHeaderStart = 1 + strings.Count(s.code[:start], "\n")
						s.mapperHeaderEnd, _ = decoder.InputPos()
					}
				}
			}
			if namespace == "" {
				continue
			}
			switch t.Name.Local {
			case "select", "insert", "update", "delete", "sql":
				id := ""
				for _, a := range t.Attr {
					if a.Name.Local == "id" {
						id = a.Value
					}
				}
				stack = append(stack, block{t.Name.Local, id, start, strings.Count(s.code[:start], "\n") + 1})
			}
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1].name != t.Name.Local {
				continue
			}
			b := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			end := int(decoder.InputOffset())
			kind := "mybatis_statement"
			if b.name == "sql" {
				kind = "mybatis_sql_fragment"
			}
			x.bindings = append(x.bindings, semanticFrameworkBinding{kind: kind, path: s.path, line: b.line, endLine: strings.Count(s.code[:end], "\n") + 1, code: s.code[b.start:end], symbol: namespace + "#" + b.id, targets: x.methodIDs(namespace, b.id), applicability: "namespace + statement ID binding; distinguish ${} SQL structure from #{} bound values; verify dynamic includes and parameter names"})
		}
	}
}

type semanticRouteStatement struct {
	start, end int
	group      bool
}

func (x *repositorySemanticIndex) bindLaravelRoutes(s *semanticSource) {
	t := s.tokens
	var statements []semanticRouteStatement
	for i := 0; i+3 < len(t); i++ {
		if t[i].text != "Route" || t[i+1].text != "::" || t[i+3].text != "(" {
			continue
		}
		if _, thinkPHP := thinkPHPRouteReceiver(s, i); thinkPHP {
			continue // the same facade spelling has a different action grammar
		}
		end := i + 3
		for end < len(t) && t[end].text != ";" {
			if t[end].pair > end {
				end = t[end].pair
			}
			end++
		}
		if end >= len(t) {
			continue
		}
		group := false
		for j := i; j < end; j++ {
			if t[j].text == "group" && j+1 < end && t[j+1].text == "(" {
				group = true
				break
			}
		}
		statements = append(statements, semanticRouteStatement{i, end, group})
	}
	for _, statement := range statements {
		if statement.group {
			continue
		}
		start, end := statement.start, statement.end
		action := start + 2
		// Fluent route registration may begin with middleware/prefix/name rather
		// than the HTTP verb. Skip balanced arguments, not nested route bodies.
		for action+1 < end {
			v := strings.ToLower(t[action].text)
			if strings.Contains("|get|post|put|patch|delete|any|match|resource|apiresource|resources|apiresources|", "|"+v+"|") {
				break
			}
			open := action + 1
			if t[open].text != "(" || t[open].pair <= open {
				break
			}
			next := t[open].pair + 1
			if next+2 >= end || t[next].text != "->" {
				break
			}
			action = next + 1
		}
		verb := strings.ToLower(t[action].text)
		switch verb {
		case "get", "post", "put", "patch", "delete", "any", "match", "resource", "apiresource", "resources", "apiresources":
		default:
			continue
		}
		controller, method := "", ""
		var controllers []string
		plural := verb == "resources" || verb == "apiresources"
		for i := action + 2; i < end; i++ {
			if t[i].text == "::" && i > start+3 && i+1 < end && t[i+1].text == "class" {
				classStart := i - 1
				for classStart > start+4 && t[classStart-1].text == "\\" {
					classStart -= 2
				}
				controller = x.qualifyType(s, strings.ReplaceAll(s.span(classStart, i-1), " ", ""))
				controllers = appendUniqueString(controllers, controller)
				if i+3 < end && t[i+2].text == "," && t[i+3].kind == "literal" {
					method = semanticUnquote(t[i+3].text)
				}
				if !plural {
					break
				}
			}
			if t[i].kind == "literal" && strings.Contains(t[i].text, "@") {
				parts := strings.SplitN(semanticUnquote(t[i].text), "@", 2)
				controller = x.qualifyType(s, parts[0])
				method = parts[1]
			}
		}
		methods := []string{method}
		applicability := "declared route; resolve effective middleware, exclusions, route bindings and controller/Policy authorization separately"
		if verb == "resource" || verb == "apiresource" || plural {
			methods = []string{"index", "show", "create", "store", "edit", "update", "destroy"}
			if verb == "apiresource" || verb == "apiresources" {
				methods = []string{"index", "show", "store", "update", "destroy"}
			}
			applicability += "; standard Laravel resource mapping: POST -> store, PUT/PATCH -> update, DELETE -> destroy (not delete); verify only/except and custom route overrides before claiming reachability"
		}
		var targets []string
		if len(controllers) == 0 {
			controllers = []string{controller}
		}
		for _, targetController := range controllers {
			for _, name := range methods {
				targets = append(targets, x.methodIDs(targetController, name)...)
			}
		}
		if controller == "" || len(targets) == 0 {
			x.parseGaps = append(x.parseGaps, s.path+":route_target_unresolved:"+strconv.Itoa(t[start].line))
			continue
		}
		x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "laravel_route", path: s.path, line: t[start].line, endLine: t[end].line, code: s.span(start, end), symbol: controller + "#" + method, targets: targets, applicability: applicability})
		for _, group := range statements {
			if !group.group || group.start >= start || group.end <= end {
				continue
			}
			prefixEnd := group.start
			for prefixEnd < start && t[prefixEnd].text != "function" && t[prefixEnd].text != "fn" {
				prefixEnd++
			}
			if prefixEnd > group.start {
				x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "laravel_route_group", path: s.path, line: t[group.start].line, endLine: t[prefixEnd-1].line, code: s.span(group.start, prefixEnd-1), symbol: controller, targets: targets, applicability: "lexically enclosing group; preserve middleware/prefix and evaluate route-level withoutMiddleware overrides"})
			}
		}
	}
}

func semanticUnquote(text string) string { return strings.Trim(text, "\"'`") }

func (x *repositorySemanticIndex) bindLaravelRegistrations(s *semanticSource) {
	t := s.tokens
	for i := 0; i+5 < len(t); i++ {
		// Explicit Model::class => Policy::class mappings, and middleware aliases.
		if t[i].text == "::" && t[i+1].text == "class" && t[i+2].text == "=>" && t[i+4].text == "::" && t[i+5].text == "class" && i > 0 {
			model := x.qualifyType(s, t[i-1].text)
			policy := x.qualifyType(s, t[i+3].text)
			x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "policy_registration", path: s.path, line: t[i-1].line, endLine: t[i+5].line, code: s.span(i-1, i+5), symbol: model + "=>" + policy, applicability: "Policy registration is not proof of authorization invocation"})
		}
		if t[i].kind == "literal" && t[i+1].text == "=>" && t[i+3].text == "::" && t[i+4].text == "class" {
			class := x.qualifyType(s, t[i+2].text)
			if strings.Contains(strings.ToLower(s.path), "kernel") || strings.Contains(strings.ToLower(class), "middleware") || strings.Contains(strings.ToLower(s.path), "bootstrap/") {
				x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "middleware_alias", path: s.path, line: t[i].line, endLine: t[i+4].line, code: s.span(i, i+4), symbol: semanticUnquote(t[i].text) + "=>" + class, targets: x.methodIDs(class, "handle"), applicability: "alias declaration only; check attachment to selected route/group and middleware execution"})
			}
		}
		if t[i].text == "Gate" && t[i+1].text == "::" && (t[i+2].text == "define" || t[i+2].text == "policy" || t[i+2].text == "before") && t[i+3].text == "(" && t[i+3].pair > 0 {
			end := t[i+3].pair
			if t[i+2].text == "policy" {
				args := semanticTokenArguments(t, i+4, end, false)
				if len(args) == 2 {
					model := x.qualifyType(s, semanticClassReference(s, args[0][0], args[0][1]))
					policy := x.qualifyType(s, semanticClassReference(s, args[1][0], args[1][1]))
					x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "policy_registration", path: s.path, line: t[i].line, endLine: t[end].line, code: s.span(i, end), symbol: model + "=>" + policy, applicability: "explicit Gate::policy registration; verify provider activation and operation-level authorization invocation"})
				}
			}
			if t[i+2].text == "before" {
				x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "gate_before_registration", path: s.path, line: t[i].line, endLine: t[end].line, code: s.span(i, end), symbol: "Gate::before", applicability: "global Gate hook context only; inspect true/false/null result and activation; not proof of protection"})
			}
			var targets []string
			if t[i+2].text == "define" {
				// Exact [Policy::class, 'method'] callback only; no guessed
				// conventional policy or arbitrary nearby class match.
				for j := i + 5; j+6 < end; j++ {
					if t[j].text == "[" && t[j+2].text == "::" && t[j+3].text == "class" && t[j+4].text == "," && t[j+5].kind == "literal" && t[j+6].text == "]" {
						targets = append(targets, x.methodIDs(x.qualifyType(s, t[j+1].text), semanticUnquote(t[j+5].text))...)
					}
				}
			}
			if t[i+2].text == "define" && t[i+4].kind == "literal" && i+5 < end && t[i+5].text == "," {
				x.bindings = append(x.bindings, semanticFrameworkBinding{kind: "gate_registration", path: s.path, line: t[i].line, endLine: t[end].line, code: s.span(i, end), symbol: semanticUnquote(t[i+4].text), targets: targets, applicability: "Gate definition only; match exact ability and guarded object to the calling operation"})
			}
		}
	}
}

func (x *repositorySemanticIndex) bindLaravelCall(call *semanticCall) {
	m := call.caller
	if m.class.source.language != "php" {
		return
	}
	typ := x.qualifyType(m.class.source, call.receiverType)
	kind, applicability := "", ""
	switch strings.ToLower(call.name) {
	case "authorize", "authorizeforuser", "authorizeresource", "allows", "denies", "check", "can", "cannot":
		kind = "authorization_invocation"
		applicability = "verify ability, authenticated subject, exact protected object and rejecting control flow; a boolean check alone may not guard the operation"
	case "withoutglobalscope", "withoutglobalscopes", "withoutmiddleware", "forcefill", "unguard":
		kind = "framework_control_bypass"
		applicability = "explicit bypass marker; verify receiver and whether this path uses the bypassed guard"
	case "dispatch", "dispatchsync", "dispatchnow":
		kind = "job_dispatch"
		applicability = "asynchronous/dispatch boundary; follow constructor fields to handle(), do not infer identical request/worker authorization or transaction scope"
	}
	if kind != "" {
		targets := []string{m.id}
		if kind == "job_dispatch" {
			targets = append(targets, x.methodIDs(typ, "__construct")...)
			targets = append(targets, x.methodIDs(typ, "handle")...)
			targets = append(targets, x.methodIDs(typ, "execute")...)
		}
		x.bindings = append(x.bindings, semanticFrameworkBinding{kind: kind, path: m.class.source.path, line: call.line, endLine: call.endLine, code: semanticCallSource(call), symbol: typ + "#" + call.name, targets: targets, applicability: applicability})
	}
}
