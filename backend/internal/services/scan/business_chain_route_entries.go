package scan

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// PHP route registration files (ThinkPHP route/*.php, Laravel routes/*.php)
// contain one-line statements that the heuristic extractor names
// "anonymous_handler". Such a statement is not an executable entry body: the
// real entry is the controller method its action names. When the controller
// method can be identified, the business chain starts at that method and the
// registration line is attached as route context; anonymous_handler stays
// only as the fallback for actions that cannot be resolved (closures, dynamic
// strings, ambiguous classes).
//
// Strict framework bindings (thinkphp_route / laravel_route) win. The lenient
// resolution below is navigation only: it never claims the route is deployed,
// active or protected, and it refuses ambiguous class matches.

var phpRouteRegistrationAction = regexp.MustCompile(`(?i)(?:\bRoute\s*::\s*|->\s*)(?:get|post|put|patch|delete|head|options|any|rule|match)\s*\(\s*(?:\[[^\]]*\]\s*,\s*)?(?:'[^']*'|"[^"]*")\s*,\s*(?:'([^']+)'|"([^"]+)"|\[\s*(\\?[A-Za-z_][\w\\]*)\s*::\s*class\s*,\s*['"]([A-Za-z_]\w*)['"]\s*\])`)

var phpRouteMethodName = regexp.MustCompile(`^[A-Za-z_]\w*$`)

type phpRouteAction struct {
	controller, method string
	// thinkPHP is true for 'a.b.Controller/method' path-style actions whose
	// directory segments must match the controller file location.
	thinkPHP bool
}

// parsePHPRouteActions extracts every literal controller action registered by
// a route statement. Closures and computed actions yield nothing.
func parsePHPRouteActions(statement string) []phpRouteAction {
	var result []phpRouteAction
	for _, match := range phpRouteRegistrationAction.FindAllStringSubmatch(statement, -1) {
		if match[3] != "" {
			result = append(result, phpRouteAction{controller: strings.TrimPrefix(match[3], "\\"), method: match[4]})
			continue
		}
		action := match[1]
		if action == "" {
			action = match[2]
		}
		action = strings.ReplaceAll(strings.TrimSpace(action), "\\\\", "\\")
		if at := strings.Index(action, "@"); at > 0 {
			controller, method := strings.TrimPrefix(action[:at], "\\"), action[at+1:]
			if thinkPHPClassName.MatchString(controller) && phpRouteMethodName.MatchString(method) {
				result = append(result, phpRouteAction{controller: controller, method: method})
			}
			continue
		}
		if parts := thinkPHPAction.FindStringSubmatch(action); len(parts) == 3 {
			result = append(result, phpRouteAction{controller: parts[1], method: parts[2], thinkPHP: true})
		}
	}
	return result
}

// phpRouteNavigationTargets resolves one parsed action to semantic method IDs.
// It returns nothing unless exactly one controller class matches.
func (x *repositorySemanticIndex) phpRouteNavigationTargets(routeFile string, action phpRouteAction) (string, []string) {
	if x == nil || action.controller == "" || action.method == "" {
		return "", nil
	}
	if !action.thinkPHP {
		if s := x.sources[routeFile]; s != nil {
			if q := x.qualifyType(s, action.controller); len(x.classes[q]) == 1 {
				if ids := x.methodIDs(q, action.method); len(ids) > 0 {
					return q, ids
				}
			}
		}
		if len(x.classes[action.controller]) == 1 {
			if ids := x.methodIDs(action.controller, action.method); len(ids) > 0 {
				return action.controller, ids
			}
		}
	}
	var base, dir string
	if action.thinkPHP {
		segments := strings.Split(action.controller, ".")
		base = segments[len(segments)-1]
		dir = strings.ToLower(strings.Join(segments[:len(segments)-1], "/"))
	} else {
		segments := strings.Split(action.controller, "\\")
		base = segments[len(segments)-1]
	}
	qualifiedNames := make([]string, 0, len(x.classes))
	for qualified := range x.classes {
		qualifiedNames = append(qualifiedNames, qualified)
	}
	sort.Strings(qualifiedNames)
	var candidates []*semanticClass
	for _, qualified := range qualifiedNames {
		for _, c := range x.classes[qualified] {
			if c.source == nil || c.source.language != "php" {
				continue
			}
			if !strings.EqualFold(c.name, base) && !(action.thinkPHP && strings.EqualFold(c.name, base+"Controller")) {
				continue
			}
			lowerPath := strings.ToLower(c.source.path)
			if action.thinkPHP {
				want := "controller/" + strings.ToLower(c.name) + ".php"
				if dir != "" {
					want = "controller/" + dir + "/" + strings.ToLower(c.name) + ".php"
				}
				if !strings.HasSuffix(lowerPath, "/"+want) && lowerPath != want {
					continue
				}
			} else if strings.Contains(action.controller, "\\") && !strings.HasSuffix(strings.ToLower(c.qualified), strings.ToLower(action.controller)) {
				continue
			}
			candidates = append(candidates, c)
		}
	}
	if len(candidates) > 1 {
		// Prefer the controller of the route file's own ThinkPHP application,
		// then the same project directory; never pick among equals.
		if project, application, ok := thinkPHPApplicationScope(routeFile); ok {
			candidates = filterPHPRouteCandidates(candidates, path.Join(project, "app", application)+"/")
		}
	}
	if len(candidates) > 1 {
		root := phpRouteProjectRoot(routeFile)
		if _, _, scoped := thinkPHPApplicationScope(routeFile); action.thinkPHP && !scoped {
			// Single-application ThinkPHP: route/*.php maps to app/controller.
			candidates = filterPHPRouteCandidates(candidates, root+"app/controller/")
		}
		if len(candidates) > 1 && root != "" {
			candidates = filterPHPRouteCandidates(candidates, root)
		}
	}
	if len(candidates) != 1 {
		return "", nil
	}
	ids := x.methodIDs(candidates[0].qualified, action.method)
	var own []string
	for _, id := range ids {
		if m := x.methods[id]; m != nil && m.class == candidates[0] {
			own = append(own, id)
		}
	}
	if len(own) == 0 {
		return "", nil
	}
	return candidates[0].qualified, own
}

func filterPHPRouteCandidates(candidates []*semanticClass, prefix string) []*semanticClass {
	var filtered []*semanticClass
	for _, c := range candidates {
		if strings.HasPrefix(c.source.path, prefix) {
			filtered = append(filtered, c)
		}
	}
	if len(filtered) == 0 {
		return candidates
	}
	return filtered
}

// phpRouteProjectRoot is the directory that contains route/ or routes/.
func phpRouteProjectRoot(routeFile string) string {
	parts := strings.Split(normalizeRelativePath(routeFile), "/")
	for i := len(parts) - 2; i >= 0; i-- {
		if parts[i] == "route" || parts[i] == "routes" {
			if i == 0 {
				return ""
			}
			return strings.Join(parts[:i], "/") + "/"
		}
	}
	return ""
}

type phpRouteRegistration struct {
	symbol  string
	targets []string // semantic method IDs
	strict  bool     // from a framework binding rather than lenient navigation
}

// phpRouteRegistrations maps file -> line -> resolved controller targets for
// every PHP route statement. Strict framework bindings are used as-is; other
// literal actions are resolved leniently.
func (x *repositorySemanticIndex) phpRouteRegistrations() map[string]map[int]phpRouteRegistration {
	result := map[string]map[int]phpRouteRegistration{}
	if x == nil {
		return result
	}
	put := func(file string, line int, registration phpRouteRegistration) {
		if result[file] == nil {
			result[file] = map[int]phpRouteRegistration{}
		}
		if existing, ok := result[file][line]; ok && existing.strict && !registration.strict {
			return
		}
		result[file][line] = registration
	}
	for _, binding := range x.bindings {
		if (binding.kind == "thinkphp_route" || binding.kind == "laravel_route") && len(binding.targets) > 0 && binding.symbol != "route_resolution_configuration" {
			put(binding.path, binding.line, phpRouteRegistration{symbol: binding.symbol, targets: append([]string(nil), binding.targets...), strict: true})
		}
	}
	paths := make([]string, 0, len(x.sources))
	for p, s := range x.sources {
		if s.language == "php" && strings.Contains(strings.ToLower(s.code), "route") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		lines := strings.Split(strings.ReplaceAll(x.sources[p].code, "\r\n", "\n"), "\n")
		for i, line := range lines {
			// Only route registrations: Route::verb(...), Route::middleware()->verb(...),
			// $router->verb(...). A bare ->get('a', 'b/c') elsewhere is config/request access.
			if !strings.Contains(strings.ToLower(line), "route") {
				continue
			}
			if existing, ok := result[p][i+1]; ok && existing.strict {
				continue
			}
			text := line
			if i+1 < len(lines) && !strings.Contains(line, ";") {
				text += " " + lines[i+1] // action on the continuation line
			}
			var symbols, targets []string
			for _, action := range parsePHPRouteActions(text) {
				qualified, ids := x.phpRouteNavigationTargets(p, action)
				if len(ids) == 0 {
					continue
				}
				symbols = appendUniqueString(symbols, qualified+"#"+action.method)
				for _, id := range ids {
					targets = appendUniqueString(targets, id)
				}
			}
			if len(targets) > 0 {
				put(p, i+1, phpRouteRegistration{symbol: strings.Join(symbols, ","), targets: targets})
			}
		}
	}
	return result
}

// routeRegistrationIn returns the merged registration for a heuristic
// function's line range, if any statement in it resolved.
func routeRegistrationIn(registrations map[int]phpRouteRegistration, start, end int) (phpRouteRegistration, bool) {
	var merged phpRouteRegistration
	found := false
	for line := start; line <= end; line++ {
		registration, ok := registrations[line]
		if !ok {
			continue
		}
		if !found {
			merged.strict = registration.strict
		} else {
			merged.strict = merged.strict && registration.strict
		}
		found = true
		if merged.symbol == "" {
			merged.symbol = registration.symbol
		} else if registration.symbol != merged.symbol {
			merged.symbol += "," + registration.symbol
		}
		for _, target := range registration.targets {
			merged.targets = appendUniqueString(merged.targets, target)
		}
	}
	return merged, found
}
