package scan

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

const repositorySemanticVersion = "java-php-evidence-v5-scoped-php-global-calls"

type repositorySemanticIndex struct {
	sources                                        map[string]*semanticSource
	classes                                        map[string][]*semanticClass
	methods                                        map[string]*semanticMethod
	orderedMethods                                 []*semanticMethod
	methodsByFile                                  map[string][]*semanticMethod
	methodsByName                                  map[string][]*semanticMethod
	incoming                                       map[string][]*semanticCall
	bindings                                       []semanticFrameworkBinding
	coverage                                       sourceAnalysisCoverage
	resolvedCalls, ambiguousCalls, unresolvedCalls int
	parseGaps                                      []string
	resolutionComplete                             bool
	evidenceCache                                  repositoryEvidenceCache
	root                                           string
	selectedSourcePaths                            map[string]string
}

type semanticFrameworkBinding struct {
	kind, path, code, symbol, applicability string
	line, endLine                           int
	targets                                 []string
}

func buildRepositorySemanticIndex(ctx context.Context, root string, files []string) *repositorySemanticIndex {
	x := &repositorySemanticIndex{sources: map[string]*semanticSource{}, classes: map[string][]*semanticClass{}, methods: map[string]*semanticMethod{}, incoming: map[string][]*semanticCall{}, coverage: newSourceAnalysisCoverage(0)}
	x.root = filepath.Clean(root)
	x.selectedSourcePaths = map[string]string{}
	for _, file := range files {
		x.selectedSourcePaths[normalizeRelativePath(relativeDisplayPath(root, file))] = file
	}
	var eligible []string
	for _, file := range files {
		switch strings.ToLower(filepath.Ext(file)) {
		case ".java", ".php", ".xml":
			eligible = append(eligible, file)
		}
	}
	sort.Strings(eligible)
	x.coverage.EligibleFiles = len(eligible)
	for i, file := range eligible {
		if ctx.Err() != nil {
			for _, pending := range eligible[i:] {
				x.coverage.skip(relativeDisplayPath(root, pending), "stage_interrupted")
			}
			break
		}
		code, reason := readAuditableSource(file)
		path := normalizeRelativePath(relativeDisplayPath(root, file))
		if reason != "" {
			x.coverage.skip(path, reason)
			continue
		}
		var s *semanticSource
		if strings.EqualFold(filepath.Ext(file), ".xml") {
			s = &semanticSource{path: path, language: "xml", code: string(code)}
		} else {
			s = parseSemanticSource(path, string(code))
		}
		x.sources[path] = s
		x.coverage.ProcessedFiles++
		x.coverage.ProcessedBytes += int64(len(code))
		x.coverage.ProcessedShards++
		for _, gap := range s.parseGaps {
			x.parseGaps = append(x.parseGaps, path+":"+gap)
		}
		for _, c := range s.classes {
			x.classes[c.qualified] = append(x.classes[c.qualified], c)
			for _, m := range c.methods {
				x.methods[m.id] = m
			}
		}
	}
	// Freeze deterministic lookup tables before concurrent evidence readers.
	x.orderedMethods = x.sortedMethods()
	x.methodsByFile = map[string][]*semanticMethod{}
	x.methodsByName = map[string][]*semanticMethod{}
	for _, method := range x.orderedMethods {
		x.methodsByFile[method.class.source.path] = append(x.methodsByFile[method.class.source.path], method)
		key := strings.ToLower(method.name)
		x.methodsByName[key] = append(x.methodsByName[key], method)
	}
	for path := range x.methodsByFile {
		sort.Slice(x.methodsByFile[path], func(i, j int) bool { return x.methodsByFile[path][i].line < x.methodsByFile[path][j].line })
	}
	// Propagate constructor property types and resolved return types to local
	// receivers. Every iteration is monotone and independent of map order.
	for _, m := range x.sortedMethods() {
		if m.name != "__construct" {
			continue
		}
		for variable, typ := range m.variables {
			if strings.HasPrefix(variable, "$this->") {
				m.class.fields[strings.TrimPrefix(variable, "$this->")] = typ
			}
		}
	}
	x.inheritPHPFieldTypes()
	for _, m := range x.sortedMethods() {
		if m.class.source.language == "php" {
			m.calls = nil
			parseSemanticCalls(m)
		}
	}
	for iteration := 0; iteration < 4; iteration++ {
		changed := false
		for _, m := range x.sortedMethods() {
			returnTypes := map[string]string{}
			for _, call := range m.calls {
				if ctx.Err() != nil {
					x.parseGaps = append(x.parseGaps, "call_resolution_interrupted")
					return x
				}
				// Never resolve an earlier call using a variable's final type.
				// Only an earlier return assignment can fill an unknown receiver.
				if typ := returnTypes[call.receiver]; typ != "" && (call.receiverType == "" || call.receiverType == "var") {
					call.receiverType = typ
				}
				call.targets, call.resolution = x.resolveCall(call)
				if len(call.targets) == 1 && call.assigned != "" && call.targets[0].returnType != "" {
					typ := x.qualifyType(call.targets[0].class.source, call.targets[0].returnType)
					returnTypes[call.assigned] = typ
					if m.variables[call.assigned] != typ {
						m.variables[call.assigned] = typ
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	for _, m := range x.sortedMethods() {
		for _, call := range m.calls {
			if len(call.targets) == 1 {
				x.resolvedCalls++
			} else if len(call.targets) > 1 {
				x.ambiguousCalls++
			} else {
				x.unresolvedCalls++
			}
			for _, target := range call.targets {
				x.incoming[target.id] = append(x.incoming[target.id], call)
			}
		}
	}
	x.buildFrameworkBindings(ctx)
	x.resolutionComplete = ctx.Err() == nil
	sort.Strings(x.parseGaps)
	return x
}

func (x *repositorySemanticIndex) sortedMethods() []*semanticMethod {
	if x.orderedMethods != nil {
		return x.orderedMethods
	}
	keys := make([]string, 0, len(x.methods))
	for key := range x.methods {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]*semanticMethod, 0, len(keys))
	for _, key := range keys {
		result = append(result, x.methods[key])
	}
	return result
}

func (x *repositorySemanticIndex) qualifyType(s *semanticSource, typ string) string {
	typ = strings.TrimSpace(typ)
	if i := strings.Index(typ, "<"); i >= 0 {
		typ = typ[:i]
	}
	typ = strings.TrimSuffix(typ, "[]")
	if typ == "" {
		return ""
	}
	if strings.HasPrefix(typ, "\\") {
		return strings.TrimPrefix(typ, "\\")
	}
	if len(x.classes[typ]) > 0 {
		return typ
	}
	separator := "."
	if s.language == "php" {
		separator = "\\"
	}
	parts := strings.Split(typ, separator)
	if imported := s.imports[parts[0]]; imported != "" {
		return imported + strings.TrimPrefix(typ, parts[0])
	}
	if s.namespace != "" {
		candidate := s.namespace + separator + typ
		if len(x.classes[candidate]) > 0 || len(s.wildcardImports) == 0 {
			return candidate
		}
	}
	if len(s.wildcardImports) > 0 {
		var matched string
		for _, pkg := range s.wildcardImports {
			candidate := pkg + separator + typ
			if len(x.classes[candidate]) > 0 {
				if matched != "" && matched != candidate {
					matched = ""
					break
				}
				matched = candidate
			}
		}
		if matched != "" {
			return matched
		}
	}
	if s.namespace != "" {
		return s.namespace + separator + typ
	}
	return typ
}

func (x *repositorySemanticIndex) resolveCall(call *semanticCall) ([]*semanticMethod, string) {
	if call.receiverType == "" {
		if call.caller.class.source.language == "php" && call.receiver == "" {
			return nil, "global_function_unresolved:" + call.name
		}
		return nil, "receiver_type_unresolved"
	}
	s := call.caller.class.source
	typ := x.qualifyType(s, call.receiverType)
	classes := x.classes[typ]
	if len(classes) == 0 {
		return nil, "external_or_unindexed_receiver:" + typ
	}
	if len(classes) > 1 {
		return nil, "duplicate_qualified_type:" + typ
	}
	name := call.name
	if name == "<constructor>" {
		name = classes[0].name
		if s.language == "php" {
			name = "__construct"
		}
	}
	var targets []*semanticMethod
	seen := map[string]bool{}
	var lookup func(*semanticClass, int)
	lookup = func(c *semanticClass, depth int) {
		if depth > 8 || seen[c.qualified] {
			return
		}
		seen[c.qualified] = true
		local := false
		for _, m := range c.methods {
			matches := m.name == name
			if s.language == "php" {
				matches = strings.EqualFold(m.name, name)
			}
			if !matches || len(call.args) < m.minArgs || !m.variadic && len(call.args) > len(m.params) {
				continue
			}
			if !semanticArgumentTypesCompatible(call, m) {
				continue
			}
			targets = append(targets, m)
			local = true
		}
		if !local {
			for _, parent := range c.parents {
				for _, p := range x.classes[x.qualifyType(c.source, parent)] {
					lookup(p, depth+1)
				}
			}
		}
	}
	lookup(classes[0], 0)
	// An interface/abstract declaration is a contract, not an implementation.
	// Expand only declared inheritance; multiple implementations stay ambiguous.
	var implementations []*semanticMethod
	for _, target := range targets {
		if target.body >= 0 {
			implementations = append(implementations, target)
			continue
		}
		for _, m := range x.methodsByName[strings.ToLower(target.name)] {
			if m.body >= 0 && m.name == target.name && len(m.params) == len(target.params) && semanticArgumentTypesCompatible(call, m) && x.extendsClass(m.class, target.class.qualified, map[string]bool{}) {
				implementations = append(implementations, m)
			}
		}
	}
	if len(implementations) > 0 {
		targets = implementations
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].id < targets[j].id })
	if len(targets) == 1 {
		if targets[0].body < 0 {
			return targets, "declaration_only"
		}
		return targets, "resolved_receiver_and_signature"
	}
	if len(targets) > 1 {
		return targets, "ambiguous_implementation_or_overload"
	}
	return nil, "method_signature_unresolved:" + typ + "#" + name
}

func semanticArgumentTypesCompatible(call *semanticCall, method *semanticMethod) bool {
	// Use known primitives, literals, and disjoint concrete JDK/value types to
	// disambiguate overloads. Unknown types, null, generics, Object/interface
	// supertypes, user class hierarchies, and dynamic PHP arguments stay open.
	normalize := func(value string) string {
		raw := strings.TrimSpace(value)
		isArray := strings.HasSuffix(raw, "[]")
		simple := strings.ToLower(semanticSimpleType(raw))
		if simple == "" || simple == "var" || simple == "object" || simple == "serializable" || simple == "comparable" || simple == "charsequence" {
			return ""
		}
		if isArray {
			return simple + "[]"
		}
		switch simple {
		case "string":
			return "string"
		case "int", "integer":
			return "int"
		case "long":
			return "long"
		case "double":
			return "double"
		case "float":
			return "float"
		case "short":
			return "short"
		case "byte":
			return "byte"
		case "char", "character":
			return "char"
		case "bool", "boolean":
			return "boolean"
		case "file", "path", "uri", "url", "date", "localdate", "localdatetime", "bigdecimal", "uuid", "inputstream", "outputstream", "reader", "writer", "bytearrayinputstream", "multipartfile":
			return simple
		}
		return ""
	}
	for i, arg := range call.argTypes {
		if i >= len(method.params) {
			break
		}
		a, p := normalize(arg), normalize(method.params[i].Type)
		if a == "" || p == "" || a == p {
			continue
		}
		if (a == "int" && (p == "long" || p == "double" || p == "float")) ||
			(a == "short" && (p == "int" || p == "long" || p == "double" || p == "float")) ||
			(a == "byte" && (p == "short" || p == "int" || p == "long" || p == "double" || p == "float")) ||
			(a == "float" && p == "double") ||
			(a == "bytearrayinputstream" && p == "inputstream") {
			continue
		}
		return false
	}
	return true
}

func (x *repositorySemanticIndex) extendsClass(c *semanticClass, qualified string, seen map[string]bool) bool {
	if seen[c.qualified] {
		return false
	}
	seen[c.qualified] = true
	for _, parent := range c.parents {
		p := x.qualifyType(c.source, parent)
		if p == qualified {
			return true
		}
		for _, candidate := range x.classes[p] {
			if x.extendsClass(candidate, qualified, seen) {
				return true
			}
		}
	}
	return false
}

func (x *repositorySemanticIndex) methodAt(path string, line int) *semanticMethod {
	path = normalizeRelativePath(path)
	methods := x.methodsByFile[path]
	if len(methods) == 0 {
		var matchingPath string
		for file := range x.methodsByFile {
			if strings.HasSuffix(path, "/"+file) || strings.HasSuffix(file, "/"+path) {
				if matchingPath != "" {
					return nil
				}
				matchingPath = file
			}
		}
		methods = x.methodsByFile[matchingPath]
	}
	var match *semanticMethod
	for _, m := range methods {
		if line < m.line || line > m.endLine {
			continue
		}
		for _, excluded := range m.excludedSpans {
			if line >= excluded[0] && line <= excluded[1] {
				return nil
			}
		}
		if match != nil {
			return nil
		}
		match = m
	}
	return match
}

func (x *repositorySemanticIndex) methodIDs(qualified, method string) []string {
	var result []string
	for _, c := range x.classes[qualified] {
		for _, m := range c.methods {
			if m.name == method || c.source.language == "php" && strings.EqualFold(m.name, method) {
				result = append(result, m.id)
			}
		}
	}
	sort.Strings(result)
	return result
}

func (x *repositorySemanticIndex) stats() map[string]interface{} {
	return map[string]interface{}{"version": repositorySemanticVersion, "coverage": x.coverage, "coverage_complete": x.coverage.complete(), "binding_pass_complete": x.resolutionComplete, "classes": len(x.classes), "methods": len(x.methods), "resolved_calls": x.resolvedCalls, "ambiguous_calls": x.ambiguousCalls, "unresolved_or_external_calls": x.unresolvedCalls, "framework_bindings": len(x.bindings), "parse_gap_count": len(x.parseGaps), "parse_gap_samples": firstStrings(x.parseGaps, 20)}
}

func semanticMethodSource(m *semanticMethod) string { return m.class.source.span(m.start, m.end) }
func semanticCallSource(c *semanticCall) string     { return c.caller.class.source.span(c.start, c.end) }

func semanticCallBinding(c *semanticCall, target *semanticMethod) string {
	var parts []string
	for i, arg := range c.args {
		if i >= len(target.params) {
			break
		}
		parts = append(parts, fmt.Sprintf("arg[%d] %s -> param[%d] %s", i, arg, i, target.params[i].Name))
	}
	if c.assigned != "" {
		parts = append(parts, fmt.Sprintf("return(%s) -> %s", target.name, c.assigned))
	}
	return strings.Join(parts, "; ")
}

// inheritPHPFieldTypes adds /** @var X */ property types and makes property
// types declared (or constructor-assigned) in an indexed PHP parent class
// visible to subclass methods ($this->services in a child controller).
// Inherited types are stored fully qualified against the parent's own
// imports. A child's own declaration always wins.
func (x *repositorySemanticIndex) inheritPHPFieldTypes() {
	names := make([]string, 0, len(x.classes))
	for qualified := range x.classes {
		names = append(names, qualified)
	}
	sort.Strings(names)
	var classes []*semanticClass
	for _, qualified := range names {
		for _, c := range x.classes[qualified] {
			if c.source != nil && c.source.language == "php" {
				classes = append(classes, c)
			}
		}
	}
	for _, c := range classes {
		t := c.source.tokens
		if c.open < 0 || c.close >= len(t) || c.open >= c.close {
			continue
		}
		for name, typ := range semanticPHPDocProperties(c.source.code[t[c.open].start:t[c.close].end]) {
			if c.fields[name] == "" {
				c.fields[name] = typ
			}
		}
	}
	own := map[*semanticClass]map[string]string{}
	for _, c := range classes {
		fields := map[string]string{}
		for name, typ := range c.fields {
			if typ == "" {
				continue
			}
			if q := x.qualifyType(c.source, typ); len(x.classes[q]) > 0 {
				fields[name] = "\\" + q
			}
		}
		own[c] = fields
	}
	for _, c := range classes {
		seen := map[*semanticClass]bool{c: true}
		var walk func(child *semanticClass, depth int)
		walk = func(child *semanticClass, depth int) {
			if depth > 8 {
				return
			}
			for _, parent := range child.parents {
				candidates := x.classes[x.qualifyType(child.source, parent)]
				if len(candidates) != 1 || seen[candidates[0]] {
					continue
				}
				pc := candidates[0]
				seen[pc] = true
				fieldNames := make([]string, 0, len(own[pc]))
				for name := range own[pc] {
					fieldNames = append(fieldNames, name)
				}
				sort.Strings(fieldNames)
				for _, name := range fieldNames {
					if c.fields[name] == "" {
						c.fields[name] = own[pc][name]
					}
				}
				walk(pc, depth+1)
			}
		}
		walk(c, 0)
	}
}
