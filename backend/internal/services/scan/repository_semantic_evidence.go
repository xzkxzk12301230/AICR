package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

const maxRepositoryEvidenceMethods = 16
const maxRepositoryEvidenceReferences = 36

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func (x *repositorySemanticIndex) prepareFindings(ctx context.Context, findings []ai.FindingInput) []ai.FindingInput {
	for i := range findings {
		if ctx.Err() != nil {
			break
		}
		finding := &findings[i]
		// Rebuild index-owned evidence and independently revalidate any recovered
		// source against this scan; never trust model/checkpoint proof labels.
		finding.RepositoryEvidence = x.refreshedFindingEvidence(ctx, *finding)
	}
	return findings
}

func (x *repositorySemanticIndex) evidenceForUncached(finding ai.FindingInput) *ai.RepositoryEvidence {
	var seeds []*semanticMethod
	if method := x.methodAt(finding.FilePath, finding.LineNumber); method != nil {
		seeds = append(seeds, method)
	}
	for _, binding := range x.bindings {
		if binding.path == normalizeRelativePath(finding.FilePath) && binding.line <= finding.LineNumber && binding.endLine >= finding.LineNumber {
			for _, id := range binding.targets {
				if m := x.methods[id]; m != nil {
					seeds = append(seeds, m)
				}
			}
		}
	}
	if len(seeds) == 0 {
		return nil
	}
	evidence := &ai.RepositoryEvidence{Version: repositorySemanticVersion, Complete: x.coverage.complete() && x.resolutionComplete}
	if !x.resolutionComplete {
		evidence.Gaps = append(evidence.Gaps, "repository_binding_pass_incomplete")
	}
	type work struct {
		method *semanticMethod
		depth  int
		focus  int
	}
	queue := make([]work, 0)
	for _, m := range seeds {
		focus := m.line
		if x.methodAt(finding.FilePath, finding.LineNumber) == m {
			focus = finding.LineNumber
		}
		queue = append(queue, work{m, 0, focus})
	}
	selected := map[string]bool{}
	refKeys := map[string]bool{}
	edgeKeys := map[string]bool{}
	var methods []*semanticMethod
	addRef := func(ref ai.RepositorySourceReference) {
		key := fmt.Sprintf("%s|%s|%d|%d", ref.Kind, ref.FilePath, ref.Line, ref.EndLine)
		if refKeys[key] {
			return
		}
		refKeys[key] = true
		if len(evidence.References) >= maxRepositoryEvidenceReferences {
			evidence.Complete = false
			evidence.Gaps = appendUniqueString(evidence.Gaps, "repository_reference_window")
			return
		}
		evidence.References = append(evidence.References, ref)
	}
	addCall := func(call *semanticCall, target *semanticMethod) {
		key := fmt.Sprintf("%s|%d|%s", call.caller.id, call.line, target.id)
		if edgeKeys[key] {
			return
		}
		edgeKeys[key] = true
		if len(evidence.Calls) >= 64 {
			evidence.Complete = false
			evidence.Gaps = appendUniqueString(evidence.Gaps, "repository_call_window")
			return
		}
		evidence.Calls = append(evidence.Calls, ai.RepositoryCallBinding{Caller: call.caller.id, Callee: target.id, FilePath: call.caller.class.source.path, Line: call.line, Call: semanticCallSource(call), Binding: semanticCallBinding(call, target), Resolution: call.resolution})
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		m := current.method
		if selected[m.id] {
			continue
		}
		if len(methods) >= maxRepositoryEvidenceMethods {
			evidence.Complete = false
			evidence.Gaps = appendUniqueString(evidence.Gaps, "repository_method_window")
			break
		}
		selected[m.id] = true
		methods = append(methods, m)
		for _, transfer := range semanticValueTransfers(m) {
			if len(evidence.Transfers) >= 64 {
				evidence.Complete = false
				evidence.Gaps = appendUniqueString(evidence.Gaps, "repository_value_transfer_window")
				break
			}
			evidence.Transfers = append(evidence.Transfers, transfer)
		}
		addRef(ai.RepositorySourceReference{Kind: "method_source", Symbol: m.id, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, FocusLine: current.focus, Code: semanticMethodSource(m), Applicability: "exact method scope; independently verify argument/field/return data flow and branch guards"})
		if len(m.class.source.parseGaps) > 0 {
			for _, gap := range m.class.source.parseGaps {
				if !semanticGapAffectsMethod(gap, m) {
					continue
				}
				evidence.Complete = false
				evidence.Gaps = appendUniqueString(evidence.Gaps, m.class.source.path+":"+gap)
			}
		}
		for _, call := range m.calls {
			for _, target := range call.targets {
				addCall(call, target)
				if current.depth < 3 {
					queue = append(queue, work{target, current.depth + 1, target.line})
				} else if !selected[target.id] {
					evidence.Complete = false
					evidence.Gaps = appendUniqueString(evidence.Gaps, "repository_call_depth")
				}
			}
			if len(call.targets) > 1 || call.resolution == "declaration_only" || strings.HasPrefix(call.resolution, "duplicate_") || call.resolution == "receiver_type_unresolved" || strings.HasPrefix(call.resolution, "global_function_unresolved:") || strings.HasPrefix(call.resolution, "method_signature_unresolved") {
				evidence.Complete = false
				evidence.Gaps = appendUniqueString(evidence.Gaps, fmt.Sprintf("%s:%d %s %s", m.class.source.path, call.line, call.name, call.resolution))
			}
		}
		for _, incoming := range x.incoming[m.id] {
			addCall(incoming, m)
			if current.depth < 3 {
				queue = append(queue, work{incoming.caller, current.depth + 1, incoming.line})
			} else if !selected[incoming.caller.id] {
				evidence.Complete = false
				evidence.Gaps = appendUniqueString(evidence.Gaps, "repository_caller_depth")
			}
		}
	}
	selectedTypes := map[string]bool{}
	registeredPolicyTypes := map[string]bool{}
	var sourceText strings.Builder
	for _, m := range methods {
		selectedTypes[m.class.qualified] = true
		sourceText.WriteString(semanticMethodSource(m))
		sourceText.WriteByte('\n')
		for _, call := range m.calls {
			typ := x.qualifyType(m.class.source, call.receiverType)
			if typ != "" {
				selectedTypes[typ] = true
			}
		}
		for _, typ := range m.variables {
			if typ != "" {
				selectedTypes[x.qualifyType(m.class.source, typ)] = true
			}
		}
	}
	addBinding := func(b semanticFrameworkBinding) {
		addRef(ai.RepositorySourceReference{Kind: b.kind, Symbol: b.symbol, FilePath: b.path, Line: b.line, EndLine: b.endLine, Code: b.code, Applicability: b.applicability})
		if source := x.sources[b.path]; source != nil {
			for _, gap := range source.parseGaps {
				if strings.HasPrefix(b.kind, "thinkphp_") && strings.HasPrefix(gap, "thinkphp_") && !thinkPHPGapInRange(gap, b.line, b.endLine) {
					continue // a sibling route's unresolved middleware is not this route
				}
				evidence.Complete = false
				evidence.Gaps = appendUniqueString(evidence.Gaps, b.path+":"+gap)
			}
		}
	}
	controllerSetupSeen := map[string]bool{}
	for _, m := range methods {
		if m.class.source.language != "php" || !strings.HasSuffix(m.class.name, "Controller") || controllerSetupSeen[m.class.qualified] {
			continue
		}
		controllerSetupSeen[m.class.qualified] = true
		for _, setup := range m.class.methods {
			if setup.name == "__construct" || setup.name == "middleware" {
				addRef(ai.RepositorySourceReference{Kind: "controller_middleware_setup", Symbol: setup.id, FilePath: setup.class.source.path, Line: setup.line, EndLine: setup.endLine, Code: semanticMethodSource(setup), Applicability: "controller middleware declaration; inspect only/except against the actual route method and inherited/global protection separately"})
			}
		}
	}
	var routeText strings.Builder
	for _, b := range x.bindings {
		direct := false
		for _, target := range b.targets {
			if selected[target] {
				direct = true
				break
			}
		}
		if direct {
			addBinding(b)
			if b.kind == "laravel_route" || b.kind == "laravel_route_group" || b.kind == "thinkphp_route" || b.kind == "thinkphp_route_group" {
				routeText.WriteString(b.code)
			}
			if b.kind == "job_dispatch" {
				for _, id := range b.targets {
					if method := x.methods[id]; method != nil && !selected[id] {
						addRef(ai.RepositorySourceReference{Kind: "job_handler", Symbol: id, FilePath: method.class.source.path, Line: method.line, EndLine: method.endLine, Code: semanticMethodSource(method), Applicability: b.applicability})
					}
				}
			}
		}
	}
	for _, b := range x.bindings {
		if (b.kind == "spring_security_configuration" || b.kind == "java_global_control_configuration") && methods[0].class.source.language == "java" {
			addBinding(b)
		}
		if b.kind == "gate_before_registration" && methods[0].class.source.language == "php" {
			addBinding(b)
		}
		if (b.kind == "model_scope" || b.kind == "mass_assignment_configuration" || b.kind == "model_attribute_transform") && selectedTypes[b.symbol] {
			addBinding(b)
		}
		if b.kind == "policy_registration" {
			parts := strings.SplitN(b.symbol, "=>", 2)
			if len(parts) == 2 && selectedTypes[parts[0]] {
				addBinding(b)
				selectedTypes[parts[1]] = true
				registeredPolicyTypes[parts[1]] = true
			}
		}
		if b.kind == "middleware_alias" {
			parts := strings.SplitN(b.symbol, "=>", 2)
			if len(parts) == 2 && semanticMiddlewareMention(routeText.String(), parts[0]) {
				addBinding(b)
				for _, id := range b.targets {
					if method := x.methods[id]; method != nil {
						addRef(ai.RepositorySourceReference{Kind: "middleware_implementation", Symbol: id, FilePath: method.class.source.path, Line: method.line, EndLine: method.endLine, Code: semanticMethodSource(method), Applicability: "verify this alias is effective after route-level exclusions"})
					}
				}
			}
		}
		if b.kind == "gate_registration" && (strings.Contains(sourceText.String(), "'"+b.symbol+"'") || strings.Contains(sourceText.String(), "\""+b.symbol+"\"") || semanticMiddlewareMention(routeText.String(), "can:"+b.symbol)) {
			addBinding(b)
			for _, id := range b.targets {
				if m := x.methods[id]; m != nil {
					addRef(ai.RepositorySourceReference{Kind: "available_policy", Symbol: m.id, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, Code: semanticMethodSource(m), Applicability: "exact Gate callback declaration; verify route ability, subject/object binding and provider activation"})
				}
			}
		}
	}
	// Policy auto-discovery is explicitly a possible framework binding, not an
	// authorization edge. The exact invocation must still appear in the route.
	for _, m := range x.sortedMethods() {
		if !strings.HasSuffix(m.class.name, "Policy") && !registeredPolicyTypes[m.class.qualified] {
			continue
		}
		model := strings.Replace(m.class.qualified, "\\Policies\\", "\\Models\\", 1)
		model = strings.TrimSuffix(model, "Policy")
		if selectedTypes[model] || selectedTypes[m.class.qualified] {
			addRef(ai.RepositorySourceReference{Kind: "available_policy", Symbol: m.id, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, Code: semanticMethodSource(m), Applicability: "available registered/convention Policy; existence alone does not prove invocation for this operation"})
		}
	}
	// Include exact MyBatis <sql> fragments referenced by attached statements.
	for rounds := 0; rounds < 3; rounds++ {
		before := len(evidence.References)
		for _, ref := range append([]ai.RepositorySourceReference(nil), evidence.References...) {
			if ref.Kind != "mybatis_statement" && ref.Kind != "mybatis_sql_fragment" {
				continue
			}
			for _, match := range semanticMapperInclude.FindAllStringSubmatch(ref.Code, -1) {
				id := match[1]
				ns := strings.SplitN(ref.Symbol, "#", 2)[0]
				symbol := ns + "#" + id
				if dot := strings.LastIndex(id, "."); dot >= 0 {
					symbol = id[:dot] + "#" + id[dot+1:]
				}
				found := false
				for _, b := range x.bindings {
					if b.kind == "mybatis_sql_fragment" && b.symbol == symbol {
						addBinding(b)
						found = true
					}
				}
				if !found {
					evidence.Complete = false
					evidence.Gaps = appendUniqueString(evidence.Gaps, "mapper_include:"+symbol)
				}
			}
		}
		if before == len(evidence.References) {
			break
		}
	}
	attachedFragments := map[string]bool{}
	for _, ref := range evidence.References {
		if ref.Kind == "mybatis_sql_fragment" {
			attachedFragments[ref.Symbol] = true
		}
	}
	for _, ref := range evidence.References {
		if ref.Kind != "mybatis_statement" && ref.Kind != "mybatis_sql_fragment" {
			continue
		}
		for _, match := range semanticMapperInclude.FindAllStringSubmatch(ref.Code, -1) {
			id := match[1]
			symbol := strings.SplitN(ref.Symbol, "#", 2)[0] + "#" + id
			if dot := strings.LastIndex(id, "."); dot >= 0 {
				symbol = id[:dot] + "#" + id[dot+1:]
			}
			if !attachedFragments[symbol] {
				evidence.Complete = false
				evidence.Gaps = appendUniqueString(evidence.Gaps, "mapper_include_not_attached:"+symbol)
			}
		}
	}
	if !x.coverage.complete() {
		evidence.Gaps = appendUniqueString(evidence.Gaps, "repository_source_coverage_incomplete")
	}
	return evidence
}

var semanticMapperInclude = regexp.MustCompile(`<include\b[^>]*\brefid\s*=\s*["']([^"']+)["']`)

func semanticMiddlewareMention(code, alias string) bool {
	for _, quote := range []string{"'", "\""} {
		if strings.Contains(code, quote+alias+quote) || strings.Contains(code, quote+alias+":") || (strings.HasPrefix(alias, "can:") && strings.Contains(code, quote+alias+",")) {
			return true
		}
	}
	return false
}

func repositoryEvidenceFromMetadata(raw string) *ai.RepositoryEvidence {
	var data struct {
		Evidence *ai.RepositoryEvidence `json:"repository_semantics"`
	}
	if json.Unmarshal([]byte(raw), &data) != nil {
		return nil
	}
	return data.Evidence
}

func repositoryEvidenceMetadata(raw string, evidence *ai.RepositoryEvidence) string {
	if evidence == nil {
		return raw
	}
	data := map[string]interface{}{}
	_ = json.Unmarshal([]byte(raw), &data)
	if data == nil {
		data = map[string]interface{}{}
	}
	data["repository_semantics"] = evidence
	encoded, _ := json.Marshal(data)
	return string(encoded)
}

func (x *repositorySemanticIndex) augmentCodeSag(graph *codeSagGraph, eventsByFile map[string][]codeSagEvent) {
	for i := range graph.Events {
		e := &graph.Events[i]
		if strings.HasSuffix(strings.ToLower(e.FilePath), ".xml") {
			for _, binding := range x.bindings {
				if (binding.kind == "mybatis_statement" || binding.kind == "mybatis_sql_fragment") && e.FilePath == binding.path && e.LineStart >= binding.line && e.LineStart <= binding.endLine {
					if e.Metadata == nil {
						e.Metadata = map[string]string{}
					}
					e.Metadata["semantic_parser"] = repositorySemanticVersion
					e.Metadata["semantic_scope"] = binding.symbol
					break
				}
			}
		}
		if !strings.HasSuffix(strings.ToLower(e.FilePath), ".java") && !strings.HasSuffix(strings.ToLower(e.FilePath), ".php") {
			continue
		}
		if e.Metadata == nil {
			e.Metadata = map[string]string{}
		}
		e.Metadata["semantic_parser"] = repositorySemanticVersion
		if m := x.methodAt(e.FilePath, e.LineStart); m != nil {
			e.Metadata["semantic_scope"] = m.id
		} else {
			e.Metadata["semantic_scope"] = "unresolved"
		}
	}
	definitions := map[string]codeSagEvent{}
	for _, m := range x.sortedMethods() {
		e := codeSagEvent{ID: codeSagEventID("definition", m.class.source.path, m.line, m.id), Kind: "definition", Label: m.name, FilePath: m.class.source.path, LineStart: m.line, LineEnd: m.endLine, Code: semanticMethodSource(m), Metadata: map[string]string{"method": m.name, "class_name": m.class.name, "semantic_parser": repositorySemanticVersion, "semantic_scope": m.id}, Confidence: 0.85}
		definitions[m.id] = e
		graph.Events = append(graph.Events, e)
	}
	for _, m := range x.sortedMethods() {
		for _, call := range m.calls {
			e := codeSagEvent{ID: codeSagEventID("call", m.class.source.path, call.line, m.id+"/"+call.name+fmt.Sprint(call.start)), Kind: "call", Label: call.receiver + "." + call.name, FilePath: m.class.source.path, LineStart: call.line, LineEnd: call.endLine, Code: semanticCallSource(call), Metadata: map[string]string{"method": call.name, "semantic_parser": repositorySemanticVersion, "semantic_scope": m.id, "resolution": call.resolution}, Confidence: 0.8}
			graph.Events = append(graph.Events, e)
			if len(call.targets) == 1 {
				target := call.targets[0]
				graph.Relations = append(graph.Relations, codeSagRelation{SourceID: e.ID, TargetID: definitions[target.id].ID, Type: "semantic_call_binding", Evidence: call.resolution + ": " + semanticCallBinding(call, target), Confidence: 0.8})
			}
		}
	}
	for _, binding := range x.bindings {
		if binding.kind != "mybatis_statement" {
			continue
		}
		kind := "definition"
		var risks []string
		if strings.Contains(binding.code, "${") {
			kind = "sink"
			risks = []string{"sql_injection"}
		}
		e := codeSagEvent{ID: codeSagEventID(kind, binding.path, binding.line, binding.symbol), Kind: kind, Label: binding.symbol, FilePath: binding.path, LineStart: binding.line, LineEnd: binding.endLine, Code: binding.code, RiskTypes: risks, Metadata: map[string]string{"semantic_parser": repositorySemanticVersion, "semantic_scope": binding.symbol}, Confidence: 0.85}
		graph.Events = append(graph.Events, e)
		for _, target := range binding.targets {
			if definition, ok := definitions[target]; ok {
				graph.Relations = append(graph.Relations, codeSagRelation{SourceID: definition.ID, TargetID: e.ID, Type: "mybatis_statement_binding", Evidence: "exact mapper namespace and statement ID", Confidence: 0.9})
			}
		}
	}
	// Replace the original per-file slices so local relations see scoped events.
	for key := range eventsByFile {
		delete(eventsByFile, key)
	}
	for _, e := range graph.Events {
		eventsByFile[e.FilePath] = append(eventsByFile[e.FilePath], e)
	}
	for path := range eventsByFile {
		sort.SliceStable(eventsByFile[path], func(i, j int) bool { return eventsByFile[path][i].LineStart < eventsByFile[path][j].LineStart })
	}
}

func semanticCodeSagSameScope(a, b codeSagEvent) bool {
	if a.Metadata["semantic_parser"] == "" && b.Metadata["semantic_parser"] == "" {
		return true
	}
	return a.Metadata["semantic_scope"] != "" && a.Metadata["semantic_scope"] != "unresolved" && a.Metadata["semantic_scope"] == b.Metadata["semantic_scope"]
}

// A closure in a different method is not a gap in this method's navigation.
// Unknown parser diagnostics remain conservative, and the selected method's
// full source (including its closure bodies) is still supplied to the model.
func semanticGapAffectsMethod(gap string, m *semanticMethod) bool {
	if line, ok := strings.CutPrefix(gap, "nested_execution_scope_not_resolved:"); ok {
		n, err := strconv.Atoi(line)
		if err == nil {
			return n >= m.line && n <= m.endLine
		}
	}
	return true
}
