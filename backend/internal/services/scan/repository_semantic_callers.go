package scan

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

func isUtilityScope(filePath, symbolName string) bool {
	lowerPath := strings.ToLower(strings.ReplaceAll(filePath, "\\", "/"))
	lowerSymbol := strings.ToLower(symbolName)
	for _, seg := range []string{"/util/", "/utils/", "/helper/", "/helpers/", "/common/", "/tools/", "/lib/"} {
		if strings.Contains(lowerPath, seg) {
			return true
		}
	}
	base := strings.ToLower(path.Base(lowerPath))
	if strings.Contains(base, "util") || strings.Contains(base, "helper") || strings.Contains(base, "tool") {
		return true
	}
	if strings.Contains(lowerSymbol, "util") || strings.Contains(lowerSymbol, "helper") || strings.Contains(lowerSymbol, "tool") {
		return true
	}
	return false
}

func findingAffinityPaths(f ai.FindingInput) map[string]bool {
	paths := map[string]bool{}
	if f.FilePath != "" {
		paths[normalizeRelativePath(f.FilePath)] = true
	}
	if f.RepositoryEvidence != nil {
		for _, ref := range f.RepositoryEvidence.References {
			if ref.FilePath != "" {
				paths[normalizeRelativePath(ref.FilePath)] = true
			}
		}
	}
	if f.DataFlow != "" {
		for _, token := range strings.FieldsFunc(f.DataFlow, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\n' || r == '-' || r == '>' || r == '|' || r == ';' || r == ','
		}) {
			token = strings.TrimSpace(token)
			if strings.Contains(token, ".") && (strings.HasSuffix(token, ".java") || strings.HasSuffix(token, ".php") || strings.HasSuffix(token, ".js") || strings.HasSuffix(token, ".ts")) {
				paths[normalizeRelativePath(token)] = true
			}
		}
	}
	return paths
}

// A qualified Java/PHP method is a declaration identity, not a literal call
// expression: callers normally use a receiver variable. Keep that identity
// while selecting incoming indexed calls, instead of searching every same-name
// method (notably MyBatis' updateByExample) across the repository.
func (r *repositoryEvidenceResolver) semanticCallerEvidence(ctx context.Context, q ai.EvidenceRequest) ([]ai.RepositorySourceReference, string, string, bool) {
	return r.semanticCallerEvidenceWithFinding(ctx, ai.FindingInput{}, q)
}

func (r *repositoryEvidenceResolver) semanticCallerEvidenceWithFinding(ctx context.Context, f ai.FindingInput, q ai.EvidenceRequest) ([]ai.RepositorySourceReference, string, string, bool) {
	if ctx.Err() != nil {
		return nil, "调用方检索被中断，未完成指定范围检索。", "lookup_cancelled", true
	}
	path := ""
	if strings.TrimSpace(q.FilePath) != "" {
		path = normalizeRelativePath(q.FilePath)
	}
	if rooted := r.rootedRequestPath(q.FilePath); rooted != "" {
		path = rooted
	}
	symbol := strings.TrimSuffix(strings.TrimSpace(q.Symbol), "()")
	symbol = strings.TrimPrefix(symbol, `\`)
	// A class query must not accidentally become a query for its first
	// method (often rules/execute/update). Keep the class identity intact.
	var classes []*semanticClass
	for _, values := range r.index.classes {
		for _, c := range values {
			if symbol == c.qualified || symbol == c.name && (path == "" || path == c.source.path) {
				classes = append(classes, c)
			}
		}
	}
	if len(classes) > 1 {
		return nil, "类引用存在多个同名声明，请指定准确文件和完整类名；不能替换成任意成员方法。", "reference_search_ambiguous", true
	}
	if len(classes) == 1 {
		c := classes[0]
		if !r.uniqueReferenceDeclaration(c.name, c.source.path) {
			return nil, "类简称在多个声明中出现，请提供实际调用文件以核验导入与绑定。", "reference_search_ambiguous", true
		}
		refs, feedback, issue := r.symbolReferenceEvidence(ctx, c.name, c.source.path)
		if path != "" && path != c.source.path {
			filtered := refs[:0]
			for _, ref := range refs {
				if callerPathMatches(ref.FilePath, path) {
					filtered = append(filtered, ref)
				}
			}
			refs = filtered
			if len(refs) == 0 {
				issue = "reference_not_found"
			}
		}
		if isUtilityScope(c.source.path, c.name) || (f.FilePath != "" && isUtilityScope(f.FilePath, f.ClassName)) {
			affinityPaths := findingAffinityPaths(f)
			if len(affinityPaths) > 0 {
				var matchedRefs []ai.RepositorySourceReference
				for _, ref := range refs {
					normRef := normalizeRelativePath(ref.FilePath)
					if affinityPaths[normRef] || (f.FilePath != "" && callerPathMatches(ref.FilePath, f.FilePath)) {
						matchedRefs = append(matchedRefs, ref)
					}
				}
				if len(matchedRefs) > 0 {
					refs = matchedRefs
				}
			}
			const maxUtilityCallers = 3
			if len(refs) > maxUtilityCallers {
				refs = refs[:maxUtilityCallers]
			}
			feedback += "（工具类与高扇出亲和度收敛：已限制引用深度并绑定相关调用方）"
		}
		return refs, feedback + " 这是类引用导航，仍须核验导入、构造、成员调用和运行时分派。", issue, true
	}
	var matches []*semanticMethod
	qualified := strings.ContainsAny(symbol, ".#\\") || strings.Contains(symbol, "::")
	for _, m := range r.index.sortedMethods() {
		matched := callerMethodIdentityMatches(symbol, m)
		if !qualified && path == m.class.source.path && symbol == m.name {
			matched = true
		}
		if matched {
			matches = append(matches, m)
		}
	}
	if len(matches) > 1 && path != "" {
		var local []*semanticMethod
		for _, m := range matches {
			if m.class.source.path == path {
				local = append(local, m)
			}
		}
		if len(local) > 0 {
			matches = local
		}
	}
	if len(matches) > 1 {
		// Coordinates can distinguish overload declarations, but only in
		// their declaration file. A caller's line is not a target selector.
		var atLine []*semanticMethod
		for _, m := range matches {
			if path == m.class.source.path && q.Line > 0 && q.Line >= m.line && q.Line <= m.endLine && (q.EndLine == 0 || q.EndLine >= q.Line && q.EndLine <= m.endLine) {
				atLine = append(atLine, m)
			}
		}
		if len(atLine) == 1 {
			matches = atLine
		} else {
			return nil, "调用方查询匹配多个声明或重载：" + symbol + "；请从 alternative_targets 选择完整方法标识，或提供准确声明文件及声明行号。不能把同名方法视为同一目标。", "reference_search_ambiguous", true
		}
	}
	if len(matches) >= 1 {
		target := matches[0]
		targetIDSet := map[string]bool{}
		for _, m := range matches {
			targetIDSet[m.id] = true
		}
		if target.body < 0 {
			// Interface or abstract method: also search calls bound to its implementations
			for _, impl := range r.index.methodsByName[strings.ToLower(target.name)] {
				if impl.name == target.name && (r.index.extendsClass(impl.class, target.class.qualified, map[string]bool{}) || impl.class.name == target.class.name+"Impl") {
					targetIDSet[impl.id] = true
				}
			}
		} else {
			// Implementation method: also check parent interface/abstract methods
			for _, parent := range target.class.parents {
				cleanParent := strings.Split(parent, "<")[0]
				for _, pClass := range r.index.classes[r.index.qualifyType(target.class.source, cleanParent)] {
					for _, pm := range pClass.methods {
						if pm.name == target.name {
							targetIDSet[pm.id] = true
						}
					}
				}
			}
			// Bridge common Java service naming: *ServiceImpl -> *Service or I*Service
			if strings.HasSuffix(target.class.name, "Impl") {
				baseName := strings.TrimSuffix(target.class.name, "Impl")
				for _, m := range r.index.methodsByName[strings.ToLower(target.name)] {
					if m.name == target.name && (m.class.name == baseName || m.class.name == "I"+baseName) {
						targetIDSet[m.id] = true
					}
				}
			}
		}

		targetIDs := make([]string, 0, len(targetIDSet))
		for tid := range targetIDSet {
			targetIDs = append(targetIDs, tid)
		}
		sort.Strings(targetIDs)

		var exactCalls []*semanticCall
		var polyCalls []*semanticCall
		for _, tid := range targetIDs {
			for _, call := range r.index.incoming[tid] {
				if len(call.targets) == 1 {
					exactCalls = append(exactCalls, call)
				} else {
					polyCalls = append(polyCalls, call)
				}
			}
		}

		// Also resolve fluent-chained calls (e.g. app(Svc::class)->withX(...)->execute(...))
		// whose preceding call uniquely resolved to a method returning self/static/target.class.
		isPHP := target.class != nil && target.class.source != nil && target.class.source.language == "php"
		isJavaStatic := target.class != nil && target.class.source != nil && target.class.source.language == "java" && semanticMethodIsStatic(target)
		var chainedExactCalls []*semanticCall
		if target.class != nil && target.class.source != nil {
			for _, method := range r.index.sortedMethods() {
				if method.class == nil || method.class.source == nil || method.class.source.language != target.class.source.language {
					continue
				}
				for _, call := range method.calls {
					if len(call.targets) != 0 || call.receiverType != "" {
						continue
					}
					if call.name != target.name && !(isPHP && strings.EqualFold(call.name, target.name)) {
						continue
					}
					if len(call.args) < target.minArgs || (!target.variadic && len(call.args) > len(target.params)) {
						continue
					}
					chainedType := r.chainedCallReceiverType(call)
					if chainedType == "" {
						continue
					}
					if r.receiverTypeMatchesTargetClass(chainedType, target.class) {
						chainedExactCalls = append(chainedExactCalls, call)
					}
				}
			}
		}

		var scopedExactRefs, allExactRefs []ai.RepositorySourceReference
		var scopedPolyRefs, allPolyRefs []ai.RepositorySourceReference
		seenScoped := map[string]bool{}
		seenAll := map[string]bool{}
		inScope := func(callerPath string) bool {
			return path == "" || path == target.class.source.path || callerPathMatches(callerPath, path)
		}
		addExactRef := func(caller *semanticMethod, focusLine int, applicability string) {
			ref := ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: caller.id, FilePath: caller.class.source.path,
				Line: caller.line, EndLine: caller.endLine, FocusLine: focusLine, Code: semanticMethodSource(caller),
				Applicability: applicability,
			}
			if !seenAll[caller.id] {
				seenAll[caller.id] = true
				allExactRefs = append(allExactRefs, ref)
			}
			if inScope(caller.class.source.path) {
				if !seenScoped[caller.id] {
					seenScoped[caller.id] = true
					scopedExactRefs = append(scopedExactRefs, ref)
				}
			}
		}

		for _, call := range exactCalls {
			if ctx.Err() != nil {
				return scopedExactRefs, "调用方检索被中断，已返回的源码不代表完整覆盖。", "lookup_cancelled", true
			}
			addExactRef(call.caller, call.line, "indexed receiver/signature call candidate for "+target.id+"; inspect dispatch, arguments and reachability independently; does not prove runtime execution or safety")
		}
		for _, call := range chainedExactCalls {
			if ctx.Err() != nil {
				return scopedExactRefs, "调用方检索被中断，已返回的源码不代表完整覆盖。", "lookup_cancelled", true
			}
			addExactRef(call.caller, call.line, "indexed fluent-chained receiver/signature call candidate for "+target.id+"; inspect fluent return type, arguments and reachability independently; does not prove runtime execution or safety")
		}
		// Include Laravel job_dispatch callers (e.g. Service::dispatch / dispatchSync)
		// bound to this job/service's __construct, handle, or execute method.
		for _, b := range r.index.bindings {
			if b.kind != "job_dispatch" || len(b.targets) < 2 {
				continue
			}
			matchesTarget := false
			for _, tid := range b.targets[1:] {
				if targetIDSet[tid] {
					matchesTarget = true
					break
				}
			}
			if !matchesTarget {
				continue
			}
			caller := r.index.methods[b.targets[0]]
			if caller == nil {
				continue
			}
			addExactRef(caller, b.line, "indexed Laravel job/service dispatch site for "+target.id+"; inspect dispatch payload, queue/sync semantics and authorization independently")
		}

		hasExactBound := len(allExactRefs) > 0
		ambiguous := false
		for _, call := range polyCalls {
			if ctx.Err() != nil {
				return append(scopedExactRefs, scopedPolyRefs...), "调用方检索被中断，已返回的源码不代表完整覆盖。", "lookup_cancelled", true
			}
			caller := call.caller
			isAncestor := target.body >= 0 && target.class != nil && caller.class != nil && r.index.extendsClass(target.class, caller.class.qualified, map[string]bool{})
			// When concrete exact bound callers exist (e.g. (new Service)->execute() or
			// Service::dispatch()), do not let unrelated polymorphic interface callers
			// or inherited base-class wrappers (e.g. QueuableService#handle calling
			// $this->execute()) poison the result with reference_dispatch_ambiguous.
			if hasExactBound && target.body >= 0 {
				if !isAncestor && !sourceReferencesClass(caller.class.source, target.class) {
					continue
				}
			} else {
				ambiguous = true
			}
			app := "indexed receiver/signature call candidate for " + target.id + "; inspect dispatch, arguments and reachability independently; does not prove runtime execution or safety"
			if isAncestor {
				app = "inherited base-class dispatch in " + caller.class.qualified + " calling " + target.name + "; verify concrete dispatchers/producers of " + target.class.name + " independently"
			} else if len(call.targets) > 1 {
				app = fmt.Sprintf("polymorphic call candidate (%d possible targets including %s); inspect runtime receiver and dispatch independently", len(call.targets), target.id)
			}
			ref := ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: caller.id, FilePath: caller.class.source.path,
				Line: caller.line, EndLine: caller.endLine, FocusLine: call.line, Code: semanticMethodSource(caller),
				Applicability: app,
			}
			if !seenAll[caller.id] {
				seenAll[caller.id] = true
				allPolyRefs = append(allPolyRefs, ref)
			}
			if inScope(caller.class.source.path) {
				if !seenScoped[caller.id] {
					seenScoped[caller.id] = true
					scopedPolyRefs = append(scopedPolyRefs, ref)
				}
			}
		}

		// When exact bound callers exist for a concrete method, also attach any
		// compatible unbound calls ONLY from other files that explicitly reference
		// or import the target class (without flipping to reference_dispatch_ambiguous).
		if hasExactBound && target.body >= 0 && target.class != nil && target.class.source != nil {
			for _, method := range r.index.sortedMethods() {
				if method.class == nil || method.class.source == nil || method.class.source.language != target.class.source.language {
					continue
				}
				if method.class.source.path == target.class.source.path || seenAll[method.id] {
					continue
				}
				if !sourceReferencesClass(method.class.source, target.class) {
					continue
				}
				focus := 0
				for _, call := range method.calls {
					if len(call.targets) != 0 {
						continue
					}
					if call.name != target.name && !(isPHP && strings.EqualFold(call.name, target.name)) {
						continue
					}
					if !r.unboundCallCompatibleWithTarget(call, target, isJavaStatic) {
						continue
					}
					focus = call.line
					break
				}
				if focus != 0 {
					addExactRef(method, focus, "unbound same-name call in file referencing "+target.class.name+"; receiver/dispatch is unresolved and not proven to target "+target.id)
				}
			}
		}

		scopedRefs := append(scopedExactRefs, scopedPolyRefs...)
		allRefs := append(allExactRefs, allPolyRefs...)

		pathDowngraded := false
		var refs []ai.RepositorySourceReference
		if len(scopedRefs) > 0 {
			refs = scopedRefs
		} else if len(allRefs) > 0 {
			refs = allRefs
			if path != "" && path != target.class.source.path {
				pathDowngraded = true
			}
		}

		if len(refs) == 0 {
			// The prompt asks for fully qualified identities, so a qualified
			// request must get the same navigation as a bare name. The
			// candidates stay labelled as unbound same-name call sites (issue
			// reference_dispatch_ambiguous), never as bound callers of target.
			if candidates, issue := r.unboundCallerNavigation(ctx, target, qualified, path); len(candidates) > 0 || issue != "" {
				feedback := "已定位声明 " + target.id + "，但未绑定到静态调用方；返回同名未解析调用点作为导航（动态分派/容器注入仍需独立验证）。"
				if qualified {
					feedback = "已定位限定声明 " + target.id + "，但没有调用点能静态绑定到该限定标识；以下仅为接收者类型未解析的同名调用点（未绑定导航，不证明调用的是该声明），动态分派/容器注入仍需独立验证。"
				}
				return candidates, feedback, issue, true
			}
			if target.class != nil && target.class.source != nil && target.class.source.language == "java" {
				lexRefs, lexFeedback, lexIssue := r.javaLexicalCallerFallback(ctx, target, path, qualified)
				return lexRefs, lexFeedback, lexIssue, true
			}
			return nil, "已定位声明 " + target.id + "，但在指定范围内未找到能绑定到该声明的静态调用点；动态调用、反射和未解析接收者仍未知。", "reference_not_found", true
		}
		isUtil := isUtilityScope(target.class.source.path, target.id) || (f.FilePath != "" && isUtilityScope(f.FilePath, f.ClassName))
		if isUtil {
			affinityPaths := findingAffinityPaths(f)
			if len(affinityPaths) > 0 {
				var matchedRefs []ai.RepositorySourceReference
				for _, ref := range refs {
					normRef := normalizeRelativePath(ref.FilePath)
					if affinityPaths[normRef] || (f.FilePath != "" && callerPathMatches(ref.FilePath, f.FilePath)) {
						matchedRefs = append(matchedRefs, ref)
					}
				}
				if len(matchedRefs) > 0 {
					refs = matchedRefs
				}
			}
			const maxUtilityCallers = 3
			if len(refs) > maxUtilityCallers {
				refs = refs[:maxUtilityCallers]
			}
		}
		// On a high-fanout method, prioritize callers with an indexed route
		// above them. Preserve every original reference for the shared pager.
		if len(refs) >= 8 && !isUtil {
			refs = r.rankCallerEntryEvidence(ctx, refs, target, path)
		}
		overloadNote := ""
		if len(matches) > 1 {
			overloadNote = fmt.Sprintf("（已合并同名重载 %d 处）", len(matches))
		}
		feedback := fmt.Sprintf("已按真实声明 %s 的接收者/签名索引返回 %d 个调用方法%s；范围：%s。请检查调用实参和分派条件，不能据此假定运行时可达或安全。", target.id, len(refs), overloadNote, firstNonEmpty(path, "全部扫描源码"))
		if pathDowngraded {
			feedback = fmt.Sprintf("指定路径范围 %s 内未匹配到调用点，已自动降级为全工程检索（共找到 %d 处静态调用）。", path, len(allRefs)) + feedback
		}
		if isUtil {
			feedback += "（工具类与高扇出亲和度收敛：已限制向上回溯深度并绑定相关调用方，避免全工程 Controller 遍历）"
		}
		if ambiguous {
			return refs, feedback + "部分调用包含多个可能目标，仍需确认实际分派。", "reference_dispatch_ambiguous", true
		}
		return refs, feedback, "", true
	}
	if q.Kind == "callers" && r.typedCallerIdentity(symbol, path) {
		return nil, "调用方查询未定位到所请求的方法声明：" + symbol + "；不会使用类引用或其他同名方法替代该目标。请核对真实声明路径与完整方法标识。", "local_lookup_unresolved", true
	}
	if q.Kind != "callers" || path == "" || qualified || !evidenceIdentifierSymbol(symbol) {
		return nil, "", "", false
	}
	typedScope := false
	for selected, source := range r.index.sources {
		if callerPathMatches(selected, path) && (source.language == "java" || source.language == "php") {
			typedScope = true
			for _, class := range source.classes {
				if selected == path && (symbol == class.name || symbol == class.qualified) {
					return nil, "", "", false // class references retain general text navigation
				}
			}
		}
	}
	if !typedScope {
		return nil, "", "", false // JavaScript declaration paths retain existing caller semantics
	}
	// A bare member with a service path asks for call sites in that scope, not
	// the declaration of a same-named mapper elsewhere. Preserve that scope.
	var paths []string
	for selected := range r.allowed {
		if callerPathMatches(selected, path) {
			paths = append(paths, selected)
		}
	}
	if len(paths) == 0 {
		return nil, "调用方查询范围不在扫描文件清单内：" + path + "；请选择真实扫描路径。", "outside_scan_selection", true
	}
	sort.Strings(paths)
	var sites []symbolReferenceSite
	for _, selected := range paths {
		if ctx.Err() != nil {
			return nil, "调用方检索被中断，未完成指定范围检索。", "lookup_cancelled", true
		}
		if source := r.source(selected); source.reason != "" {
			return nil, "调用方检索无法读取扫描文件：" + selected + "；当前范围尚未检索完整。", source.reason, true
		}
		sites = append(sites, r.fileSymbolSites(selected, symbol, symbolCall(symbol), symbolReferenceMaxSites+1-len(sites))...)
		if len(sites) > symbolReferenceMaxSites {
			return nil, "指定范围内同名调用超过检索上限，请进一步指定接收者或调用文件：" + path, "reference_search_ambiguous", true
		}
	}
	if len(sites) == 0 {
		return nil, "已在指定范围 " + path + " 逐字检索 " + symbol + " 的调用形式，没有命中；动态调用仍未知。", "reference_not_found", true
	}
	// Return every bounded site to the shared reference window so omitted
	// source gets exact continuation requests instead of silent truncation.
	var refs []ai.RepositorySourceReference
	for _, site := range sites {
		window, _ := r.referenceWindows(symbol, []symbolReferenceSite{site})
		refs = append(refs, window...)
	}
	return refs, fmt.Sprintf("已在指定范围 %s 找到 %d 处 %s 的调用形式；这是文本导航，接收者绑定和运行时分派仍需核验。", path, len(sites), symbol), "", true
}

// Only follow one additional, uniquely bound edge to a registered entry. This
// is source navigation, never a taint summary or proof of runtime reachability.
func (r *repositoryEvidenceResolver) rankCallerEntryEvidence(ctx context.Context, refs []ai.RepositorySourceReference, target *semanticMethod, scope string) []ai.RepositorySourceReference {
	entries := map[string]bool{}
	for _, binding := range r.index.bindings {
		if len(binding.targets) != 1 {
			continue
		}
		switch binding.kind {
		case "spring_route", "laravel_route", "thinkphp_route":
			entries[binding.targets[0]] = true
		}
	}
	upstream := map[string][]ai.RepositorySourceReference{}
	bound := map[string]bool{}
	for _, call := range r.index.incoming[target.id] {
		if len(call.targets) == 1 {
			bound[call.caller.id] = true
		}
	}
	for _, ref := range refs {
		if ctx.Err() != nil {
			return refs
		}
		if !bound[ref.Symbol] {
			continue
		}
		for _, call := range r.index.incoming[ref.Symbol] {
			m := call.caller
			if len(call.targets) != 1 || !entries[m.id] || scope != "" && scope != target.class.source.path && !callerPathMatches(m.class.source.path, scope) {
				continue
			}
			upstream[ref.Symbol] = append(upstream[ref.Symbol], ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: m.id, FilePath: m.class.source.path,
				Line: m.line, EndLine: m.endLine, FocusLine: call.line, Code: semanticMethodSource(m),
				Applicability: "one-hop registered entry calling " + ref.Symbol + "; not a direct caller of " + target.id + "; verify arguments, authorization and dispatch independently",
			})
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		rank := func(ref ai.RepositorySourceReference) int {
			if entries[ref.Symbol] {
				return 2
			}
			if len(upstream[ref.Symbol]) > 0 {
				return 1
			}
			return 0
		}
		return rank(refs[i]) > rank(refs[j])
	})
	seen := map[string]bool{}
	for _, ref := range refs {
		seen[ref.Symbol] = true
	}
	var out []ai.RepositorySourceReference
	added := 0
	for _, ref := range refs {
		out = append(out, ref)
		for _, entry := range upstream[ref.Symbol] {
			if added >= 2 || seen[entry.Symbol] {
				continue
			}
			out = append(out, entry)
			seen[entry.Symbol], added = true, added+1
		}
	}
	return out
}

// Bare-member requests historically allowed navigation to untyped call sites.
// Preserve that source without promoting a same-name occurrence to a bound
// call. When a qualified method shares a common name across many classes (e.g.
// Laravel Service#execute), prefer unbound calls in files that reference or
// import the target class instead of returning unrelated classes' calls.
func (r *repositoryEvidenceResolver) unboundCallerNavigation(ctx context.Context, target *semanticMethod, qualified bool, scopePath string) ([]ai.RepositorySourceReference, string) {
	var classAwareRefs, repoWideRefs []ai.RepositorySourceReference
	classAwareSites, repoWideSites := 0, 0
	isPHP := target.class != nil && target.class.source != nil && target.class.source.language == "php"
	isJavaStatic := target.class != nil && target.class.source != nil && target.class.source.language == "java" && semanticMethodIsStatic(target)
	declPath := ""
	if target.class != nil && target.class.source != nil {
		declPath = target.class.source.path
	}
	scoped := scopePath != "" && scopePath != declPath

	for _, method := range r.index.sortedMethods() {
		if ctx.Err() != nil {
			if len(classAwareRefs) > 0 {
				return classAwareRefs, "lookup_cancelled"
			}
			return repoWideRefs, "lookup_cancelled"
		}
		if method.class == nil || method.class.source == nil || (target.class != nil && target.class.source != nil && method.class.source.language != target.class.source.language) {
			continue
		}
		if scoped && !callerPathMatches(method.class.source.path, scopePath) {
			continue
		}
		fileRefsClass := target.class != nil && sourceReferencesClass(method.class.source, target.class)
		classFocus, repoFocus := 0, 0
		for _, call := range method.calls {
			if len(call.targets) != 0 {
				continue
			}
			if call.name != target.name && !(isPHP && strings.EqualFold(call.name, target.name)) {
				continue
			}
			if !r.unboundCallCompatibleWithTarget(call, target, isJavaStatic) {
				continue
			}
			if fileRefsClass || callReceiverMatchesClass(call, target.class) {
				classAwareSites++
				if classFocus == 0 {
					classFocus = call.line
				}
			} else {
				repoWideSites++
				if repoFocus == 0 {
					repoFocus = call.line
				}
			}
		}
		if classFocus != 0 {
			classAwareRefs = append(classAwareRefs, ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: method.id, FilePath: method.class.source.path,
				Line: method.line, EndLine: method.endLine, FocusLine: classFocus, Code: semanticMethodSource(method),
				Applicability: "unbound same-name call navigation only; receiver/dispatch is unresolved and this call is not proven to target " + target.id,
			})
		} else if repoFocus != 0 {
			repoWideRefs = append(repoWideRefs, ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: method.id, FilePath: method.class.source.path,
				Line: method.line, EndLine: method.endLine, FocusLine: repoFocus, Code: semanticMethodSource(method),
				Applicability: "unbound same-name call navigation only; receiver/dispatch is unresolved and this call is not proven to target " + target.id,
			})
		}
	}
	if len(classAwareRefs) > 0 {
		if classAwareSites > symbolReferenceMaxSites {
			return nil, "reference_search_ambiguous"
		}
		return classAwareRefs, "reference_dispatch_ambiguous"
	}
	if len(repoWideRefs) > 0 {
		// For a qualified class#method whose name is declared across many distinct
		// classes (e.g. Service#execute, Importer#import), do not return unrelated
		// files that neither import nor mention the target class.
		if qualified && r.distinctDeclaringClasses(target) >= 3 {
			return nil, ""
		}
		if repoWideSites > symbolReferenceMaxSites {
			return nil, "reference_search_ambiguous"
		}
		return repoWideRefs, "reference_dispatch_ambiguous"
	}
	return nil, ""
}

func sourceReferencesClass(src *semanticSource, cls *semanticClass) bool {
	if src == nil || cls == nil || cls.source == nil {
		return false
	}
	if src.path == cls.source.path {
		return true
	}
	cleanQualified := strings.TrimPrefix(cls.qualified, "\\")
	for _, imported := range src.imports {
		if strings.TrimPrefix(imported, "\\") == cleanQualified {
			return true
		}
	}
	for _, tok := range src.tokens {
		if tok.kind == "identifier" && tok.text == cls.name {
			return true
		}
	}
	return false
}

func callReceiverMatchesClass(call *semanticCall, cls *semanticClass) bool {
	if call == nil || cls == nil || call.receiver == "" {
		return false
	}
	recv := strings.TrimSpace(call.receiver)
	recv = strings.TrimPrefix(recv, "$this->")
	recv = strings.TrimPrefix(recv, "this.")
	recv = strings.TrimPrefix(recv, "$")
	return recv != "" && strings.EqualFold(recv, cls.name)
}

func (r *repositoryEvidenceResolver) distinctDeclaringClasses(target *semanticMethod) int {
	if target == nil || target.class == nil || target.class.source == nil {
		return 0
	}
	isPHP := target.class.source.language == "php"
	seen := map[string]bool{}
	for _, m := range r.index.methodsByName[strings.ToLower(target.name)] {
		if m.class == nil || m.class.source == nil || m.class.source.language != target.class.source.language {
			continue
		}
		if m.name == target.name || (isPHP && strings.EqualFold(m.name, target.name)) {
			seen[m.class.qualified+"@"+m.class.source.path] = true
		}
	}
	return len(seen)
}

func (r *repositoryEvidenceResolver) chainedCallReceiverType(call *semanticCall) string {
	return r.chainedCallReceiverTypeDepth(call, 0)
}

func (r *repositoryEvidenceResolver) chainedCallReceiverTypeDepth(call *semanticCall, depth int) string {
	if depth > 6 || call == nil || call.caller == nil || call.caller.class == nil || call.caller.class.source == nil {
		return ""
	}
	if call.receiverType != "" {
		return r.index.qualifyType(call.caller.class.source, call.receiverType)
	}
	t := call.caller.class.source.tokens
	if call.start < 0 || call.start >= len(t) || t[call.start].text != "(" || t[call.start].pair <= call.start {
		return ""
	}
	prevEnd := t[call.start].pair
	var prev *semanticCall
	for _, c := range call.caller.calls {
		if c.end == prevEnd && c != call {
			prev = c
			break
		}
	}
	if prev == nil {
		return ""
	}
	var pt *semanticMethod
	if len(prev.targets) == 1 {
		pt = prev.targets[0]
	} else if len(prev.targets) == 0 && prev.receiverType == "" {
		prevRecvType := r.chainedCallReceiverTypeDepth(prev, depth+1)
		if prevRecvType != "" {
			if classes := r.index.classes[prevRecvType]; len(classes) == 1 {
				isPHP := call.caller.class.source.language == "php"
				var matches []*semanticMethod
				for _, m := range classes[0].methods {
					if m.name == prev.name || (isPHP && strings.EqualFold(m.name, prev.name)) {
						matches = append(matches, m)
					}
				}
				if len(matches) == 1 {
					pt = matches[0]
				}
			}
		}
	}
	if pt == nil {
		return ""
	}
	rt := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(pt.returnType), "?"))
	if rt == "" {
		return ""
	}
	switch strings.ToLower(rt) {
	case "self", "static", "$this":
		return pt.class.qualified
	case "void", "bool", "boolean", "int", "integer", "string", "float", "double", "array", "mixed", "object", "null", "never", "callable", "iterable":
		return ""
	}
	return r.index.qualifyType(pt.class.source, rt)
}

func (r *repositoryEvidenceResolver) receiverTypeMatchesTargetClass(qualifiedType string, targetClass *semanticClass) bool {
	if qualifiedType == "" || targetClass == nil {
		return false
	}
	clean := strings.TrimPrefix(strings.Split(qualifiedType, "<")[0], "\\")
	if clean == targetClass.qualified {
		return true
	}
	for _, c := range r.index.classes[clean] {
		if c.qualified == targetClass.qualified || r.index.extendsClass(c, targetClass.qualified, map[string]bool{}) {
			return true
		}
	}
	return false
}

const javaLexicalCallerMaxWindows = 4

// When a Java callers lookup has no static bound callers, scan remaining
// selected Java/JSP/XML files (masking comments/strings) to either surface
// bounded lexical/unbound candidates (e.g. Spring *Component dynamic dispatch)
// or prove zero lexical call references across the scanned source.
func (r *repositoryEvidenceResolver) javaLexicalCallerFallback(ctx context.Context, target *semanticMethod, scopePath string, qualified bool) ([]ai.RepositorySourceReference, string, string) {
	isJavaStatic := semanticMethodIsStatic(target)
	declPath := target.class.source.path
	scoped := scopePath != "" && scopePath != declPath

	paths := make([]string, 0, len(r.allowed))
	for p := range r.allowed {
		if p == declPath {
			continue
		}
		ext := strings.ToLower(path.Ext(p))
		if ext != ".java" && ext != ".jsp" && ext != ".xml" {
			continue
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var tier1, tier2 []symbolReferenceSite
	rawRepoLexical := 0
	rawScopedLexical := 0
	for _, p := range paths {
		if ctx.Err() != nil {
			return nil, "调用方检索被中断，未完成指定范围检索。", "lookup_cancelled"
		}
		inScope := !scoped || callerPathMatches(p, scopePath)
		sites, rawCount, receiverMatched := r.javaFileLexicalCallSites(p, target, isJavaStatic)
		rawRepoLexical += rawCount
		if inScope {
			rawScopedLexical += rawCount
		}
		if !inScope || len(sites) == 0 {
			continue
		}
		src := r.index.sources[p]
		if receiverMatched || (src != nil && sourceReferencesClass(src, target.class)) || (src == nil && strings.Contains(r.source(p).code, target.class.name)) {
			tier1 = append(tier1, sites...)
		} else {
			tier2 = append(tier2, sites...)
		}
	}

	selected := tier1
	if len(selected) == 0 && len(tier2) > 0 {
		if !qualified || r.distinctDeclaringClasses(target) < 3 {
			selected = tier2
		}
	}
	if len(selected) > 0 {
		sort.SliceStable(selected, func(i, j int) bool {
			ri, rj := javaLexicalCallerPriority(selected[i].path), javaLexicalCallerPriority(selected[j].path)
			if ri != rj {
				return ri > rj
			}
			if selected[i].path != selected[j].path {
				return selected[i].path < selected[j].path
			}
			return selected[i].line < selected[j].line
		})
		refs, _ := r.referenceWindows(target.name, selected)
		totalWindows := len(refs)
		if len(refs) > javaLexicalCallerMaxWindows {
			refs = refs[:javaLexicalCallerMaxWindows]
		}
		for i := range refs {
			refs[i].Applicability = "unbound lexical caller candidate for " + target.id + " (not a proven call binding); verify receiver type, interface/Spring component dispatch and reachability independently"
		}
		feedback := fmt.Sprintf("已定位声明 %s，未找到静态绑定的调用点；在其余已选源码中发现 %d 处词法/未绑定调用候选（已返回 %d 个导航窗口，仅作未绑定候选导航，不证明调用该声明；动态分派/Spring 组件注入仍需独立核验）。", target.id, totalWindows, len(refs))
		return refs, feedback, "reference_dispatch_ambiguous"
	}

	if rawRepoLexical == 0 {
		return nil, "已定位声明 " + target.id + "，但在指定范围内未找到能绑定到该声明的静态调用点；全仓其余已选源码中未发现该符号的词法调用引用（lexical_references=0）；仅反映静态源码范围，若存在反射或外部调用需另行核验。", "reference_not_found"
	}
	if scoped && rawScopedLexical == 0 {
		return nil, "已定位声明 " + target.id + "，但在指定范围 " + scopePath + " 内未找到能绑定到该声明的静态调用点或词法调用引用；动态调用、反射和未解析接收者仍未知。", "reference_not_found"
	}
	if len(tier2) > 0 {
		return nil, "已定位声明 " + target.id + "，但在指定范围内未找到能绑定到该声明的静态调用点；其余文件中仅存在未引用 " + target.class.name + " 的同名词法调用，动态调用、反射和未解析接收者仍未知。", "reference_not_found"
	}
	return nil, "已定位声明 " + target.id + "，但在指定范围内未找到能绑定到该声明的静态调用点；其余已选源码中的同名词法调用已静态绑定到其他类型或不满足静态方法调用形式，动态调用、反射和未解析接收者仍未知。", "reference_not_found"
}

func javaLexicalCallerPriority(p string) int {
	base := strings.ToLower(path.Base(p))
	switch {
	case strings.Contains(base, "component"):
		return 3
	case strings.Contains(base, "controller") || strings.Contains(base, "resource") || strings.Contains(base, "action") || strings.Contains(base, "endpoint") || strings.Contains(base, "handler"):
		return 2
	case strings.HasSuffix(base, ".jsp"):
		return 1
	default:
		return 0
	}
}

func (r *repositoryEvidenceResolver) javaFileLexicalCallSites(filePath string, target *semanticMethod, isJavaStatic bool) ([]symbolReferenceSite, int, bool) {
	source := r.source(filePath)
	if source.reason != "" || !strings.Contains(source.code, target.name) {
		return nil, 0, false
	}
	ext := strings.ToLower(path.Ext(filePath))
	if ext == ".java" {
		src := r.index.sources[filePath]
		var tokens []semanticToken
		if src != nil && len(src.tokens) > 0 {
			tokens = src.tokens
		} else {
			tokens, _ = lexSemanticSource(source.code)
		}
		methods := r.index.methodsByFile[filePath]
		parsedCallByNameTok := map[int]*semanticCall{}
		declNameTok := map[int]bool{}
		for _, m := range methods {
			if m.name == target.name {
				limit := m.body
				if limit < 0 || limit > len(tokens) {
					limit = min(len(tokens), m.end+1)
				}
				for k := max(0, m.start); k < limit; k++ {
					if tokens[k].kind == "identifier" && tokens[k].text == target.name && k+1 < len(tokens) && tokens[k+1].text == "(" {
						declNameTok[k] = true
						break
					}
				}
			}
			for _, c := range m.calls {
				if c.name != target.name || c.end < 0 || c.end >= len(tokens) {
					continue
				}
				openParen := tokens[c.end].pair
				if openParen > 0 && openParen-1 < len(tokens) {
					parsedCallByNameTok[openParen-1] = c
				}
			}
		}
		fileMentionsClass := src != nil && sourceReferencesClass(src, target.class)
		var sites []symbolReferenceSite
		rawCount := 0
		receiverMatched := false
		for i, tok := range tokens {
			if tok.kind != "identifier" || tok.text != target.name {
				continue
			}
			isCall := i+1 < len(tokens) && tokens[i+1].text == "("
			isMethodRef := i > 0 && tokens[i-1].text == "::"
			if !isCall && !isMethodRef {
				continue
			}
			if declNameTok[i] {
				continue
			}
			if isCall && tokens[i+1].pair > i+1 {
				after := tokens[i+1].pair + 1
				if after < len(tokens) && (tokens[after].text == "{" || tokens[after].text == "throws") {
					continue
				}
			}
			rawCount++
			if c := parsedCallByNameTok[i]; c != nil {
				if len(c.targets) > 0 {
					continue
				}
				if c.receiverType != "" && src != nil && r.isIndexedUnrelatedClass(src, c.receiverType, target.class) {
					continue
				}
			}
			if isJavaStatic {
				if i > 0 && (tokens[i-1].text == "." || tokens[i-1].text == "::") {
					if i < 2 || (tokens[i-2].text != target.class.name && tokens[i-2].text != "this") {
						continue
					}
				} else if !fileMentionsClass {
					continue
				}
			}
			if i >= 2 && (tokens[i-1].text == "." || tokens[i-1].text == "::") && strings.EqualFold(tokens[i-2].text, target.class.name) {
				receiverMatched = true
			}
			sites = append(sites, symbolReferenceSite{path: filePath, line: tok.line})
		}
		return sites, rawCount, receiverMatched
	}

	masked := maskMarkupCommentsPreservingLines(source.code)
	callRe := symbolCall(target.name)
	var methodRefRe *regexp.Regexp
	if ext == ".jsp" {
		methodRefRe = regexp.MustCompile(`::\s*` + regexp.QuoteMeta(target.name) + `(?:$|[^A-Za-z0-9_$])`)
	}
	fileMentionsClass := strings.Contains(masked, target.class.name)
	var sites []symbolReferenceSite
	rawCount := 0
	for i, line := range strings.Split(masked, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		matched := referenceInCode(line, callRe) || (methodRefRe != nil && referenceInCode(line, methodRefRe))
		if !matched {
			continue
		}
		rawCount++
		if isJavaStatic && !fileMentionsClass {
			continue
		}
		sites = append(sites, symbolReferenceSite{path: filePath, line: i + 1})
	}
	return sites, rawCount, false
}

func (r *repositoryEvidenceResolver) isIndexedUnrelatedClass(src *semanticSource, receiverType string, targetClass *semanticClass) bool {
	if src == nil || receiverType == "" || targetClass == nil {
		return false
	}
	q := r.index.qualifyType(src, receiverType)
	classes := r.index.classes[q]
	if len(classes) == 0 {
		return false
	}
	for _, c := range classes {
		if c.qualified == targetClass.qualified {
			return false
		}
		if r.index.extendsClass(c, targetClass.qualified, map[string]bool{}) || r.index.extendsClass(targetClass, c.qualified, map[string]bool{}) {
			return false
		}
	}
	return true
}

func maskMarkupCommentsPreservingLines(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for i := 0; i < len(code); {
		var endMarker string
		switch {
		case strings.HasPrefix(code[i:], "<!--"):
			endMarker = "-->"
			b.WriteString("    ")
			i += 4
		case strings.HasPrefix(code[i:], "<%--"):
			endMarker = "--%>"
			b.WriteString("    ")
			i += 4
		case strings.HasPrefix(code[i:], "/*"):
			endMarker = "*/"
			b.WriteString("  ")
			i += 2
		default:
			b.WriteByte(code[i])
			i++
			continue
		}
		for i < len(code) {
			if strings.HasPrefix(code[i:], endMarker) {
				for k := 0; k < len(endMarker); k++ {
					b.WriteByte(' ')
				}
				i += len(endMarker)
				break
			}
			if code[i] == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			i++
		}
	}
	return b.String()
}

func semanticMethodIsStatic(m *semanticMethod) bool {
	if m == nil || m.class == nil || m.class.source == nil {
		return false
	}
	tokens := m.class.source.tokens
	end := m.body
	if end < 0 || end > len(tokens) {
		end = min(len(tokens), m.start+16)
	}
	for i := max(0, m.start); i < end; i++ {
		if tokens[i].text == "(" {
			break
		}
		if tokens[i].text == "static" {
			return true
		}
	}
	return false
}

func (r *repositoryEvidenceResolver) unboundCallCompatibleWithTarget(call *semanticCall, target *semanticMethod, isJavaStatic bool) bool {
	if !unboundCallCompatibleWithTarget(call, target, isJavaStatic) {
		return false
	}
	if chained := r.chainedCallReceiverType(call); chained != "" && !r.receiverTypeMatchesTargetClass(chained, target.class) {
		return false
	}
	return true
}

func unboundCallCompatibleWithTarget(call *semanticCall, target *semanticMethod, isJavaStatic bool) bool {
	if call == nil || target == nil {
		return false
	}
	// Reject calls whose argument count cannot match the target signature.
	if len(call.args) < target.minArgs || (!target.variadic && len(call.args) > len(target.params)) {
		return false
	}
	// Reject calls whose resolved receiver type plainly belongs to a different type.
	if call.receiverType != "" && target.class != nil {
		rt := strings.TrimPrefix(strings.Split(call.receiverType, "<")[0], "\\")
		simpleRT := rt[strings.LastIndexAny(rt, ".\\")+1:]
		if simpleRT != "" && simpleRT != target.class.name && rt != target.class.qualified && !strings.HasSuffix(target.class.qualified, "."+simpleRT) {
			return false
		}
	}
	// For Java static methods (e.g. QueryUtils.filter), an unbound call on an
	// unrelated receiver (such as stream().filter(...) or a lowercase variable
	// other than the declaring class) is not a static invocation of that class.
	if isJavaStatic && target.class != nil && call.receiver != "" {
		recv := strings.TrimSpace(call.receiver)
		if recv != target.class.name && recv != target.class.qualified && !strings.HasSuffix(target.class.qualified, "."+recv) && recv != "this" {
			return false
		}
	}
	return true
}

// Preserve explicit class/member identity when the member is missing. Token
// fallback must not reinterpret App\\Service::missing as callers of Service.
// Plain JavaScript expressions such as helpers.image retain text navigation.
func (r *repositoryEvidenceResolver) typedCallerIdentity(symbol, path string) bool {
	normalized := strings.ReplaceAll(symbol, "::", "#")
	if strings.ContainsAny(normalized, "#\\") {
		return true
	}
	sep := strings.LastIndex(normalized, ".")
	if sep < 0 {
		return false
	}
	className := normalized[:sep]
	for name, classes := range r.index.classes {
		for _, class := range classes {
			if name == className || class.name == className && (path == "" || path == class.source.path) {
				return true
			}
		}
	}
	return false
}

func callerPathMatches(path, scope string) bool {
	scope = strings.TrimSuffix(scope, "/")
	return path == scope || strings.HasPrefix(path, scope+"/")
}

func parseCallerTargetSymbol(symbol string) (cls string, meth string, sig string) {
	s := strings.TrimSpace(symbol)
	s = strings.TrimPrefix(s, `\`)
	if at := strings.Index(s, "@"); at > 0 {
		s = s[:at]
	}
	if paren := strings.Index(s, "("); paren > 0 {
		sig = strings.TrimSuffix(s[paren+1:], ")")
		s = s[:paren]
	}
	if idx := strings.Index(s, "#"); idx > 0 {
		return s[:idx], s[idx+1:], sig
	}
	if idx := strings.Index(s, "::"); idx > 0 {
		return s[:idx], s[idx+2:], sig
	}
	if idx := strings.LastIndex(s, "."); idx > 0 {
		return s[:idx], s[idx+1:], sig
	}
	return "", s, sig
}

func callerMethodIdentityMatches(symbol string, m *semanticMethod) bool {
	if symbol == m.id || symbol == m.class.qualified+"."+m.name || symbol == m.class.qualified+"#"+m.name || symbol == m.class.qualified+"::"+m.name || symbol == m.class.name+"."+m.name || symbol == m.class.name+"#"+m.name || symbol == m.class.name+"::"+m.name {
		return true
	}
	cls, meth, sig := parseCallerTargetSymbol(symbol)
	if cls != "" && meth != "" {
		normQualified := strings.ReplaceAll(m.class.qualified, "/", "\\")
		normCls := strings.ReplaceAll(cls, "/", "\\")
		if (m.name == meth || (m.class.source.language == "php" && strings.EqualFold(m.name, meth))) &&
			(m.class.name == cls || m.class.qualified == cls || normQualified == normCls ||
				strings.HasSuffix(m.class.qualified, "."+cls) || strings.HasSuffix(normQualified, "\\"+normCls)) {
			if sig != "" && !semanticMethodMatchesSig(m, sig) {
				return false
			}
			return true
		}
	}
	return false
}

func semanticMethodMatchesSig(m *semanticMethod, sig string) bool {
	trimmed := strings.TrimSpace(sig)
	if trimmed == "" {
		return len(m.params) == 0
	}
	parts := strings.Split(trimmed, ",")
	if len(parts) != len(m.params) {
		return false
	}
	simplifyType := func(t string) string {
		t = strings.TrimSpace(t)
		t = strings.TrimPrefix(t, "final ")
		t = strings.TrimSpace(t)
		if lt := strings.Index(t, "<"); lt > 0 {
			t = t[:lt]
		}
		t = strings.TrimSuffix(t, "...")
		t = strings.TrimPrefix(t, "?")
		t = strings.TrimPrefix(t, "\\")
		if idx := strings.LastIndexAny(t, ".\\"); idx >= 0 {
			t = t[idx+1:]
		}
		return strings.ToLower(strings.TrimSpace(t))
	}
	for i, part := range parts {
		want := simplifyType(part)
		got := simplifyType(m.params[i].Type)
		if want == "" || got == "" || want != got {
			return false
		}
	}
	return true
}
