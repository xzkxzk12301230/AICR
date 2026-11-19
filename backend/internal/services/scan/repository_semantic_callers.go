package scan

import (
	"context"
	"fmt"
	"path"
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

		var allCalls []*semanticCall
		for tid := range targetIDSet {
			allCalls = append(allCalls, r.index.incoming[tid]...)
		}

		var scopedRefs []ai.RepositorySourceReference
		var allRefs []ai.RepositorySourceReference
		seenScoped := map[string]bool{}
		seenAll := map[string]bool{}
		ambiguous := false
		for _, call := range allCalls {
			if ctx.Err() != nil {
				return scopedRefs, "调用方检索被中断，已返回的源码不代表完整覆盖。", "lookup_cancelled", true
			}
			caller := call.caller
			ambiguous = ambiguous || len(call.targets) != 1
			ref := ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: caller.id, FilePath: caller.class.source.path,
				Line: caller.line, EndLine: caller.endLine, FocusLine: call.line, Code: semanticMethodSource(caller),
				Applicability: "indexed receiver/signature call candidate for " + target.id + "; inspect dispatch, arguments and reachability independently; does not prove runtime execution or safety",
			}
			if !seenAll[caller.id] {
				seenAll[caller.id] = true
				allRefs = append(allRefs, ref)
			}
			if path == "" || path == target.class.source.path || callerPathMatches(caller.class.source.path, path) {
				if !seenScoped[caller.id] {
					seenScoped[caller.id] = true
					scopedRefs = append(scopedRefs, ref)
				}
			}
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
			ref := ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: caller.id, FilePath: caller.class.source.path,
				Line: caller.line, EndLine: caller.endLine, FocusLine: b.line, Code: semanticMethodSource(caller),
				Applicability: "indexed Laravel job/service dispatch site for " + target.id + "; inspect dispatch payload, queue/sync semantics and authorization independently",
			}
			if !seenAll[caller.id] {
				seenAll[caller.id] = true
				allRefs = append(allRefs, ref)
			}
			if path == "" || path == target.class.source.path || callerPathMatches(caller.class.source.path, path) {
				if !seenScoped[caller.id] {
					seenScoped[caller.id] = true
					scopedRefs = append(scopedRefs, ref)
				}
			}
		}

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
			if candidates, issue := r.unboundCallerNavigation(ctx, target); len(candidates) > 0 || issue != "" {
				feedback := "已定位声明 " + target.id + "，但未绑定到静态调用方；返回同名未解析调用点作为导航（动态分派/容器注入仍需独立验证）。"
				if qualified {
					feedback = "已定位限定声明 " + target.id + "，但没有调用点能静态绑定到该限定标识；以下仅为接收者类型未解析的同名调用点（未绑定导航，不证明调用的是该声明），动态分派/容器注入仍需独立验证。"
				}
				return candidates, feedback, issue, true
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
// call. Qualified identities never enter this fallback.
func (r *repositoryEvidenceResolver) unboundCallerNavigation(ctx context.Context, target *semanticMethod) ([]ai.RepositorySourceReference, string) {
	var refs []ai.RepositorySourceReference
	sites := 0
	isJavaStatic := target.class != nil && target.class.source != nil && target.class.source.language == "java" && semanticMethodIsStatic(target)
	for _, method := range r.index.sortedMethods() {
		if ctx.Err() != nil {
			return refs, "lookup_cancelled"
		}
		focus := 0
		for _, call := range method.calls {
			if call.name != target.name || len(call.targets) != 0 {
				continue
			}
			if !unboundCallCompatibleWithTarget(call, target, isJavaStatic) {
				continue
			}
			sites++
			if sites > symbolReferenceMaxSites {
				return nil, "reference_search_ambiguous"
			}
			if focus == 0 {
				focus = call.line
			}
		}
		if focus != 0 {
			refs = append(refs, ai.RepositorySourceReference{
				Kind: "symbol_reference_source", Symbol: method.id, FilePath: method.class.source.path,
				Line: method.line, EndLine: method.endLine, FocusLine: focus, Code: semanticMethodSource(method),
				Applicability: "unbound same-name call navigation only; receiver/dispatch is unresolved and this call is not proven to target " + target.id,
			})
		}
	}
	if len(refs) > 0 {
		return refs, "reference_dispatch_ambiguous"
	}
	return nil, ""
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
