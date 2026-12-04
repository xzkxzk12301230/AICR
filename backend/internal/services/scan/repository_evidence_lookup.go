package scan

import (
	"context"
	"encoding/json"
	"fmt"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/services/ai"
)

// One resolver per scan: immutable semantic index plus a bounded, synchronized
// read cache for other selected source/configuration files. Model paths cannot
// expand the user's scan selection or access arbitrary host files.
type repositoryEvidenceResolver struct {
	selectionConfig     string
	dependencyOnce      sync.Once
	dependencyInventory []ai.RepositoryDependencyFact
	index               *repositorySemanticIndex
	root                string
	allowed             map[string]string
	cache               sync.Map
	negativeLookups     sync.Map
	// pageLedgers bounds whole-file paging per chain/finding and file.
	pageLedgers sync.Map
	// promptBudget is the model's max input tokens (0 = unknown); used by
	// the large-file page cap.
	promptBudget int
}
type lookupSource struct{ code, reason string }

func newRepositoryEvidenceResolver(root string, files []string, index *repositorySemanticIndex) *repositoryEvidenceResolver {
	r := &repositoryEvidenceResolver{root: root, index: index, allowed: map[string]string{}}
	for _, file := range files {
		r.allowed[normalizeRelativePath(relativeDisplayPath(root, file))] = file
	}
	return r
}

func (r *repositoryEvidenceResolver) resolveAllowedPath(path string) string {
	if path == "" {
		return ""
	}
	if _, ok := r.allowed[path]; ok {
		return path
	}
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", "/index.js", "/index.ts", "/index.jsx", "/index.tsx"} {
		if _, exists := r.allowed[path+ext]; exists {
			return path + ext
		}
	}
	for _, scriptExt := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} {
		if len(path) > len(scriptExt) && strings.EqualFold(path[len(path)-len(scriptExt):], scriptExt) {
			stem := strings.TrimSuffix(path[:len(path)-len(scriptExt)], "/")
			for _, idx := range []string{"/index.js", "/index.ts", "/index.jsx", "/index.tsx"} {
				if _, exists := r.allowed[stem+idx]; exists {
					return stem + idx
				}
			}
			break
		}
	}
	return path
}
func (r *repositoryEvidenceResolver) source(path string) lookupSource {
	if source := r.index.sources[path]; source != nil {
		return lookupSource{code: source.code}
	}
	if cached, ok := r.cache.Load(path); ok {
		return cached.(lookupSource)
	}
	absolute, ok := r.allowed[path]
	if !ok {
		return lookupSource{reason: "outside_scan_selection"}
	}
	root, err := filepath.EvalSymlinks(r.root)
	if err != nil {
		return lookupSource{reason: "workspace_unavailable"}
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return lookupSource{reason: "source_unavailable"}
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return lookupSource{reason: "outside_workspace"}
	}
	code, reason := readAuditableSource(resolved)
	value := lookupSource{code: string(code), reason: reason}
	// Large non-indexed files are read safely but not duplicated indefinitely.
	if len(code) <= 1<<20 {
		r.cache.LoadOrStore(path, value)
	}
	return value
}
func evidenceSymbolMatches(symbol string, m *semanticMethod) bool {
	symbol = strings.TrimSpace(symbol)
	return symbol == m.id || symbol == m.name || symbol == m.class.name || symbol == m.class.qualified || symbol == m.class.qualified+"#"+m.name || symbol == m.class.name+"#"+m.name || symbol == m.class.name+"."+m.name || symbol == m.class.name+"::"+m.name
}
func (r *repositoryEvidenceResolver) resolveRaw(ctx context.Context, f ai.FindingInput, requests []ai.EvidenceRequest) ai.EvidenceLookupResult {
	result := ai.EvidenceLookupResult{Complete: true}
	traces := make([]lookupRequestTrace, len(requests))
	active := -1
	addMissing := func(missing string) {
		result.Missing = appendUniqueString(result.Missing, missing)
		if active >= 0 {
			traces[active].missing = appendUniqueString(traces[active].missing, missing)
		}
	}
	// Preserve original request identity even when normalization expands a list
	// of symbols or correction moves a target to its actual declaration.
	var referenceContext []indexedLookupReference
	var declarationRequests, identifierRequests []indexedLookupRequest
	for i, q := range requests {
		active = i
		traces[i].request = q
		if q.Kind == "spring_controller_annotations" {
			q.Kind = "source"
		}
		if target := r.rootedRequestPath(q.FilePath); target != "" {
			result.Feedback = appendUniqueString(result.Feedback, "请求路径缺少上层目录或后缀："+q.FilePath+"，已按唯一匹配的扫描文件补全为 "+target+"。")
			q.FilePath = target
		}
		// Exact source intervals have precedence over semantic labels. Route
		// them through the source pager before specialized lookups can return
		// a different binding and bypass the requested bytes. Preserve the
		// original request in its trace for diagnostics.
		if q.Line > 0 && q.EndLine >= q.Line && explicitIntervalKind(q.Kind) {
			if _, selected := r.allowed[normalizeRelativePath(q.FilePath)]; selected {
				q.Kind, q.Symbol = "source", ""
			}
		}
		if isDiscoveryRequest(q.Kind) {
			targets, gaps := r.discoverEvidenceTargets(ctx, q)
			if q.Kind == "search_schema" && len(targets) == 0 {
				// Table DDL outside the selected set (SQL dump, migrations):
				// supply the exact statement (including ORM table aliases and
				// prose-sanitized symbols), or report that the table's
				// definition needs external/deployment evidence.
				rawSym := strings.TrimSpace(q.Symbol)
				if migration, ok := strings.CutPrefix(rawSym, "create_"); ok {
					rawSym = strings.TrimSuffix(migration, "_table") // create_orders_table
				}
				var schemaTables []string
				if t, isTable := ddlTableSymbol(rawSym); isTable {
					schemaTables = []string{t}
				} else {
					schemaTables = sanitizeDatabaseConstraintTables(rawSym)
				}
				if len(schemaTables) > 0 {
					var kept []string
					for _, gap := range gaps {
						if gap != "inventory_not_found" && gap != "invalid_discovery_symbol" {
							kept = append(kept, gap)
						}
					}
					gaps = kept
					for _, table := range schemaTables {
						refs := r.ddlFallbackEvidence(ctx, f, table)
						if len(refs) == 0 {
							for _, alias := range r.resolveORMTableAliases(ctx, table, normalizeRelativePath(q.FilePath)) {
								if strings.EqualFold(alias.table, table) {
									continue
								}
								aliasRefs := r.ddlFallbackEvidence(ctx, f, alias.table)
								if len(aliasRefs) == 0 {
									continue
								}
								for _, ref := range aliasRefs {
									ref.Applicability = "resolved via ORM table alias (" + table + " -> " + alias.table + " in " + alias.filePath + "); " + ref.Applicability
									refs = append(refs, ref)
								}
								break
							}
						}
						for _, ref := range refs {
							referenceContext = append(referenceContext, indexedLookupReference{ref, i})
							targets = append(targets, ai.EvidenceRequest{Kind: "source", FilePath: ref.FilePath, Symbol: ref.Symbol, Line: ref.Line, EndLine: ref.EndLine})
						}
						if len(refs) == 0 {
							gaps = appendUniqueString(gaps, externalDDLMissing(table))
						}
					}
				}
			}
			traces[i].inventory = targets
			for _, gap := range gaps {
				addMissing(gap)
			}
			result.Complete = false // target selection/source review remains outstanding
			navigation, _ := json.Marshal(map[string]interface{}{"request": q, "actual_targets": targets, "gaps": gaps, "next_action": "select_actual_declaration"})
			result.Feedback = appendUniqueString(result.Feedback, "Local inventory (navigation only, not security evidence): "+string(navigation))
			continue
		}
		if symbolReferenceRequested(q) {
			q = r.anchorMapperCaller(f, q)
			if refs, feedback, issue, handled := r.semanticCallerEvidenceWithFinding(ctx, f, q); handled {
				if issue != "" {
					addMissing(issue + ":" + q.Symbol + ":" + q.FilePath)
					result.Complete = false
				}
				for _, ref := range refs {
					referenceContext = append(referenceContext, indexedLookupReference{ref, i})
				}
				result.Feedback = appendUniqueString(result.Feedback, feedback)
				continue
			}
			if name := r.referenceIdentifier(q); name != "" {
				refs, feedback, issue := r.symbolReferenceEvidence(ctx, name, q.FilePath)
				if issue != "" {
					addMissing(issue + ":" + name + ":" + q.FilePath)
					result.Complete = false
				}
				for _, ref := range refs {
					referenceContext = append(referenceContext, indexedLookupReference{ref, i})
				}
				result.Feedback = appendUniqueString(result.Feedback, feedback)
				continue
			}
			if q.Kind == "callers" {
				// callers is supported even when its target cannot be resolved.
				// Do not fall through to the declaration-kind allowlist and
				// misreport a missing declaration as an unsupported protocol.
				addMissing("local_lookup_unresolved:callers:" + q.Symbol + ":" + q.FilePath)
				result.Complete = false
				result.Feedback = appendUniqueString(result.Feedback, "调用方查询未定位到所请求标识符："+q.Symbol+"；请提供扫描内的声明路径和类/方法名，或用文件/目录范围限定调用点。未定位不代表不存在动态调用。")
				continue
			}
		}
		identifierRequests = append(identifierRequests, indexedLookupRequest{q, i})
		normalized, missing, feedback := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{q})
		// A Spring MVC route mapping path segment (e.g. PluginController#uploadInstallPluginJar)
		// is not a Java method name, so bindJavaEvidenceSymbol reports it unresolved.
		// Suppress that premature gap when the exact .java file maps that segment via
		// @GetMapping/@PostMapping/@PutMapping/@DeleteMapping/@PatchMapping/@RequestMapping.
		if len(missing) > 0 {
			suppressed := map[string]bool{}
			for _, req := range normalized {
				normPath := normalizeRelativePath(req.FilePath)
				if len(r.springMappingMethodMatches(req, normPath)) > 0 {
					suppressed["local_lookup_unresolved:"+req.Kind+":"+req.Symbol+":"+req.FilePath] = true
					suppressed["local_lookup_unresolved:"+req.Kind+":"+req.Symbol+":"+normPath] = true
				}
			}
			for _, m := range missing {
				if suppressed[m] {
					continue
				}
				addMissing(m)
				result.Complete = false
			}
		}
		result.Feedback = append(result.Feedback, feedback...)
		for _, request := range normalized {
			declarationRequests = append(declarationRequests, indexedLookupRequest{request, i})
		}
	}
	// Specific evidence must not be starved by broad inventory requests.
	sort.SliceStable(declarationRequests, func(i, j int) bool {
		priority := func(q ai.EvidenceRequest) int {
			if q.Kind == "quota_usage_point" {
				return 0
			}
			if q.FilePath != "" || q.Symbol != "" {
				return 1
			}
			return 2
		}
		return priority(declarationRequests[i].request) < priority(declarationRequests[j].request)
	})
	seen := map[string]bool{}
	delivered := map[string]bool{}
	if f.EvidenceRecovery != nil {
		for _, key := range f.EvidenceRecovery.Seen {
			delivered[key] = true
		}
	}
	deferReference := func(ref ai.RepositorySourceReference) {
		result.Complete = false
		addMissing("lookup_reference_window")
		if ref.Line > 0 && ref.EndLine >= ref.Line {
			q := ai.EvidenceRequest{Kind: "source", FilePath: ref.FilePath, Line: ref.Line, EndLine: ref.EndLine}
			for _, existing := range result.Continuations {
				if existing == q {
					return
				}
			}
			result.Continuations = append(result.Continuations, q)
		}
	}
	addRaw := func(ref ai.RepositorySourceReference) {
		key := ai.EvidenceReferenceFingerprint(ref)
		if seen[key] {
			return
		}
		seen[key] = true
		if delivered[key] {
			if len(result.RequestedReferences) < 24 {
				result.RequestedReferences = append(result.RequestedReferences, ref)
			} else {
				deferReference(ref)
			}
			return
		}
		if len(result.References) >= 24 {
			deferReference(ref)
			return
		}
		result.References = append(result.References, ref)
		if ref.Truncated {
			result.Complete = false
			addMissing("lookup_excerpt_partial")
		}
	}
	capPaging := func(file string) {
		norm := normalizeRelativePath(file)
		result.Complete = false
		addMissing("lookup_page_cap:" + norm)
		result.Feedback = appendUniqueString(result.Feedback, r.pageCapFeedbackWithIndex(norm))
		if outline := r.pageCapOutlineFeedback(norm); outline != "" {
			result.Feedback = appendUniqueString(result.Feedback, outline)
		}
		// When the original request or anchor names a specific indexed method in
		// this large Controller/Service, deliver that targeted method slice
		// directly instead of stalling on whole-file paging.
		origSymbol := ""
		if active >= 0 {
			origSymbol = traces[active].request.Symbol
		}
		if sliceRef, ok := r.pageCapTargetedMethodSlice(norm, origSymbol, f); ok {
			if !referencesCoverRange(result.References, norm, sliceRef.Line, sliceRef.EndLine) &&
				!referencesCoverRange(result.RequestedReferences, norm, sliceRef.Line, sliceRef.EndLine) {
				addRaw(sliceRef)
				result.Feedback = appendUniqueString(result.Feedback, fmt.Sprintf("大文件 %s 已回退为精确方法切片：%s（第 %d-%d 行），避免继续整文件逐页翻页。", norm, sliceRef.Symbol, sliceRef.Line, sliceRef.EndLine))
			}
		}
	}
	addEvidence := func(ref ai.RepositorySourceReference) {
		for _, gap := range r.index.thinkPHPReferenceGaps(ref) {
			result.Complete = false
			addMissing(gap)
		}
		if active >= 0 {
			traces[active].targets = append(traces[active].targets, ref)
		}
		_, allowedFile := r.allowed[normalizeRelativePath(ref.FilePath)]
		var ledger *pageLedgerEntry
		if allowedFile && ref.Line > 0 && ref.EndLine >= ref.Line {
			ledger = r.pageLedger(f, ref.FilePath)
			if ledger != nil && ledger.refuses(ref) && !delivered[ai.EvidenceReferenceFingerprint(ref)] {
				capPaging(ref.FilePath)
				return
			}
		}
		if ref.Truncated || len(ref.Code) > 12000 || ref.EndLine-ref.Line >= 240 {
			if allowedFile {
				pendingBefore := len(result.Continuations)
				limit := 8
				capReached := false
				if ledger != nil {
					limit = ledger.allowance()
					capReached = limit == 0
					if span := ref.EndLine - ref.Line + 1; capReached && span <= pageCapExactIntervalLines {
						// An exact, method-sized interval is what the cap asks
						// the model to request; serve it in full.
						limit, capReached = (span+59)/60, false
					}
				}
				var deferred []ai.RepositorySourceReference
				pages, complete := r.evidencePagesLimited(ref, delivered, seen, limit, func(page ai.RepositorySourceReference) {
					deferred = append(deferred, page)
				})
				for _, page := range pages {
					key := ai.EvidenceReferenceFingerprint(page)
					if ledger != nil && !delivered[key] && !seen[key] {
						if capReached {
							// The cap (page count or prompt-budget share) was
							// reached earlier in this run: no further fresh pages.
							complete = false
							continue
						}
						capReached = ledger.record(page, r.promptBudget)
					}
					addRaw(page)
				}
				if capReached && !complete {
					// Pages beyond the cap are neither delivered nor continued;
					// the file is reported once as capped instead of leaving
					// an endless source_window continuation.
					capPaging(ref.FilePath)
					return
				}
				for _, page := range deferred {
					if ledger != nil {
						ledger.rememberContinuation(page)
					}
					deferReference(page)
				}
				if !complete {
					result.Complete = false
					addMissing("lookup_source_continuation:" + ref.FilePath)
					if len(result.Continuations) == pendingBefore {
						result.Continuations = append(result.Continuations, ai.EvidenceRequest{Kind: "source", FilePath: ref.FilePath, Line: ref.Line, EndLine: ref.EndLine})
					}
				}
				return
			}
		}
		if ledger != nil && ledger.isContinuation(ref) {
			key := ai.EvidenceReferenceFingerprint(ref)
			if !delivered[key] && !seen[key] {
				// A continuation page delivered as its own interval is still
				// part of the same whole-file paging run.
				ledger.record(ref, r.promptBudget)
			}
		}
		addRaw(ref)
	}
	// Reserve the shared window for all explicitly requested declarations before
	// adding their caller context. One high fan-out factory cannot starve a later
	// exact request in the same evidence batch.
	var callerContext []indexedLookupReference
	add := func(ref ai.RepositorySourceReference) {
		if ref.Kind == "javascript_caller_source" {
			callerContext = append(callerContext, indexedLookupReference{ref, active})
			return
		}
		addEvidence(ref)
	}
	for _, item := range declarationRequests {
		active = item.origin
		request := item.request
		requestedSymbol := strings.TrimSpace(request.Symbol)
		for _, ref := range r.routeActionContext(request) {
			add(ref)
		}
		if ref, ok := r.modelTableMapping(request); ok {
			add(ref)
		}
		if corrected, ok := r.correctSelectedComponentRequest(request); ok {
			result.Feedback = appendUniqueString(result.Feedback, "已定位同一前端源码目录内唯一同名组件："+corrected.FilePath+"；这只定位源码，不证明组件调用或属性来源。")
			request = corrected
		}
		// Class requests may later expand into route bindings or a whole class.
		// Supply its actual header before those larger excerpts use the window.
		if ref, ok := r.namedFileDeclaration(request); ok {
			add(ref)
			if ref.Kind == "requested_function" || ref.Kind == "requested_mapper_namespace" {
				continue
			}
		}
		if request.Kind == "source" && request.EndLine == 0 && strings.EqualFold(filepath.Ext(request.FilePath), ".vue") && javaEvidenceIdentifier(requestedSymbol) {
			path := normalizeRelativePath(request.FilePath)
			source := r.source(path)
			if source.reason == "" {
				script := sinkCodeMask(sourceDeclarationRegions(path, source.code))
				focus := declarationLine(script, requestedSymbol)
				if focus == 0 {
					mask := sinkCodeMask(sourceExecutionRegions(path, source.code))
					if at := symbolOccurrence(requestedSymbol).FindStringSubmatchIndex(mask); at != nil {
						focus = 1 + strings.Count(mask[:at[2]], "\n")
					}
				}
				if focus == 0 {
					focus = vueTemplateTagLine(source.code, requestedSymbol)
				}
				if focus == 0 {
					// Vue component option strings (e.g. name: "OrganizationList") are masked
					// by sinkCodeMask; fall back to unmasked script/source occurrence so
					// symbol-targeted .vue lookups deliver the matching line.
					for _, region := range []string{sourceDeclarationRegions(path, source.code), source.code} {
						if at := symbolOccurrence(requestedSymbol).FindStringSubmatchIndex(region); at != nil {
							focus = 1 + strings.Count(region[:at[2]], "\n")
							break
						}
					}
				}
				if focus > 0 {
					request.Line, request.Symbol = focus, ""
				}
			}
		}
		request = r.canonicalEvidenceRequest(request)
		if request.Symbol == "" && requestedSymbol != "" && request.EndLine == 0 && (request.Kind == "source" || request.Kind == "service_callee") {
			probe := request
			probe.Symbol = requestedSymbol
			if len(r.springMappingMethodMatches(probe, normalizeRelativePath(request.FilePath))) > 0 {
				request.Symbol = requestedSymbol
				request.Line = 0
			}
		}
		if target := r.rootedRequestPath(request.FilePath); target != "" {
			result.Feedback = appendUniqueString(result.Feedback, "请求路径缺少上层目录："+request.FilePath+"，已按唯一匹配的扫描文件补全为 "+target+"。")
			request.FilePath = target
		}
		request = r.candidateModuleRequest(f, request)
		request = r.selectedModuleRequest(request)
		if corrected, ok := r.correctSelectedTemplateRequest(f, request); ok {
			result.Feedback = appendUniqueString(result.Feedback, "已定位同一源码范围内唯一同名模板："+corrected.FilePath+"；只提供模板源码，不证明渲染路径、参数来源或输入安全。")
			request = corrected
		}
		if request.Kind == "source" && selectedTemplateFile(request.FilePath) && requestedSymbol != "" {
			if refs, feedback, answered := r.templateSymbolEvidence(normalizeRelativePath(request.FilePath), strings.TrimSuffix(requestedSymbol, "()")); answered {
				// 2026-10-14 idurar: "icon" was requested in four templates
				// that never use it; each was paged whole until the audit ran
				// out of requests. Where it is used is answered below.
				for _, ref := range refs {
					add(ref)
				}
				result.Feedback = appendUniqueString(result.Feedback, feedback)
				continue
			}
		}
		if request.Kind == "source" && selectedTemplateFile(request.FilePath) && request.Symbol != "" {
			if _, selected := r.allowed[normalizeRelativePath(request.FilePath)]; selected {
				result.Feedback = appendUniqueString(result.Feedback, "模板表达式 "+request.Symbol+" 按完整模板源码检索；该标签不作为已解析函数声明。")
				request.Symbol = ""
			}
		}
		if corrected, ok := r.laravelBootstrapRequest(request); ok {
			result.Feedback = appendUniqueString(result.Feedback, "所猜 Kernel.php 不在上传源码；当前应用的实际 Laravel 中间件注册入口为 "+corrected.FilePath+"，已按通用配置查询读取该入口。仅定位配置原文，仍须核验具体路由、启用条件及中间件实现；不代表存在同名 Kernel 类或防护有效。")
			request = corrected
		}
		if corrected, ok := r.expressModuleConfigRequest(request); ok {
			result.Feedback = appendUniqueString(result.Feedback, "请求标签对应实际导出的 Express 路由模块文件，已读取模块注册源码；导出路由不证明鉴权或挂载生效，还需核验应用入口、调用参数和具体中间件。")
			request = corrected
		}
		if corrected := r.qualifiedDeclarationRequest(request); corrected.FilePath != request.FilePath || corrected.Symbol != request.Symbol {
			result.Feedback = appendUniqueString(result.Feedback, "已按真实声明/继承关系定位："+corrected.FilePath+" "+corrected.Symbol)
			request = corrected
		}
		request = r.resolveBoundCallRequest(f, request)
		if corrected, ok := r.correctModelDeclaration(ctx, request); ok {
			result.Feedback = appendUniqueString(result.Feedback, "模型定义已按唯一真实注册声明纠正为 "+corrected.FilePath)
			request = corrected
		}
		if len(r.springMappingMethodMatches(request, normalizeRelativePath(request.FilePath))) == 0 {
			if corrected, ok := r.correctMissingRequest(request); ok {
				result.Feedback = append(result.Feedback, "请求路径未包含所需声明；已按同模块唯一真实声明纠正为 "+corrected.FilePath+"。声明定位不等于运行时调用已证实。")
				request = corrected
			}
		}
		request = r.canonicalEvidenceRequest(request)
		if request.Symbol == "" && requestedSymbol != "" && request.EndLine == 0 && (request.Kind == "source" || request.Kind == "service_callee") {
			probe := request
			probe.Symbol = requestedSymbol
			if len(r.springMappingMethodMatches(probe, normalizeRelativePath(request.FilePath))) > 0 {
				request.Symbol = requestedSymbol
				request.Line = 0
			}
		}
		if ctx.Err() != nil {
			result.Complete = false
			addMissing("lookup_cancelled")
			break
		}
		switch request.Kind {
		case "source", "service_callee", "mapper_query", "policy", "global_auth_config", "model_scope", "database_constraint", "tenant_plugin", "transaction_locking", "binding_allowlist", "persistence_mapping", "payment_callback_validation", "laravel_route", "thinkphp_route", "quota_usage_point":
		default:
			result.Complete = false
			addMissing("unsupported_request:" + request.Kind)
			continue
		}
		found := false
		if refs, missing, handled := r.thinkPHPORMEvidence(ctx, f, request); handled {
			for _, ref := range refs {
				add(ref)
			}
			for _, gap := range missing {
				result.Complete = false
				addMissing(gap)
			}
			continue
		}
		if refs := r.directoryJavaScriptEvidence(ctx, f, request); len(refs) > 0 {
			symbolResolved := request.Symbol == "" || request.Kind == "model_scope" && (request.Symbol == "Model" || request.Symbol == "model")
			for _, ref := range refs {
				add(ref)
				symbolResolved = symbolResolved || jsSourceContainsEvidenceSymbol(ref.Code, request.Symbol)
			}
			if !symbolResolved {
				result.Complete = false
				addMissing("local_lookup_unresolved:" + request.Kind + ":" + request.Symbol + ":" + request.FilePath)
				result.Feedback = appendUniqueString(result.Feedback, "所请求符号未在目录源码中定位；已提供实际模块供重新选择目标，注释或示例文本不能作为声明。")
			}
			result.Feedback = appendUniqueString(result.Feedback, "已按请求目录检索真实 JavaScript 声明和注册源码；请核对挂载顺序和调用关系，不能据此假定防护生效。")
			continue
		}
		if refs, directory := r.directoryDeclarationEvidence(request); directory {
			for _, ref := range refs {
				add(ref)
			}
			if len(refs) == 0 {
				result.Complete = false
				addMissing("local_lookup_unresolved:" + request.Kind + ":" + request.Symbol + ":" + request.FilePath)
			} else {
				result.Feedback = appendUniqueString(result.Feedback, "已在所请求目录内定位真实声明/配置工厂；请核对调用与启用范围，声明本身不证明防护有效。")
			}
			continue
		}
		for _, ref := range r.tableConstraintEvidence(ctx, f, request) {
			add(ref)
			found = true
		}
		if found {
			continue
		}
		for _, ref := range r.typedConfigurationEvidence(ctx, f, request) {
			add(ref)
			found = true
		}
		if found {
			continue
		}
		path := ""
		if strings.TrimSpace(request.FilePath) != "" {
			path = normalizeRelativePath(request.FilePath)
		}
		if request.Symbol != "" && jsEvidenceFile(firstNonEmpty(path, f.FilePath)) {
			for _, ref := range r.javascriptEvidence(ctx, f, request) {
				add(ref)
				found = true
			}
			if found {
				continue
			}
		}
		// Directory/table requests are queries over the immutable scan selection,
		// not permission to open a directory or traverse arbitrary host paths.
		_, exactFile := r.allowed[path]
		if !exactFile && path != "" && configurationScopeLabel(request.Symbol) && (request.Kind == "global_auth_config" || request.Kind == "tenant_plugin" || request.Kind == "policy") {
			anchor := f
			anchor.FilePath = path + "/__inventory__"
			for _, ref := range r.securityInventory(anchor) {
				if strings.HasPrefix(ref.FilePath, strings.TrimSuffix(path, "/")+"/") {
					add(ref)
					found = true
				}
			}
			if found {
				result.Feedback = appendUniqueString(result.Feedback, "已读取所请求目录中的真实安全配置注册；请核对其实际启用与适用范围，目录检索完成不表示防护有效。")
				continue
			}
		}
		if !exactFile && path != "" && request.Kind == "transaction_locking" {
			if refs, feedback, missing, handled := r.directoryTransactionLockingEvidence(ctx, f, path, request); handled {
				for _, ref := range refs {
					add(ref)
					found = true
				}
				if feedback != "" {
					result.Feedback = appendUniqueString(result.Feedback, feedback)
				}
				if missing != "" {
					result.Complete = false
					addMissing(missing)
				}
				continue
			}
		}
		if request.Kind == "quota_usage_point" || request.Kind == "database_constraint" && path != "" && !exactFile {
			paths := make([]string, 0)
			for p := range r.allowed {
				if path == "" || strings.HasPrefix(p, strings.TrimSuffix(path, "/")+"/") {
					paths = append(paths, p)
				}
			}
			sort.Strings(paths)
			for _, p := range paths {
				if ctx.Err() != nil {
					result.Complete = false
					break
				}
				s := r.source(p)
				if s.reason != "" {
					continue
				}
				code := strings.ToLower(s.code)
				match := false
				if request.Kind == "quota_usage_point" {
					// The aggregation and limit comparison may live in separate
					// helpers. Retrieve both as source, never imply they are linked.
					match = strings.Contains(code, "sum(") && strings.Contains(code, "size") || strings.Contains(code, "storage_limit")
				} else if request.Symbol != "" {
					match = true
					for _, term := range strings.FieldsFunc(strings.ToLower(request.Symbol), func(r rune) bool { return r == '.' || r == '#' || r == '\\' }) {
						if term != "" && !strings.Contains(code, term) {
							match = false
							break
						}
					}
				}
				if !match {
					continue
				}
				lines := strings.Split(s.code, "\n")
				if request.Kind == "quota_usage_point" {
					// Prefer the containing method instead of a file header that
					// might omit the aggregation in a long helper/model.
					focus := 1
					for i, line := range lines {
						lower := strings.ToLower(line)
						if strings.Contains(lower, "sum(") || strings.Contains(lower, "storage_limit") {
							focus = i + 1
							break
						}
					}
					if m := r.index.methodAt(p, focus); m != nil {
						add(ai.RepositorySourceReference{Kind: "requested_configuration", FilePath: p, Line: m.line, EndLine: m.endLine, FocusLine: focus, Code: semanticMethodSource(m), Applicability: "quota aggregation/limit source; verify caller, account scope and actual enforcement"})
						found = true
						if len(result.References) >= 24 {
							result.Complete = false
							addMissing("lookup_reference_window")
							break
						}
						continue
					}
				}
				end := min(len(lines), 240)
				add(ai.RepositorySourceReference{Kind: "requested_configuration", FilePath: p, Line: 1, EndLine: end, Code: strings.Join(lines[:end], "\n"), Truncated: end < len(lines), Applicability: "selected-source match; verify actual invocation and constraints"})
				found = true
				if len(result.References) >= 24 {
					result.Complete = false
					break
				}
			}
			if !found {
				result.Complete = false
				addMissing(unresolvedLookupCode(request.Kind, request.Symbol, path))
			}
			continue
		}
		if path != "" {
			path = r.resolveAllowedPath(path)
			if isLockFile(path) && request.Line == 0 && request.EndLine == 0 {
				if treeJSON, _, ok := r.lockFileDependencyTree(path, request.Symbol); ok {
					add(ai.RepositorySourceReference{
						Kind:          "dependency_lock_facts",
						FilePath:      path,
						Symbol:        request.Symbol,
						Line:          1,
						EndLine:       1,
						Code:          treeJSON,
						Applicability: "依赖检索防火墙提取的结构化依赖 JSON 树（用于依赖版本比对与安全性验证；严禁逐页翻页拉取原始锁文件）",
					})
					result.Feedback = appendUniqueString(result.Feedback, fmt.Sprintf("依赖锁文件 %s 已由检索防火墙提取为结构化 JSON 树；已直接提供准确版本信息，严禁逐页拉取原始锁文件。", path))
					found = true
					continue
				}
			}
			if _, ok := r.allowed[path]; !ok {
				result.Complete = false
				uploadState := r.uploadedPathState(path)
				vendorPath := isVendorDependencyPath(path)
				switch uploadState {
				case "absent":
					if r.sourceTreeAbsent(path) || vendorPath {
						addMissing("outside_scan_selection:" + path)
					} else {
						addMissing("inventory_not_found:" + path)
					}
					result.Feedback = appendUniqueString(result.Feedback, "上传的源码中不存在该文件（已检查上传目录，并非被扫描范围排除）："+path+"。该文件/类不在当前仓库中，请停止猜测或重复请求该不存在的路径，改用已提供源码中的真实声明或下面列出的真实文件。文件缺失本身不证明安全或漏洞。")
				case "excluded":
					addMissing("outside_scan_selection:" + path)
					result.Feedback = appendUniqueString(result.Feedback, "该文件存在于上传源码中，但不在本次扫描范围内（被扫描筛选排除）："+path+"。其内容无法提供，依赖它的事实请保留为未知并说明。")
				default:
					addMissing("outside_scan_selection:" + path)
					result.Feedback = appendUniqueString(result.Feedback, "所请求路径未在扫描清单中找到（可能不存在或被排除，不能据此判断安全）："+path+"。请使用真实声明或模块配置补证，不要继续猜测文件名。")
				}
				if uploadState == "excluded" || r.sourceTreeAbsent(path) {
					// Selection absence is not proof of upload absence. In
					// particular, uploaded renderable resources may be excluded.
					addMissing("source_not_in_scan:" + path)
					if uploadState != "excluded" {
						detail := "所请求目录下没有任何扫描源码"
						if ext := strings.ToLower(filepath.Ext(path)); ext != "" {
							detail = "所请求模块在扫描选择集中没有同类型（" + ext + "）源码"
						}
						result.Feedback = appendUniqueString(result.Feedback, detail+"："+path+"。此结论仅针对扫描选择集，不代表整个上传包缺少该类源码；请依据上传清单与排除原因核对输入。依赖它的事实保留为未知，不要重复猜测路径。")
					}
				}
				if nearby := r.nearestSelectedPaths(path, request.Symbol, 8); len(nearby) > 0 {
					result.Feedback = appendUniqueString(result.Feedback, "扫描清单中与 "+path+" 最接近的真实文件："+strings.Join(nearby, "、")+"。仅用于重新选择检索目标；它们不是缺失文件的替代证明，也不证明调用关系或防护有效。")
				}
				if selectedTemplateFile(path) {
					inventory := r.selectedTemplateInventory(ctx, f, request)
					if len(inventory) == 0 {
						result.Feedback = appendUniqueString(result.Feedback, "同一源码范围的扫描清单中没有可提供的模板；需要检查上传源码或显式排除项，重复请求该缺失路径不能补齐证据。")
					}
					for _, ref := range inventory {
						add(ref)
						result.Feedback = appendUniqueString(result.Feedback, "扫描清单中的真实模板为 "+ref.FilePath+"；该模板不是缺失文件的替代证明，必须核对实际渲染路径。")
					}
				}
				for _, ref := range r.registeredMiddlewareContext(request) {
					add(ref)
					result.Feedback = appendUniqueString(result.Feedback, "源码中的真实中间件注册为 "+ref.Symbol+"（"+ref.FilePath+"）；注册不等于已取得实现。若依赖实现未在扫描清单，请明确缺少的依赖源码，不要改猜同名应用中间件。")
				}
				r.missingPathContext(ctx, f, add)
				for _, ref := range r.missingJavaScriptPathContext(ctx, f, request) {
					add(ref)
					result.Feedback = appendUniqueString(result.Feedback, "实际入口/导入上下文："+ref.FilePath+"；请沿真实注册重新请求所需源码，不要将其当作所猜文件的替身或有效防护证明。")
				}
				if request.Kind == "global_auth_config" || request.Kind == "policy" || request.Kind == "tenant_plugin" || request.Kind == "transaction_locking" {
					anchor := f
					anchor.FilePath = path
					for _, ref := range r.securityInventory(anchor) {
						add(ref)
						result.Feedback = appendUniqueString(result.Feedback, "真实可检索注册："+ref.Symbol+" @ "+ref.FilePath+"；该注册不是所猜测类的同义词，请检查实际机制。")
					}
				}
				continue
			}
			if request.Symbol != "" {
				// Resolve the declared symbol below; do not first add a misleading
				// file-header excerpt and label that unrelated header incomplete.
			} else if m := r.index.methodAt(path, request.Line); m != nil && request.EndLine == 0 {
				add(ai.RepositorySourceReference{Kind: "requested_method", Symbol: m.id, FilePath: path, Line: m.line, EndLine: m.endLine, FocusLine: request.Line, Code: semanticMethodSource(m), Applicability: "exact local method source; declaration does not prove invocation"})
				found = true
			} else {
				source := r.source(path)
				if source.reason != "" {
					result.Complete = false
					addMissing(source.reason + ":" + path)
					continue
				}
				lines := strings.Split(source.code, "\n")
				focus := max(1, request.Line)
				if focus > len(lines) {
					result.Complete = false
					addMissing("line_out_of_range:" + path)
					result.Feedback = appendUniqueString(result.Feedback, fmt.Sprintf("%s 的实际行号范围为 1-%d；请求起始行不存在，请按实际源码重新定位，不能据此认定安全。", path, len(lines)))
					continue
				}
				start, end := max(0, focus-25), min(len(lines), focus+100)
				if request.EndLine > 0 {
					if request.Line < 1 || request.EndLine < request.Line {
						result.Complete = false
						addMissing("line_out_of_range:" + path)
						result.Feedback = appendUniqueString(result.Feedback, fmt.Sprintf("%s 的实际行号范围为 1-%d；请求区间 %d-%d 无效，请使用实际行号或 line=0 请求完整源码。", path, len(lines), request.Line, request.EndLine))
						continue
					}
					start, end = request.Line-1, min(request.EndLine, len(lines))
					if request.EndLine > len(lines) {
						// A valid starting line with an estimated upper bound beyond
						// EOF still identifies real source. Deliver that exact existing
						// interval now instead of spending a model round correcting its
						// upper bound. Never invent lines or claim coverage past EOF.
						result.Feedback = appendUniqueString(result.Feedback, fmt.Sprintf("%s 的实际行号范围为 1-%d；请求区间 %d-%d 已按真实文件结尾收窄为 %d-%d，仅提供存在的原始源码行。", path, len(lines), request.Line, request.EndLine, request.Line, end))
					}
				} else if request.Line == 0 {
					anchorLine := 0
					if len(lines) > 500 {
						if f.FilePath != "" && callerPathMatches(path, f.FilePath) && f.LineNumber > 0 && f.LineNumber <= len(lines) {
							anchorLine = f.LineNumber
						}
						if anchorLine == 0 && f.ClassName != "" {
							for i, l := range lines {
								if strings.Contains(l, f.ClassName) {
									anchorLine = i + 1
									break
								}
							}
						}
						if anchorLine == 0 && requestedSymbol != "" {
							for i, l := range lines {
								if strings.Contains(l, requestedSymbol) {
									anchorLine = i + 1
									break
								}
							}
						}
						if anchorLine == 0 && (strings.Contains(path, "routes/") || strings.HasSuffix(path, "routes.php")) {
							base := filepath.Base(f.FilePath)
							if strings.HasSuffix(base, "Controller.php") || strings.HasSuffix(base, "Controller.java") {
								ctrlName := strings.TrimSuffix(strings.TrimSuffix(base, ".php"), ".java")
								for i, l := range lines {
									if strings.Contains(l, ctrlName) {
										anchorLine = i + 1
										break
									}
								}
							}
						}
					}
					if anchorLine > 0 {
						if m := r.index.methodAt(path, anchorLine); m != nil {
							start, end = max(0, m.line-1), min(len(lines), m.endLine)
							focus = anchorLine
							result.Feedback = appendUniqueString(result.Feedback, fmt.Sprintf("%s 为大型源码文件（共 %d 行）；已自动聚焦于目标方法（第 %d-%d 行），避免漫无边际逐页翻页。", path, len(lines), start+1, end))
						} else {
							start, end = max(0, anchorLine-60), min(len(lines), anchorLine+100)
							focus = anchorLine
							result.Feedback = appendUniqueString(result.Feedback, fmt.Sprintf("%s 为大型源码文件（共 %d 行）；已自动聚焦于相关调用点区间（第 %d-%d 行）。", path, len(lines), start+1, end))
						}
					} else {
						start, end = 0, len(lines)
					}
				}
				kind := "requested_source"
				if isLockFile(path) && (request.Line > 0 || request.EndLine > 0) {
					kind = "requested_source_interval"
				}
				add(ai.RepositorySourceReference{Kind: kind, FilePath: path, Line: start + 1, EndLine: end, FocusLine: focus, Code: strings.Join(lines[start:end], "\n"), Truncated: start > 0 || end < len(lines), Applicability: "source excerpt, not a claim about omitted branches"})
				found = true
			}
		}
		if found && request.Kind == "source" && request.Symbol == "" {
			// Location canonicalization may remove a factory/function label.
			// Keep its real callers for argument provenance, while exact paging
			// continuations (which have end_line) retain only their requested span.
			if item.request.EndLine == 0 && requestedSymbol != "" {
				for _, ref := range r.javascriptCallerEvidence(ctx, f, path, requestedSymbol) {
					add(ref)
				}
			}
			// First reserve room for the exact requested source, then bridge
			// page props to their real server producer and typed callees.
			if request.EndLine == 0 {
				for _, ref := range r.inertiaPageEvidence(ctx, path) {
					add(ref)
				}
			}
			continue // a source interval is not a request to crawl its imports
		}
		if request.Symbol != "" {
			// Reading the requested file is not the same as resolving its symbol.
			found = false
			for _, m := range r.index.sortedMethods() {
				if !evidenceSymbolMatches(request.Symbol, m) || path != "" && m.class.source.path != path {
					continue
				}
				add(ai.RepositorySourceReference{Kind: "requested_symbol", Symbol: m.id, FilePath: m.class.source.path, Line: m.line, EndLine: m.endLine, Code: semanticMethodSource(m), Applicability: "symbol match; inspect class/namespace/implementation and invocation independently"})
				found = true
			}
			if !found {
				if refs, note := r.springMappingMethodEvidence(request, path); len(refs) > 0 {
					for _, ref := range refs {
						add(ref)
					}
					if note != "" {
						result.Feedback = appendUniqueString(result.Feedback, note)
					}
					found = true
				}
			}
			for _, b := range r.index.bindings {
				ability := strings.TrimPrefix(request.Symbol, "can:")
				matches := b.symbol == request.Symbol || strings.HasSuffix(b.symbol, "#"+request.Symbol) ||
					(b.kind == "gate_registration" && b.symbol == ability)
				if strings.HasPrefix(b.kind, "mybatis_") {
					matches = matches || mapperEvidenceSymbolMatches(request.Symbol, b.symbol)
				}
				boundToRequestedFile := false
				for _, target := range b.targets {
					if m := r.index.methods[target]; m != nil && evidenceSymbolMatches(request.Symbol, m) {
						matches = true
						boundToRequestedFile = boundToRequestedFile || m.class.source.path == path
					}
				}
				mapperBinding := (request.Kind == "mapper_query" || request.Kind == "persistence_mapping") && strings.HasPrefix(b.kind, "mybatis_")
				routeBinding := request.Kind == "thinkphp_route" && strings.HasPrefix(b.kind, "thinkphp_")
				gateBinding := request.Kind == "policy" && b.kind == "gate_registration"
				// Statement IDs such as selectByPrimaryKey repeat in every mapper.
				// Cross-file XML lookup requires an exact namespace->Java binding.
				// Gate abilities are registered globally in providers while requested
				// from the controller/route that references them.
				if (path == "" || b.path == path || gateBinding || (mapperBinding || routeBinding) && boundToRequestedFile) && matches {
					add(ai.RepositorySourceReference{Kind: b.kind, Symbol: b.symbol, FilePath: b.path, Line: b.line, EndLine: b.endLine, Code: b.code, Applicability: b.applicability})
					found = true
				}
			}
		}
		if request.Symbol == "" && path == "" {
			// Traverse typed neighboring methods first; unlike the old lookup this
			// does not discard a whole file simply because one shard was already sent.
			if local := r.candidateLookupContext(f); local != nil {
				for _, ref := range local.References {
					if evidenceKindMatches(request.Kind, ref.Kind) {
						if request.Kind == "service_callee" && normalizeRelativePath(ref.FilePath) == normalizeRelativePath(f.FilePath) &&
							ref.Line <= f.LineNumber && f.LineNumber <= ref.EndLine {
							add(ref) // useful enclosing context, but not a resolved callee
							continue
						}
						add(ref)
						found = true
					}
				}
			}
			// Framework/config evidence can sit outside the candidate's 3-hop slice.
			for _, b := range r.index.bindings {
				// ThinkPHP bindings are app/controller-specific. The candidate
				// slice above supplies relevant ones; never sweep sibling apps.
				if strings.HasPrefix(b.kind, "thinkphp_") {
					continue
				}
				// Per-method annotations on OTHER controllers are not global
				// protection. They used to consume the entire lookup window.
				if (request.Kind == "global_auth_config" || request.Kind == "tenant_plugin") && (b.kind == "method_authorization" || b.kind == "class_authorization" || b.kind == "controller_middleware_setup") {
					continue
				}
				// Relevant routes were already supplied by evidenceFor(f). Other
				// controllers' routes are not this candidate's global protection.
				if request.Kind == "global_auth_config" && (b.kind == "laravel_route" || b.kind == "laravel_route_group" || b.kind == "middleware_alias") {
					continue
				}
				// Object-specific policy/model bindings must come from the typed
				// candidate slice or an explicit request, never every model in repo.
				if request.Kind == "policy" || request.Kind == "model_scope" || request.Kind == "binding_allowlist" {
					continue
				}
				if evidenceKindMatches(request.Kind, b.kind) {
					add(ai.RepositorySourceReference{Kind: b.kind, Symbol: b.symbol, FilePath: b.path, Line: b.line, EndLine: b.endLine, Code: b.code, Applicability: b.applicability})
					found = true
				}
			}
			if request.Kind == "global_auth_config" {
				thinkPHPPaths := r.thinkPHPConfigurationPaths(f)
				paths := make([]string, 0, len(r.allowed))
				for p := range r.allowed {
					paths = append(paths, p)
				}
				sort.Strings(paths)
				for _, p := range paths {
					lower := strings.ToLower(p)
					relevant := strings.Contains(lower, "migration") || strings.Contains(lower, "schema")
					if request.Kind == "global_auth_config" {
						relevant = thinkPHPPaths[p] || strings.Contains(lower, "kernel.php") || strings.HasSuffix(lower, "bootstrap/app.php") || strings.Contains(lower, "securityconfig") || strings.HasSuffix(lower, "security.yaml")
					}
					if !relevant {
						continue
					}
					source := r.source(p)
					if source.reason != "" {
						result.Complete = false
						addMissing(source.reason + ":" + p)
						continue
					}
					lines := strings.Split(source.code, "\n")
					end := min(len(lines), 160)
					add(ai.RepositorySourceReference{Kind: "requested_configuration", FilePath: p, Line: 1, EndLine: end, Code: strings.Join(lines[:end], "\n"), Truncated: end < len(lines), Applicability: "available configuration only; match subject/object and deployment activation"})
					found = true
					if thinkPHPPaths[p] {
						refs, missing := r.thinkPHPConfiguredMiddleware(p)
						for _, ref := range refs {
							add(ref)
						}
						for _, gap := range missing {
							result.Complete = false
							addMissing(gap)
						}
					}
					if len(result.References) >= 24 {
						result.Complete = false
						break
					}
				}
			}
		}
		for _, ref := range r.javascriptEvidence(ctx, f, request) {
			add(ref)
			found = true
		}
		if !found {
			for _, ref := range r.memberDeclarationEvidence(request) {
				add(ref)
				found = true
			}
		}
		if !found {
			for _, ref := range r.unindexedDeclarationSource(request) {
				add(ref)
				found = true
			}
		}
		if !found && request.Symbol != "" && path != "" && evidenceIdentifierSymbol(request.Symbol) {
			// A call in a selected file is useful context even when the declaring
			// parent or framework is missing. Keep the unresolved gap below.
			name := request.Symbol[strings.LastIndexAny(request.Symbol, ".#:\\")+1:]
			occurrence := symbolOccurrence(name)
			sites := r.fileSymbolSites(path, name, occurrence, 3)
			// PHP router files also name handlers inside quoted registrations.
			// Supply those literal occurrences while retaining the declaration gap.
			if src := r.index.sources[path]; len(sites) == 0 && request.Kind == "source" && src != nil && src.language == "php" {
				for _, tok := range src.tokens {
					if tok.kind == "literal" && occurrence.MatchString(tok.text) {
						sites = append(sites, symbolReferenceSite{path, tok.line})
						if len(sites) == 3 {
							break
						}
					}
				}
			}
			refs, _ := r.referenceWindows(name, sites)
			for _, ref := range refs {
				add(ref)
			}
			if len(refs) == 0 && strings.HasSuffix(path, ".php") {
				for i, line := range strings.Split(r.source(path).code, "\n") {
					if match := phpDocMethodAnnotation.FindStringSubmatch(line); len(match) == 2 && match[1] == name {
						add(ai.RepositorySourceReference{Kind: "unresolved_symbol_context", FilePath: path,
							Line: i + 1, EndLine: i + 1, Symbol: name, Code: line,
							Applicability: "PHPDoc method annotation only; inspect the actual implementation or dynamic dispatch"})
						break
					}
				}
			}
		}
		if !found && request.Kind == "database_constraint" && request.Symbol == "" {
			result.Feedback = appendUniqueString(result.Feedback, "数据库约束检索需要实际表名或模型声明；请从已提供的 ORM/Mapper/调用源码中选择准确名称，不要重复无目标 database_constraint 或猜测 migration 路径。")
		}
		if !found {
			if request.Kind == "service_callee" && request.Symbol == "" && path == "" {
				// A generic service_callee label is not an addressable lookup.
				// Give the verifier one structured chance to name a real call
				// from this candidate instead of immediately ending in a silent
				// no_new_evidence loop.
				result.Feedback = appendUniqueString(result.Feedback, "泛化的 service_callee 请求没有唯一目标；请从候选方法源码中的实际调用选择准确 receiver.method 与声明路径，或明确说明当前源码无法定位调用方。不要重复空目标请求。")
			}
			if request.Symbol != "" {
				result.Feedback = appendUniqueString(result.Feedback, "未解析到请求的精确声明/配置项："+request.Symbol+"。请依据实际源码标识符继续检索；名称未命中不能证明防护存在或不存在。")
				if refs, note := r.unresolvedDeclarationInventory(request); note != "" {
					for _, ref := range refs {
						add(ref)
					}
					result.Feedback = appendUniqueString(result.Feedback, note)
				}
				if path != "" {
					if _, ok := r.allowed[path]; ok {
						s := r.source(path)
						lines := strings.Split(s.code, "\n")
						if s.reason == "" && len(lines) > 0 {
							if focus := request.Line; focus > 0 && focus <= len(lines) {
								start, end := max(0, focus-25), min(len(lines), focus+60)
								add(ai.RepositorySourceReference{Kind: "unresolved_symbol_context", FilePath: path, Line: start + 1, EndLine: end, Code: strings.Join(lines[start:end], "\n"), Applicability: "requested location context only; the requested symbol remains unresolved; omitted branches and runtime binding are unknown"})
							} else if request.Line <= 0 && (!evidenceIdentifierSymbol(request.Symbol) || r.index.sources[path] == nil) {
								// Models often describe what they want ("Admin schema",
								// "actions.js full file") instead of naming a declaration,
								// and the JavaScript resolver is heuristic. The selected file
								// itself was requested: deliver it (paged like any long
								// source) rather than nothing, which ended 25 idurar chain
								// jobs as no_new_chain_source on 2026-10-12. An identifier
								// the Java/PHP index does not declare here stays unanswered.
								add(ai.RepositorySourceReference{Kind: "unresolved_symbol_context", FilePath: path, Line: 1, EndLine: len(lines), Code: s.code, Applicability: "complete requested file; the requested symbol label did not resolve to a declaration and remains unresolved; read the actual declarations and calls"})
								result.Feedback = appendUniqueString(result.Feedback, "所请求的 symbol 不是可解析的声明名，已提供所请求文件 "+path+" 的原始源码；请直接阅读其中的实际声明，symbol 只填写真实标识符。")
							}
						}
					}
				}
			}
			result.Complete = false
			addMissing(unresolvedLookupCode(request.Kind, request.Symbol, path))
		}
	}
	for _, item := range callerContext {
		active = item.origin
		addEvidence(item.ref)
	}
	// When the caller file was named but the declaration was supplied from
	// another file, include the original call expression as context.
	for i := range traces {
		q := traces[i].request
		if q.Kind != "service_callee" || !javaEvidenceIdentifier(q.Symbol) || q.FilePath == "" || q.Line < 1 || q.EndLine > 0 {
			continue
		}
		path := normalizeRelativePath(q.FilePath)
		for _, target := range traces[i].targets {
			if target.FilePath == path || !strings.Contains(target.Symbol, "#"+q.Symbol+"(") {
				continue
			}
			var sites []symbolReferenceSite
			for _, method := range r.index.methodsByFile[path] {
				if q.Line < method.line || q.Line > method.endLine {
					continue
				}
				for _, call := range method.calls {
					if call.name == q.Symbol && len(sites) < 3 {
						sites = append(sites, symbolReferenceSite{path, call.line})
					}
				}
			}
			refs, _ := r.referenceWindows(q.Symbol, sites)
			for _, ref := range refs {
				referenceContext = append(referenceContext, indexedLookupReference{ref, i})
			}
			break
		}
	}
	for _, item := range referenceContext {
		active = item.origin
		addEvidence(item.ref)
		// A capped caller's method may span hundreds of lines. Its indexed
		// call site is still an exact source target, even when paging stops.
		ref := item.ref
		if ref.FocusLine > 0 && ref.Line <= ref.FocusLine && ref.FocusLine <= ref.EndLine &&
			symbolReferenceRequested(traces[active].request) &&
			!referencesCoverLine(result.References, ref.FilePath, ref.FocusLine) &&
			!referencesCoverLine(result.RequestedReferences, ref.FilePath, ref.FocusLine) {
			if ledger := r.pageLedger(f, ref.FilePath); ledger != nil && ledger.isCapped() {
				source := r.source(ref.FilePath)
				lines := strings.Split(source.code, "\n")
				if source.reason == "" && ref.FocusLine <= len(lines) {
					ref.Line, ref.EndLine = ref.FocusLine, ref.FocusLine
					ref.Code, ref.Truncated = lines[ref.FocusLine-1], false
					ref.EvidenceID = ""
					addRaw(ref)
				}
			}
		}
	}
	if len(result.References) == 0 {
		// Nothing new: the requested declarations were already delivered. A
		// model that keeps asking for a declared name is usually looking for
		// where it is used; say where, or that nothing else uses it.
		searched := map[string]bool{}
		for _, item := range identifierRequests {
			active = item.origin
			q := item.request
			name := strings.TrimSuffix(strings.TrimSpace(q.Symbol), "()")
			if !evidenceIdentifierSymbol(name) || len(name) < 3 || searched[name] || ctx.Err() != nil {
				continue
			}
			searched[name] = true
			if _, declared := r.symbolDeclaration(name, normalizeRelativePath(q.FilePath)); !declared {
				continue
			}
			// Re-requesting one supplied update/read handler is not an implicit
			// request for every unrelated declaration with that name. Preserve
			// the helpful caller fallback only for a unique declaration.
			if !r.uniqueReferenceDeclaration(name, normalizeRelativePath(q.FilePath)) {
				result.Feedback = appendUniqueString(result.Feedback, "同名标识符 "+name+" 在多个文件中声明，不能将其全部视为所请求声明的调用方。如需调用源码，请请求 callers 并核对真实导入或接收者绑定。")
				continue
			}
			refs, feedback, _ := r.symbolReferenceEvidence(ctx, name, q.FilePath)
			if refs == nil && strings.Contains(feedback, "过于通用") {
				continue
			}
			for _, ref := range refs {
				addEvidence(ref)
			}
			result.Feedback = appendUniqueString(result.Feedback, feedback)
		}
	}
	if ctx.Err() != nil {
		result.Complete = false
		addMissing("lookup_cancelled")
	}
	if len(result.References)+len(result.RequestedReferences)+len(result.Feedback) == 0 && len(result.Missing) > 0 {
		result.Feedback = append(result.Feedback, "本次检索没有返回源码。请按各请求的缺口与下一步操作补证："+strings.Join(result.Missing, "、"))
	}
	for i := range traces {
		if ctx.Err() != nil {
			traces[i].missing = appendUniqueString(traces[i].missing, "lookup_cancelled")
		}
		result.RequestStatuses = append(result.RequestStatuses, traces[i].status(result))
	}
	return result
}

func explicitIntervalKind(kind string) bool {
	switch kind {
	case "source", "business_rule", "service_callee", "mapper_query", "policy", "global_auth_config", "model_scope", "database_constraint", "tenant_plugin", "transaction_locking", "binding_allowlist", "persistence_mapping", "payment_callback_validation", "quota_usage_point", "thinkphp_route", "laravel_route":
		return true
	}
	return false
}

var evidenceIdentifierPattern = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(?:(?:\.|#|::|\\)[A-Za-z_$][A-Za-z0-9_$]*)*$`)

// A declaration-shaped label (UserService#find, App\Models\User), as opposed
// to a description such as "Admin schema" or "read/update".
func evidenceIdentifierSymbol(symbol string) bool {
	return evidenceIdentifierPattern.MatchString(strings.TrimSpace(symbol))
}

func evidenceKindMatches(kind, refKind string) bool {
	switch kind {
	case "service_callee", "source":
		return refKind == "method_source"
	case "mapper_query", "persistence_mapping":
		return strings.HasPrefix(refKind, "mybatis_") || refKind == "model_attribute_transform"
	case "policy":
		return refKind == "available_policy" || strings.Contains(refKind, "policy_registration") || strings.HasPrefix(refKind, "gate_")
	case "global_auth_config", "tenant_plugin":
		return strings.Contains(refKind, "authorization") || strings.Contains(refKind, "middleware") || strings.Contains(refKind, "security_configuration") || refKind == "java_global_control_configuration" || refKind == "laravel_route" || refKind == "laravel_route_group" || refKind == "thinkphp_route" || refKind == "thinkphp_route_group"
	case "laravel_route":
		return refKind == "laravel_route" || refKind == "laravel_route_group"
	case "thinkphp_route":
		return strings.HasPrefix(refKind, "thinkphp_route") || refKind == "thinkphp_middleware"
	case "model_scope":
		return refKind == "model_scope"
	case "binding_allowlist":
		return refKind == "mass_assignment_configuration"
	}
	return false
}
func recoveryTraceMetadata(raw string, trace *ai.EvidenceRecoveryTrace) string {
	if trace == nil {
		return raw
	}
	return mergeFindingEvidenceSection(raw, "evidence_recovery", trace)
}
func recoveryTraceFromMetadata(raw string) *ai.EvidenceRecoveryTrace {
	var data struct {
		Trace *ai.EvidenceRecoveryTrace `json:"evidence_recovery"`
	}
	_ = json.Unmarshal([]byte(raw), &data)
	return data.Trace
}

// unresolvedLookupCode is the missing code for a declaration request nothing
// local answered. A database_constraint naming a table whose definition is in
// no repository SQL/migration file needs external (deployment) evidence and
// must not be counted as an unresolved local lookup.
func unresolvedLookupCode(kind, symbol, path string) string {
	if kind == "database_constraint" {
		if table, isTable := ddlTableSymbol(symbol); isTable {
			return externalDDLMissing(table)
		}
		if tables := sanitizeDatabaseConstraintTables(symbol); len(tables) > 0 {
			return externalDDLMissing(tables[0])
		}
	}
	return fmt.Sprintf("local_lookup_unresolved:%s:%s:%s", kind, symbol, path)
}

func isVendorDependencyPath(p string) bool {
	norm := "/" + strings.ToLower(pathpkg.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")))
	return strings.Contains(norm, "/vendor/") || strings.Contains(norm, "/node_modules/")
}

func (r *repositoryEvidenceResolver) pageCapTargetedMethodSlice(normFile, rawSymbol string, f ai.FindingInput) (ai.RepositorySourceReference, bool) {
	if r == nil || r.index == nil || normFile == "" {
		return ai.RepositorySourceReference{}, false
	}
	methods := r.index.methodsByFile[normFile]
	if len(methods) == 0 {
		return ai.RepositorySourceReference{}, false
	}
	var candidates []string
	if s := strings.TrimSpace(rawSymbol); s != "" {
		candidates = append(candidates, s)
	}
	if f.FunctionName != "" && callerPathMatches(normFile, f.FilePath) {
		candidates = append(candidates, strings.TrimSpace(f.FunctionName))
	}
	for _, raw := range candidates {
		sym := strings.TrimSuffix(raw, "()")
		if open := strings.IndexByte(sym, '('); open >= 0 && strings.HasSuffix(sym, ")") {
			sym = strings.TrimSpace(sym[:open])
		}
		short := sym
		if sep := strings.LastIndexAny(sym, "#.:\\"); sep >= 0 {
			short = strings.TrimSpace(sym[sep+1:])
		}
		var matched []*semanticMethod
		for _, m := range methods {
			if evidenceSymbolMatches(raw, m) || evidenceSymbolMatches(sym, m) || (short != "" && strings.EqualFold(m.name, short)) {
				matched = append(matched, m)
			}
		}
		if len(matched) == 1 {
			m := matched[0]
			if m.endLine-m.line+1 <= pageCapExactIntervalLines {
				return ai.RepositorySourceReference{
					Kind:          "requested_symbol",
					Symbol:        m.id,
					FilePath:      normFile,
					Line:          m.line,
					EndLine:       m.endLine,
					Code:          semanticMethodSource(m),
					Applicability: "targeted method slice fallback after lookup_page_cap; inspect class-level annotations, callers and guards independently",
				}, true
			}
		}
	}
	return ai.RepositorySourceReference{}, false
}

type springMappingMethodMatch struct {
	method      *semanticMethod
	annName     string
	mappingPath string
	startLine   int
}

func isSpringMappingAnnotation(name string) bool {
	switch name {
	case "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping":
		return true
	}
	return false
}

func springMappingPathMatchesSymbol(mappingPath, short string) bool {
	if mappingPath == "" || short == "" {
		return false
	}
	pathPart, _, _ := strings.Cut(mappingPath, "?")
	for _, seg := range strings.Split(pathPart, "/") {
		if seg == short {
			return true
		}
	}
	return false
}

func springMappingAnnotationMatches(t []semanticToken, lo, hi int, short string) string {
	argStart := lo
	depth := 0
	for k := lo; k <= hi; k++ {
		if k < hi {
			switch t[k].text {
			case "(", "{", "[":
				depth++
				continue
			case ")", "}", "]":
				if depth > 0 {
					depth--
				}
				continue
			}
			if t[k].text != "," || depth != 0 {
				continue
			}
		}
		aStart, aEnd := argStart, k
		argStart = k + 1
		if aStart >= aEnd {
			continue
		}
		if aStart+1 < aEnd && t[aStart].kind == "identifier" && t[aStart+1].text == "=" {
			attr := t[aStart].text
			if attr != "value" && attr != "path" {
				continue
			}
			aStart += 2
		}
		for m := aStart; m < aEnd; m++ {
			if t[m].kind != "literal" {
				continue
			}
			val := semanticUnquote(t[m].text)
			if springMappingPathMatchesSymbol(val, short) {
				return val
			}
		}
	}
	return ""
}

func scanSpringMappingAnnotations(t []semanticToken, lo, hi int, short string) (string, string, int, bool) {
	if lo < 0 {
		lo = 0
	}
	if hi > len(t) {
		hi = len(t)
	}
	for i := lo; i < hi; i++ {
		if t[i].text != "@" {
			continue
		}
		j := i + 1
		annName := ""
		for j < hi && (t[j].kind == "identifier" || t[j].text == ".") {
			if t[j].kind == "identifier" {
				annName = t[j].text
			}
			j++
		}
		if isSpringMappingAnnotation(annName) && j < hi && t[j].text == "(" && t[j].pair > j && t[j].pair <= hi {
			if matched := springMappingAnnotationMatches(t, j+1, t[j].pair, short); matched != "" {
				return annName, matched, t[i].line, true
			}
		}
		if j < hi && t[j].text == "(" && t[j].pair > j {
			i = t[j].pair
		} else if j > i+1 {
			i = j - 1
		}
	}
	return "", "", 0, false
}

func parseSpringMappingSymbol(symbol string) (owner, short string, ok bool) {
	sym := strings.TrimSpace(symbol)
	if sym == "" {
		return "", "", false
	}
	if open := strings.IndexByte(sym, '('); open >= 0 && strings.HasSuffix(sym, ")") {
		sym = strings.TrimSpace(sym[:open])
	}
	sym = strings.ReplaceAll(sym, "::", "#")
	if sep := strings.LastIndexAny(sym, "#."); sep >= 0 {
		owner = strings.TrimSpace(sym[:sep])
		short = strings.TrimSpace(sym[sep+1:])
	} else {
		short = strings.Trim(sym, "/")
	}
	if len(short) < 2 || strings.ContainsAny(short, " \t\r\n\"'/?") {
		return "", "", false
	}
	return owner, short, true
}

func (r *repositoryEvidenceResolver) springMappingMatchesInJavaFile(path, owner, short string) []springMappingMethodMatch {
	if r == nil || r.index == nil || path == "" || short == "" || !strings.HasSuffix(strings.ToLower(path), ".java") {
		return nil
	}
	src := r.index.sources[path]
	if src == nil || src.language != "java" || len(src.tokens) == 0 {
		return nil
	}
	methods := r.index.methodsByFile[path]
	if len(methods) == 0 {
		return nil
	}
	t := src.tokens
	var matches []springMappingMethodMatch
	for _, m := range methods {
		if owner != "" && owner != m.class.name && owner != m.class.qualified {
			continue
		}
		headerEnd := m.body
		if headerEnd < 0 || headerEnd > m.end {
			headerEnd = m.end
		}
		if ann, mp, line, ok := scanSpringMappingAnnotations(t, m.start, headerEnd, short); ok {
			matches = append(matches, springMappingMethodMatch{
				method:      m,
				annName:     ann,
				mappingPath: mp,
				startLine:   min(m.line, line),
			})
			continue
		}
		// Defensive fallback: also check up to 10 lines immediately preceding
		// m.line within the same class body without crossing member boundaries.
		preStart := m.start
		for k := m.start - 1; k > m.class.open && t[k].line >= m.line-10; k-- {
			if t[k].text == ")" && t[k].pair > m.class.open && t[k].pair < k {
				k = t[k].pair
				preStart = k
				continue
			}
			if t[k].text == ";" || t[k].text == "{" || t[k].text == "}" {
				break
			}
			preStart = k
		}
		if preStart < m.start {
			if ann, mp, line, ok := scanSpringMappingAnnotations(t, preStart, m.start, short); ok {
				matches = append(matches, springMappingMethodMatch{
					method:      m,
					annName:     ann,
					mappingPath: mp,
					startLine:   min(m.line, line),
				})
			}
		}
	}
	return matches
}

func (r *repositoryEvidenceResolver) springMappingMethodMatches(request ai.EvidenceRequest, path string) []springMappingMethodMatch {
	if (request.Kind != "source" && request.Kind != "service_callee") || request.EndLine > 0 {
		return nil
	}
	if path == "" || !strings.HasSuffix(strings.ToLower(path), ".java") || r == nil || r.index == nil {
		return nil
	}
	owner, short, ok := parseSpringMappingSymbol(request.Symbol)
	if !ok {
		return nil
	}
	// Direct Java method matches always take precedence over route-mapping fallback.
	for _, m := range r.index.methodsByFile[path] {
		if evidenceSymbolMatches(request.Symbol, m) {
			return nil
		}
	}
	return r.springMappingMatchesInJavaFile(path, owner, short)
}

func (r *repositoryEvidenceResolver) javaFileHasSpringMappingSymbol(path, short string) bool {
	return len(r.springMappingMatchesInJavaFile(normalizeRelativePath(path), "", short)) > 0
}

func (r *repositoryEvidenceResolver) springMappingMethodEvidence(request ai.EvidenceRequest, path string) ([]ai.RepositorySourceReference, string) {
	matches := r.springMappingMethodMatches(request, path)
	if len(matches) == 0 {
		return nil, ""
	}
	src := r.index.sources[path]
	var lines []string
	refs := make([]ai.RepositorySourceReference, 0, len(matches))
	notes := make([]string, 0, len(matches))
	for _, match := range matches {
		m := match.method
		startLine := m.line
		code := semanticMethodSource(m)
		if match.startLine > 0 && match.startLine < m.line && src != nil {
			if lines == nil {
				lines = strings.Split(src.code, "\n")
			}
			if match.startLine <= len(lines) && m.endLine <= len(lines) {
				startLine = match.startLine
				code = strings.Join(lines[startLine-1:m.endLine], "\n")
			}
		}
		refs = append(refs, ai.RepositorySourceReference{
			Kind:          "requested_symbol",
			Symbol:        m.id,
			FilePath:      m.class.source.path,
			Line:          startLine,
			EndLine:       m.endLine,
			Code:          code,
			Applicability: fmt.Sprintf("Spring MVC route mapping resolution (@%s %q -> %s); inspect class-level @RequestMapping, filters and runtime dispatch independently", match.annName, match.mappingPath, m.name),
		})
		notes = append(notes, fmt.Sprintf("@%s(%q) -> %s (%s:%d-%d)", match.annName, match.mappingPath, m.id, m.class.source.path, startLine, m.endLine))
	}
	feedback := "已通过 Spring MVC 路由映射注解解析并定位实际处理方法：" + strings.Join(notes, "、") + "；路由映射定位不证明鉴权、过滤器或调用安全。"
	return refs, feedback
}

func transactionScopeLabel(symbol string) bool {
	if configurationScopeLabel(symbol) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(symbol)) {
	case "transaction", "transactions", "transaction_locking", "transaction_boundary", "transactional", "locking", "lock", "locks", "config", "configuration":
		return true
	}
	return false
}

var transactionLockingConfigTerms = []string{
	"@enabletransactionmanagement",
	"platformtransactionmanager",
	"transactionmanager",
	"transactiontemplate",
	"@transactional",
	"transactioninterceptor",
	"transactionattribute",
	"redisson",
	"lockregistry",
	"db::transaction",
	"lockforupdate",
	"sharedlock",
	"for update",
	"reentrantlock",
	"distributedlock",
}

func (r *repositoryEvidenceResolver) directoryTransactionLockingEvidence(ctx context.Context, f ai.FindingInput, path string, request ai.EvidenceRequest) ([]ai.RepositorySourceReference, string, string, bool) {
	prefix := strings.TrimSuffix(path, "/") + "/"
	var dirPaths []string
	for p := range r.allowed {
		if strings.HasPrefix(p, prefix) {
			dirPaths = append(dirPaths, p)
		}
	}
	if len(dirPaths) == 0 {
		return nil, "", "", false
	}
	sort.Strings(dirPaths)
	var refs []ai.RepositorySourceReference
	seenFiles := map[string]bool{}
	addFileExcerpt := func(p, applicability string) {
		if seenFiles[p] {
			return
		}
		s := r.source(p)
		if s.reason != "" {
			return
		}
		seenFiles[p] = true
		lines := strings.Split(s.code, "\n")
		end := min(len(lines), 160)
		refs = append(refs, ai.RepositorySourceReference{
			Kind:          "requested_configuration",
			FilePath:      p,
			Line:          1,
			EndLine:       end,
			Code:          strings.Join(lines[:end], "\n"),
			Truncated:     end < len(lines),
			Applicability: applicability,
		})
	}
	if transactionScopeLabel(request.Symbol) {
		txMatches := 0
		for _, p := range dirPaths {
			if ctx.Err() != nil || len(refs) >= 6 {
				break
			}
			s := r.source(p)
			if s.reason != "" {
				continue
			}
			lower := strings.ToLower(s.code)
			matched := false
			for _, term := range transactionLockingConfigTerms {
				if strings.Contains(lower, term) {
					matched = true
					break
				}
			}
			if matched {
				addFileExcerpt(p, "directory transaction/locking configuration source; verify active profile, bean wiring and actual transactional scope")
				txMatches++
			}
		}
		anchor := f
		anchor.FilePath = path + "/__inventory__"
		for _, ref := range r.securityInventory(anchor) {
			if strings.HasPrefix(ref.FilePath, prefix) && !seenFiles[ref.FilePath] {
				refs = append(refs, ref)
				seenFiles[ref.FilePath] = true
			}
		}
		if txMatches > 0 {
			return refs, "已读取所请求目录中的真实事务/锁与配置注册源码；请核对其实际启用与适用范围，目录检索完成不表示事务或并发防护有效。", "", true
		}
		if len(refs) > 0 {
			return refs, fmt.Sprintf("已读取所请求目录 %s 中的真实配置注册（共检查 %d 个已选文件，未发现显式自定义 TransactionManager/@EnableTransactionManagement/锁配置）；请核对其实际启用与适用范围，目录检索完成不表示防护有效。", path, len(dirPaths)), "", true
		}
		for _, p := range dirPaths {
			if ctx.Err() != nil || len(refs) >= 4 {
				break
			}
			addFileExcerpt(p, "directory configuration source only; no explicit custom transaction manager or lock interceptor matched in this directory")
		}
		return refs, fmt.Sprintf("已检查所请求目录 %s 下的 %d 个已选源码文件，未发现显式自定义事务管理器或锁配置声明（如 @EnableTransactionManagement / PlatformTransactionManager / 锁拦截器）；已提供目录内现有配置源码供核验，未发现不代表运行时无默认事务配置。", path, len(dirPaths)), "", true
	}
	// Specific symbol lookup scoped to the requested configuration directory.
	for _, m := range r.index.sortedMethods() {
		if !strings.HasPrefix(m.class.source.path, prefix) {
			continue
		}
		if evidenceSymbolMatches(request.Symbol, m) {
			refs = append(refs, ai.RepositorySourceReference{
				Kind:          "requested_symbol",
				Symbol:        m.id,
				FilePath:      m.class.source.path,
				Line:          m.line,
				EndLine:       m.endLine,
				Code:          semanticMethodSource(m),
				Applicability: "transaction/locking declaration in requested directory; verify runtime wiring and scope independently",
			})
			seenFiles[m.class.source.path] = true
		}
	}
	short := strings.TrimSpace(request.Symbol)
	if idx := strings.LastIndexAny(short, ".#\\:"); idx >= 0 {
		short = short[idx+1:]
	}
	short = strings.TrimSuffix(short, "()")
	if short != "" && len(refs) < 4 {
		occ := symbolOccurrence(short)
		for _, p := range dirPaths {
			if ctx.Err() != nil || len(refs) >= 4 {
				break
			}
			if seenFiles[p] {
				continue
			}
			s := r.source(p)
			if s.reason != "" || !occ.MatchString(s.code) {
				continue
			}
			addFileExcerpt(p, "directory match for requested transaction/locking symbol; verify actual activation and scope")
		}
	}
	if len(refs) > 0 {
		return refs, "已在所请求目录内定位与事务/锁符号相关的真实源码；请核对其启用范围与实际生效条件。", "", true
	}
	return nil, fmt.Sprintf("所请求目录 %s（共 %d 个已选文件：%s）中未发现符号 %s 的声明或引用；名称未命中不证明存在或不存在默认事务配置。", path, len(dirPaths), strings.Join(firstStrings(dirPaths, 6), "、"), request.Symbol), unresolvedLookupCode(request.Kind, request.Symbol, path), true
}

const (
	pageCapOutlineMaxEntries = 20
	pageCapOutlineMaxLineLen = 120
)

var (
	pageCapLaravelRouteLine = regexp.MustCompile(`(?:\bRoute\s*::\s*[A-Za-z_][A-Za-z0-9_]*\s*\(|\$router\s*->\s*(?:get|post|put|patch|delete|any|match|group|middleware|prefix|resource|apiResource)\s*\()`)
	pageCapPHPFunctionLine  = regexp.MustCompile(`^\s*function\s+[A-Za-z_][A-Za-z0-9_]*\s*\(`)
	pageCapJSRouteOrDecl    = regexp.MustCompile(`^\s*(?:(?:router|app)\.(?:get|post|put|patch|delete|all|use)\s*\(|(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+[A-Za-z_$][A-Za-z0-9_$]*\s*\()`)
)

func compactOutlineLine(s string, maxRunes int) string {
	collapsed := strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	collapsed = strings.TrimSpace(strings.TrimSuffix(collapsed, "{"))
	runes := []rune(collapsed)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes-3]) + "..."
	}
	return collapsed
}

func (r *repositoryEvidenceResolver) pageCapOutlineFeedback(file string) string {
	norm := normalizeRelativePath(file)
	if r == nil || norm == "" {
		return ""
	}
	src := r.source(norm)
	if src.reason != "" || src.code == "" {
		return ""
	}
	lines := strings.Split(src.code, "\n")
	var entries []string
	if r.index != nil && len(r.index.methodsByFile[norm]) > 0 {
		for _, m := range r.index.methodsByFile[norm] {
			if m.line < 1 || m.line > len(lines) {
				continue
			}
			sigLine := lines[m.line-1]
			searchEnd := min(len(lines), min(m.endLine, m.line+12))
			for ln := m.line; ln <= searchEnd; ln++ {
				candidate := lines[ln-1]
				if strings.Contains(candidate, m.name+"(") || strings.Contains(candidate, m.name+" (") {
					sigLine = candidate
					break
				}
			}
			sig := compactOutlineLine(sigLine, pageCapOutlineMaxLineLen)
			if sig == "" {
				sig = m.name + "()"
			}
			entries = append(entries, fmt.Sprintf("line %d: %s [%d..%d]", m.line, sig, m.line, m.endLine))
		}
	} else {
		ext := strings.ToLower(filepath.Ext(norm))
		inBlockComment := false
		for i, rawLine := range lines {
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" {
				continue
			}
			if inBlockComment {
				if strings.Contains(trimmed, "*/") {
					inBlockComment = false
				}
				continue
			}
			if strings.HasPrefix(trimmed, "/*") {
				if !strings.Contains(trimmed, "*/") {
					inBlockComment = true
				}
				continue
			}
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			matched := false
			switch ext {
			case ".php":
				matched = pageCapLaravelRouteLine.MatchString(trimmed) || pageCapPHPFunctionLine.MatchString(trimmed)
			case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
				matched = pageCapJSRouteOrDecl.MatchString(trimmed)
			}
			if matched {
				entries = append(entries, fmt.Sprintf("line %d: %s", i+1, compactOutlineLine(trimmed, pageCapOutlineMaxLineLen)))
			}
		}
	}
	total := len(entries)
	if total == 0 {
		return ""
	}
	if total > pageCapOutlineMaxEntries {
		picked := make([]string, 0, pageCapOutlineMaxEntries)
		for i := 0; i < pageCapOutlineMaxEntries; i++ {
			idx := i * (total - 1) / (pageCapOutlineMaxEntries - 1)
			picked = append(picked, entries[idx])
		}
		entries = picked
	}
	return fmt.Sprintf("大文件声明/路由大纲（%s，共 %d 行，展示 %d/%d 项；可直接按 line..end_line 请求精确区间）：\n%s",
		norm, len(lines), len(entries), total, strings.Join(entries, "\n"))
}
