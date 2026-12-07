package scan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

// The task-owned store contains immutable, version-bound navigation facts.
// It is independent of candidate discovery and the model's context window.
// Source is re-read from the selected snapshot; no summary is accepted as proof.
type businessChainIndex struct {
	root        string
	semantic    *repositorySemanticIndex
	resolver    *repositoryEvidenceResolver
	summaries   map[string]ai.FunctionSecuritySummary
	functions   map[string]logicFunction
	ordered     []string
	jobs        []ai.BusinessChainJob
	fingerprint string
	gaps        []string
	excluded    []string
	// routeContext attaches resolved PHP route registration statements to the
	// controller method entry they name (summary ID -> registration IDs).
	routeContext map[string][]string
}

var chainReturnPattern = regexp.MustCompile(`\breturn\b`)
var chainTransactionPattern = regexp.MustCompile(`(?i)\b(?:transactional|beginTransaction|transaction|commit|rollback|for\s+update|lockForUpdate|compareAndSet)\b`)
var chainInputParameterPattern = regexp.MustCompile(`(?i)\b(?:request|req|ctx|context|principal|command|dto|input|payload)\b`)
var chainEffectPattern = regexp.MustCompile(`(?i)\b(?:executeQuery|executeUpdate|queryForObject|queryForList|putObject|uploadFile|charge|persist|publish|sendMail)\s*\(|\b(?:db|database|jdbcTemplate|entityManager)\s*(?:\.|->)\s*(?:read|write|query|exec|execute|fetch|save|remove|merge)\s*\(`)

func buildBusinessChainIndex(ctx context.Context, root string, files []string, semantic *repositorySemanticIndex) *businessChainIndex {
	if semantic == nil {
		semantic = buildRepositorySemanticIndex(ctx, root, files)
	}
	x := &businessChainIndex{root: root, semantic: semantic, resolver: newRepositoryEvidenceResolver(root, files, semantic), summaries: map[string]ai.FunctionSecuritySummary{}, functions: map[string]logicFunction{}}
	ordered := append([]string(nil), files...)
	sort.Strings(ordered)
	fileHashes := map[string]string{}
	add := func(fn logicFunction, source, extraction string, gaps []string) {
		id := fmt.Sprintf("%s:%d:%s", fn.filePath, fn.startLine, fn.name)
		summary := ai.FunctionSecuritySummary{ID: id, FilePath: fn.filePath, Name: fn.name, Line: fn.startLine, EndLine: fn.endLine, SourceHash: fmt.Sprintf("%x", sha256.Sum256([]byte(source))), Extraction: extraction, Entry: fn.endpoint, Gaps: append([]string(nil), gaps...)}
		masked := strings.Split(sinkCodeMask(sourceExecutionRegions(fn.filePath, source)), "\n")
		patterns := []struct {
			kind string
			p    *regexp.Regexp
		}{
			{"input", logicExternalInput}, {"subject", logicSubjectPattern}, {"return", chainReturnPattern},
			{"sensitive_operation", logicObjectOperation}, {"sensitive_operation", logicMutationPattern},
			{"sensitive_operation", chainEffectPattern},
			{"guard_hint", logicAuthorizationGuard}, {"guard_hint", logicOwnershipFilter},
			{"state_write", logicProtectedField}, {"state_check", logicStateCheck},
			{"amount_origin", logicMoneyInput}, {"amount_guard_hint", logicMoneyDefense},
			{"idempotency_hint", logicReplayDefense}, {"transaction_hint", chainTransactionPattern},
		}
		for i, line := range masked {
			for _, pattern := range patterns {
				if pattern.p.MatchString(line) {
					if len(summary.Facts) >= 96 {
						summary.Gaps = appendUniqueString(summary.Gaps, "summary_fact_window")
						continue
					}
					summary.Facts = append(summary.Facts, ai.FunctionSecurityFact{Kind: pattern.kind, Line: fn.startLine + i, Expression: ai.PrefixTextToTokens(strings.TrimSpace(line), 96)})
				}
			}
		}
		if len(masked) > 0 && chainInputParameterPattern.MatchString(masked[0]) {
			summary.Facts = append(summary.Facts, ai.FunctionSecurityFact{Kind: "parameters", Line: fn.startLine, Expression: ai.PrefixTextToTokens(masked[0], 96)})
		}
		summary.EntryKind = businessChainEntryKind(fn.filePath, fn.endpoint)
		if method := semantic.methodAt(fn.filePath, fn.startLine); method != nil && method.body < 0 {
			summary.EntryKind = "declaration_contract"
		}
		if !fn.endpoint && isGeneratedQueryExampleClass(fn.filePath, semantic) {
			summary.EntryKind = "declaration_contract"
		}
		x.summaries[id] = summary
		x.functions[id] = fn
		x.ordered = append(x.ordered, id)
	}
	methodIDs := map[string]string{}
	boundEntries := map[string]bool{}
	for _, binding := range semantic.bindings {
		if binding.kind == "spring_route" || binding.kind == "laravel_route" || binding.kind == "thinkphp_route" {
			for _, id := range binding.targets {
				boundEntries[id] = true
			}
		}
	}
	// A PHP route statement whose controller action resolves makes the
	// controller method the entry; the statement itself becomes context.
	routeRegistrations := semantic.phpRouteRegistrations()
	for _, byLine := range routeRegistrations {
		for _, registration := range byLine {
			for _, id := range registration.targets {
				boundEntries[id] = true
			}
		}
	}
	routeContextTargets := map[string][]string{} // semantic method ID -> registration summary IDs
	lenientRoutes := map[string]phpRouteRegistration{}
	for _, file := range ordered {
		p := normalizeRelativePath(relativeDisplayPath(root, file))
		if isGeneratedOrBundledSourcePath(p) {
			x.excluded = append(x.excluded, p)
			continue
		}
		if ctx.Err() != nil {
			x.gaps = append(x.gaps, "index_interrupted:"+p)
			continue
		}
		code, reason := readIndexedAuditableSource(root, file, semantic)
		if reason != "" {
			x.gaps = append(x.gaps, reason+":"+p)
			continue
		}
		fileHashes[p] = fmt.Sprintf("%x", sha256.Sum256(code))
		// Configuration/DDL remains available to the resolver and scanners.
		// It is not a Java/PHP/JS function container: QMS SQL seed data embeds
		// entire controller templates, which otherwise became independent
		// executable entry points in every database/version copy.
		if !logicSourceExtension(p) || logicConfigurationExtension(p) {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(code), "\r\n", "\n"), "\n")
		covered := map[int]bool{}
		for _, m := range semantic.methodsByFile[p] {
			if m.line < 1 || m.endLine > len(lines) {
				continue
			}
			fn := logicFunction{filePath: p, name: m.name, startLine: m.line, endLine: m.endLine}
			for n := m.line; n <= m.endLine; n++ {
				fn.lines = append(fn.lines, logicLine{number: n, text: lines[n-1]})
				covered[n] = true
			}
			fn.decorate()
			// Bound routes are entry points even when the method takes no
			// explicit request object (common in Laravel controller actions).
			fn.endpoint = fn.endpoint || boundEntries[m.id]
			add(fn, strings.Join(lines[m.line-1:m.endLine], "\n"), "declaration_index", m.class.source.parseGaps)
			methodIDs[m.id] = fmt.Sprintf("%s:%d:%s", p, m.line, m.name)
			if m.endLine-m.line >= 320 {
				opIdx := 2
				for opStart := m.line + 240; opStart <= m.endLine; opStart += 240 {
					opEnd := min(m.endLine, opStart+239)
					opFn := logicFunction{filePath: p, name: fmt.Sprintf("%s#op%d", m.name, opIdx), startLine: opStart, endLine: opEnd}
					for n := opStart; n <= opEnd; n++ {
						opFn.lines = append(opFn.lines, logicLine{number: n, text: lines[n-1]})
					}
					opFn.decorate()
					if opFn.commit == nil && opFn.guard == nil && opFn.stateCheck == nil && firstLogicLine(opFn.lines, logicObjectOperation, logicMutationPattern, chainEffectPattern) == nil {
						opIdx++
						continue
					}
					opFn.endpoint = fn.endpoint
					add(opFn, strings.Join(lines[opStart-1:opEnd], "\n"), "declaration_index", m.class.source.parseGaps)
					opIdx++
				}
			}
		}
		// Non-Java/PHP and unparsed regions still receive explicitly heuristic
		// summaries; an incomplete declaration is never labeled fully parsed.
		for _, fn := range extractLogicFunctions(logicSourceSnapshot{path: p, content: string(code)}, "deep") {
			if covered[fn.startLine] || fn.startLine < 1 || fn.endLine > len(lines) {
				continue
			}
			gaps := []string{}
			if fn.endLine-fn.startLine >= 319 {
				gaps = append(gaps, "function_excerpt_window")
			}
			registration, routed := routeRegistrationIn(routeRegistrations[p], fn.startLine, fn.endLine)
			if routed && fn.name == "anonymous_handler" {
				fn.name = "route_registration"
				fn.endpoint = false
			}
			add(fn, strings.Join(lines[fn.startLine-1:fn.endLine], "\n"), "heuristic_declaration", gaps)
			if routed && fn.name == "route_registration" {
				id := fmt.Sprintf("%s:%d:%s", fn.filePath, fn.startLine, fn.name)
				for _, target := range registration.targets {
					routeContextTargets[target] = appendUniqueString(routeContextTargets[target], id)
				}
				if !registration.strict {
					lenientRoutes[id] = registration
				}
			}
		}
	}
	sort.Strings(x.ordered)
	x.routeContext = map[string][]string{}
	for target, registrations := range routeContextTargets {
		if entry := methodIDs[target]; entry != "" {
			x.routeContext[entry] = registrations
		}
	}
	byName := map[string][]string{}
	for _, id := range x.ordered {
		s := x.summaries[id]
		byName[strings.ToLower(s.Name)] = append(byName[strings.ToLower(s.Name)], id)
	}
	targetSets := map[string][]string{}
	type navigationKey struct{ file, name, qualifier string }
	heuristicTargets := map[navigationKey][]string{}
	for _, id := range x.ordered {
		s := x.summaries[id]
		fn := x.functions[id]
		if m := semantic.methodAt(s.FilePath, s.Line); m != nil && (methodIDs[m.id] == id || strings.HasPrefix(s.Name, m.name+"#op")) {
			s.ReturnType = m.returnType
			for _, parameter := range m.params {
				s.Parameters = append(s.Parameters, ai.FunctionSecurityParameter{Name: parameter.Name, Type: parameter.Type})
			}
			for _, c := range m.calls {
				if c.line < s.Line || c.line > s.EndLine {
					continue
				}
				link := ai.FunctionSecurityCall{Name: c.name, Line: c.line, Resolution: c.resolution, Receiver: c.receiver, AssignedTo: c.assigned}
				for _, arg := range c.args {
					link.Arguments = append(link.Arguments, ai.PrefixTextToTokens(sinkCodeMask(arg), 96))
				}
				for _, target := range c.targets {
					if to := methodIDs[target.id]; to != "" {
						link.Targets = append(link.Targets, to)
					}
				}
				link.Targets = internBusinessChainTargets(targetSets, link.Targets)
				if len(link.Targets) == 0 && link.Resolution == "" {
					link.Resolution = "unresolved_or_external"
				}
				s.Calls = append(s.Calls, link)
			}
		} else {
			for _, binding := range semantic.bindings {
				if binding.path != s.FilePath || binding.line < s.Line || binding.line > s.EndLine {
					continue
				}
				var boundTargets []string
				for _, targetID := range binding.targets {
					if to := methodIDs[targetID]; to != "" {
						boundTargets = append(boundTargets, to)
					}
				}
				if len(boundTargets) > 0 {
					boundTargets = internBusinessChainTargets(targetSets, boundTargets)
					s.Calls = append(s.Calls, ai.FunctionSecurityCall{
						Name:       binding.symbol,
						Line:       binding.line,
						Resolution: "resolved",
						Targets:    boundTargets,
					})
				}
			}
			if registration, ok := lenientRoutes[id]; ok {
				var routeTargets []string
				for _, targetID := range registration.targets {
					if to := methodIDs[targetID]; to != "" {
						routeTargets = append(routeTargets, to)
					}
				}
				if len(routeTargets) > 0 {
					// Lenient controller resolution is navigation, never proof
					// that the route is deployed, active or protected.
					s.Calls = append(s.Calls, ai.FunctionSecurityCall{Name: registration.symbol, Line: s.Line, Resolution: "heuristic_navigation_only", Targets: internBusinessChainTargets(targetSets, routeTargets)})
				}
			}
			for _, call := range fn.calls {
				link := ai.FunctionSecurityCall{Name: call.name, Line: call.line.number, Resolution: "unresolved_or_external"}
				key := navigationKey{fn.filePath, strings.ToLower(call.name), call.qualifier}
				targets, cached := heuristicTargets[key]
				if !cached {
					for _, to := range byName[key.name] {
						callee := x.functions[to]
						// Same-file/qualified matches are navigation candidates,
						// never proof of actual invocation or protection.
						if callee.filePath == fn.filePath || call.qualifier != "" && logicCallAffinity(call, fn, callee) >= 15 {
							targets = append(targets, to)
						}
					}
					targets = internBusinessChainTargets(targetSets, targets)
					heuristicTargets[key] = targets
				}
				link.Targets = targets
				if len(link.Targets) > 0 {
					link.Resolution = "heuristic_navigation_only"
				}
				s.Calls = append(s.Calls, link)
			}
		}
		x.summaries[id] = s
	}
	x.annotateUnmountedBackendControllers(ctx, methodIDs, boundEntries, lenientRoutes)
	x.fingerprint = benchmarkDigest([]interface{}{ai.BusinessChainPolicy, fileHashes, x.summaries, x.gaps})
	covered := map[string]bool{}
	for _, id := range x.ordered {
		if x.summaries[id].Entry {
			job := x.job(id)
			if x.isPureFrontendUtilityJob(ctx, job) {
				continue
			}
			x.jobs = append(x.jobs, job)
			for _, related := range job.FunctionIDs {
				covered[related] = true
			}
		}
	}
	for _, id := range x.ordered {
		if covered[id] {
			continue
		}
		summary := x.summaries[id]
		if summary.EntryKind == "declaration_contract" {
			continue
		}
		for _, fact := range summary.Facts {
			if fact.Kind == "sensitive_operation" {
				job := x.job(id)
				if x.isPureFrontendUtilityJob(ctx, job) {
					break
				}
				x.jobs = append(x.jobs, job)
				for _, related := range job.FunctionIDs {
					covered[related] = true
				}
				break
			}
		}
	}

	sort.SliceStable(x.jobs, func(i, j int) bool {
		priority := func(j ai.BusinessChainJob) int {
			for _, fact := range j.Entry.Facts {
				if fact.Kind == "sensitive_operation" {
					return 0
				}
			}
			switch j.Entry.EntryKind {
			case "http_or_registered_entry", "background_job", "cli_command", "initialization":
				return 0
			case "declaration_contract":
				return 2
			}
			return 1
		}
		return priority(x.jobs[i]) < priority(x.jobs[j])
	})
	return x
}

// Classification guides applicability, never deletes coverage or asserts a
// queue/CLI entry is trusted. Migrations and mapper contracts remain audited.
func businessChainEntryKind(file string, httpEntry bool) string {
	p := "/" + strings.ToLower(normalizeRelativePath(file))
	base := path.Base(p)
	switch {
	case strings.Contains(p, "/database/migrations/") || strings.Contains(p, "/migrations/"):
		return "database_migration"
	case strings.Contains(p, "/database/seeders/") || strings.Contains(p, "/database/factories/") || strings.Contains(p, "/setup/"):
		return "initialization"
	case strings.Contains(p, "/console/commands/"):
		return "cli_command"
	case strings.Contains(p, "/jobs/"):
		return "background_job"
	case strings.HasSuffix(p, ".vue") || strings.Contains(p, "/frontend/") || strings.Contains(p, "/client/src/") || strings.Contains(p, "/resources/js/"):
		return "frontend_component"
	case !httpEntry && (base == "setup.js" || base == "seed.js" || base == "install.js"):
		return "initialization"
	case !httpEntry && (strings.Contains(p, "/scripts/") || strings.Contains(p, "/bin/") || strings.Contains(p, "/cli/")):
		return "cli_command"
	case httpEntry:
		return "http_or_registered_entry"
	default:
		return "internal_or_unresolved_entry"
	}
}

// isGeneratedQueryExampleClass identifies MyBatis Generator *Example.java query
// builder boilerplate (containing GeneratedCriteria/oredCriteria without HTTP
// endpoints or direct I/O execution) so methods like or()/createCriteria() stay
// retrievable as context rather than scheduled as standalone business chains.
func isGeneratedQueryExampleClass(file string, semantic *repositorySemanticIndex) bool {
	if !strings.HasSuffix(file, "Example.java") || semantic == nil {
		return false
	}
	src := semantic.sources[normalizeRelativePath(file)]
	if src == nil || src.language != "java" {
		return false
	}
	code := src.code
	if !strings.Contains(code, "oredCriteria") || (!strings.Contains(code, "class GeneratedCriteria") && !strings.Contains(code, "extends GeneratedCriteria")) {
		return false
	}
	for _, marker := range []string{"@RequestMapping", "@GetMapping", "@PostMapping", "@PutMapping", "@DeleteMapping", "@PatchMapping", "executeQuery(", "executeUpdate(", "Runtime.getRuntime(", "ProcessBuilder"} {
		if strings.Contains(code, marker) {
			return false
		}
	}
	return true
}

// Repeated overload/heuristic target sets are immutable navigation data. Share
// their backing arrays without changing a single target or its ordering.
func internBusinessChainTargets(cache map[string][]string, targets []string) []string {
	if len(targets) < 2 {
		return targets
	}
	key := businessChainTargetSetKey(targets)
	if existing, ok := cache[key]; ok && len(existing) == len(targets) {
		equal := true
		for i := range existing {
			equal = equal && existing[i] == targets[i]
		}
		if equal {
			return existing
		}
	}
	cache[key] = targets
	return targets
}

func businessChainNavigationLimit() int {
	const defaultLimit = 64
	raw := strings.TrimSpace(os.Getenv("AICR_BUSINESS_CHAIN_NAVIGATION_WINDOW"))
	if raw == "" {
		return defaultLimit
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 32 || n > 256 {
		return defaultLimit
	}
	return n
}

func businessChainTargetSetKey(targets []string) string {
	hash := sha256.New()
	var size [8]byte
	for _, target := range targets {
		binary.BigEndian.PutUint64(size[:], uint64(len(target)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write([]byte(target))
	}
	return string(hash.Sum(nil))
}

const vueMixinMaxVueConsumers = 3

func isVueMixinPath(p string) bool {
	norm := "/" + strings.ToLower(normalizeRelativePath(p))
	switch path.Ext(norm) {
	case ".js", ".ts", ".mjs", ".cjs":
	default:
		return false
	}
	base := path.Base(norm)
	return strings.Contains(norm, "/mixins/") || strings.Contains(norm, "/mixin/") || strings.Contains(base, "mixin")
}

func isVueConsumerPath(p string) bool {
	return strings.HasSuffix(strings.ToLower(normalizeRelativePath(p)), ".vue")
}

func (x *businessChainIndex) job(entry string) ai.BusinessChainJob {
	job := ai.BusinessChainJob{SourceFingerprint: x.fingerprint, Entry: x.summaries[entry]}
	queue := []string{entry}
	// At most 64 distinct functions and one overflow witness are needed. Mark
	// on enqueue, otherwise diamonds/cycles repeat the same targets in the
	// queue before visited-on-pop can reject them. The first-occurrence BFS
	// order and the existing navigation-window gap remain exactly the same.
	scheduled := map[string]bool{entry: true}
	// The route statement that registers a controller entry is part of its
	// chain (middleware/prefix context), visited right after the entry.
	// Keep route_registration isolated as context only: do not follow its
	// Calls into sibling controller actions (e.g. Resource index -> store/destroy).
	isRouteContext := map[string]bool{}
	for _, registration := range x.routeContext[entry] {
		if !scheduled[registration] {
			scheduled[registration] = true
			isRouteContext[registration] = true
			queue = append(queue, registration)
		}
	}
	entryIsVueMixin := isVueMixinPath(job.Entry.FilePath)
	vueConsumerFiles := map[string]bool{}
	navLimit := businessChainNavigationLimit()
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if len(job.FunctionIDs) >= navLimit {
			job.Gaps = appendUniqueString(job.Gaps, "chain_navigation_window")
			break
		}
		job.FunctionIDs = append(job.FunctionIDs, id)
		if isRouteContext[id] {
			continue
		}
		callerIsMixin := entryIsVueMixin || isVueMixinPath(x.summaries[id].FilePath)
		for _, call := range x.summaries[id].Calls {
			for _, target := range call.Targets {
				if scheduled[target] {
					continue
				}
				if callerIsMixin {
					targetFile := x.summaries[target].FilePath
					if isVueConsumerPath(targetFile) && !vueConsumerFiles[targetFile] {
						if len(vueConsumerFiles) >= vueMixinMaxVueConsumers {
							continue
						}
						vueConsumerFiles[targetFile] = true
					}
				}
				if len(scheduled) < navLimit+1 {
					scheduled[target] = true
					queue = append(queue, target)
				}
			}
		}
	}
	job.ID = benchmarkDigest([]interface{}{ai.BusinessChainPolicy, x.fingerprint, entry, job.FunctionIDs})
	return job
}

func (r *repositoryEvidenceResolver) packageJSONCLIScriptFact(entryPath, entryKind string) string {
	if r == nil {
		return ""
	}
	norm := normalizeRelativePath(entryPath)
	base := strings.ToLower(path.Base(norm))
	if norm == "" || base == "" || base == "." {
		return ""
	}
	for dir := path.Dir(norm); ; dir = path.Dir(dir) {
		pkgPath := path.Join(dir, "package.json")
		if _, ok := r.allowed[pkgPath]; ok {
			src := r.source(pkgPath)
			if src.reason == "" && strings.TrimSpace(src.code) != "" {
				var pkg struct {
					Scripts map[string]string `json:"scripts"`
				}
				if json.Unmarshal([]byte(src.code), &pkg) == nil && len(pkg.Scripts) > 0 {
					rel := norm
					if dir != "." && dir != "/" {
						rel = strings.TrimPrefix(norm, strings.TrimSuffix(dir, "/")+"/")
					}
					relLower := strings.ToLower(rel)
					names := make([]string, 0, len(pkg.Scripts))
					for k := range pkg.Scripts {
						names = append(names, k)
					}
					sort.Strings(names)
					var matched []string
					for _, name := range names {
						cmd := pkg.Scripts[name]
						lowerCmd := strings.ToLower(strings.ReplaceAll(cmd, "\\", "/"))
						if containsPackageScriptFileToken(lowerCmd, relLower) || containsPackageScriptFileToken(lowerCmd, base) {
							matched = append(matched, fmt.Sprintf("%s=%q", name, ai.PrefixTextToTokens(strings.TrimSpace(cmd), 32)))
						}
					}
					if len(matched) > 0 {
						return fmt.Sprintf("入口声明事实：%s 在 %s 的 scripts（%s）中声明，该文件为 package.json CLI 脚本，未挂载 HTTP 路由；请按 %s 入口核验执行前提与权限，勿检索不存在的 HTTP routes 目录。", norm, pkgPath, strings.Join(matched, ", "), entryKind)
					}
				}
			}
		}
		if dir == "." || dir == "/" {
			break
		}
	}
	return ""
}

func containsPackageScriptFileToken(cmd, needle string) bool {
	if needle == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(cmd[offset:], needle)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		end := pos + len(needle)
		leftOK := pos == 0 || strings.ContainsRune(" \t\r\n/\\'\"=:", rune(cmd[pos-1]))
		rightOK := end == len(cmd) || strings.ContainsRune(" \t\r\n'\"&;|,", rune(cmd[end]))
		if leftOK && rightOK {
			return true
		}
		offset = pos + 1
	}
}

func (x *businessChainIndex) prepare(ctx context.Context, job ai.BusinessChainJob, budget int) ai.BusinessChainPacket {
	packet := ai.BusinessChainPacket{Gaps: append([]string(nil), job.Gaps...)}
	if x.resolver != nil {
		packet.DependencyFacts = x.resolver.dependencyFacts(job.Entry.FilePath)
		if fact := x.resolver.tenantScopeFact(ctx); fact != "" {
			packet.RepositoryFacts = append(packet.RepositoryFacts, fact)
		}
		packet.RepositoryFacts = append(packet.RepositoryFacts, x.resolver.repositoryArchitectureFacts(ctx)...)
		if !job.Entry.Entry && (job.Entry.EntryKind == "cli_command" || job.Entry.EntryKind == "initialization") {
			if fact := x.resolver.packageJSONCLIScriptFact(job.Entry.FilePath, job.Entry.EntryKind); fact != "" {
				packet.RepositoryFacts = append(packet.RepositoryFacts, fact)
			}
		}
		if summaryHasUnmountedEntrypointHint(job.Entry) {
			packet.RepositoryFacts = append(packet.RepositoryFacts, fmt.Sprintf("%s 主机静态索引核验：后端控制器文件 %s 在全仓选定源码中为 0 处静态路由绑定与 0 处跨文件调用；请直接按未挂载入口闭合本地可达性核验，勿重复检索不存在的路由注册文件。", unmountedEntrypointHint, normalizeRelativePath(job.Entry.FilePath)))
			packet.RepositoryFacts = appendUniqueString(packet.RepositoryFacts, unmountedDeadCodeRepoFact)
		}
		for _, absentFact := range x.unbackedFrontendEntityFacts(ctx, job) {
			packet.RepositoryFacts = appendUniqueString(packet.RepositoryFacts, absentFact)
		}
		if isVueMixinPath(job.Entry.FilePath) {
			normEntry := normalizeRelativePath(job.Entry.FilePath)
			vueImporters := 0
			for importer, edges := range x.resolver.jsEvidenceGraph(ctx) {
				if !isVueConsumerPath(importer) {
					continue
				}
				for _, edge := range edges {
					if edge.target == normEntry {
						vueImporters++
						break
					}
				}
			}
			if vueImporters > vueMixinMaxVueConsumers {
				packet.RepositoryFacts = append(packet.RepositoryFacts, fmt.Sprintf("主机采样事实：共享 Vue Mixin（%s）被 %d 个 .vue 组件导入，同构 .vue 消费组件已按代表性样本上限（最多 %d 个）收敛；未展开的同构消费组件不作为待补源码窗口，请基于 Mixin 与代表性消费组件完成边界评估，勿逐一检索所有 .vue 页面。", normEntry, vueImporters, vueMixinMaxVueConsumers))
			}
		}
	}
	if job.SourceFingerprint != x.fingerprint {
		packet.Gaps = append(packet.Gaps, "summary_snapshot_mismatch")
		return packet
	}
	seen := map[string]bool{}
	var references []ai.RepositorySourceReference
	add := func(ref ai.RepositorySourceReference) {
		key := ai.EvidenceReferenceFingerprint(ref)
		if seen[key] {
			return
		}
		seen[key] = true
		references = append(references, ref)
	}
	entryIsVueMixin := isVueMixinPath(job.Entry.FilePath)
	vuePackedFiles := map[string]bool{}
	for _, id := range job.FunctionIDs {
		if ctx.Err() != nil {
			packet.Gaps = append(packet.Gaps, "source_interrupted")
			break
		}
		s, ok := x.summaries[id]
		if !ok {
			packet.Gaps = append(packet.Gaps, "summary_missing:"+id)
			continue
		}
		if entryIsVueMixin && isVueConsumerPath(s.FilePath) && !vuePackedFiles[s.FilePath] {
			if len(vuePackedFiles) >= vueMixinMaxVueConsumers {
				continue
			}
			vuePackedFiles[s.FilePath] = true
		}
		// Summaries are compact hints; full facts remain in the external store.
		view := s
		if len(view.Facts) > 16 {
			view.Facts = view.Facts[:16]
		}
		if len(view.Calls) > 16 {
			view.Calls = view.Calls[:16]
		}
		trialSummaries := append(append([]ai.FunctionSecuritySummary(nil), packet.Summaries...), view)
		if businessChainJSONFitsBudget(trialSummaries, budget/4) {
			packet.Summaries = trialSummaries
		}
		source := x.resolver.source(s.FilePath)
		lines := strings.Split(strings.ReplaceAll(source.code, "\r\n", "\n"), "\n")
		if source.reason != "" || s.Line < 1 || s.EndLine > len(lines) {
			packet.Gaps = append(packet.Gaps, "source_unavailable:"+s.FilePath)
			continue
		}
		code := strings.Join(lines[s.Line-1:s.EndLine], "\n")
		if fmt.Sprintf("%x", sha256.Sum256([]byte(code))) != s.SourceHash {
			packet.Gaps = append(packet.Gaps, "source_hash_mismatch:"+s.FilePath)
			continue
		}
		applicability := "navigation target; inspect actual call binding and guards"
		if id == job.Entry.ID || s.Entry {
			applicability = "entry navigation target; inspect actual call binding and guards"
			if summaryHasUnmountedEntrypointHint(s) {
				applicability = "entry navigation target " + unmountedEntrypointHint + "; inspect actual call binding and guards"
			}
		}
		add(ai.RepositorySourceReference{Kind: "business_chain_source", Symbol: id, FilePath: s.FilePath, Line: s.Line, EndLine: s.EndLine, Code: code, Truncated: containsString(s.Gaps, "function_excerpt_window"), Applicability: applicability})
		if containsString(s.Gaps, "function_excerpt_window") {
			packet.Gaps = appendUniqueString(packet.Gaps, "source_excerpt_partial:"+s.FilePath)
		}
	}
	// Include host-indexed framework/configuration evidence, not just methods.
	if evidence := x.semantic.evidenceForUncached(ai.FindingInput{FilePath: job.Entry.FilePath, LineNumber: job.Entry.Line}); evidence != nil {
		for _, ref := range evidence.References {
			if ref.Kind != "method_source" {
				add(ref)
			}
		}
	}
	// Pack only after summaries have been fixed. Adding a summary after a
	// nearly-full source packet could otherwise overflow the actual request.
	for _, ref := range references {
		trial := packet
		trial.References = append(append([]ai.RepositorySourceReference(nil), packet.References...), ref)
		if !businessChainJSONFitsBudget(trial, budget) {
			rawLines := strings.Split(strings.ReplaceAll(ref.Code, "\r\n", "\n"), "\n")
			packedPrefix := false
			if ref.Line > 0 && ref.EndLine > ref.Line && len(rawLines) > 40 {
				for pageCount := min(len(rawLines)-1, 160); pageCount >= 40; pageCount -= 40 {
					pageEnd := ref.Line + pageCount - 1
					prefixRef := ref
					prefixRef.EndLine = pageEnd
					prefixRef.Code = strings.Join(rawLines[:pageCount], "\n")
					prefixRef.Truncated = false
					prefixTrial := packet
					prefixTrial.References = append(append([]ai.RepositorySourceReference(nil), packet.References...), prefixRef)
					if businessChainJSONFitsBudget(prefixTrial, budget) {
						packet.References = append(packet.References, prefixRef)
						packet.Gaps = appendUniqueString(packet.Gaps, fmt.Sprintf("source_window:%s|%d|%d", ref.FilePath, pageEnd+1, ref.EndLine))
						packedPrefix = true
						break
					}
				}
			}
			if !packedPrefix {
				packet.Gaps = appendUniqueString(packet.Gaps, fmt.Sprintf("source_window:%s|%d|%d", ref.FilePath, ref.Line, ref.EndLine))
			}
			continue
		}
		packet.References = append(packet.References, ref)
	}
	return packet
}

func businessChainJSONFitsBudget(value interface{}, budget int) bool {
	// The estimator consumes at most eight whitespace runes per token (four
	// bytes each at most). Stop oversized navigation before allocating its
	// complete JSON; values inside the bound use the unchanged exact estimator.
	probe := businessSummaryProbe{limit: max(1, budget) * 32}
	if err := streamBenchmarkJSON(&probe, value); err != nil {
		if err == errBusinessSummaryNeedsParts {
			return false
		}
		panic(fmt.Sprintf("business-chain packet encoding failed: %v", err))
	}
	return ai.EstimateTextTokens(probe.String()) <= budget
}

func businessSummariesAgentID(sourceScopes ...string) string {
	srcScope := resolveCheckpointSourceScope(nil, sourceScopes...)
	if tag := shortCheckpointScopeTag(srcScope); tag != "" {
		return "business_summaries:" + tag
	}
	return "business_summaries"
}

func persistBusinessChainIndex(db *gorm.DB, task *models.ScanTask, x *businessChainIndex, sourceScopes ...string) error {
	if db == nil || task == nil {
		return nil
	}
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	agentID := businessSummariesAgentID(srcScope)
	phases := []string{"business_function_summaries", "business_chain_plan", businessSummaryPartsPhase, businessSummaryManifestPhase}
	// Replace only task- and repository-owned derived navigation snapshots, atomically.
	// Resume must not append another full repository index every time it is retried,
	// and a subsequent repository in a multi-repo task must not delete an earlier repository's index.
	return db.Transaction(func(tx *gorm.DB) error {
		var delErr error
		if srcScope == "" {
			delErr = tx.Unscoped().Where("task_id = ? AND phase IN ?", task.ID, phases).Delete(&models.AgentCheckpoint{}).Error
		} else {
			delErr = tx.Unscoped().Where("task_id = ? AND agent_id = ? AND phase IN ?", task.ID, agentID, phases).Delete(&models.AgentCheckpoint{}).Error
		}
		if delErr != nil {
			return delErr
		}
		// Serialize only the pending insert window, rather than holding the
		// JSON for every function alongside the complete in-memory graph.
		var rows []models.AgentCheckpoint
		bytes := 0
		flush := func() error {
			if len(rows) == 0 {
				return nil
			}
			if err := tx.CreateInBatches(rows, 16).Error; err != nil {
				return err
			}
			clear(rows)
			rows = rows[:0]
			bytes = 0
			return nil
		}
		appendRawCheckpoint := func(phase string, iteration int, raw string) error {
			if bytes+len(raw) > 4*1024*1024 {
				if err := flush(); err != nil {
					return err
				}
			}
			rows = append(rows, models.AgentCheckpoint{TaskID: task.ID, AgentID: agentID, AgentName: "Independent Business Chain Audit", Phase: phase, Iteration: iteration, StateJSON: raw})
			bytes += len(raw)
			if len(rows) == 16 || bytes >= 4*1024*1024 {
				return flush()
			}
			return nil
		}
		for start := 0; start < len(x.ordered); start += 64 {
			batch := make([]ai.FunctionSecuritySummary, 0, 64)
			for _, id := range x.ordered[start:min(start+64, len(x.ordered))] {
				batch = append(batch, x.summaries[id])
			}
			batchPayload := map[string]interface{}{"policy": ai.BusinessChainPolicy, "source_fingerprint": x.fingerprint, "summaries": batch, "navigation_only": true}
			if srcScope != "" {
				batchPayload["source_scope"] = srcScope
			}
			if err := writeBusinessSummaryCheckpoint(start/64, x.fingerprint, batchPayload, appendRawCheckpoint); err != nil {
				return err
			}
		}
		planPayload := map[string]interface{}{"policy": ai.BusinessChainPolicy, "source_fingerprint": x.fingerprint, "functions": len(x.ordered), "jobs": len(x.jobs), "gaps": x.gaps, "policy_excluded": x.excluded, "candidate_independent": true}
		if srcScope != "" {
			planPayload["source_scope"] = srcScope
		}
		plan, err := json.Marshal(planPayload)
		if err != nil {
			return fmt.Errorf("encode business-chain plan: %w", err)
		}
		if err := appendRawCheckpoint("business_chain_plan", len(x.jobs), string(plan)); err != nil {
			return err
		}
		return flush()
	})
}

func restoreBusinessChainResults(db *gorm.DB, taskID string, sourceScopes ...string) map[string]ai.BusinessChainResult {
	results := map[string]ai.BusinessChainResult{}
	if db == nil {
		return results
	}
	srcScope := resolveCheckpointSourceScope(nil, sourceScopes...)
	var checkpoints []models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ?", taskID, "business_chain_audit").Order("created_at ASC").Find(&checkpoints).Error != nil {
		return results
	}
	for _, checkpoint := range checkpoints {
		var state struct {
			Policy      string                 `json:"policy"`
			SourceScope string                 `json:"source_scope"`
			Result      ai.BusinessChainResult `json:"result"`
		}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) == nil && state.Policy == ai.BusinessChainPolicy && state.Result.Status == "completed" {
			if srcScope != "" && state.SourceScope != srcScope {
				continue
			}
			results[state.Result.JobID] = state.Result
		}
	}
	return results
}

func recordBusinessChainProgress(db *gorm.DB, task *models.ScanTask, p ai.BusinessChainProgress, sourceScopes ...string) {
	if task == nil {
		return
	}
	srcScope := resolveCheckpointSourceScope(task, sourceScopes...)
	message := fmt.Sprintf("独立业务链审计：已完成 %d/%d，未完成 %d，运行中 %d；任务=%s", p.Completed, p.Planned, p.Failed, p.Active, p.Result.JobID[:min(12, len(p.Result.JobID))])
	provider := ai.CurrentLLMTaskConcurrency(task.ID)
	recordAgentEvent(db, task.ID, "business_chain_audit", "business_chain", "Business Chain Audit", "analysis", "llm_business_chain", p.Result.Status, message, map[string]interface{}{"policy": ai.BusinessChainPolicy, "planned_inputs": p.Planned, "completed_inputs": p.Completed, "failed_inputs": p.Failed, "execution_failed_inputs": p.ExecutionFailed, "inconclusive_inputs": p.Inconclusive, "external_inputs": p.ExternalBlocked, "active_units": p.Active, "findings_total": p.FindingsTotal, "provider_active": provider.Active, "provider_queued": provider.Queued, "provider_limit": provider.Limit, "stage_finished": p.Completed+p.Failed == p.Planned && p.Active == 0, "job_id": p.Result.JobID, "gaps": p.Result.Gaps})
	if p.Result.Status == "completed" || p.Result.Status == "incomplete" {
		checkpointState := map[string]interface{}{"policy": ai.BusinessChainPolicy, "result": p.Result}
		if srcScope != "" {
			checkpointState["source_scope"] = srcScope
		}
		recordAgentCheckpoint(db, task.ID, "business_chain_audit", "Independent Business Chain Audit", "business_chain_audit", p.Completed+p.Failed, checkpointState)
	}
}

const (
	unmountedEntrypointHint   = "[unmounted_entrypoint_in_repo: 0 static route bindings or callers across repository]"
	unmountedDeadCodeRepoFact = "unmounted_dead_code_in_repo: host static route and call graph confirmed 0 route mounts and 0 callers in repository"
)

var (
	frontendInteractionOrSinkPattern = regexp.MustCompile(
		`(?i)\b(?:fetch|axios|XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|indexedDB|cookieStore|postMessage|eval)\s*(?:\(|\.)|` +
			`\b(?:document\.cookie|document\.write|innerHTML|outerHTML|insertAdjacentHTML|dangerouslySetInnerHTML|v-html|window\.open|location\.(?:href|assign|replace))\b|` +
			`\b(?:request|api|http|client|service|crud|erp)\s*\.\s*(?:get|post|put|patch|delete|head|options|request|create|read|update|list|search|filter|summary|upload|download|login|logout|register)\s*\(|` +
			`\$\s*\.\s*(?:ajax|get|post|getJSON)\s*\(|` +
			`\b(?:dispatch|useFetch|useQuery|useMutation|useLazyQuery|useSWR)\s*\(`,
	)
	frontendAPITargetPathPattern     = regexp.MustCompile(`(?i)/(?:request|api|redux|store|services?|auth|graphql|http)(?:/|\.|$)`)
	selfDeclaredControllerRouteRegex = regexp.MustCompile(
		`@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RestController|Controller|Path|Route)\b|` +
			`#\[\s*Route\b|` +
			`@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\s*\(|` +
			`\b(?:app|router)\s*\.\s*(?:get|post|put|delete|patch|all|use|route)\s*\(`,
	)
	dynamicControllerLoaderPattern = regexp.MustCompile(`(?i)\b(?:readdirSync|readdir|glob\.sync|fastGlob)\b[\s\S]{0,240}\b(?:require|import)\s*\(`)
)

func summaryHasUnmountedEntrypointHint(s ai.FunctionSecuritySummary) bool {
	for _, f := range s.Facts {
		if strings.Contains(f.Expression, unmountedEntrypointHint) {
			return true
		}
	}
	return false
}

func (x *businessChainIndex) isPureFrontendUtilityJob(ctx context.Context, job ai.BusinessChainJob) bool {
	if job.Entry.EntryKind != "frontend_component" {
		return false
	}
	var jsGraph map[string][]jsEvidenceEdge
	if x.resolver != nil {
		jsGraph = x.resolver.jsEvidenceGraph(ctx)
	}
	for _, fnID := range job.FunctionIDs {
		s, ok := x.summaries[fnID]
		if !ok {
			continue
		}
		if fn, hasFn := x.functions[fnID]; hasFn {
			for _, line := range fn.lines {
				if frontendInteractionOrSinkPattern.MatchString(line.text) {
					return false
				}
			}
		} else if x.resolver != nil {
			src := x.resolver.source(s.FilePath)
			if src.reason == "" {
				lines := strings.Split(strings.ReplaceAll(src.code, "\r\n", "\n"), "\n")
				if s.Line >= 1 && s.EndLine <= len(lines) && s.Line <= s.EndLine {
					if frontendInteractionOrSinkPattern.MatchString(strings.Join(lines[s.Line-1:s.EndLine], "\n")) {
						return false
					}
				}
			}
		}
		if len(jsGraph) > 0 {
			apiBindings := map[string]bool{}
			for _, edge := range jsGraph[normalizeRelativePath(s.FilePath)] {
				if frontendAPITargetPathPattern.MatchString("/" + normalizeRelativePath(edge.target)) {
					if edge.binding != "" {
						apiBindings[strings.ToLower(edge.binding)] = true
					}
					if edge.imported != "" {
						apiBindings[strings.ToLower(edge.imported)] = true
					}
				}
			}
			if len(apiBindings) > 0 {
				for _, call := range s.Calls {
					callRoot := strings.ToLower(strings.SplitN(strings.TrimSpace(call.Name), ".", 2)[0])
					recvRoot := strings.ToLower(strings.SplitN(strings.TrimSpace(call.Receiver), ".", 2)[0])
					if apiBindings[callRoot] || apiBindings[recvRoot] {
						return false
					}
				}
			}
		}
	}
	return true
}

func isBackendControllerPath(filePath, entryKind string) bool {
	switch entryKind {
	case "frontend_component", "database_migration", "declaration_contract":
		return false
	}
	norm := "/" + strings.ToLower(normalizeRelativePath(filePath))
	base := path.Base(norm)
	if strings.Contains(norm, "/test") || strings.Contains(norm, "__tests__") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") {
		return false
	}
	return strings.Contains(norm, "controller")
}

func isUnmountedBackendJSModuleCandidate(filePath, entryKind string, isHTTPEntry, repoHasBackendRoutes bool) bool {
	if isBackendControllerPath(filePath, entryKind) {
		return true
	}
	if !repoHasBackendRoutes || isHTTPEntry || !jsEvidenceFile(filePath) {
		return false
	}
	switch entryKind {
	case "frontend_component", "database_migration", "declaration_contract":
		return false
	}
	norm := "/" + strings.ToLower(normalizeRelativePath(filePath))
	base := path.Base(norm)
	if strings.Contains(norm, "/test") || strings.Contains(norm, "__tests__") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") {
		return false
	}
	switch base {
	case "app.js", "app.ts", "server.js", "server.ts", "main.js", "main.ts", "index.js", "index.ts", "index.mjs", "index.cjs":
		return false
	}
	for _, seg := range []string{"/backend/", "/server/", "/middlewares/", "/middleware/", "/handlers/", "/helpers/", "/services/", "/setup/"} {
		if strings.Contains(norm, seg) {
			return true
		}
	}
	return false
}

func isControllerBarrelIndex(filePath, code string) bool {
	norm := "/" + strings.ToLower(normalizeRelativePath(filePath))
	hasBackendModuleDir := false
	for _, seg := range []string{"controller", "/middlewares/", "/middleware/", "/handlers/", "/helpers/", "/services/"} {
		if strings.Contains(norm, seg) {
			hasBackendModuleDir = true
			break
		}
	}
	if !hasBackendModuleDir {
		return false
	}
	switch path.Base(norm) {
	case "index.js", "index.ts", "index.mjs", "index.cjs":
	default:
		return false
	}
	return !selfDeclaredControllerRouteRegex.MatchString(code) && !strings.Contains(code, "req, res") && !strings.Contains(code, "(req,")
}

func (x *businessChainIndex) annotateUnmountedBackendControllers(
	ctx context.Context,
	methodIDs map[string]string,
	boundEntries map[string]bool,
	lenientRoutes map[string]phpRouteRegistration,
) {
	if x == nil || x.resolver == nil || len(x.gaps) > 0 || ctx.Err() != nil {
		return
	}
	repoHasBackendRoutes := false
	for p := range x.resolver.allowed {
		src := x.resolver.source(p)
		if src.reason != "" {
			return
		}
		lower := "/" + strings.ToLower(normalizeRelativePath(p))
		if strings.Contains(lower, "route") || strings.HasSuffix(lower, "/app.js") || strings.HasSuffix(lower, "/server.js") {
			repoHasBackendRoutes = true
			if dynamicControllerLoaderPattern.MatchString(src.code) {
				return
			}
		}
	}

	hasRouteBinding := map[string]bool{}
	for targetID := range boundEntries {
		if sumID := methodIDs[targetID]; sumID != "" {
			if s, ok := x.summaries[sumID]; ok {
				hasRouteBinding[s.FilePath] = true
			}
		}
	}
	for entryID, regs := range x.routeContext {
		if len(regs) > 0 {
			if s, ok := x.summaries[entryID]; ok {
				hasRouteBinding[s.FilePath] = true
			}
		}
	}
	for _, reg := range lenientRoutes {
		for _, targetID := range reg.targets {
			if sumID := methodIDs[targetID]; sumID != "" {
				if s, ok := x.summaries[sumID]; ok {
					hasRouteBinding[s.FilePath] = true
				}
			}
		}
	}

	hasCrossFileCaller := map[string]bool{}
	for _, caller := range x.summaries {
		for _, call := range caller.Calls {
			for _, targetID := range call.Targets {
				if callee, ok := x.summaries[targetID]; ok && callee.FilePath != caller.FilePath {
					hasCrossFileCaller[callee.FilePath] = true
				}
			}
		}
	}

	type jsImporterEdge struct {
		importer string
		binding  string
		imported string
	}
	jsGraph := x.resolver.jsEvidenceGraph(ctx)
	importersByTarget := map[string][]jsImporterEdge{}
	for importer, edges := range jsGraph {
		for _, edge := range edges {
			if edge.target == "" || edge.target == importer {
				continue
			}
			importersByTarget[edge.target] = append(importersByTarget[edge.target], jsImporterEdge{
				importer: importer,
				binding:  edge.binding,
				imported: edge.imported,
			})
		}
	}

	jsHasExternalImporter := func(ctrlFile string) bool {
		normCtrl := normalizeRelativePath(ctrlFile)
		stem := strings.TrimSuffix(path.Base(normCtrl), path.Ext(normCtrl))
		if stem == "index" {
			stem = path.Base(path.Dir(normCtrl))
		}
		for _, imp := range importersByTarget[normCtrl] {
			impSrc := x.resolver.source(imp.importer)
			if !isControllerBarrelIndex(imp.importer, impSrc.code) {
				return true
			}
			exportSym := firstNonEmpty(imp.binding, imp.imported, stem)
			for _, barrelConsumer := range importersByTarget[imp.importer] {
				if barrelConsumer.importer == normCtrl || barrelConsumer.importer == imp.importer {
					continue
				}
				if exportSym != "" && strings.EqualFold(barrelConsumer.imported, exportSym) {
					return true
				}
				if barrelConsumer.imported != "" && barrelConsumer.imported != "*" {
					continue
				}
				consumerCode := x.resolver.source(barrelConsumer.importer).code
				if exportSym != "" && jsSourceContainsEvidenceSymbol(consumerCode, exportSym) {
					return true
				}
				if barrelConsumer.binding != "" && exportSym != "" && jsSourceContainsEvidenceSymbol(consumerCode, barrelConsumer.binding+"."+exportSym) {
					return true
				}
			}
		}
		dirStem := path.Join(path.Base(path.Dir(normCtrl)), strings.TrimSuffix(path.Base(normCtrl), path.Ext(normCtrl)))
		for other := range x.resolver.allowed {
			if other == normCtrl {
				continue
			}
			lowerOther := "/" + strings.ToLower(other)
			if strings.Contains(lowerOther, "route") || strings.HasSuffix(lowerOther, "/app.js") || strings.HasSuffix(lowerOther, "/server.js") {
				if dirStem != "" && dirStem != "." && strings.Contains(x.resolver.source(other).code, dirStem) {
					return true
				}
			}
		}
		return false
	}

	nonJSHasExternalReference := func(ctrlFile string) bool {
		normCtrl := normalizeRelativePath(ctrlFile)
		stem := strings.TrimSuffix(path.Base(normCtrl), path.Ext(normCtrl))
		if stem == "" {
			return true
		}
		for other := range x.resolver.allowed {
			if other == normCtrl {
				continue
			}
			if strings.Contains(x.resolver.source(other).code, stem) {
				return true
			}
		}
		return false
	}

	unmountedFile := map[string]bool{}
	checkedFile := map[string]bool{}
	for _, id := range x.ordered {
		s := x.summaries[id]
		if !isUnmountedBackendJSModuleCandidate(s.FilePath, s.EntryKind, s.Entry, repoHasBackendRoutes) {
			continue
		}
		normFile := normalizeRelativePath(s.FilePath)
		if !checkedFile[normFile] {
			checkedFile[normFile] = true
			src := x.resolver.source(normFile)
			if src.reason == "" &&
				!hasRouteBinding[s.FilePath] &&
				!hasCrossFileCaller[s.FilePath] &&
				!selfDeclaredControllerRouteRegex.MatchString(src.code) &&
				!isControllerBarrelIndex(normFile, src.code) &&
				x.resolver.packageJSONCLIScriptFact(normFile, s.EntryKind) == "" {
				if jsEvidenceFile(normFile) {
					unmountedFile[normFile] = !jsHasExternalImporter(normFile)
				} else {
					unmountedFile[normFile] = !nonJSHasExternalReference(normFile)
				}
			}
		}
		if !unmountedFile[normFile] || summaryHasUnmountedEntrypointHint(s) {
			continue
		}
		hint := ai.FunctionSecurityFact{
			Kind:       "navigation_hint",
			Line:       s.Line,
			Expression: unmountedEntrypointHint,
		}
		s.Facts = append([]ai.FunctionSecurityFact{hint}, s.Facts...)
		x.summaries[id] = s
	}
}

var (
	frontendEntityAssignRE = regexp.MustCompile(`(?i)\b(?:entity|ENTITY_NAME)\s*[:=]\s*['"]([A-Za-z][A-Za-z0-9_-]{1,32})['"]`)
	frontendEntityRESTRE   = regexp.MustCompile(`(?i)\b(?:axios|fetch|http|api|request|erp|crud)\b[^\r\n;]{0,96}?['"` + "`" + `](?:/api(?:/v\d+)?)?/([A-Za-z][A-Za-z0-9_-]{1,32})/(?:create|read|update|delete|remove|list|listAll|search|filter|summary)\b`)
	frontendModuleNameRE   = regexp.MustCompile(`(?:^|/)([A-Z][A-Za-z0-9]{2,36})Module(?:/|\b|$)`)
	frontendModulePrefixRE = regexp.MustCompile(`^(?:Create|Update|Read|Delete|Edit|Add|Save|List|Search|Manage|Filter)([A-Z][A-Za-z0-9]{1,30})$`)
	frontendCRUDCueRE      = regexp.MustCompile(`(?i)\b(?:erp|crud|request|api|axios|fetch|dispatch|UpdateItem|CreateItem|ReadItem|DeleteItem|DataTable|ErpLayout)\b`)
)

var genericFrontendModuleNames = map[string]bool{
	"crud": true, "erp": true, "erppanel": true, "panel": true, "dashboard": true,
	"layout": true, "common": true, "shared": true, "table": true, "datatable": true,
	"form": true, "modal": true, "drawer": true, "header": true, "footer": true,
	"sidebar": true, "nav": true, "navigation": true, "menu": true, "router": true,
	"route": true, "app": true, "root": true, "theme": true, "locale": true,
	"notification": true, "page": true, "view": true, "component": true, "container": true,
}

func (x *businessChainIndex) repositoryHasBackendSources() bool {
	if x == nil || x.resolver == nil {
		return false
	}
	for p := range x.resolver.allowed {
		norm := "/" + strings.ToLower(normalizeRelativePath(p))
		if businessChainEntryKind(p, false) == "frontend_component" || isChangeRiskTestPath(p) {
			continue
		}
		if !logicSourceExtension(p) || logicConfigurationExtension(p) {
			continue
		}
		if isBackendControllerPath(p, businessChainEntryKind(p, false)) {
			return true
		}
		for _, seg := range []string{"/backend/", "/server/", "/controllers/", "/models/", "/routes/", "/handlers/"} {
			if strings.Contains(norm, seg) {
				return true
			}
		}
	}
	return false
}

func splitIdentifierWords(raw string) []string {
	var words []string
	var cur strings.Builder
	runes := []rune(raw)
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for i, r := range runes {
		isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		if !isLetter && !isDigit {
			flush()
			continue
		}
		isUpper := r >= 'A' && r <= 'Z'
		if isUpper && cur.Len() > 0 {
			prevLower := i > 0 && runes[i-1] >= 'a' && runes[i-1] <= 'z'
			nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if prevLower || nextLower {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	return words
}

func entitySearchVariants(entity string) map[string]bool {
	clean := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(strings.TrimSpace(entity)))
	variants := map[string]bool{}
	if clean == "" {
		return variants
	}
	variants[clean] = true
	variants[strings.ToLower(strings.TrimSpace(entity))] = true
	if len(clean) > 3 && strings.HasSuffix(clean, "s") {
		variants[strings.TrimSuffix(clean, "s")] = true
	}
	if len(clean) > 4 && strings.HasSuffix(clean, "es") {
		variants[strings.TrimSuffix(clean, "es")] = true
	}
	if len(clean) > 4 && strings.HasSuffix(clean, "ies") {
		variants[strings.TrimSuffix(clean, "ies")+"y"] = true
	}
	variants[clean+"s"] = true
	variants[clean+"es"] = true
	if strings.HasSuffix(clean, "y") && len(clean) > 2 {
		variants[strings.TrimSuffix(clean, "y")+"ies"] = true
	}
	return variants
}

func (x *businessChainIndex) backendMatchesFrontendEntity(entity string) bool {
	if x == nil || x.resolver == nil {
		return true
	}
	variants := entitySearchVariants(entity)
	if len(variants) == 0 {
		return true
	}
	var rawVariants []string
	for v := range variants {
		if len(v) >= 2 {
			rawVariants = append(rawVariants, regexp.QuoteMeta(v))
		}
	}
	if len(rawVariants) == 0 {
		return true
	}
	altGroup := strings.Join(rawVariants, "|")
	routeRE := regexp.MustCompile(`(?i)(?:\b(?:route|get|post|put|patch|delete|use|all|resource|apiResource)\s*\(\s*['"` + "`" + `]|@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|Route|Path)\s*\([^)]*['"])(?:/api(?:/v\d+)?)?/(?:` + altGroup + `)(?:[/'":` + "`" + `)]|$)`)
	modelDeclRE := regexp.MustCompile(`(?i)(?:(?:\bmongoose\.model|\bsequelize\.define)\s*\(\s*['"](?:` + altGroup + `)['"]|\bclass\s+(?:` + altGroup + `)(?:Controller|Model|Entity|Service|Resource)?\b)`)

	for p := range x.resolver.allowed {
		if businessChainEntryKind(p, false) == "frontend_component" || isChangeRiskTestPath(p) {
			continue
		}
		norm := normalizeRelativePath(p)
		lower := "/" + strings.ToLower(norm)
		isBackendStructPath := false
		for _, seg := range []string{"/controllers/", "/controller/", "/models/", "/model/", "/routes/", "/route/", "/handlers/", "/entities/", "/schemas/", "/services/"} {
			if strings.Contains(lower, seg) {
				isBackendStructPath = true
				break
			}
		}
		baseStem := strings.TrimSuffix(path.Base(norm), path.Ext(norm))
		if isBackendStructPath || strings.Contains(lower, "controller") || strings.Contains(lower, "router") || strings.Contains(lower, "model") {
			for _, seg := range strings.Split(norm, "/") {
				segStem := strings.TrimSuffix(seg, path.Ext(seg))
				compactSeg := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(segStem))
				if variants[compactSeg] {
					return true
				}
				for _, suffix := range []string{"controller", "controllers", "model", "models", "router", "routes", "route", "handler", "service", "entity", "resource"} {
					if trimmed := strings.TrimSuffix(compactSeg, suffix); trimmed != "" && trimmed != compactSeg && variants[trimmed] {
						return true
					}
				}
				words := splitIdentifierWords(segStem)
				for idx, w := range words {
					if variants[w] {
						return true
					}
					if idx+1 < len(words) && variants[w+words[idx+1]] {
						return true
					}
				}
			}
		} else {
			compactBase := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(baseStem))
			if variants[compactBase] {
				return true
			}
		}
		if !logicSourceExtension(p) || logicConfigurationExtension(p) {
			continue
		}
		src := x.resolver.source(norm)
		if src.reason != "" {
			continue
		}
		if routeRE.MatchString(src.code) || modelDeclRE.MatchString(src.code) {
			return true
		}
	}
	return false
}

func (x *businessChainIndex) unbackedFrontendEntityFacts(ctx context.Context, job ai.BusinessChainJob) []string {
	if x == nil || x.resolver == nil || job.Entry.EntryKind != "frontend_component" {
		return nil
	}
	if !x.repositoryHasBackendSources() {
		return nil
	}
	candidateFiles := []string{normalizeRelativePath(job.Entry.FilePath)}
	seenFile := map[string]bool{candidateFiles[0]: true}
	for _, fnID := range job.FunctionIDs {
		if s, ok := x.summaries[fnID]; ok {
			fp := normalizeRelativePath(s.FilePath)
			if fp != "" && !seenFile[fp] && businessChainEntryKind(fp, false) == "frontend_component" {
				seenFile[fp] = true
				candidateFiles = append(candidateFiles, fp)
			}
		}
	}
	entryNorm := normalizeRelativePath(job.Entry.FilePath)
	for importer, edges := range x.resolver.jsEvidenceGraph(ctx) {
		if seenFile[importer] || businessChainEntryKind(importer, false) != "frontend_component" {
			continue
		}
		for _, edge := range edges {
			if edge.target == entryNorm {
				seenFile[importer] = true
				candidateFiles = append(candidateFiles, importer)
				break
			}
		}
	}

	var entities []string
	seenEntity := map[string]bool{}
	addEntity := func(raw string) {
		ent := strings.ToLower(strings.TrimSpace(raw))
		if len(ent) < 2 || genericFrontendModuleNames[ent] || seenEntity[ent] {
			return
		}
		seenEntity[ent] = true
		entities = append(entities, ent)
	}

	hasCRUDInteraction := false
	for _, fp := range candidateFiles {
		src := x.resolver.source(fp)
		if src.reason != "" {
			continue
		}
		if frontendCRUDCueRE.MatchString(src.code) {
			hasCRUDInteraction = true
		}
		if fp == entryNorm {
			for _, m := range frontendEntityAssignRE.FindAllStringSubmatch(src.code, -1) {
				if len(m) > 1 {
					addEntity(m[1])
				}
			}
			for _, m := range frontendEntityRESTRE.FindAllStringSubmatch(src.code, -1) {
				if len(m) > 1 {
					addEntity(m[1])
				}
			}
		}
	}
	if len(entities) == 0 {
		for _, fp := range candidateFiles[1:] {
			src := x.resolver.source(fp)
			if src.reason != "" {
				continue
			}
			for _, m := range frontendEntityAssignRE.FindAllStringSubmatch(src.code, -1) {
				if len(m) > 1 {
					addEntity(m[1])
				}
			}
		}
	}
	if len(entities) == 0 && hasCRUDInteraction {
		for _, targetText := range []string{entryNorm, job.Entry.Name} {
			matches := frontendModuleNameRE.FindAllStringSubmatch(targetText, -1)
			for i := len(matches) - 1; i >= 0; i-- {
				rawMod := matches[i][1]
				if sub := frontendModulePrefixRE.FindStringSubmatch(rawMod); len(sub) > 1 {
					rawMod = sub[1]
				}
				if !genericFrontendModuleNames[strings.ToLower(rawMod)] {
					addEntity(rawMod)
					break
				}
			}
			if len(entities) > 0 {
				break
			}
		}
	}

	var facts []string
	for _, ent := range entities {
		if !x.backendMatchesFrontendEntity(ent) {
			facts = append(facts, fmt.Sprintf("backend_route_absent_in_repo:%s (host static index confirmed 0 matching backend controllers/models/routes in repository)", ent))
		}
	}
	return facts
}
