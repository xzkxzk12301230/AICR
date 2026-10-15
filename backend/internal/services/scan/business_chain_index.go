package scan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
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
		x.summaries[id] = summary
		x.functions[id] = fn
		x.ordered = append(x.ordered, id)
	}
	methodIDs := map[string]string{}
	boundEntries := map[string]bool{}
	for _, binding := range semantic.bindings {
		if binding.kind == "spring_route" || binding.kind == "laravel_route" {
			for _, id := range binding.targets {
				boundEntries[id] = true
			}
		}
	}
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
		if !logicSourceExtension(p) {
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
		}
		// Non-Java/PHP and unparsed regions still receive explicitly heuristic
		// summaries; an incomplete declaration is never labeled fully parsed.
		for _, fn := range extractLogicFunctions(logicSourceSnapshot{path: p, content: sourceExecutionRegions(p, string(code))}, "deep") {
			if covered[fn.startLine] || fn.startLine < 1 || fn.endLine > len(lines) {
				continue
			}
			gaps := []string{}
			if fn.endLine-fn.startLine >= 319 {
				gaps = append(gaps, "function_excerpt_window")
			}
			add(fn, strings.Join(lines[fn.startLine-1:fn.endLine], "\n"), "heuristic_declaration", gaps)
		}
	}
	sort.Strings(x.ordered)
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
		if m := semantic.methodAt(s.FilePath, s.Line); m != nil && methodIDs[m.id] == id {
			s.ReturnType = m.returnType
			for _, parameter := range m.params {
				s.Parameters = append(s.Parameters, ai.FunctionSecurityParameter{Name: parameter.Name, Type: parameter.Type})
			}
			for _, c := range m.calls {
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
				if len(link.Targets) == 0 {
					link.Resolution = "unresolved_or_external"
				}
				s.Calls = append(s.Calls, link)
			}
		} else {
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
	x.fingerprint = benchmarkDigest([]interface{}{ai.BusinessChainPolicy, fileHashes, x.summaries, x.gaps})
	covered := map[string]bool{}
	for _, id := range x.ordered {
		if x.summaries[id].Entry {
			job := x.job(id)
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
		for _, fact := range x.summaries[id].Facts {
			if fact.Kind == "sensitive_operation" {
				job := x.job(id)
				x.jobs = append(x.jobs, job)
				for _, related := range job.FunctionIDs {
					covered[related] = true
				}
				break
			}
		}
	}
	return x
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

func (x *businessChainIndex) job(entry string) ai.BusinessChainJob {
	job := ai.BusinessChainJob{SourceFingerprint: x.fingerprint, Entry: x.summaries[entry]}
	queue := []string{entry}
	// At most 64 distinct functions and one overflow witness are needed. Mark
	// on enqueue, otherwise diamonds/cycles repeat the same targets in the
	// queue before visited-on-pop can reject them. The first-occurrence BFS
	// order and the existing navigation-window gap remain exactly the same.
	scheduled := map[string]bool{entry: true}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if len(job.FunctionIDs) >= 64 {
			job.Gaps = appendUniqueString(job.Gaps, "chain_navigation_window")
			break
		}
		job.FunctionIDs = append(job.FunctionIDs, id)
		for _, call := range x.summaries[id].Calls {
			for _, target := range call.Targets {
				if !scheduled[target] && len(scheduled) < 65 {
					scheduled[target] = true
					queue = append(queue, target)
				}
			}
		}
	}
	job.ID = benchmarkDigest([]interface{}{ai.BusinessChainPolicy, x.fingerprint, entry, job.FunctionIDs})
	return job
}

func (x *businessChainIndex) prepare(ctx context.Context, job ai.BusinessChainJob, budget int) ai.BusinessChainPacket {
	packet := ai.BusinessChainPacket{Gaps: append([]string(nil), job.Gaps...)}
	if x.resolver != nil {
		if fact := x.resolver.tenantScopeFact(ctx); fact != "" {
			packet.RepositoryFacts = append(packet.RepositoryFacts, fact)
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
		add(ai.RepositorySourceReference{Kind: "business_chain_source", Symbol: id, FilePath: s.FilePath, Line: s.Line, EndLine: s.EndLine, Code: code, Truncated: containsString(s.Gaps, "function_excerpt_window"), Applicability: "navigation target; inspect actual call binding and guards"})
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
			packet.Gaps = appendUniqueString(packet.Gaps, fmt.Sprintf("source_window:%s|%d|%d", ref.FilePath, ref.Line, ref.EndLine))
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

func persistBusinessChainIndex(db *gorm.DB, task *models.ScanTask, x *businessChainIndex) error {
	if db == nil || task == nil {
		return nil
	}
	// Replace only task-owned derived navigation snapshots, atomically. Resume
	// must not append another full repository index every time it is retried.
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Unscoped().Where("task_id = ? AND phase IN ?", task.ID, []string{"business_function_summaries", "business_chain_plan", businessSummaryPartsPhase, businessSummaryManifestPhase}).Delete(&models.AgentCheckpoint{}).Error; err != nil {
			return err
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
			rows = append(rows, models.AgentCheckpoint{TaskID: task.ID, AgentID: "business_summaries", AgentName: "Independent Business Chain Audit", Phase: phase, Iteration: iteration, StateJSON: raw})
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
			if err := writeBusinessSummaryCheckpoint(start/64, x.fingerprint, map[string]interface{}{"policy": ai.BusinessChainPolicy, "source_fingerprint": x.fingerprint, "summaries": batch, "navigation_only": true}, appendRawCheckpoint); err != nil {
				return err
			}
		}
		plan, err := json.Marshal(map[string]interface{}{"policy": ai.BusinessChainPolicy, "source_fingerprint": x.fingerprint, "functions": len(x.ordered), "jobs": len(x.jobs), "gaps": x.gaps, "policy_excluded": x.excluded, "candidate_independent": true})
		if err != nil {
			return fmt.Errorf("encode business-chain plan: %w", err)
		}
		if err := appendRawCheckpoint("business_chain_plan", len(x.jobs), string(plan)); err != nil {
			return err
		}
		return flush()
	})
}

func restoreBusinessChainResults(db *gorm.DB, taskID string) map[string]ai.BusinessChainResult {
	results := map[string]ai.BusinessChainResult{}
	if db == nil {
		return results
	}
	var checkpoints []models.AgentCheckpoint
	if db.Where("task_id = ? AND phase = ?", taskID, "business_chain_audit").Order("created_at ASC").Find(&checkpoints).Error != nil {
		return results
	}
	for _, checkpoint := range checkpoints {
		var state struct {
			Policy string                 `json:"policy"`
			Result ai.BusinessChainResult `json:"result"`
		}
		if json.Unmarshal([]byte(checkpoint.StateJSON), &state) == nil && state.Policy == ai.BusinessChainPolicy && state.Result.Status == "completed" {
			results[state.Result.JobID] = state.Result
		}
	}
	return results
}

func recordBusinessChainProgress(db *gorm.DB, task *models.ScanTask, p ai.BusinessChainProgress) {
	if task == nil {
		return
	}
	message := fmt.Sprintf("独立业务链审计：已完成 %d/%d，未完成 %d，运行中 %d；任务=%s", p.Completed, p.Planned, p.Failed, p.Active, p.Result.JobID[:min(12, len(p.Result.JobID))])
	provider := ai.CurrentLLMTaskConcurrency(task.ID)
	recordAgentEvent(db, task.ID, "business_chain_audit", "business_chain", "Business Chain Audit", "analysis", "llm_business_chain", p.Result.Status, message, map[string]interface{}{"policy": ai.BusinessChainPolicy, "planned_inputs": p.Planned, "completed_inputs": p.Completed, "failed_inputs": p.Failed, "active_units": p.Active, "findings_total": p.FindingsTotal, "provider_active": provider.Active, "provider_queued": provider.Queued, "provider_limit": provider.Limit, "stage_finished": p.Completed+p.Failed == p.Planned && p.Active == 0, "job_id": p.Result.JobID, "gaps": p.Result.Gaps})
	if p.Result.Status == "completed" || p.Result.Status == "incomplete" {
		recordAgentCheckpoint(db, task.ID, "business_chain_audit", "Independent Business Chain Audit", "business_chain_audit", p.Completed+p.Failed, map[string]interface{}{"policy": ai.BusinessChainPolicy, "result": p.Result})
	}
}
