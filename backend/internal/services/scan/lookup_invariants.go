package scan

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

// Lookup invariants describe answers that cannot serve the request, whatever
// the model then decides. Each kind is a class of host defect that was found
// by hand in a scan export before: the JavaSecurity WebSecurityConfig header
// that never arrived (declaration_not_delivered), idurar templates paged as
// CSS for helpers.image (symbol_not_in_delivered_source), "@/" imports that
// did not resolve (path_not_resolved). Checking every lookup during the scan
// reports them in the scan health report instead of in the next postmortem;
// the replay corpus (internal/services/scan/testdata/lookupreplay) keeps
// fixed cases fixed.
const (
	LookupSilentEmpty           = "silent_empty"
	LookupPathNotResolved       = "path_not_resolved"
	LookupLinesNotDelivered     = "requested_lines_not_delivered"
	LookupSymbolNotDelivered    = "symbol_not_in_delivered_source"
	LookupDeclarationNotDeliver = "declaration_not_delivered"
)

// LookupViolation is one lookup answer that does not address its request.
type LookupViolation struct {
	Kind    string             `json:"kind"`
	Anchor  string             `json:"anchor,omitempty"`
	Request ai.EvidenceRequest `json:"request"`
	Detail  string             `json:"detail"`
}

var lookupAliasPrefix = regexp.MustCompile(`^(?:@/|~/|#/|\./|/)+`)

// lookupViolations checks one resolve call. Delivered source is everything
// the model holds after the call: new references and those it already had.
func (r *repositoryEvidenceResolver) lookupViolations(f ai.FindingInput, requests []ai.EvidenceRequest, result ai.EvidenceLookupResult) []LookupViolation {
	if len(requests) == 0 {
		return nil
	}
	anchor := ""
	if f.FilePath != "" {
		anchor = fmt.Sprintf("%s:%d", normalizeRelativePath(f.FilePath), f.LineNumber)
	}
	delivered := append(append([]ai.RepositorySourceReference(nil), result.References...), result.RequestedReferences...)
	if len(delivered) == 0 && len(result.Feedback) == 0 {
		return []LookupViolation{{Kind: LookupSilentEmpty, Anchor: anchor, Request: requests[0],
			Detail: fmt.Sprintf("%d 个检索请求既没有返回源码，也没有任何说明", len(requests))}}
	}
	continued := map[string]bool{}
	for _, q := range result.Continuations {
		continued[normalizeRelativePath(q.FilePath)] = true
	}
	for _, gap := range result.Missing {
		if file, ok := strings.CutPrefix(gap, "lookup_source_continuation:"); ok {
			continued[normalizeRelativePath(file)] = true
		}
		// A capped large file is answered by a structured cap with a
		// search_declarations hint, not silently truncated.
		if file, ok := strings.CutPrefix(gap, "lookup_page_cap:"); ok {
			continued[normalizeRelativePath(file)] = true
		}
		if gap == "lookup_reference_window" {
			return nil // the shared window is full; the rest arrives next round
		}
	}
	var violations []LookupViolation
	for _, q := range requests {
		pending := false
		for _, next := range result.Continuations {
			pending = pending || next == q
		}
		if pending {
			continue
		}
		if isDiscoveryRequest(q.Kind) || symbolReferenceRequested(q) {
			if !navigationLookupAnswered(q, result, r.allowed) {
				violations = append(violations, LookupViolation{Kind: LookupSilentEmpty, Anchor: anchor, Request: q, Detail: "导航/调用方请求未返回可核验的目标、源码或结构化缺口"})
			}
			continue
		}
		if strings.TrimSpace(q.FilePath) == "" {
			continue
		}
		path := normalizeRelativePath(q.FilePath)
		if _, selected := r.allowed[path]; !selected {
			if target := r.uniqueSelectedSuffix(path); target != "" && !referencesIncludeFile(delivered, target) {
				violations = append(violations, LookupViolation{Kind: LookupPathNotResolved, Anchor: anchor, Request: q,
					Detail: "请求路径可唯一对应扫描文件 " + target + "，但检索没有返回它"})
			}
			continue
		}
		if continued[path] {
			continue
		}

		// Resolve the same qualified/inherited identity as retrieval, before looking
		// for lexical occurrences in the requested child. A comment/call in that
		// child is not the declaration. Still check the actual target was delivered.
		if q.Symbol != "" && !(q.Line > 0 && q.EndLine >= q.Line) {
			declaration := q
			if q.Kind == "mapper_query" && strings.HasSuffix(path, ".php") {
				// An ORM query may deliver its inherited DAO method. Check the
				// actual declaration before looking for uses in the child.
				declaration.Kind = "source"
			}
			target := r.qualifiedDeclarationRequest(declaration)
			if target != declaration && target.Symbol != "" && target.Line > 0 {
				actual := normalizeRelativePath(target.FilePath)
				if !continued[actual] && !referencesCoverLine(delivered, actual, target.Line) {
					violations = append(violations, LookupViolation{Kind: LookupDeclarationNotDeliver, Anchor: anchor, Request: q, Detail: fmt.Sprintf("实际声明 %s:%d 未返回", actual, target.Line)})
				}
				continue
			}
		}
		source := r.source(path)
		if source.reason != "" {
			continue
		}
		// The resolver answers an identifier inside a template by its uses,
		// whatever line the model guessed (templateSymbolEvidence).
		templateSymbol := selectedTemplateFile(path) && evidenceIdentifierSymbol(strings.TrimSuffix(strings.TrimSpace(q.Symbol), "()"))
		// A member identity (Class#method, Class::method) outside a line
		// interval is bound to its declaration and the guessed line dropped
		// (bindJavaEvidenceSymbol, qualifiedDeclarationRequest).
		interval := q.Line > 0 && q.EndLine >= q.Line
		member := !interval && (strings.Contains(q.Symbol, "#") || strings.Contains(q.Symbol, "::"))
		symbolTargeted := !interval && strings.TrimSpace(q.Symbol) != ""
		if q.Line > 0 && !templateSymbol && !symbolTargeted {
			// A line or interval request is a location: the symbol is only its
			// label (on 2026-10-16, 12 idurar requests asked for the import
			// header above a function they already had). Its lines must arrive.
			first, last := q.Line, q.Line
			if total := strings.Count(source.code, "\n") + 1; q.EndLine >= q.Line {
				last = min(q.EndLine, total)
			} else if first > total {
				continue
			}
			if first <= last && !referencesCoverRange(delivered, path, first, last) {
				violations = append(violations, LookupViolation{Kind: LookupLinesNotDelivered, Anchor: anchor, Request: q,
					Detail: fmt.Sprintf("请求的 %s:%d-%d 没有返回", path, first, last)})
			}
			continue
		}
		name := strings.TrimSpace(q.Symbol)
		if member {
			name, _, _ = strings.Cut(name, "(") // a Java signature names one member
		}
		name = strings.TrimSuffix(name, "()")
		if !evidenceIdentifierSymbol(name) {
			continue
		}
		short := name[strings.LastIndexAny(name, ".#\\:")+1:]
		occurrence := symbolOccurrence(short)
		if len(short) < 3 || !occurrence.MatchString(source.code) {
			continue // a label the file does not contain is the model's guess
		}
		// A PHPDoc sentence can mention a method absent from the selected
		// implementation. Only accept the host's exact unresolved lookup
		// when the token stream also has no matching code or string literal.
		if src := r.index.sources[path]; src != nil && src.language == "php" && len(src.tokens) > 0 &&
			q.Kind == "source" && slices.Contains(result.Missing, unresolvedLookupCode(q.Kind, q.Symbol, path)) &&
			!slices.ContainsFunc(src.tokens, func(tok semanticToken) bool { return occurrence.MatchString(tok.text) }) {
			continue
		}
		// In Java, a comment or plain log/message string literal may mention a
		// requested symbol that is neither a real Java identifier token nor a
		// Spring MVC route mapping annotation. Accept local_lookup_unresolved
		// without firing a false symbol_not_in_delivered_source violation.
		if src := r.index.sources[path]; src != nil && src.language == "java" && len(src.tokens) > 0 &&
			q.Kind == "source" &&
			(slices.Contains(result.Missing, unresolvedLookupCode(q.Kind, q.Symbol, path)) ||
				slices.Contains(result.Missing, unresolvedLookupCode(q.Kind, strings.TrimSuffix(strings.TrimSpace(q.Symbol), "()"), path))) &&
			!slices.ContainsFunc(src.tokens, func(tok semanticToken) bool { return tok.kind == "identifier" && occurrence.MatchString(tok.text) }) &&
			!r.javaFileHasSpringMappingSymbol(path, short) {
			continue
		}
		// A database_constraint request anchored on an ORM model file (e.g.
		// User.php requesting table "users") is satisfied when delivered
		// evidence already supplies a real DDL/migration declaration or alter
		// statement for that table. Comment-only mentions or unrelated table
		// DDL do NOT satisfy the invariant.
		if q.Kind == "database_constraint" && deliveredSatisfiesTableDDL(delivered, short) {
			continue
		}
		// For dot-qualified JavaScript/TypeScript symbols (e.g. nodeAnalyse.set),
		// verify the owner-qualified declaration line rather than falling back
		// to declarationLine(source.code, short), which could hit an unrelated
		// object's same-named member (such as storage.set at line 234).
		if isJSQualifiedSymbolFile(path) && strings.Contains(name, ".") {
			if qFirst, _ := jsQualifiedDeclarationSpan(source.code, name); qFirst > 0 {
				if !continued[path] && !referencesCoverRange(delivered, path, qFirst, qFirst) {
					violations = append(violations, LookupViolation{Kind: LookupDeclarationNotDeliver, Anchor: anchor, Request: q,
						Detail: fmt.Sprintf("%s 声明于 %s:%d，返回的源码没有覆盖该行", name, path, qFirst)})
				}
				continue
			}
		} else if line := declarationLine(source.code, short); line > 0 && !member {
			if !referencesCoverLine(delivered, path, line) && !referencesDeclare(delivered, short) {
				violations = append(violations, LookupViolation{Kind: LookupDeclarationNotDeliver, Anchor: anchor, Request: q,
					Detail: fmt.Sprintf("%s 声明于 %s:%d，返回的源码没有覆盖该行", short, path, line)})
			}
			continue
		}
		fileRefs := 0
		for _, ref := range delivered {
			if normalizeRelativePath(ref.FilePath) != path {
				continue
			}
			fileRefs++
			// PHP property tokens include '$', which is deliberately not an
			// identifier boundary for other languages. Accept the exact member
			// declaration for both bare names and qualified Class#prop requests.
			memberToken := ref.Kind == "requested_member" && strings.HasSuffix(path, ".php") &&
				(name == short || strings.HasSuffix(name, "#"+short) || strings.HasSuffix(name, "::"+short)) &&
				strings.HasSuffix(ref.Symbol, "#$"+short) && symbolOccurrence("$"+short).MatchString(ref.Code)
			if memberToken || symbolOccurrence(short).MatchString(ref.Code) {
				fileRefs = -1
				break
			}
		}
		if fileRefs > 0 {
			violations = append(violations, LookupViolation{Kind: LookupSymbolNotDelivered, Anchor: anchor, Request: q,
				Detail: fmt.Sprintf("%s 出现在 %s 中，但返回的该文件源码不包含它", short, path)})
		}
	}
	return violations
}

func isDDLMigrationReference(ref ai.RepositorySourceReference) bool {
	norm := normalizeRelativePath(ref.FilePath)
	if ddlMigrationPath(norm) || strings.HasSuffix(strings.ToLower(norm), ".sql") {
		return true
	}
	switch ref.Kind {
	case "database_table_definition", "requested_ddl", "table_constraint":
		return true
	}
	return false
}

func deliveredSatisfiesTableDDL(delivered []ai.RepositorySourceReference, table string) bool {
	if strings.TrimSpace(table) == "" {
		return false
	}
	for _, ref := range delivered {
		if !isDDLMigrationReference(ref) {
			continue
		}
		if ddlCodeMatchesTable(ref.Code, table) {
			return true
		}
	}
	return false
}

func navigationLookupAnswered(q ai.EvidenceRequest, result ai.EvidenceLookupResult, allowed map[string]string) bool {
	for _, status := range result.RequestStatuses {
		if status.Request != q {
			continue
		}
		switch status.Status {
		case "not_found", "ambiguous", "failed", "external":
			return len(status.Missing) > 0
		case "inventoried", "supplied", "already_supplied", "partial":
			if len(status.Targets) == 0 {
				return false
			}
			for _, target := range status.Targets {
				if _, ok := allowed[normalizeRelativePath(target.FilePath)]; !ok || target.Kind != "source" || target.Line < 1 || target.EndLine < target.Line {
					return false
				}
			}
			return status.Status != "partial" || len(status.Missing) > 0 || len(result.Continuations) > 0
		}
	}
	return false // arbitrary free-text feedback cannot satisfy the contract
}

// rootedRequestPath completes a request path that only lacks its leading
// directories. On 2026-10-16 an idurar audit asked for
// frontend/src/auth/index.js; the file is
// idurar-erp-crm-master/frontend/src/auth/index.js and was reported missing.
func (r *repositoryEvidenceResolver) rootedRequestPath(requested string) string {
	if strings.TrimSpace(requested) == "" {
		return ""
	}
	p := normalizeRelativePath(requested)
	if _, selected := r.allowed[p]; selected || strings.HasPrefix(p, "@") || strings.HasPrefix(p, "~") || strings.Contains(p, "..") {
		return ""
	}
	return r.uniqueSelectedSuffix(p)
}

// uniqueSelectedSuffix finds the one scanned file a missing request path
// plainly names: the same trailing path (two or more segments, alias prefix
// removed, supported code extensions tried) under another root.
func (r *repositoryEvidenceResolver) uniqueSelectedSuffix(path string) string {
	prefix := strings.TrimSuffix(path, "/") + "/"
	for p := range r.allowed {
		if strings.HasPrefix(p, prefix) {
			return "" // a directory with scanned files: a directory request
		}
	}
	tail := lookupAliasPrefix.ReplaceAllString(path, "")
	if strings.Count(tail, "/") < 1 {
		return ""
	}
	variants := []string{tail}
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".java", "/index.js", "/index.jsx", "/index.ts"} {
		variants = append(variants, tail+ext)
	}
	var matches []string
	for p := range r.allowed {
		for _, v := range variants {
			if p == v || strings.HasSuffix(p, "/"+v) {
				matches = append(matches, p)
				break
			}
		}
	}
	if len(matches) != 1 {
		return ""
	}
	return matches[0]
}

// An import binding names a declaration made elsewhere: idurar's
// createAuthMiddleware/index.js:1 "const isValidAuthToken = require(...)".
var importBinding = regexp.MustCompile(`^\s*(?:import\b|export\s+\{|(?:const|let|var)\s+[^=]+=\s*(?:await\s+)?require\s*\()`)

func declarationLine(code, name string) int {
	declaration := symbolDeclaration(name)
	for i, line := range strings.Split(code, "\n") {
		if declaration.MatchString(line) && !importBinding.MatchString(line) {
			return i + 1
		}
	}
	return 0
}

func referencesDeclare(refs []ai.RepositorySourceReference, name string) bool {
	for _, ref := range refs {
		if declarationLine(ref.Code, name) > 0 {
			return true
		}
	}
	return false
}

func referencesCoverRange(refs []ai.RepositorySourceReference, path string, first, last int) bool {
	for line := first; line <= last; line++ {
		if !referencesCoverLine(refs, path, line) {
			return false
		}
	}
	return true
}

func referencesIncludeFile(refs []ai.RepositorySourceReference, path string) bool {
	for _, ref := range refs {
		if normalizeRelativePath(ref.FilePath) == path {
			return true
		}
	}
	return false
}

func referencesCoverLine(refs []ai.RepositorySourceReference, path string, line int) bool {
	for _, ref := range refs {
		if normalizeRelativePath(ref.FilePath) == path && ref.Line <= line && line <= max(ref.EndLine, ref.Line) {
			return true
		}
	}
	return false
}

// lookupAuditExamples bounds the persisted examples of each kind per scan.
const lookupAuditExamples = 25

// Checkpoint agent names read back by the scan health report.
const (
	lookupAuditAgent      = "Lookup Audit"
	lookupAuditTotalAgent = "Lookup Audit Totals"
)

// lookupAudit checks every model-driven lookup of a scan. It never changes
// an answer; it only records violations.
type lookupAudit struct {
	resolver *repositoryEvidenceResolver
	record   func(LookupViolation)
	mu       sync.Mutex
	counts   map[string]int
}

func newLookupAudit(resolver *repositoryEvidenceResolver, record func(LookupViolation)) *lookupAudit {
	return &lookupAudit{resolver: resolver, record: record, counts: map[string]int{}}
}

func (a *lookupAudit) resolve(ctx context.Context, f ai.FindingInput, requests []ai.EvidenceRequest) ai.EvidenceLookupResult {
	result := a.resolver.resolve(ctx, f, requests)
	if ctx.Err() != nil {
		return result
	}
	for _, violation := range a.resolver.lookupViolations(f, requests, result) {
		a.mu.Lock()
		a.counts[violation.Kind]++
		keep := a.counts[violation.Kind] <= lookupAuditExamples
		a.mu.Unlock()
		if keep && a.record != nil {
			a.record(violation)
		}
	}
	return result
}

func (a *lookupAudit) totals() map[string]int {
	a.mu.Lock()
	defer a.mu.Unlock()
	totals := make(map[string]int, len(a.counts))
	for kind, count := range a.counts {
		totals[kind] = count
	}
	return totals
}

func sortedLookupKinds(counts map[string]int) []string {
	kinds := make([]string, 0, len(counts))
	for kind := range counts {
		kinds = append(kinds, kind)
	}
	sort.Slice(kinds, func(i, j int) bool {
		if counts[kinds[i]] != counts[kinds[j]] {
			return counts[kinds[i]] > counts[kinds[j]]
		}
		return kinds[i] < kinds[j]
	})
	return kinds
}

func recordLookupAuditTotals(db *gorm.DB, task *models.ScanTask, audit *lookupAudit) {
	totals := audit.totals()
	if task == nil || len(totals) == 0 {
		return
	}
	parts := make([]string, 0, len(totals))
	for _, kind := range sortedLookupKinds(totals) {
		parts = append(parts, fmt.Sprintf("%s=%d", kind, totals[kind]))
	}
	log.Printf("[Lookup audit] task=%s %s", task.ID, strings.Join(parts, " "))
	recordAgentCheckpoint(db, task.ID, "verification", lookupAuditTotalAgent, "lookup_audit", 0, map[string]interface{}{"counts": totals})
}

func isJSQualifiedSymbolFile(filePath string) bool {
	lower := strings.ToLower(strings.TrimSpace(filePath))
	for _, ext := range []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
