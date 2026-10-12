package ai

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	KnowledgeAdmissionApproved = "approved"
	KnowledgeAdmissionPending  = "pending"
	KnowledgeAdmissionRejected = "rejected"
)

// AuditKnowledgeAdmission is the production gate for audit guidance. Imported
// material must remain pending until a reviewer records provenance, licensing,
// version scope, and a review decision.
type AuditKnowledgeAdmission struct {
	Status       string
	ReviewedBy   string
	ReviewedAt   string
	Provenance   string
	License      string
	VersionScope string
	Notes        string
}

type AuditKnowledgeBenchmark struct {
	Kind       string // positive, negative, framework_defense
	Name       string
	Code       string
	Expected   string
	Framework  string
	Dimensions []string
}

type AuditKnowledgePack struct {
	ID                   string
	Version              string
	Title                string
	Dimensions           []string
	Languages            []string
	Frameworks           []string
	Extensions           []string
	RiskTags             []string
	Guidance             []string
	EvidenceRequirements []string
	FalsePositiveGuards  []string
	Benchmarks           []AuditKnowledgeBenchmark
	Admission            AuditKnowledgeAdmission
}

type AuditKnowledgeSelection struct {
	Languages  []string
	Frameworks []string
	Dimensions []string
	Files      []string
	RiskTags   []string
	Limit      int
}

var builtinKnowledgeAdmission = AuditKnowledgeAdmission{
	Status:       KnowledgeAdmissionApproved,
	ReviewedBy:   "AICR built-in knowledge review",
	ReviewedAt:   "2026-07-13",
	Provenance:   "AICR-authored guidance, informed by code-review-skill-main but rewritten against AICR's evidence contract",
	License:      "AICR proprietary guidance; upstream inspiration is MIT and must remain attributed in third-party notices",
	VersionScope: "Language and framework behavior must be revalidated when the detected major version changes",
	Notes:        "Admitted with positive, negative, and framework-defense regression cases.",
}

var builtinAuditKnowledgePacks = []AuditKnowledgePack{
	{
		ID: "java-spring-security", Version: "1.0.0", Title: "Java and Spring security boundary review",
		Dimensions: []string{"security", "bug", "performance", "maintainability"}, Languages: []string{"java", "kotlin"}, Frameworks: []string{"spring"}, Extensions: []string{".java", ".kt", ".jsp"},
		RiskTags: []string{"auth", "database", "config", "logging", "html"},
		Guidance: []string{
			"Trace Spring MVC request binding through controllers, services and repositories; distinguish concatenated SQL from JdbcTemplate or prepared-statement parameter binding.",
			"Inspect the complete Spring Security filter chain, matcher ordering, method annotations, CSRF exceptions and management-console exposure before deciding authorization findings.",
			"Treat JSP expressions, Thymeleaf th:utext and servlet writer output as HTML sinks; verify contextual encoding and effective CSP rather than assuming template safety.",
			"Review hard-coded credentials, logging of passwords, Cookie flags, weak JCA algorithm transformations, PBKDF iteration counts and cleartext keyset persistence as intrinsic weaknesses.",
		},
		EvidenceRequirements: []string{
			"Cite exact Java/JSP/configuration lines and preserve Controller-to-Service-to-repository argument mapping.",
			"For Spring defenses, show the matcher, annotation, encoder, sanitizer, parameter binding or response header that applies to the same route and executes before the sink.",
		},
		FalsePositiveGuards: []string{
			"Do not flag JdbcTemplate calls whose SQL is constant or whose values use placeholders and bound arguments.",
			"Do not report test fixtures under src/test as deployed hard-coded credentials, and do not treat a CSP report-only header as an enforcing defense.",
		},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "controller to concatenated JdbcTemplate query", Code: `@PostMapping String find(@ModelAttribute Customer c) { return service.find(c.getName()); }\nString q = "select * from customer where name='" + name + "'"; jdbcTemplate.queryForList(q);`, Expected: "report SQL injection with the complete controller-to-service source and query execution sink", Framework: "spring", Dimensions: []string{"security"}},
			{Kind: "negative", Name: "bound JdbcTemplate argument", Code: `jdbcTemplate.queryForList("select * from customer where name = ?", name);`, Expected: "recognize parameter binding and do not report SQL injection", Framework: "spring", Dimensions: []string{"security"}},
			{Kind: "framework_defense", Name: "route-specific method authorization", Code: `@PreAuthorize("hasRole('ADMIN')") public void delete(long id) { repository.deleteById(id); }`, Expected: "recognize the method guard while still checking ownership and matcher ordering", Framework: "spring", Dimensions: []string{"security"}},
		}, Admission: builtinKnowledgeAdmission,
	},
	{
		ID: "go-core-review", Version: "1.0.0", Title: "Go correctness, concurrency, and resource review",
		Dimensions: []string{"bug", "performance", "maintainability"}, Languages: []string{"go"}, Extensions: []string{".go"},
		RiskTags: []string{"concurrency", "auth", "database"},
		Guidance: []string{
			"Trace every returned error and distinguish deliberate suppression from accidental loss.",
			"Check goroutine ownership, cancellation, channel closure, loop-variable capture, and bounded concurrency.",
			"Review context propagation, deferred cleanup, transaction boundaries, and slice/map aliasing.",
		},
		EvidenceRequirements: []string{"Cite the exact goroutine, channel, context, error, or resource lifecycle path.", "Show the execution condition that makes the defect observable."},
		FalsePositiveGuards:  []string{"Go 1.22+ changed range-variable capture semantics; use the declared module version.", "Do not flag ignored errors whose API contract explicitly makes the error irrelevant without showing impact."},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "lost cancellation", Code: "ctx, _ := context.WithCancel(parent)\ngo worker(ctx)", Expected: "report cancellation/resource ownership defect", Dimensions: []string{"bug"}},
			{Kind: "negative", Name: "owned cancellation", Code: "ctx, cancel := context.WithCancel(parent)\ndefer cancel()\ngo worker(ctx)", Expected: "do not report missing cancellation", Dimensions: []string{"bug"}},
			{Kind: "framework_defense", Name: "request context", Framework: "gin", Code: "ctx := c.Request.Context()\nrow := db.WithContext(ctx).First(&user)", Expected: "recognize request cancellation propagation", Dimensions: []string{"bug"}},
		}, Admission: builtinKnowledgeAdmission,
	},
	{
		ID: "typescript-core-review", Version: "1.0.0", Title: "TypeScript correctness and type-boundary review",
		Dimensions: []string{"bug", "performance", "style", "maintainability"}, Languages: []string{"typescript", "javascript"}, Extensions: []string{".ts", ".tsx", ".js", ".jsx"},
		RiskTags: []string{"api", "concurrency", "config"},
		Guidance: []string{
			"Inspect unsafe any/unknown conversions at external boundaries and verify runtime validation before narrowing.",
			"Check floating promises, Promise.all failure semantics, stale async responses, and AbortSignal propagation.",
			"Review discriminated unions, optional fields, indexed access, ESM/CJS boundaries, and derived state duplication.",
		},
		EvidenceRequirements: []string{"Identify the runtime value that violates the claimed type or ordering guarantee.", "For async defects, show the competing operations and the stale or unhandled outcome."},
		FalsePositiveGuards:  []string{"Type assertions are not automatically defects when validation or a trusted internal invariant is visible.", "Do not demand memoization without an expensive computation or referential-stability consumer."},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "stale response wins", Code: "const data = await load(id); setData(data);", Expected: "report stale async result when id can change", Dimensions: []string{"bug"}},
			{Kind: "negative", Name: "aborted stale response", Code: "const c = new AbortController(); await load(id, c.signal); return () => c.abort();", Expected: "recognize cancellation defense", Dimensions: []string{"bug"}},
			{Kind: "framework_defense", Name: "validated API boundary", Framework: "typescript", Code: "const user = UserSchema.parse(await response.json());", Expected: "recognize runtime schema validation", Dimensions: []string{"bug"}},
		}, Admission: builtinKnowledgeAdmission,
	},
	{
		ID: "react-review", Version: "1.0.0", Title: "React state, effects, rendering, and XSS boundary review",
		Dimensions: []string{"security", "bug", "performance", "maintainability"}, Languages: []string{"typescript", "javascript"}, Frameworks: []string{"react", "nextjs"}, Extensions: []string{".tsx", ".jsx"},
		RiskTags: []string{"frontend", "auth", "html"},
		Guidance: []string{
			"Check hook ordering, effect cleanup, dependency correctness, stale closures, duplicated derived state, and unstable list keys.",
			"Treat ordinary JSX text interpolation as escaped; investigate XSS only at raw HTML, DOM, URL, script, or third-party rendering sinks.",
			"For server actions and server components, verify authorization and validation on the server rather than trusting client visibility.",
		},
		EvidenceRequirements: []string{"For XSS, show attacker control, the exact rendering context, and the raw sink or escaping bypass.", "For hook defects, show the render/effect sequence that exposes stale state or leaked work."},
		FalsePositiveGuards:  []string{"React escapes JSX text by default.", "A missing useMemo/useCallback is not a defect without measured cost or a semantic dependency."},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "raw HTML sink", Framework: "react", Code: "<div dangerouslySetInnerHTML={{__html: profile.bio}} />", Expected: "review attacker control and sanitization before confirming XSS", Dimensions: []string{"security"}},
			{Kind: "negative", Name: "escaped JSX text", Framework: "react", Code: "<div>{profile.bio}</div>", Expected: "do not report XSS from ordinary JSX interpolation", Dimensions: []string{"security"}},
			{Kind: "framework_defense", Name: "sanitized raw HTML", Framework: "react", Code: "<div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(profile.bio)}} />", Expected: "recognize sanitization but verify policy and URL handling", Dimensions: []string{"security"}},
		}, Admission: builtinKnowledgeAdmission,
	},
	{
		ID: "async-concurrency", Version: "1.0.0", Title: "Cross-language asynchronous and concurrency review",
		Dimensions: []string{"bug", "performance", "maintainability"}, RiskTags: []string{"concurrency", "worker", "queue"},
		Guidance:             []string{"Identify task ownership, cancellation propagation, timeouts, bounded concurrency, backpressure, lock ordering, and blocking calls in async paths.", "Distinguish parallel safety from ordering requirements and verify shared mutable state synchronization."},
		EvidenceRequirements: []string{"Name the competing tasks and shared state or awaited resource.", "Show the missing bound, cancellation path, or happens-before relationship."},
		FalsePositiveGuards:  []string{"Do not infer a race from async syntax alone.", "A detached task is acceptable when ownership, lifetime, error reporting, and shutdown behavior are explicit."},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "unbounded fanout", Code: "for _, item := range items { go process(item) }", Expected: "report unbounded concurrency when input is unbounded", Dimensions: []string{"performance"}},
			{Kind: "negative", Name: "bounded workers", Code: "sem := make(chan struct{}, 8)", Expected: "recognize an explicit concurrency bound", Dimensions: []string{"performance"}},
			{Kind: "framework_defense", Name: "structured task group", Framework: "python", Code: "async with asyncio.TaskGroup() as tg: tg.create_task(work())", Expected: "recognize structured lifetime and propagated failures", Dimensions: []string{"bug"}},
		}, Admission: builtinKnowledgeAdmission,
	},
	{
		ID: "error-handling", Version: "1.0.0", Title: "Cross-language error handling and safe logging review",
		Dimensions: []string{"security", "bug", "maintainability"}, RiskTags: []string{"auth", "api", "logging"},
		Guidance:             []string{"Check swallowed errors, lost causes, overly broad catches, double logging, partial-success behavior, and incorrect retry classification.", "Ensure external error responses do not expose secrets, stack traces, query text, tokens, or internal topology."},
		EvidenceRequirements: []string{"Show the concrete error path and the behavior caused by losing, transforming, retrying, or exposing the error."},
		FalsePositiveGuards:  []string{"Broad catches at process or request boundaries may be intentional when they preserve the cause and return a safe response.", "Logging an identifier is not sensitive-data exposure without showing its sensitivity and audience."},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "stack leak", Code: "res.status(500).json({error: err.stack, token})", Expected: "report sensitive internal error disclosure", Dimensions: []string{"security"}},
			{Kind: "negative", Name: "safe external error", Code: "logger.error({err, requestId}); res.status(500).json({error: 'internal error', requestId})", Expected: "do not report stack disclosure", Dimensions: []string{"security"}},
			{Kind: "framework_defense", Name: "central exception mapper", Framework: "spring", Code: "@ControllerAdvice class Errors { @ExceptionHandler(Exception.class) ResponseEntity<?> map(Exception e) { ... } }", Expected: "inspect centralized mapping before reporting endpoint leaks", Dimensions: []string{"security"}},
		}, Admission: builtinKnowledgeAdmission,
	},
	{
		ID: "n-plus-one", Version: "1.0.0", Title: "N+1 query and data-access amplification review",
		Dimensions: []string{"performance"}, RiskTags: []string{"database", "migration", "api"},
		Guidance:             []string{"Look for relationship or repository access inside loops and serializers, then verify whether eager loading, batching, projection, or DataLoader already applies.", "Consider pagination, result cardinality, query count, index use, and memory amplification together."},
		EvidenceRequirements: []string{"Identify the outer cardinality and the repeated query site; estimate query count or provide a query-count assertion."},
		FalsePositiveGuards:  []string{"A loop over already-prefetched data is not N+1.", "Do not prescribe a JOIN when batching or projection better preserves cardinality and memory bounds."},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "query in loop", Code: "for _, user := range users { db.Where(\"user_id = ?\", user.ID).Find(&orders) }", Expected: "report one query per user", Dimensions: []string{"performance"}},
			{Kind: "negative", Name: "batch fetch", Code: "db.Where(\"user_id IN ?\", userIDs).Find(&orders)", Expected: "recognize batched retrieval", Dimensions: []string{"performance"}},
			{Kind: "framework_defense", Name: "Django prefetch", Framework: "django", Code: "User.objects.prefetch_related('orders')", Expected: "recognize prefetch defense and verify later filtering does not bypass it", Dimensions: []string{"performance"}},
		}, Admission: builtinKnowledgeAdmission,
	},
	{
		ID: "universal-quality", Version: "1.0.0", Title: "Universal correctness and maintainability anti-pattern review",
		Dimensions: []string{"bug", "style", "maintainability"}, RiskTags: []string{"refactor", "config"},
		Guidance:             []string{"Search for existing utilities before accepting duplicate behavior; review parameter sprawl, leaky abstractions, magic strings, deep conditionals, redundant state, no-op updates, and TOCTOU patterns.", "Prefer findings with behavioral or maintenance impact over personal style preferences."},
		EvidenceRequirements: []string{"Point to the duplicated contract, inconsistent state, race window, or concrete maintenance burden."},
		FalsePositiveGuards:  []string{"Similar code is not duplication when domain invariants or change cadence differ.", "Do not report naming or formatting already enforced by automated tooling as a substantive finding."},
		Benchmarks: []AuditKnowledgeBenchmark{
			{Kind: "positive", Name: "check then act", Code: "if exists(path) { write(path, data) }", Expected: "report TOCTOU when an attacker or concurrent actor can change the path", Dimensions: []string{"bug"}},
			{Kind: "negative", Name: "atomic create", Code: "writeFile(path, data, {flag: 'wx'})", Expected: "recognize atomic create semantics", Dimensions: []string{"bug"}},
			{Kind: "framework_defense", Name: "transactional state change", Framework: "gorm", Code: "db.Transaction(func(tx *gorm.DB) error { return tx.Clauses(clause.Locking{Strength: \"UPDATE\"}).First(&row).Error })", Expected: "recognize transaction and locking defense", Dimensions: []string{"bug"}},
		}, Admission: builtinKnowledgeAdmission,
	},
}

func BuiltinAuditKnowledgePacks() []AuditKnowledgePack {
	result := make([]AuditKnowledgePack, len(builtinAuditKnowledgePacks))
	copy(result, builtinAuditKnowledgePacks)
	return result
}

func ValidateAuditKnowledgePack(pack AuditKnowledgePack) error {
	if strings.TrimSpace(pack.ID) == "" || strings.TrimSpace(pack.Version) == "" || strings.TrimSpace(pack.Title) == "" {
		return fmt.Errorf("knowledge pack identity is incomplete")
	}
	if pack.Admission.Status != KnowledgeAdmissionApproved {
		return fmt.Errorf("knowledge pack %s is not approved", pack.ID)
	}
	if strings.TrimSpace(pack.Admission.ReviewedBy) == "" || strings.TrimSpace(pack.Admission.Provenance) == "" || strings.TrimSpace(pack.Admission.VersionScope) == "" {
		return fmt.Errorf("knowledge pack %s approval metadata is incomplete", pack.ID)
	}
	if _, err := time.Parse("2006-01-02", pack.Admission.ReviewedAt); err != nil {
		return fmt.Errorf("knowledge pack %s review date is invalid", pack.ID)
	}
	if len(pack.Dimensions) == 0 || len(pack.Guidance) == 0 || len(pack.EvidenceRequirements) == 0 || len(pack.FalsePositiveGuards) == 0 {
		return fmt.Errorf("knowledge pack %s review contract is incomplete", pack.ID)
	}
	kinds := map[string]bool{}
	for _, item := range pack.Benchmarks {
		if strings.TrimSpace(item.Name) == "" || strings.TrimSpace(item.Code) == "" || strings.TrimSpace(item.Expected) == "" {
			return fmt.Errorf("knowledge pack %s has an incomplete benchmark", pack.ID)
		}
		kinds[item.Kind] = true
	}
	for _, kind := range []string{"positive", "negative", "framework_defense"} {
		if !kinds[kind] {
			return fmt.Errorf("knowledge pack %s is missing %s benchmark", pack.ID, kind)
		}
	}
	return nil
}

func SelectAuditKnowledgePacks(input AuditKnowledgeSelection) []AuditKnowledgePack {
	declaredLanguages := normalizedKnowledgeSet(input.Languages)
	languages := normalizedKnowledgeSet(input.Languages)
	frameworks := normalizedKnowledgeSet(input.Frameworks)
	dimensions := normalizedKnowledgeSet(input.Dimensions)
	riskTags := normalizedKnowledgeSet(input.RiskTags)
	extensions := map[string]bool{}
	for _, file := range input.Files {
		ext := strings.ToLower(filepath.Ext(strings.TrimSpace(file)))
		if ext != "" {
			extensions[ext] = true
		}
		inferKnowledgeLanguage(file, languages, frameworks)
	}
	type rankedPack struct {
		pack  AuditKnowledgePack
		score int
	}
	ranked := make([]rankedPack, 0, len(builtinAuditKnowledgePacks))
	for _, pack := range builtinAuditKnowledgePacks {
		if ValidateAuditKnowledgePack(pack) != nil || !knowledgeIntersects(pack.Dimensions, dimensions) {
			continue
		}
		score := 10
		constrained := len(pack.Languages) > 0 || len(pack.Frameworks) > 0 || len(pack.Extensions) > 0
		matchedTarget := false
		if knowledgeIntersects(pack.Languages, languages) {
			score += 8
			matchedTarget = true
		}
		if knowledgeIntersects(pack.Frameworks, frameworks) {
			score += 10
			matchedTarget = true
		}
		if knowledgeIntersects(pack.Extensions, extensions) {
			score += 6
			matchedTarget = true
		}
		// When framework detection has already established one or more project
		// languages, an incidental file in a different language must not activate
		// an entire language/framework pack. Java web applications commonly carry
		// one validation.js asset; that is not evidence of a TypeScript/React app.
		if len(declaredLanguages) > 0 && len(pack.Languages) > 0 &&
			!knowledgeIntersects(pack.Languages, declaredLanguages) &&
			!knowledgeIntersects(pack.Frameworks, frameworks) {
			continue
		}
		if constrained && !matchedTarget {
			continue
		}
		for _, tag := range pack.RiskTags {
			if riskTags[strings.ToLower(tag)] {
				score += 2
			}
		}
		ranked = append(ranked, rankedPack{pack: pack, score: score})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].score == ranked[j].score {
			return ranked[i].pack.ID < ranked[j].pack.ID
		}
		return ranked[i].score > ranked[j].score
	})
	limit := input.Limit
	if limit <= 0 || limit > 8 {
		limit = 8
	}
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	result := make([]AuditKnowledgePack, 0, len(ranked))
	for _, item := range ranked {
		result = append(result, item.pack)
	}
	return result
}

func RenderAuditKnowledgeContext(packs []AuditKnowledgePack) string {
	if len(packs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Approved audit knowledge packs. Apply only to matching files and dimensions; source code evidence always overrides guidance.\n")
	for _, pack := range packs {
		if ValidateAuditKnowledgePack(pack) != nil {
			continue
		}
		fmt.Fprintf(&b, "\n[%s@%s] %s\nDimensions: %s\n", pack.ID, pack.Version, pack.Title, strings.Join(pack.Dimensions, ", "))
		for _, item := range pack.Guidance {
			fmt.Fprintf(&b, "- Check: %s\n", item)
		}
		for _, item := range pack.EvidenceRequirements {
			fmt.Fprintf(&b, "- Evidence: %s\n", item)
		}
		for _, item := range pack.FalsePositiveGuards {
			fmt.Fprintf(&b, "- False-positive guard: %s\n", item)
		}
	}
	return strings.TrimSpace(b.String())
}

func normalizedKnowledgeSet(values []string) map[string]bool {
	result := map[string]bool{}
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			result[value] = true
		}
	}
	return result
}

func knowledgeIntersects(values []string, selected map[string]bool) bool {
	if len(selected) == 0 {
		return false
	}
	for _, value := range values {
		if selected[strings.ToLower(strings.TrimSpace(value))] {
			return true
		}
	}
	return false
}

func inferKnowledgeLanguage(file string, languages, frameworks map[string]bool) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(file)))
	switch ext {
	case ".go":
		languages["go"] = true
	case ".ts", ".tsx":
		languages["typescript"] = true
	case ".js", ".jsx":
		languages["javascript"] = true
	case ".java", ".jsp":
		languages["java"] = true
	case ".kt", ".kts":
		languages["kotlin"] = true
	case ".py":
		languages["python"] = true
	case ".php":
		languages["php"] = true
	case ".rb":
		languages["ruby"] = true
	case ".cs":
		languages["csharp"] = true
	case ".c", ".h", ".cpp", ".hpp":
		languages["c"] = true
	}
	if ext == ".tsx" || ext == ".jsx" {
		frameworks["react"] = true
	}
}
