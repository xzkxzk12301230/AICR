package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
)

func sourceMapCandidate() models.Finding {
	return models.Finding{FilePath: "vendor/luckysheet.umd.js.map", LineNumber: 4, Title: "疑似凭据泄露", Category: "敏感信息泄露", Scanner: "trufflehog", Severity: "high", CodeSnippet: "Box detector hit", FunctionCode: strings.Repeat(`{"sourcesContent":["function f(a,b,c){call(a);}"]}`, 20000), EvidenceJSON: `{"tool":"trufflehog","finding_type":"secret","rule_id":"Box"}`, VerificationStatus: "needs_review"}
}

func TestSourceMapCandidateKeepsToolEvidenceWithoutInventedFlow(t *testing.T) {
	f := sourceMapCandidate()
	got := normalizeCandidateFindings(nil, []models.Finding{f})
	if len(got) != 1 {
		t.Fatalf("source map secret was dropped: %d", len(got))
	}
	x := PrepareFindingForDetail(got[0])
	if x.FilePath != f.FilePath || x.LineNumber != 4 || !strings.Contains(x.EvidenceJSON, "Box") || x.CodeSnippet != f.CodeSnippet || x.FunctionName != "" || x.ChainNodes != "[]" || len(x.FunctionCode) > candidateExcerptBytes {
		t.Fatalf("data evidence became taint/function evidence: %+v", x)
	}
	if !strings.Contains(x.FindingMetadata, "normalization_resource_guard") {
		t.Fatal("large original size/hash not recorded")
	}
	if x.VerificationStatus == "confirmed" || x.VerificationStatus == "rejected" {
		t.Fatal("size guard invented a verdict")
	}
}

func TestBoundedToolSourceLineHandlesHugeLineAndColumn(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bundle.js.map")
	large := strings.Repeat("x", 2<<20)
	if err := os.WriteFile(file, []byte("first\n"+large+"MARKER\nlast"), 0600); err != nil {
		t.Fatal(err)
	}
	got, complete := boundedToolSourceLine(file, 2, len(large)+1)
	if complete || !strings.Contains(got, "MARKER") || len(got) > candidateExcerptBytes {
		t.Fatalf("wrong long-line slice: bytes=%d complete=%v", len(got), complete)
	}
	got, complete = boundedToolSourceLine(file, 3, 1)
	if got != "last" || !complete {
		t.Fatalf("failed to stream past long line: %q %v", got, complete)
	}
	f := modelFindingFromExternalTool(&models.ScanTask{}, filepath.Dir(file), sandbox.ToolScanResult{Tool: "trufflehog"}, sandbox.ToolFinding{Tool: "trufflehog", FilePath: filepath.Base(file), RuleID: "Box", LineNumber: 2})
	if len(f.FunctionCode) > candidateExcerptBytes || len(f.CodeSnippet) > candidateExcerptBytes || f.VerificationStatus == "not_required" {
		t.Fatalf("truncated context promoted as exact secret evidence: sizes=%d/%d status=%s", len(f.FunctionCode), len(f.CodeSnippet), f.VerificationStatus)
	}
	f = RestoreToolFindingPresentation(normalizeCandidateFindings(nil, []models.Finding{f})[0])
	if f.VerificationStatus == "not_required" || findingHasStableSecretToolEvidence(f) || bypassesLLMChainVerification(f) {
		t.Fatal("truncated secret escaped review after normalization/restoration")
	}
}

func TestSourceFlowResourceGuardAndParameterLimit(t *testing.T) {
	f := models.Finding{FilePath: "src/Main.java", FunctionCode: strings.Repeat("run(a,b);", 10000), CodeSnippet: "dangerous(input);", Scanner: "semgrep"}
	got := guardCandidateResources(f)
	if len(got.FunctionCode) > candidateCodeBytes+200 || !findingNeedsSourceFlow(got) {
		t.Fatal("ordinary source was dropped rather than bounded")
	}
	if inferredParameterNames("function f("+strings.Repeat("a,", 100000)+")") != nil {
		t.Fatal("unbounded parameter enumeration")
	}
	if n := inferFunctionChainNodes(f.FunctionCode, 1, f.FilePath, 1); len(n) != 0 {
		t.Fatal("oversized function still enters inferred flow")
	}
	first, _ := json.Marshal(got)
	second, _ := json.Marshal(guardCandidateResources(got))
	if string(first) != string(second) || len(got.FunctionCode) > candidateCodeBytes {
		t.Fatal("resource guard is not strictly bounded/idempotent")
	}
}

func TestNormalizationResumeUsesContentNotPositionAndKeepsFilteredEntries(t *testing.T) {
	task := &models.ScanTask{Base: models.Base{ID: "task"}}
	a := sourceMapCandidate()
	a.FunctionCode = "bounded"
	a.FilePath = "a.map"
	b := a
	b.FilePath = "b.map"
	filtered := models.Finding{}
	var saved []normalizedCandidateEntry
	first, _, err := normalizeCandidatesWithCache(context.Background(), task, []models.Finding{a, b, filtered}, nil, nil, func(entries []normalizedCandidateEntry) error { saved = append(saved, entries...); return nil })
	if err != nil || len(first) != 2 || len(saved) != 3 {
		t.Fatalf("first pass: results=%d entries=%d err=%v", len(first), len(saved), err)
	}
	cache := map[string]normalizedCandidateEntry{}
	acceptNormalizationCheckpoint(cache, normalizationCheckpoint{Version: normalizationCheckpointVersion, Scope: "scope", Entries: saved}, "scope")
	b.ID = "new-runtime-id"
	b.CreatedAt = time.Now()
	second, reused, err := normalizeCandidatesWithCache(context.Background(), task, []models.Finding{filtered, b, a}, cache, nil, func([]normalizedCandidateEntry) error { t.Fatal("cached inputs written again"); return nil })
	if err != nil || reused != 3 || len(second) != 2 || second[0].FilePath != "b.map" {
		t.Fatalf("reorder lost checkpoint: reused=%d out=%d err=%v", reused, len(second), err)
	}
	a.CodeSnippet = "changed evidence"
	_, reused, err = normalizeCandidatesWithCache(context.Background(), task, []models.Finding{a}, cache, nil, nil)
	if err != nil || reused != 0 {
		t.Fatal("changed evidence reused stale result")
	}
	for _, state := range []normalizationCheckpoint{{Version: "old", Scope: "scope", Entries: saved}, {Version: normalizationCheckpointVersion, Scope: "other", Entries: saved}, {Version: normalizationCheckpointVersion, Scope: "scope", Entries: []normalizedCandidateEntry{{Key: saved[0].Key, Done: false}}}} {
		c := map[string]normalizedCandidateEntry{}
		acceptNormalizationCheckpoint(c, state, "scope")
		if len(c) != 0 {
			t.Fatal("stale/in-flight checkpoint accepted")
		}
	}
}

func TestNormalizationCancellationDoesNotMarkRemainingInputsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	saves := 0
	out, _, err := normalizeCandidatesWithCache(ctx, nil, []models.Finding{sourceMapCandidate()}, nil, nil, func([]normalizedCandidateEntry) error { saves++; return nil })
	if !errors.Is(err, context.Canceled) || len(out) != 0 || saves != 0 {
		t.Fatal("cancelled work checkpointed")
	}
	_, _, err = normalizeCandidatesWithCache(context.Background(), nil, []models.Finding{{}}, nil, nil, func([]normalizedCandidateEntry) error { return errors.New("write failed") })
	if err == nil {
		t.Fatal("checkpoint callback failure swallowed")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	out, _, err = normalizeCandidatesWithCache(ctx, nil, []models.Finding{sourceMapCandidate()}, nil, func(int) { cancel() }, nil)
	if !errors.Is(err, context.Canceled) || len(out) != 0 {
		t.Fatal("cancellation at candidate boundary ignored")
	}
}

func TestNormalizationResumeIgnoresWholeToolLogOrderButKeepsCurrentTrace(t *testing.T) {
	f := sourceMapCandidate()
	f.FunctionCode = ""
	f.EvidenceJSON = `{"tool":"trufflehog","finding_type":"secret","rule_id":"Box","raw_output":"old run: a,b"}`
	cache := map[string]normalizedCandidateEntry{}
	_, _, err := normalizeCandidatesWithCache(context.Background(), nil, []models.Finding{f}, nil, nil, func(entries []normalizedCandidateEntry) error {
		for _, entry := range entries {
			cache[entry.Key] = entry
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.EvidenceJSON = `{"tool":"trufflehog","finding_type":"secret","rule_id":"Box","raw_output":"new run: b,a"}`
	out, reused, err := normalizeCandidatesWithCache(context.Background(), nil, []models.Finding{f}, cache, nil, nil)
	if err != nil || reused != 1 || len(out) != 1 || out[0].EvidenceJSON != f.EvidenceJSON {
		t.Fatal("volatile tool trace prevented reuse or stale trace was restored")
	}
	f.EvidenceJSON = `{"tool":"trufflehog","finding_type":"secret","rule_id":"different-rule","raw_output":"new run: b,a"}`
	_, reused, err = normalizeCandidatesWithCache(context.Background(), nil, []models.Finding{f}, cache, nil, nil)
	if err != nil || reused != 0 {
		t.Fatal("different structured tool evidence reused")
	}
}

func TestRelatedAuthorizationCandidatesDoNotInheritDifferentScopeVerdict(t *testing.T) {
	specific := models.Finding{FilePath: "Security.java", LineNumber: 53, Title: "H2 数据库控制台未授权暴露", CodeSnippet: `antMatchers("/h2-console/**").permitAll()`, VerificationStatus: "confirmed"}
	broad := specific
	broad.Title = "缺少授权检查"
	broad.VerificationStatus = "needs_review"
	broad.Description = "检查其他业务方法的权限"
	got := relateOverlappingAuthorizationCandidates([]models.Finding{specific, broad})
	if len(got) != 2 || got[1].VerificationStatus != "needs_review" || !strings.Contains(got[1].FindingMetadata, "related_source_finding") {
		t.Fatal("broader candidate silently confirmed/dropped")
	}
	broad.Description = "/h2-console/** 可被未认证用户访问"
	got = relateOverlappingAuthorizationCandidates([]models.Finding{specific, broad})
	if len(got) != 1 || !strings.Contains(got[0].FindingMetadata, "equivalent_authorization_candidate") {
		t.Fatal("exact duplicate not retained as auditable alias")
	}
	broad.Description = "/h2-console-admin/** 可被未认证用户访问"
	if len(relateOverlappingAuthorizationCandidates([]models.Finding{specific, broad})) != 2 {
		t.Fatal("route prefix mistaken for identical route")
	}
	broad.Description = "/* 和 /h2-console/** 均允许访问"
	if len(relateOverlappingAuthorizationCandidates([]models.Finding{specific, broad})) != 2 {
		t.Fatal("different route scopes collapsed")
	}
	broad.FilePath = "other/Security.java"
	got = relateOverlappingAuthorizationCandidates([]models.Finding{specific, broad})
	if strings.Contains(got[1].FindingMetadata, "related_source_finding") {
		t.Fatal("cross-module association")
	}
}

func TestMissingEvidencePathUsesRealDeclarationOrModuleContext(t *testing.T) {
	root, paths, index := semanticFixture(t, map[string]string{
		"module/src/main/java/WebSecurityConfig.java":  `class WebSecurityConfig { void configure() { permitAll(); } }`,
		"module/src/main/java/GreetingController.java": `class GreetingController { String hello() { return "hello"; } }`,
		"module/src/main/resources/application.yml":    "spring:\n  h2:\n    console:\n      enabled: true\n",
		"other/src/main/resources/application.yml":     "unrelated: true",
	})
	r := newRepositoryEvidenceResolver(root, paths, index)
	f := ai.FindingInput{FilePath: "module/src/main/java/WebSecurityConfig.java", LineNumber: 1}
	got := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "guessed/GreetingController.java", Symbol: "GreetingController"}})
	if !got.Complete || len(got.Feedback) == 0 || len(got.References) == 0 {
		t.Fatalf("exact real declaration not recovered: %+v", got)
	}
	got = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "module/src/main/java/H2ConsoleController.java", Symbol: "H2ConsoleController"}})
	if got.Complete || len(got.Feedback) == 0 {
		t.Fatal("absent controller considered proof of safety")
	}
	configFound := false
	for _, ref := range got.References {
		if strings.HasPrefix(ref.FilePath, "other/") {
			t.Fatal("unrelated module evidence leaked")
		}
		if strings.Contains(ref.FilePath, "application.yml") {
			configFound = true
		}
	}
	if !configFound {
		t.Fatal("framework config not supplied for corrective review")
	}
}

func TestNormalizationScopeInvalidatesSourceAndSettings(t *testing.T) {
	task := &models.ScanTask{SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("a", 64) + `"}}`}
	before := normalizationScope(task)
	task.SnapshotJSON = `{"source":{"fingerprint":"` + strings.Repeat("b", 64) + `"}}`
	if before == "" || normalizationScope(task) == before {
		t.Fatal("source snapshot not scoped")
	}
	before = normalizationScope(task)
	task.Config = `{"output_language":"en-US"}`
	if normalizationScope(task) == before {
		t.Fatal("configuration change reused checkpoint scope")
	}
	task.SnapshotJSON = `{"source":{"fingerprint":"` + strings.Repeat("b", 64) + `","repositories":[{"fingerprint_error":"unreadable source"}]}}`
	if normalizationScope(task) != "" {
		t.Fatal("partial source fingerprint allowed checkpoint reuse")
	}
}

func TestMissingEvidencePathCanRecoverRootModuleConfiguration(t *testing.T) {
	root, paths, index := semanticFixture(t, map[string]string{
		"SecurityConfig.java": `class SecurityConfig { void configure() { permitAll(); } }`,
		"application.yml":     "spring.h2.console.enabled: true",
	})
	r := newRepositoryEvidenceResolver(root, paths, index)
	got := r.resolve(context.Background(), ai.FindingInput{FilePath: "SecurityConfig.java", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "source", FilePath: "H2ConsoleController.java"}})
	for _, ref := range got.References {
		if ref.FilePath == "application.yml" {
			return
		}
	}
	t.Fatal("root configuration omitted from inventory recovery")
}

func TestNormalizationCheckpointBatchesAreBounded(t *testing.T) {
	var inputs []models.Finding
	for i := 0; i < 12; i++ {
		f := sourceMapCandidate()
		f.FunctionCode = ""
		f.EvidenceJSON = `{"tool":"trufflehog","finding_type":"secret","raw_output":"` + strings.Repeat("x", 260000) + `"}`
		inputs = append(inputs, f)
	}
	writes := 0
	_, _, err := normalizeCandidatesWithCache(context.Background(), nil, inputs, nil, nil, func(entries []normalizedCandidateEntry) error {
		writes++
		raw, _ := json.Marshal(entries)
		if len(raw) > (1<<20)+100 {
			t.Fatalf("large checkpoint batch: %d", len(raw))
		}
		return nil
	})
	if err != nil || writes < 3 {
		t.Fatalf("checkpoint byte bound ineffective: writes=%d err=%v", writes, err)
	}
}

func BenchmarkSourceMapNormalization(b *testing.B) {
	f := sourceMapCandidate()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		normalizeCandidateFindings(nil, []models.Finding{f})
	}
}
