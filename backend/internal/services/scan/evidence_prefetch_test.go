package scan

// Regression cases recorded on 2026-10-13 (formerly evidence_prefetch_1013_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestEvidencePrefetchAddsFunctionCallerAndDefenseReferences(t *testing.T) {
	root := t.TempDir()
	files := writeTree(t, root, map[string]string{
		"src/routes.js": "const { lookup } = require('./db')\nfunction search(req, res) {\n  const rows = lookup(req.query.q)\n  res.json(rows)\n}\nmodule.exports = { search }\n",
		"src/db.js":     "function lookup(name) {\n  return pool.query(\"select * from users where name = '\" + name + \"'\")\n}\nmodule.exports = { lookup }\n",
		"app/Sec.java":  "@EnableWebSecurity\npublic class Sec {\n  SecurityFilterChain chain(HttpSecurity http) { return http.build(); }\n}\n",
	})
	index := buildRepositorySemanticIndex(context.Background(), root, files)
	profile := buildDefenseProfile(root, files, builtinSecurityModelLibrary())
	prefetcher := newEvidencePrefetcher(root, files, newRepositoryEvidenceResolver(root, files, index), profile)

	sql := ai.FindingInput{FilePath: "src/db.js", LineNumber: 2, CWE: "CWE-89", Title: "SQL 注入"}
	prepared := prefetcher.prefetch(context.Background(), []ai.FindingInput{sql})[0]
	if prepared.RepositoryEvidence == nil {
		t.Fatal("prefetch must create evidence for non-indexed languages")
	}
	kinds := map[string]ai.RepositorySourceReference{}
	for _, ref := range prepared.RepositoryEvidence.References {
		kinds[ref.Kind] = ref
	}
	if ref, ok := kinds["prefetch_function_source"]; !ok || ref.Line != 1 || !strings.Contains(ref.Code, "pool.query") {
		t.Fatalf("enclosing function must be prefetched with original lines: %+v", ref)
	}
	if ref, ok := kinds["prefetch_caller_source"]; !ok || ref.FilePath != "src/routes.js" || ref.FocusLine != 3 {
		t.Fatalf("the caller of lookup() must be prefetched: %+v", kinds)
	}
	again := prefetcher.prefetch(context.Background(), []ai.FindingInput{prepared})[0]
	if len(again.RepositoryEvidence.References) != len(prepared.RepositoryEvidence.References) {
		t.Fatal("prefetch must be idempotent across stages")
	}

	authz := ai.FindingInput{FilePath: "app/Sec.java", LineNumber: 3, CWE: "CWE-862", Title: "缺少授权"}
	prepared = prefetcher.prefetch(context.Background(), []ai.FindingInput{authz})[0]
	found := false
	for _, ref := range prepared.RepositoryEvidence.References {
		if ref.Kind == "global_defense" && ref.Symbol == "spring-security" && strings.Contains(ref.Code, "@EnableWebSecurity") {
			found = true
		}
	}
	if !found {
		t.Fatalf("authorization candidates must receive the located global defense: %+v", prepared.RepositoryEvidence.References)
	}
	stats := prefetcher.Stats()
	if stats["findings_enriched"] != 2 || stats["references_added"] < 3 {
		t.Fatalf("stats=%v", stats)
	}
}

func TestComposedPreparersKeepIndexEvidenceThenMerge(t *testing.T) {
	index := func(ctx context.Context, findings []ai.FindingInput) []ai.FindingInput {
		for i := range findings {
			findings[i].RepositoryEvidence = &ai.RepositoryEvidence{References: []ai.RepositorySourceReference{{Kind: "method_source", FilePath: "a.java", Line: 1, EndLine: 1, Code: "x"}}}
		}
		return findings
	}
	extra := func(ctx context.Context, findings []ai.FindingInput) []ai.FindingInput {
		for i := range findings {
			findings[i].RepositoryEvidence = mergePrefetchedReferences(findings[i].RepositoryEvidence, []ai.RepositorySourceReference{{Kind: "global_defense", FilePath: "b.java", Line: 2, EndLine: 2, Code: "y"}})
		}
		return findings
	}
	result := composeFindingEvidencePreparers(index, extra)(context.Background(), []ai.FindingInput{{}})
	if len(result[0].RepositoryEvidence.References) != 2 {
		t.Fatalf("prefetched references must be merged after index evidence: %+v", result[0].RepositoryEvidence.References)
	}
}
