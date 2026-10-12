package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
)

func TestCodeSagDefaultsAreBounded(t *testing.T) {
	t.Setenv("AICR_CODE_SAG_MAX_FILES", "")
	t.Setenv("AICR_CODE_SAG_MAX_RELATIONS", "")
	t.Setenv("AICR_CODE_SAG_MAX_SEEDS_PER_FINDING", "")
	t.Setenv("AICR_CODE_SAG_MAX_RELATED_EVENTS", "")
	t.Setenv("AICR_CODE_SAG_MAX_FINDINGS", "")
	t.Setenv("AICR_CODE_SAG_TIMEOUT_SECONDS", "")

	if got := codeSagMaxFiles(); got != defaultCodeSagMaxFiles {
		t.Fatalf("codeSagMaxFiles() = %d, want %d", got, defaultCodeSagMaxFiles)
	}
	if got := codeSagMaxRelations(); got != defaultCodeSagMaxRelations {
		t.Fatalf("codeSagMaxRelations() = %d, want %d", got, defaultCodeSagMaxRelations)
	}
	if got := codeSagMaxSeedsPerFinding(); got != defaultCodeSagMaxSeeds {
		t.Fatalf("codeSagMaxSeedsPerFinding() = %d, want %d", got, defaultCodeSagMaxSeeds)
	}
	if got := codeSagMaxRelatedEvents(); got != defaultCodeSagMaxRelated {
		t.Fatalf("codeSagMaxRelatedEvents() = %d, want %d", got, defaultCodeSagMaxRelated)
	}
	if got := codeSagMaxFindings(); got != defaultCodeSagMaxFindings {
		t.Fatalf("codeSagMaxFindings() = %d, want %d", got, defaultCodeSagMaxFindings)
	}
	if got := codeSagTimeout(); got != defaultCodeSagTimeout {
		t.Fatalf("codeSagTimeout() = %s, want %s", got, defaultCodeSagTimeout)
	}
}

func TestCodeSagTimeoutIsAWholeStageBudget(t *testing.T) {
	t.Setenv("AICR_CODE_SAG_TIMEOUT_SECONDS", "1")
	ctx, cancel := newCodeSagStageContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("Code-SAG stage context has no deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 0 || remaining > time.Second {
		t.Fatalf("unexpected Code-SAG stage budget: %s", remaining)
	}
}

func TestCodeSagPartialStageIsRolledBackAtomically(t *testing.T) {
	original := []models.Finding{{Title: "SQL 注入", Description: "原始证据", Confidence: 0.7}}
	partial := append([]models.Finding(nil), original...)
	partial[0].Description = "受机器负载影响的部分 Code-SAG 增强"
	partial[0].Confidence = 0.95

	rolledBack := finalizeCodeSagStage(original, partial, false)
	if !reflect.DeepEqual(rolledBack, original) {
		t.Fatalf("timed-out Code-SAG stage leaked partial enrichment: %#v", rolledBack)
	}
	committed := finalizeCodeSagStage(original, partial, true)
	if !reflect.DeepEqual(committed, partial) {
		t.Fatalf("complete Code-SAG stage was not committed: %#v", committed)
	}
}

func TestCodeSagDossierWritesExactStructuredEvidenceNodes(t *testing.T) {
	sourceCode := "void render(HttpServletRequest request, PrintWriter out) {\n    String input = request.getParameter(\"input\");\n    out.println(input);\n}"
	source := codeSagEvent{
		ID: "source", Kind: "source", Label: "http_input", FilePath: "UnprotectedServlet.java",
		LineStart: 2, LineEnd: 2, Code: sourceCode, Metadata: map[string]string{"context_start": "1"},
	}
	sink := codeSagEvent{
		ID: "sink", Kind: "sink", Label: "xss", FilePath: "UnprotectedServlet.java",
		LineStart: 3, LineEnd: 3, Code: sourceCode, Metadata: map[string]string{"context_start": "1"},
		RiskTypes: []string{"xss"},
	}
	finding := applyCodeSagDossier(models.Finding{FilePath: "UnprotectedServlet.java"}, codeSagDossier{
		Sources: []codeSagEvent{source}, Sinks: []codeSagEvent{sink},
	})
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	if len(nodes) != 2 {
		t.Fatalf("unexpected Code-SAG chain nodes: %#v", nodes)
	}
	if nodes[0].Role != "source" || nodes[0].Name != "input" || nodes[0].Line != 2 ||
		nodes[0].Evidence != `String input = request.getParameter("input");` {
		t.Fatalf("source node did not preserve the exact source line: %#v", nodes[0])
	}
	if nodes[1].Role != "sink" || nodes[1].Line != 3 || nodes[1].Evidence != "out.println(input);" {
		t.Fatalf("sink node did not preserve the exact sink line: %#v", nodes[1])
	}
}

func TestCodeSagDossierPersistsRiskSpecificDefenseNode(t *testing.T) {
	code := `void render(HttpServletResponse response, PrintWriter out, String input) {
    response.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'");
    out.println(input);
}`
	defense := codeSagEvent{
		ID: "defense", Kind: "defense", Label: "content_security_policy", FilePath: "CSPServlet.java",
		LineStart: 2, LineEnd: 2, Code: code, Metadata: map[string]string{"context_start": "1"},
		RiskTypes: []string{"xss"},
	}
	finding := applyCodeSagDossier(models.Finding{FilePath: "CSPServlet.java"}, codeSagDossier{Defenses: []codeSagEvent{defense}})
	nodes := modelChainNodesToAgent(finding.ChainNodes)
	if len(nodes) != 1 || nodes[0].Role != "defense" || nodes[0].Line != 2 || !strings.Contains(nodes[0].Evidence, "Content-Security-Policy") {
		t.Fatalf("Code-SAG defense was not persisted as exact structured evidence: %#v", nodes)
	}
}

func TestCodeSagFocusCoversAllTaintTaxonomies(t *testing.T) {
	tests := []struct {
		cwe  string
		risk string
	}{
		{"CWE-943", "nosql_injection"},
		{"CWE-90", "ldap_injection"},
		{"CWE-643", "xpath_injection"},
		{"CWE-94", "code_injection"},
		{"CWE-113", "response_splitting"},
		{"CWE-117", "log_injection"},
		{"CWE-434", "file_upload"},
		{"CWE-1336", "template_injection"},
	}
	for _, test := range tests {
		finding := models.Finding{Title: test.cwe, Category: test.cwe, CWE: test.cwe, Scanner: "ai_llm", FilePath: "Demo.java"}
		if focus := codeSagFindingFocus(finding); !focus[test.risk] {
			t.Errorf("%s did not map to Code-SAG risk %s: %#v", test.cwe, test.risk, focus)
		}
	}
}

func TestCodeSagDoesNotMistakeSensitiveParameterNameForSecretFinding(t *testing.T) {
	finding := models.Finding{
		Title: "SQL 注入", Category: "SQL 注入", CWE: "CWE-89", FilePath: "LoginDao.java",
		Description: "password 参数被拼接到 SQL 查询", Scanner: "semgrep",
	}
	if !codeSagRequiresVerification(finding) {
		t.Fatal("SQL injection was excluded merely because its parameter was named password")
	}
	secret := models.Finding{
		Title: "硬编码凭据", Category: "敏感信息泄露", CWE: "CWE-798", FilePath: "Config.java",
		Description: "hard-coded password", Scanner: "gitleaks",
	}
	if codeSagRequiresVerification(secret) {
		t.Fatal("dedicated secret finding escaped into the Code-SAG taint pipeline")
	}
}

func TestLocalCodeSagDossierUsesExactFindingFileOnly(t *testing.T) {
	source := testCodeSagEvent("source", "source", "target.java", "http_input", []string{"http_input"})
	source.LineStart = 10
	sink := testCodeSagEvent("sink", "sink", "target.java", "xss", []string{"xss"})
	sink.LineStart = 12
	unrelated := testCodeSagEvent("other", "sink", "other.java", "sql_injection", []string{"sql_injection"})
	index := newCodeSagGraphIndex(codeSagGraph{Events: []codeSagEvent{source, sink, unrelated}})
	finding := models.Finding{Title: "跨站脚本攻击", Category: "跨站脚本攻击", CWE: "CWE-79", FilePath: "target.java", LineNumber: 12}
	dossier, ok := localCodeSagDossier(index, finding, "target.java")
	if !ok || len(dossier.Sinks) != 1 || dossier.Sinks[0].FilePath != "target.java" {
		t.Fatalf("targeted local dossier was not scoped to the finding file: ok=%v dossier=%#v", ok, dossier)
	}
	for _, event := range dossier.RelatedEvents {
		if event.FilePath != "target.java" {
			t.Fatalf("local fallback crossed into an unrelated file: %#v", event)
		}
	}
}

func TestCodeSagFocusDoesNotMatchFindingWordsWithoutGraphEvidence(t *testing.T) {
	finding := models.Finding{Title: "SQL injection", Category: "SQL injection", CWE: "CWE-89", FilePath: "target.java"}
	events := []codeSagEvent{testCodeSagEvent("xss", "sink", "target.java", "xss", []string{"xss"})}
	if codeSagRelatedMatchesFocus(events, codeSagFindingFocus(finding), finding) {
		t.Fatal("SQL words from the finding itself matched an unrelated XSS graph slice")
	}
}

func TestCodeSagReasonSummaryIsStable(t *testing.T) {
	got := codeSagReasonSummary(map[string]int{"enriched": 2, "no_reachable_seed": 4, "ignored": 0})
	if got != "enriched=2,no_reachable_seed=4" {
		t.Fatalf("unstable outcome summary: %q", got)
	}
}

func TestCodeSagVerificationSelectionIsStableAndSeverityFirst(t *testing.T) {
	findings := []models.Finding{
		{Title: "low-b", Category: "xss", FilePath: "b.js", LineNumber: 2, Severity: "low"},
		{Title: "high", Category: "sql injection", FilePath: "z.java", LineNumber: 9, Severity: "high"},
		{Title: "low-a", Category: "xss", FilePath: "a.js", LineNumber: 1, Severity: "low"},
	}
	indices := codeSagVerificationIndices(findings)
	if len(indices) != 3 {
		t.Fatalf("selected %d findings, want 3", len(indices))
	}
	selected := codeSagFindingsAtIndices(findings, indices)
	if selected[0].Title != "high" || selected[1].Title != "low-a" || selected[2].Title != "low-b" {
		t.Fatalf("unstable verification order: %#v", selected)
	}
}

func TestCodeSagVerificationSelectionPrefersStableGraphFiles(t *testing.T) {
	findings := []models.Finding{
		{Title: "critical outside graph", Category: "xss", FilePath: "outside.js", LineNumber: 1, Severity: "critical"},
		{Title: "high inside graph", Category: "sql injection", FilePath: "inside.java", LineNumber: 2, Severity: "high"},
	}
	graph := codeSagGraph{Files: map[string]string{"inside.java": "inside.java"}}
	indices := codeSagVerificationIndicesForGraph(findings, graph)
	if len(indices) != 2 || indices[0] != 1 || indices[1] != 0 {
		t.Fatalf("graph-backed finding was not prioritized: %v", indices)
	}
}

func TestCodeSagCandidateBudgetAlwaysKeepsFindingFiles(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("File%02d.java", i)
		if err := os.WriteFile(filepath.Join(root, name), []byte("class Demo {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	files, candidates, truncated, err := codeSagCandidateFilesContext(context.Background(), root, 2, []string{"File07.java"})
	if err != nil {
		t.Fatal(err)
	}
	if candidates != 8 || !truncated || len(files) != 2 {
		t.Fatalf("unexpected selection: candidates=%d truncated=%v files=%d", candidates, truncated, len(files))
	}
	foundFocus := false
	for _, path := range files {
		if filepath.Base(path) == "File07.java" {
			foundFocus = true
		}
	}
	if !foundFocus {
		t.Fatalf("finding file was dropped by graph budget: %v", files)
	}
}

func TestCodeSagCandidateBudgetCanExpandForFindingFiles(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("File%02d.java", i)
		if err := os.WriteFile(filepath.Join(root, name), []byte("class Demo {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	files, _, truncated, err := codeSagCandidateFilesContext(context.Background(), root, 2, []string{"File02.java", "File03.java", "File04.java"})
	if err != nil {
		t.Fatal(err)
	}
	if !truncated || len(files) != 3 {
		t.Fatalf("finding files should expand the hard floor: truncated=%v files=%v", truncated, files)
	}
}

func TestCodeSagIndexScopesAndCachesSeedExpansion(t *testing.T) {
	entryA := testCodeSagEvent("entry-a", "entry", "a.java", "spring_route", []string{"spring_route"})
	sinkA := testCodeSagEvent("sink-a", "sink", "a.java", "sql_injection", []string{"sql_injection"})
	entryB := testCodeSagEvent("entry-b", "entry", "b.java", "spring_route", []string{"spring_route"})
	sinkB := testCodeSagEvent("sink-b", "sink", "b.java", "ssrf", []string{"ssrf"})
	graph := codeSagGraph{
		Events: []codeSagEvent{entryA, sinkA, entryB, sinkB},
		Relations: []codeSagRelation{
			{SourceID: entryA.ID, TargetID: sinkA.ID, Type: "reaches_sink"},
			{SourceID: entryB.ID, TargetID: sinkB.ID, Type: "reaches_sink"},
		},
	}
	index := newCodeSagGraphIndex(graph)
	seeds := index.candidateSeeds("a.java", 4)
	if len(seeds) != 1 || seeds[0].ID != entryA.ID {
		t.Fatalf("candidate seeds = %#v, want only %s", seeds, entryA.ID)
	}

	finding := models.Finding{FilePath: "a.java", LineNumber: 1, Title: "SQL injection", Category: "SQL injection", DataFlow: "source to SQL sink"}
	first, ok := bestCodeSagDossierContext(context.Background(), index, finding, "a.java")
	if !ok || first.Entry == nil || first.Entry.ID != entryA.ID {
		t.Fatalf("unexpected dossier: ok=%v dossier=%#v", ok, first)
	}
	_, ok = bestCodeSagDossierContext(context.Background(), index, finding, "a.java")
	if !ok || len(index.related) != 1 {
		t.Fatalf("seed expansion was not cached: ok=%v cached=%d", ok, len(index.related))
	}
}

func TestCodeSagRelationBuilderHonorsLimitAndCancellation(t *testing.T) {
	entry := testCodeSagEvent("entry", "entry", "a.java", "spring_route", nil)
	events := []codeSagEvent{entry}
	for i := 0; i < 10; i++ {
		events = append(events, testCodeSagEvent(fmt.Sprintf("sink-%d", i), "sink", "a.java", "sql_injection", []string{"sql_injection"}))
	}
	relations, truncated, err := buildCodeSagLocalRelationsContext(context.Background(), map[string][]codeSagEvent{"a.java": events}, 3)
	if err != nil || !truncated || len(relations) != 3 {
		t.Fatalf("relation limit failed: len=%d truncated=%v err=%v", len(relations), truncated, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = buildCodeSagLocalRelationsContext(ctx, map[string][]codeSagEvent{"a.java": events}, 100)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled relation build returned %v", err)
	}
}

func TestCodeSagRelationBuilderIsIndependentOfMapInsertionOrder(t *testing.T) {
	entryA := testCodeSagEvent("entry-a", "entry", "a.java", "route-a", nil)
	sinkA := testCodeSagEvent("sink-a", "sink", "a.java", "sql_injection", []string{"sql_injection"})
	entryB := testCodeSagEvent("entry-b", "entry", "b.java", "route-b", nil)
	sinkB := testCodeSagEvent("sink-b", "sink", "b.java", "ssrf", []string{"ssrf"})

	firstMap := map[string][]codeSagEvent{}
	firstMap["b.java"] = []codeSagEvent{entryB, sinkB}
	firstMap["a.java"] = []codeSagEvent{entryA, sinkA}
	secondMap := map[string][]codeSagEvent{}
	secondMap["a.java"] = []codeSagEvent{entryA, sinkA}
	secondMap["b.java"] = []codeSagEvent{entryB, sinkB}

	first, firstTruncated, firstErr := buildCodeSagLocalRelationsContext(context.Background(), firstMap, 1)
	second, secondTruncated, secondErr := buildCodeSagLocalRelationsContext(context.Background(), secondMap, 1)
	if firstErr != nil || secondErr != nil || !firstTruncated || !secondTruncated {
		t.Fatalf("unexpected relation build result: first=%v/%v second=%v/%v", firstTruncated, firstErr, secondTruncated, secondErr)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("map insertion order changed the capped relation set:\nfirst=%#v\nsecond=%#v", first, second)
	}
}

func TestCodeSagSuffixResolutionIsDeterministic(t *testing.T) {
	graph := codeSagGraph{Files: map[string]string{
		"z/src/app.go": "z",
		"a/src/app.go": "a",
	}}
	for i := 0; i < 20; i++ {
		path, ok := codeSagFindingFile(graph, "src/app.go")
		if !ok || path != "a/src/app.go" {
			t.Fatalf("suffix resolution = %q/%v, want a/src/app.go/true", path, ok)
		}
	}
}

func TestCodeSagGraphBuildHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := buildCodeSagGraphContext(ctx, t.TempDir(), 10, 4, nil, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled graph build returned %v", err)
	}
}

func TestCodeSagExpansionHonorsEventLimit(t *testing.T) {
	events := map[string]codeSagEvent{}
	outgoing := map[string][]codeSagRelation{}
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("event-%d", i)
		events[id] = testCodeSagEvent(id, "call", "a.java", id, nil)
		if i > 0 {
			previous := fmt.Sprintf("event-%d", i-1)
			outgoing[previous] = append(outgoing[previous], codeSagRelation{SourceID: previous, TargetID: id, Type: "calls"})
		}
	}
	result, err := expandCodeSagEventsContext(context.Background(), events["event-0"], events, outgoing, nil, 20, 5)
	if err != nil || len(result) != 5 {
		t.Fatalf("event expansion limit failed: len=%d err=%v", len(result), err)
	}
}

func TestCodeSagSourceFileExistsRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "finding.java"), []byte("class Finding {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !codeSagSourceFileExists(root, "finding.java") {
		t.Fatal("expected finding file to exist")
	}
	if codeSagSourceFileExists(root, "../finding.java") {
		t.Fatal("path traversal escaped the source root")
	}
}

func testCodeSagEvent(id, kind, filePath, label string, risks []string) codeSagEvent {
	return codeSagEvent{
		ID: id, Kind: kind, FilePath: filePath, Label: label, LineStart: 1, LineEnd: 1,
		Code: label, RiskTypes: risks, Metadata: map[string]string{}, Confidence: 0.8,
	}
}

func BenchmarkCodeSagIndexedDossiers(b *testing.B) {
	graph := codeSagGraph{}
	findings := make([]models.Finding, 200)
	for i := 0; i < 1200; i++ {
		path := fmt.Sprintf("module/%04d/Controller.java", i)
		entry := testCodeSagEvent(fmt.Sprintf("entry-%d", i), "entry", path, "spring_route", []string{"spring_route"})
		sink := testCodeSagEvent(fmt.Sprintf("sink-%d", i), "sink", path, "sql_injection", []string{"sql_injection"})
		graph.Events = append(graph.Events, entry, sink)
		graph.Relations = append(graph.Relations, codeSagRelation{SourceID: entry.ID, TargetID: sink.ID, Type: "reaches_sink"})
		if i < len(findings) {
			findings[i] = models.Finding{FilePath: path, LineNumber: 1, Title: "SQL injection", DataFlow: "source to SQL sink"}
		}
	}
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		index := newCodeSagGraphIndex(graph)
		for _, finding := range findings {
			_, _ = bestCodeSagDossierContext(context.Background(), index, finding, finding.FilePath)
		}
	}
}
