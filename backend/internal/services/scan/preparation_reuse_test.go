package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

const preparationFixture = `class Flow {
 public String run(String input) {
  String value = input;
  return value;
 }
}`

func TestRepositoryEvidenceCacheEquivalentAndIsolated(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flow.java": preparationFixture})
	for _, line := range []int{3, 4, 2, 3} {
		f := ai.FindingInput{FilePath: "Flow.java", LineNumber: line}
		got, want := x.evidenceFor(f), x.evidenceForUncached(f)
		if got == nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("line %d evidence changed: got=%+v want=%+v", line, got, want)
		}
		got.References[0].Code = "corrupted"
		if len(got.Transfers) > 0 && len(got.Transfers[0].Inputs) > 0 {
			got.Transfers[0].Inputs[0] = "corrupted"
		}
	}
	if len(x.evidenceCache.entries) != 1 {
		t.Fatalf("expected one shared method bundle: %d", len(x.evidenceCache.entries))
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); x.evidenceFor(ai.FindingInput{FilePath: "Flow.java", LineNumber: 3}) }()
	}
	wg.Wait()
}

func TestRepositoryEvidenceBindingRootsNeverReusedAcrossLines(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flow.java": preparationFixture})
	x.evidenceFor(ai.FindingInput{FilePath: "Flow.java", LineNumber: 3})
	x.bindings = append(x.bindings, semanticFrameworkBinding{path: "Flow.java", line: 4, endLine: 4, kind: "test"})
	f := ai.FindingInput{FilePath: "Flow.java", LineNumber: 4}
	if !reflect.DeepEqual(x.evidenceFor(f), x.evidenceForUncached(f)) {
		t.Fatal("binding candidate reused method-only evidence")
	}
}

func TestIndexedSourceReusePreservesCoverageAndInput(t *testing.T) {
	root, paths, x := semanticFixture(t, map[string]string{"Flow.java": preparationFixture, "other.js": "let value = request.query.id;"})
	coverage, fingerprint := processLogicSourceShards(root, paths, "deep", nil)
	cachedCoverage, cachedFingerprint := processLogicSourceShards(root, paths, "deep", nil, x)
	if !reflect.DeepEqual(coverage, cachedCoverage) || fingerprint != cachedFingerprint {
		t.Fatal("reuse changed coverage or source fingerprint")
	}
	a, ar := buildAgentFileInputsWithReport(root, paths, 1200)
	b, br := buildAgentFileInputsWithReport(root, paths, 1200, x)
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(ar, br) {
		t.Fatal("reuse changed source shards")
	}
	other, otherPaths, _ := semanticFixture(t, map[string]string{"Flow.java": "class Different {}"})
	content, reason := readIndexedAuditableSource(other, otherPaths[0], x)
	if reason != "" || string(content) != "class Different {}" {
		t.Fatal("cross-task stale source reused")
	}
	_, reason = readIndexedAuditableSource(root, filepath.Join(root, "absent.java"), x)
	if reason == "" {
		t.Fatal("missing source counted as covered")
	}
}

func TestPreparationWindowsRetainEveryCandidateAndCancellation(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flow.java": preparationFixture})
	findings := make([]ai.FindingInput, repositoryPreparationWindow*2+3)
	for i := range findings {
		findings[i] = ai.FindingInput{FilePath: "Flow.java", LineNumber: 3}
	}
	result := x.prepareFindingsObserved(nil, nil)(context.Background(), findings)
	for i, f := range result {
		if f.RepositoryEvidence == nil {
			t.Fatalf("candidate %d lost across window", i)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pending := []ai.FindingInput{{FilePath: "Flow.java", LineNumber: 3}}
	x.prepareFindingsObserved(nil, nil)(ctx, pending)
	if pending[0].RepositoryEvidence != nil {
		t.Fatal("cancelled preparation continued")
	}
}

func TestRepositoryEvidenceCacheMemoryBound(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flow.java": preparationFixture})
	f := ai.FindingInput{FilePath: "Flow.java", LineNumber: 3}
	method := x.methodAt(f.FilePath, f.LineNumber)
	for i := 0; i < repositoryEvidenceCacheEntries+5; i++ {
		method.id = string(rune('a' + i))
		x.evidenceFor(f)
	}
	if len(x.evidenceCache.entries) > repositoryEvidenceCacheEntries || x.evidenceCache.bytes > repositoryEvidenceCacheBytes {
		t.Fatal("unbounded cache")
	}
	// Stored entries are immutable serialized bundles, not model-owned pointers.
	for _, raw := range x.evidenceCache.entries {
		if !json.Valid(raw) {
			t.Fatal("invalid cache entry")
		}
	}
}

func TestLogicPreparationIndexPreservesEvidence(t *testing.T) {
	var functions []logicFunction
	for i := 0; i < 30; i++ {
		name := fmt.Sprintf("getOrder%d", i)
		path := fmt.Sprintf("domain/%d.java", i%3)
		if i%4 == 0 {
			name = "getOrder"
		}
		if i%7 == 0 {
			path = "security/Filter.java"
		}
		functions = append(functions, logicFunction{filePath: path, name: name, startLine: i*10 + 1, endLine: i*10 + 8, guard: &logicLine{number: i*10 + 2, text: "authorize(user)"}, lines: []logicLine{{number: i*10 + 2, text: "return findById(id);"}}})
	}
	x := newLogicPreparationIndex(functions)
	for _, fn := range functions {
		want := logicCrossLayerContext(fn, functions, []string{"tenant isolation"})
		got := logicCrossLayerContext(fn, x.contextFunctions(fn), []string{"tenant isolation"})
		if got != want {
			t.Fatalf("cross-layer context changed for %s:%d", fn.filePath, fn.startLine)
		}
		h := businessLogicHypothesis{FilePath: fn.filePath, Function: fn.name, Line: fn.startLine + 1, Evidence: []logicEvidenceRef{{FilePath: fn.filePath, Line: fn.startLine + 1}}}
		if !reflect.DeepEqual(logicFunctionForHypothesis(functions, h), logicFunctionForHypothesis(x.byFile[h.FilePath], h)) {
			t.Fatal("function lookup changed")
		}
		a := logicHypothesisFinding(&models.ScanTask{}, businessSemanticGraph{}, h, fn, functions, scanSelectionConfig{})
		b := logicHypothesisFinding(&models.ScanTask{}, businessSemanticGraph{}, h, fn, functions, scanSelectionConfig{}, x)
		if !reflect.DeepEqual(a, b) {
			t.Fatal("indexed logic finding changed")
		}
	}
}

func BenchmarkLogicPreparationContext(b *testing.B) {
	functions := make([]logicFunction, 20000)
	for i := range functions {
		functions[i] = logicFunction{filePath: fmt.Sprintf("domain/%d.java", i), name: fmt.Sprintf("getObject%d", i), startLine: 1, endLine: 5}
	}
	target := functions[len(functions)-1]
	index := newLogicPreparationIndex(functions)
	b.Run("full_walk", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			logicCrossLayerContext(target, functions, nil)
		}
	})
	b.Run("indexed", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			logicCrossLayerContext(target, index.contextFunctions(target), nil)
		}
	})
}
