package scan

import (
	"context"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1103SnapshotLimitsOverrideCurrentConfig(t *testing.T) {
	t.Setenv("AICR_BUSINESS_CHAIN_MAX_ROUNDS", "20")
	t.Setenv("AICR_BUSINESS_CHAIN_MAX_CALLS", "24")
	t.Setenv("AICR_BUSINESS_CHAIN_MAX_PROVIDER_CALLS", "")
	t.Setenv("AICR_BUSINESS_CHAIN_MAX_RESERVED_TOKENS", "")
	task := &models.ScanTask{Config: `{"business_chain_limits":{"max_rounds":18}}`, SnapshotJSON: `{"limits":{"business_chain":{"max_rounds":13,"max_calls":15,"max_provider_calls":43,"max_reserved_tokens":600000}}}`}
	got, _ := businessChainLimitsForTask(task)
	if got != (ai.BusinessChainLimits{MaxRounds: 13, MaxCalls: 15, MaxProviderCalls: 43, MaxReservedTokens: 600000}) {
		t.Fatal(got)
	}
	task.SnapshotJSON = ""
	got, _ = businessChainLimitsForTask(task)
	if got.MaxRounds != 18 || got.MaxCalls != 24 || got.MaxReservedTokens != 512000 {
		t.Fatal(got)
	}
}

func TestScan1103CallerDeclarationDiagnosticCannotSatisfyRequest(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/Service.java": "package app;\npublic class Service {\n public void run() {}\n}\n"})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "callers", Symbol: "app.Service#run"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.Complete || len(out.RequestStatuses) != 1 {
		t.Fatal(out)
	}
	s := out.RequestStatuses[0]
	if s.Status != "not_found" || s.DiagnosticCode != "declared_no_bound_callers" || len(s.DeclarationTargets) != 1 || s.SourceScope != nil || len(s.Targets) > 0 {
		t.Fatalf("declaration became caller evidence or omitted path became dot: %+v", s)
	}
	if s.DeclarationTargets[0].FilePath != "app/Service.java" {
		t.Fatal(s)
	}
	cached := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if len(cached.Batches) != 1 || !cached.Batches[0].CacheHit || cached.Batches[0].Processed != 0 || cached.Batches[0].Requested != 1 {
		t.Fatal("cached misses counted as new local lookups", cached.Batches)
	}
	q.Symbol = "app.Service#missing"
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if out.RequestStatuses[0].DiagnosticCode != "declaration_not_located_or_unindexed" || len(out.RequestStatuses[0].DeclarationTargets) != 0 {
		t.Fatal(out)
	}
}

func TestScan1103DiagnosticScopesAndRequestFanout(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/Service.java": "package app;\npublic class Service {\n public void run() {}\n}\n"})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "app/Service.java"}
	s := ai.EvidenceRequestStatus{Request: q, Missing: []string{"outside_scan_selection:app/Missing.java"}}
	s.SourceScope = r.describeSourceScope(s)
	r.describeLookupDiagnostic(&s)
	if s.DiagnosticCode != "related_target_outside_selection" {
		t.Fatal(s)
	}
	s.Missing = []string{"outside_scan_selection:app/Service.java"}
	r.describeLookupDiagnostic(&s)
	if s.DiagnosticCode != "selected_path_rejected" {
		t.Fatal(s)
	}
	requests := []ai.EvidenceRequest{q, q, {Kind: "source", FilePath: "app/Missing.java"}, {Kind: "callers", Symbol: "app.Service#run"}}
	m := r.lookupBatchMetrics(requests, 3, 1)
	if m.Requested != 4 || m.Processed != 3 || m.Deferred != 1 || m.DuplicateRequests != 1 || m.SelectedPathRequests != 2 || m.UnselectedPathRequests != 1 || m.UnspecifiedPathRequests != 1 {
		t.Fatal(m)
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, requests)
	if len(out.Batches) != 1 || out.Batches[0].Requested != 4 {
		t.Fatal("host metrics missing", out.Batches)
	}
}
