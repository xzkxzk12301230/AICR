package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestEvidenceLookupFindsLateSourceInAlreadyIncludedFile(t *testing.T) {
	code := "class Service {\n" + strings.Repeat("// many unrelated lines\n", 180) + "String realQuery(String input) { return input; }\n}"
	root, files, index := semanticFixture(t, map[string]string{"Service.java": code})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "Service.java", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "service_callee", Symbol: "realQuery"}})
	if len(got.References) != 1 || got.References[0].Line != 182 || !strings.Contains(got.References[0].Code, "realQuery") {
		t.Fatalf("missed source outside initial shard: %#v", got)
	}
}
func TestEvidenceLookupRefusesUnknownPathsAndReportsUnresolved(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Service.java": "class Service { String query(String s) { return s; } }"})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	for _, request := range []ai.EvidenceRequest{{Kind: "source", FilePath: "../outside.java", Line: 1}, {Kind: "source", FilePath: "F:/private.java", Line: 1}, {Kind: "service_callee", Symbol: "MissingService"}, {Kind: "shell", Symbol: "whoami"}} {
		result := resolver.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{request})
		if result.Complete || len(result.References) != 0 || len(result.Missing) == 0 {
			t.Fatalf("unresolved or unsafe lookup hidden: %#v", result)
		}
	}
}

func TestEvidenceLookupResolvesReceiverNameWithinExactImplementationFile(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"PortalService.java": "class PortalService {\n  void delByAlias(String alias) { delete(alias); }\n}",
	})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "PortalService.java", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "service_callee", Symbol: "portalService.delByAlias", FilePath: "PortalService.java", Line: 2}})
	if !got.Complete || len(got.References) == 0 || !strings.Contains(got.References[0].Code, "delByAlias") {
		t.Fatalf("receiver-qualified method in its implementation file was unresolved: %#v", got)
	}
}

func TestEvidenceLookupSourceLineDoesNotRequireVariableDeclaration(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"caller.js": "function call(obj) {\n  eval(obj.callback);\n}\n",
	})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "caller.js", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "source", Symbol: "obj.callback", FilePath: "caller.js", Line: 2}})
	if !got.Complete || len(got.References) == 0 || !strings.Contains(got.References[0].Code, "obj.callback") {
		t.Fatalf("source location was mistaken for a missing declaration: %#v", got)
	}
}

func TestEvidenceLookupExplainsUnaddressableGenericServiceRequest(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Service.java": "class Service { void run() {} }"})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	got := resolver.resolve(context.Background(), ai.FindingInput{FilePath: "Service.java", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "service_callee"}})
	if got.Complete || len(got.Feedback) == 0 || !strings.Contains(strings.Join(got.Feedback, " "), "准确 receiver.method") {
		t.Fatalf("generic request did not obtain an actionable correction: %#v", got)
	}
}
func TestEvidenceRecoveryPersistsAndBlocksFalsePositiveFinalization(t *testing.T) {
	trace := &ai.EvidenceRecoveryTrace{Version: "v1", Blocked: true, StopReason: "request_budget_exhausted"}
	original := `{"repository_semantics":{"version":"p1"},"other":true}`
	metadata := recoveryTraceMetadata(original, trace)
	if recoveryTraceFromMetadata(metadata) == nil || !strings.Contains(metadata, "repository_semantics") {
		t.Fatal("trace metadata lost")
	}
	missing, _ := json.Marshal([]string{"evidence_closure_incomplete:request_budget_exhausted"})
	f := models.Finding{FilePath: "Controller.java", LineNumber: 3, Title: "SQL注入", Category: "SQL注入", CWE: "CWE-89", Scanner: "ai_llm", Status: "open", VerificationStatus: "needs_review", FindingMetadata: metadata, MissingEvidence: string(missing), CodeSnippet: "db.query(sql);"}
	out := applyFindingEvidenceContractWithPolicy([]models.Finding{f}, findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true})
	if out[0].VerificationStatus == "rejected" || out[0].Status == "false_positive" {
		t.Fatal("incomplete closure became false positive")
	}
	classification := ClassifyManualReviewCandidate(out[0])
	if classification.Eligible || classification.Category != "rerun_required" {
		t.Fatalf("failure sent to human review: %#v", classification)
	}
}
