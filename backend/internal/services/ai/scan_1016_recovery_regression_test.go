package ai

import (
	"context"
	"strings"
	"testing"
)

func TestChainQuoteRepairExplainsOriginalLinesWithoutAcceptingWrongEvidence(t *testing.T) {
	refs := []RepositorySourceReference{{FilePath: "TenantConfig.java", Line: 44, EndLine: 46, Code: "return new LongValue(tenantId);\n}\nreturn ignoreTable(name);"}}
	detail := businessChainQuoteDiagnostic("TenantConfig.java", 45, "return new LongValue(tenantId);", refs)
	if !strings.Contains(detail, "45 | }") || !strings.Contains(detail, "original lines: 44") {
		t.Fatalf("repair still lacks the actual line and exact quote location: %s", detail)
	}
	if chainSourceQuote("TenantConfig.java", 45, "return new LongValue(tenantId);", refs) {
		t.Fatal("diagnostic relocation weakened the exact source contract")
	}
	wrongFile := businessChainQuoteDiagnostic("Other.java", 45, "return new LongValue(tenantId);", refs)
	if strings.Contains(wrongFile, "original lines:") || strings.Contains(wrongFile, "45 |") {
		t.Fatal("repair borrowed evidence from another file")
	}
}

func TestRecoveryRestoresEvictedRequestedSourceAfterReconciliation(t *testing.T) {
	// Each source fits the packet on its own, but not together. After one
	// reconciliation and a fresh lookup, the model needs the evicted first
	// source again. Historical Seen must not stop its restoration.
	first := recoveryRef("First")
	second := recoveryRef("Second")
	first.Code = strings.Repeat("readFirst(input);\n", 620)
	first.EndLine = first.Line + 619
	second.Code = strings.Repeat("readSecond(input);\n", 620)
	second.EndLine = second.Line + 619
	f := recoveryCandidate()
	f.RepositoryEvidence = &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{first}}
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"needs_review","verification_reason":"need second source","evidence_requests":[{"kind":"source","symbol":"Second"}]}`,
		`{"verification_status":"needs_review","verification_reason":"need first source again","evidence_requests":[{"kind":"source","symbol":"First"}]}`,
		`{"verification_status":"needs_review","verification_reason":"external deployment remains unknown","missing_evidence":["runtime_configuration:deployment"]}`,
	}}
	calls := 0
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		calls++
		if calls == 2 {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{second}}
		}
		return EvidenceLookupResult{Complete: true, RequestedReferences: []RepositorySourceReference{first}}
	}}
	updated, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f,
		findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", Symbol: "First"}}}, AgentAnalyzer, f)
	if err != nil || len(llm.prompts) != 3 || len(updated.EvidenceRecovery.Steps) < 3 || updated.EvidenceRecovery.Steps[2].RestoredReferences != 1 {
		t.Fatalf("evicted source was treated as no progress: err=%v calls=%d trace=%+v", err, len(llm.prompts), updated.EvidenceRecovery)
	}
	if !strings.Contains(llm.prompts[2], "readFirst(input)") || decision.VerificationStatus != "needs_review" {
		t.Fatal("restoring source lost the actual code or invented a verdict")
	}
}
