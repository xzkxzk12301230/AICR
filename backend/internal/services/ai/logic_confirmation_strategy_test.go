package ai

// Regression cases recorded on 2026-09-18 (formerly strategy_0918_test.go).

import (
	"context"
	"strings"
	"testing"
)

func TestLogicConfirmationRepairsMissingChainRoles(t *testing.T) {
	f := recoveryCandidate()
	f.Title, f.Category, f.CWE = "对象级授权缺失", "对象级授权缺失", "CWE-639"
	d := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "proven", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	if !evidenceRecoveryNeeded(f, d) {
		t.Fatal("positive facets masked missing logic chain")
	}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"缺少受保护业务对象及路由证据","missing_evidence":["external_policy:required role"]}`}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true}
	}}
	updated, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer)
	if err != nil || len(llm.prompts) != 1 || updated.EvidenceRecovery.Mode != "confirmation_field_repair" || decision.VerificationStatus != "needs_review" {
		t.Fatalf("logic repair failed: %v %+v", err, updated.EvidenceRecovery)
	}
	if !strings.Contains(llm.prompts[0], "Four positive facets alone") {
		t.Fatal("logic roles not requested")
	}
	d.ChainNodes = []FindingChainNode{{Role: "entry", Line: 3, Evidence: "route"}, {Role: "object", Line: 4, Evidence: "object"}, {Role: "effect", Line: 5, Evidence: "delete"}}
	if evidenceRecoveryNeeded(f, d) {
		t.Fatal("complete logic shape requires unnecessary repair")
	}
}

func TestProposedConfirmationsCannotBeStarvedBySpeculativeLogic(t *testing.T) {
	var findings []FindingInput
	for i := 0; i < 140; i++ {
		f := recoveryCandidate()
		f.VerificationStatus = "confirmed"
		findings = append(findings, f)
	}
	for i := 0; i < 200; i++ {
		f := recoveryCandidate()
		f.VerificationStatus = "needs_review"
		f.Scanner = "logic_semantic"
		f.ChainNodes = []FindingChainNode{{Role: "entry"}, {Role: "effect"}}
		findings = append(findings, f)
	}
	ordered := prioritizeConfirmationFindings(findings)
	if confirmationReviewLimit(ordered) < 140 {
		t.Fatal("confirmed candidates deferred by hard 128 cap")
	}
	for i := 0; i < 140; i++ {
		if ordered[i].VerificationStatus != "confirmed" {
			t.Fatal("speculation starved confirmation")
		}
	}
}

func TestPipelineRetainsSingleFindingFailureReason(t *testing.T) {
	out := singleFindingAnalysisFailure(recoveryCandidate(), "verification schema missing chain nodes", "invalid_evidence")
	// The pipeline persists/merges metadata, not the child output summary.
	got := agentOutputPartialReasons(&AgentOutput{Metadata: out.Metadata})
	if len(got) != 1 || got[0] != out.Summary {
		t.Fatalf("pipeline lost failure cause: %+v", got)
	}
}
