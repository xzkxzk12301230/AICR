package ai

// Regression cases recorded on 2026-09-18 (formerly evidence_progress_0918_test.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestPreciseRecoveryRequestDoesNotTriggerSameKindRepositorySweep(t *testing.T) {
	got := recoveryRequests(recoveryCandidate(), findingVerificationDecision{EvidenceRequests: []EvidenceRequest{{Kind: "database_constraint", Symbol: "payments", FilePath: "schema.sql"}}, MissingEvidence: []string{"database_constraint", "service_callee"}})
	if len(got) != 2 || got[0].Symbol != "payments" || got[1].Kind != "service_callee" {
		t.Fatalf("broad duplicate: %+v", got)
	}
	for _, kind := range defaultLogicMissingEvidence(FindingInput{Title: "客户端金额篡改", CWE: "CWE-840"}) {
		if kind == "payment_callback_validation" {
			t.Fatal("invented payment callback")
		}
	}
}

func TestRecoveryCanFinishThirdStepWithFreshEvidence(t *testing.T) {
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"needs_review","verification_reason":"mapper needed","evidence_requests":[{"kind":"mapper_query","symbol":"Mapper"}]}`,
		`{"verification_status":"needs_review","verification_reason":"guard needed","evidence_requests":[{"kind":"service_callee","symbol":"Guard"}]}`,
		`{"verification_status":"rejected","verification_reason":"guard enforces parameter binding","dangerous_call":"disproven","defense_effectiveness":"effective"}`,
	}}
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(_ context.Context, _ FindingInput, q []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef(q[0].Symbol)}}
	}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "Service"}}}, AgentAnalyzer)
	if err != nil || len(llm.prompts) != 3 || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked {
		t.Fatalf("fresh third step not completed: %v %+v", err, f.EvidenceRecovery)
	}
}

func TestRecoveryPacketPreservesWholeNewDeclarations(t *testing.T) {
	fresh := []RepositorySourceReference{recoveryRef("CriticalGuard")}
	fresh[0].Code = strings.Repeat("checkTenant(user, order);\n", 40)
	var old []RepositorySourceReference
	for i := 0; i < 30; i++ {
		ref := recoveryRef(fmt.Sprint(i))
		ref.Code = strings.Repeat("unrelated();\n", 100)
		old = append(old, ref)
	}
	p := packRecoveryEvidence(fresh, old, true, nil, 1800)
	if len(p.References) == 0 || p.References[0].Code != fresh[0].Code || p.References[0].Truncated {
		t.Fatal("fresh guard was shrunk to header")
	}
	raw, _ := json.Marshal(p)
	if EstimateTextTokens(string(raw)) > 1800 || p.Complete {
		t.Fatal("packet hid omitted retained context or exceeded budget")
	}
}

func TestRecoveryRepairsFieldsAfterRetrievalWithoutRestartingDiscovery(t *testing.T) {
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"confirmed","verification_reason":"reached sink but missing facets"}`,
		`{"verification_status":"rejected","verification_reason":"complete source shows a bound parameter","dangerous_call":"disproven","defense_effectiveness":"effective"}`,
	}}
	calls := 0
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		calls++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "Service"}}}, AgentAnalyzer)
	if err != nil || calls != 1 || len(llm.prompts) != 2 || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked {
		t.Fatalf("repair after source retrieval failed: %v %+v", err, f.EvidenceRecovery)
	}
	if len(f.EvidenceRecovery.Steps) != 2 || f.EvidenceRecovery.Steps[1].RepairKind != "output_repair" {
		t.Fatal("field repair restarted retrieval")
	}
}

func TestRecoveryContinuationUsesUnsentPagesDespiteNewModelQuestion(t *testing.T) {
	llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"need tail and model","evidence_requests":[{"kind":"model_scope","symbol":"Order"}]}`, `{"verification_status":"rejected","verification_reason":"guard proven in tail","dangerous_call":"disproven"}`}}
	calls := 0
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, q []EvidenceRequest) EvidenceLookupResult {
		calls++
		if calls == 1 {
			return EvidenceLookupResult{Complete: false, Missing: []string{"lookup_source_continuation:Service.java"}, Continuations: []EvidenceRequest{{Kind: "source", FilePath: "Service.java", Line: 500, EndLine: 800}}, References: []RepositorySourceReference{recoveryRef("Head")}}
		}
		if calls == 2 {
			if len(q) != 1 || q[0].FilePath != "Service.java" || q[0].Kind != "source" || q[0].Line != 500 || q[0].EndLine != 800 {
				t.Fatalf("lost exact local continuation: %+v", q)
			}
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "Service.java", Line: 500, EndLine: 800, Code: strings.Repeat("guard();\n", 300) + "return;"}}}
		}
		if len(q) != 1 || q[0].Kind != "model_scope" || q[0].Symbol != "Order" {
			t.Fatalf("fresh model question lost or completed tail replayed: %+v", q)
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Order")}}
	}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if err != nil || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked {
		t.Fatalf("continuation not completed: %v %+v", err, f.EvidenceRecovery)
	}
}

func TestRecoveryDoesNotReplayGeneratedPOCOverFreshSource(t *testing.T) {
	llm := &recoveryLLM{replies: []string{`{"verification_status":"rejected","verification_reason":"bound query proven","dangerous_call":"disproven"}`}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Guard")}}
	}}
	d := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "Guard"}}, POC: strings.Repeat("old generated exploit sample; ", 20000), FixCode: strings.Repeat("old fix; ", 20000)}
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), d, AgentAnalyzer)
	if err != nil || f.EvidenceRecovery.Blocked || d.VerificationStatus != "rejected" || len(llm.prompts) != 1 {
		t.Fatalf("generated previous output crowded out source: %v %+v", err, f.EvidenceRecovery)
	}
	if strings.Contains(llm.prompts[0], "old generated exploit") {
		t.Fatal("previous POC was replayed as context")
	}
}

// 2026-10-16 idurar helpers.js:24 (CWE-22): the analyzer batch ran six
// rounds and stopped at round_limit; retryIncompleteBatchFindings then
// re-verified the candidate, whose recovery could not reserve a call and
// stored "request_budget_exhausted after 1 round" over the six rounds.
func TestSpentAllowanceKeepsTheRecoveryThatRan(t *testing.T) {
	budget := NewCandidateEvidenceRecoveryBudget(evidenceRecoveryProgressRounds)
	resolve := func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Guard")}}
	}
	decision := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "Guard"}}}
	ran := recoveryCandidate()
	fresh := recoveryCandidate()
	fresh.CandidateID = "c2"
	for i := 0; i < evidenceRecoveryProgressRounds; i++ {
		budget.reserveForStage(ran, AgentAnalyzer)
		budget.reserveForStage(fresh, AgentAnalyzer)
	}
	ran.EvidenceRecovery = &EvidenceRecoveryTrace{Stage: string(AgentAnalyzer), Blocked: true, StopReason: "round_limit"}
	for round := 1; round <= evidenceRecoveryProgressRounds; round++ {
		ran.EvidenceRecovery.Steps = append(ran.EvidenceRecovery.Steps, EvidenceRecoveryStep{Round: round, Outcome: "needs_review"})
	}
	llm := &recoveryLLM{}
	input := AgentInput{EvidenceRecoveryBudget: budget, ResolveFindingEvidence: resolve}
	got, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, ran, decision, AgentAnalyzer)
	missing := strings.Join(d.MissingEvidence, ",")
	if err != nil || len(llm.prompts) != 0 || got.EvidenceRecovery.StopReason != "round_limit" || len(got.EvidenceRecovery.Steps) != evidenceRecoveryProgressRounds {
		t.Fatalf("the six rounds that ran were replaced: %v %+v", err, got.EvidenceRecovery)
	}
	if !strings.Contains(missing, "evidence_closure_incomplete:round_limit") || strings.Contains(missing, "request_budget_exhausted") || d.VerificationStatus != "needs_review" {
		t.Fatalf("closure marker: %s %s", d.VerificationStatus, missing)
	}
	// A candidate with no recovery in this stage still reports the allowance.
	got, d, _, _ = recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, fresh, decision, AgentAnalyzer)
	if got.EvidenceRecovery.StopReason != "request_budget_exhausted" || !strings.Contains(strings.Join(d.MissingEvidence, ","), "evidence_closure_incomplete:request_budget_exhausted") {
		t.Fatalf("an exhausted allowance was hidden: %+v %v", got.EvidenceRecovery, d.MissingEvidence)
	}
}
