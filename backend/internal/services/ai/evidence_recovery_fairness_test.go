package ai

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCandidateRecoveryAllowanceCannotBeConsumedByOtherCandidates(t *testing.T) {
	b := NewCandidateEvidenceRecoveryBudget(6)
	for i := 0; i < 200; i++ {
		f := recoveryCandidate()
		f.CandidateID = fmt.Sprintf("candidate-%d", i)
		f.Severity = "medium"
		for j := 0; j < 6; j++ {
			if !b.reserveFor(f) {
				t.Fatalf("candidate %d starved after earlier candidates", i)
			}
		}
		if b.reserveFor(f) {
			t.Fatal("per-candidate cap exceeded")
		}
	}
	var wg sync.WaitGroup
	var granted atomic.Int32
	f := recoveryCandidate()
	f.CandidateID = "concurrent-candidate"
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.reserveFor(f) {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 6 {
		t.Fatal(granted.Load())
	}
}

func TestIntrinsicRecoveryDoesNotInventAuthorizationOrServiceGaps(t *testing.T) {
	f := FindingInput{CandidateID: "secret", FilePath: "application.yml", LineNumber: 4, CWE: "CWE-798", Title: "硬编码数据库密码", Category: "硬编码密钥"}
	requests := recoveryRequests(f, findingVerificationDecision{VerificationStatus: "needs_review"})
	if len(requests) != 1 || requests[0].Kind != "source" || requests[0].FilePath != f.FilePath {
		t.Fatalf("irrelevant evidence requested for an intrinsic finding: %+v", requests)
	}
}

func TestEmptyRecoveryDecisionGetsOneBoundedRepair(t *testing.T) {
	for _, invalid := range []string{"[]", "not JSON"} {
		llm := &recoveryLLM{replies: []string{invalid, `{"verification_status":"rejected","verification_reason":"当前 SQL 使用参数绑定","dangerous_call":"disproven","defense_effectiveness":"effective"}`}}
		input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
		}}
		f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
		if err != nil || len(llm.prompts) != 2 || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked {
			t.Fatalf("empty/invalid reply was not repaired: err=%v calls=%d trace=%+v", err, len(llm.prompts), f.EvidenceRecovery)
		}
	}
}

func TestRecoveryRepairAlsoEmptyRemainsIncomplete(t *testing.T) {
	llm := &recoveryLLM{replies: []string{"[]", "[]"}}
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if err != nil || len(llm.prompts) != 2 || !f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "invalid_output" || d.VerificationStatus != "needs_review" {
		t.Fatalf("invalid repair treated as a completed decision: %+v %+v %v", f.EvidenceRecovery, d, err)
	}
}
