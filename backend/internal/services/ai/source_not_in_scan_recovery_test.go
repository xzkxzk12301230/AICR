package ai

import (
	"context"
	"testing"
)

// 2026-10-13 java scan: the csrf module was uploaded with index.jsp, web.xml
// and pom.xml but no Java sources. Requests for OrderServlet.java ended as a
// blocked no_new_evidence, reported as "请求的本地证据尚未检索完整" although no
// rerun can retrieve source the upload does not contain.
const absentServlet = "JavaSecurity-main/csrf/src/main/java/de/dominikschadow/javasecurity/csrf/OrderServlet.java"

func recoveryWithMissing(missing []string, requests []EvidenceRequest) (FindingInput, findingVerificationDecision, int) {
	llm := &recoveryContractLLM{}
	input := AgentInput{
		EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
		ResolveFindingEvidence: func(_ context.Context, _ FindingInput, requested []EvidenceRequest) EvidenceLookupResult {
			var statuses []EvidenceRequestStatus
			for _, request := range requested {
				statuses = append(statuses, EvidenceRequestStatus{Request: request, Status: "not_found", Missing: missing})
			}
			return EvidenceLookupResult{Complete: false, Missing: missing, RequestStatuses: statuses}
		},
	}
	first := findingVerificationDecision{VerificationStatus: "needs_review", VerificationReason: "需要 OrderServlet 的 doPost", EvidenceRequests: requests}
	f, d, _, _ := recoverVerificationEvidence(context.Background(), llm, input, recoveryCandidate(), first, AgentAnalyzer)
	return f, d, len(llm.prompts)
}

func TestRecoveryStopsWithoutBlockingWhenSourceIsNotInScan(t *testing.T) {
	request := []EvidenceRequest{{Kind: "source", FilePath: absentServlet, Symbol: "OrderServlet", Line: 1}}
	f, d, calls := recoveryWithMissing([]string{"outside_scan_selection:" + absentServlet, "source_not_in_scan:" + absentServlet}, request)
	trace := f.EvidenceRecovery
	if trace == nil || trace.StopReason != EvidenceStopSourceNotInScan || trace.Blocked || calls != 0 {
		t.Fatalf("absent source was treated as an unfinished retrieval: %+v calls=%d", trace, calls)
	}
	if d.VerificationStatus != "needs_review" || !containsChainString(d.MissingEvidence, "source_not_in_scan:"+absentServlet) {
		t.Fatalf("the missing source was not recorded on the decision: %+v", d)
	}
	for _, gap := range d.MissingEvidence {
		if gap == "evidence_closure_incomplete:no_new_evidence" {
			t.Fatalf("still reported as a retrieval failure: %v", d.MissingEvidence)
		}
	}
	// Coverage is incomplete for this candidate: it must not be rejected as an
	// unproven local result, nor confirmed.
	complete := AgentInput{Context: map[string]string{"verification_source_complete": "true"}}
	if verificationSourceCoverageCompleteForFinding(complete, f) {
		t.Fatal("a candidate needing absent source counted as fully covered")
	}
	if tightened, outcome := tightenVerificationDecisionForCoverage(f, d, complete); tightened.VerificationStatus != "needs_review" {
		t.Fatalf("absent source turned into a verdict: %s %+v", outcome, tightened)
	}
}

func TestRecoveryKeepsInventedPathsAsRetrievalGaps(t *testing.T) {
	invented := "JavaSecurity-main/sql-injection/src/main/java/de/dominikschadow/javasecurity/WebSecurityConfig.java"
	request := []EvidenceRequest{{Kind: "global_auth_config", FilePath: invented, Symbol: "WebSecurityConfig"}}
	if f, _, _ := recoveryWithMissing([]string{"outside_scan_selection:" + invented}, request); f.EvidenceRecovery.StopReason != "no_new_evidence" || !f.EvidenceRecovery.Blocked {
		t.Fatalf("an invented path in a module with Java source escaped retrieval: %+v", f.EvidenceRecovery)
	}
	mixed := []EvidenceRequest{request[0], {Kind: "source", FilePath: absentServlet, Symbol: "OrderServlet"}}
	missing := []string{"outside_scan_selection:" + invented, "outside_scan_selection:" + absentServlet, "source_not_in_scan:" + absentServlet}
	if f, _, _ := recoveryWithMissing(missing, mixed); f.EvidenceRecovery.StopReason != "no_new_evidence" || !f.EvidenceRecovery.Blocked {
		t.Fatalf("one absent file closed a round that also has a local gap: %+v", f.EvidenceRecovery)
	}
}
