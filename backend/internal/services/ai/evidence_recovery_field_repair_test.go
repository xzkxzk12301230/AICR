package ai

// Regression cases recorded on 2026-10-11 (formerly evidence_recovery_1011_test.go).

import (
	"context"
	"strings"
	"testing"
)

func TestRecoveryFieldRepairCanRetrieveNewExplicitTarget(t *testing.T) {
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"confirmed","verification_reason":"执行器可见，但调用范围仍未知","external_controllability":"unknown","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","evidence_requests":[{"kind":"source","file_path":"Route.java","symbol":"actualRoute","line":7}],"missing_evidence":["actual route guard"]}`,
		`{"verification_status":"rejected","verification_reason":"实际路由只将常量传入查询","external_controllability":"disproven","variable_connectivity":"disproven","dangerous_call":"proven","defense_effectiveness":"unknown"}`,
	}}
	f := recoveryCandidate()
	first := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "unknown", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	var lookups [][]EvidenceRequest
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups = append(lookups, append([]EvidenceRequest(nil), requests...))
		if requests[0].FilePath == "Route.java" {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "Route.java", Line: 7, EndLine: 7, Code: `String actualRoute() { return service.search("constant"); }`}}}
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	updated, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, first, AgentAnalyzer)
	if err != nil || len(lookups) != 2 || len(llm.prompts) != 2 || d.VerificationStatus != "rejected" || updated.EvidenceRecovery.Blocked {
		t.Fatalf("new route target lost after field repair: err=%v lookups=%v trace=%+v decision=%+v", err, lookups, updated.EvidenceRecovery, d)
	}
	if lookups[1][0].FilePath != "Route.java" || !strings.Contains(llm.prompts[1], "actualRoute") {
		t.Fatal("repair skipped the exact target or did not deliver its source")
	}
	if len(updated.EvidenceRecovery.PendingRequests) != 0 || len(updated.EvidenceRecovery.RemainingGaps) != 0 {
		t.Fatal("closed decision retained pending retrieval diagnostics")
	}
}

func TestRecoveryFieldRepairNewTargetDoesNotLoopOrInventConfirmation(t *testing.T) {
	reply := `{"verification_status":"confirmed","verification_reason":"调用范围仍未知","external_controllability":"unknown","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent","evidence_requests":[{"kind":"source","file_path":"Route.java","symbol":"actualRoute","line":7}],"missing_evidence":["route activation"]}`
	llm := &recoveryLLM{replies: []string{reply, reply}}
	lookups := 0
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups++
		if requests[0].FilePath == "Route.java" {
			return EvidenceLookupResult{Missing: []string{"outside_scan_selection:Route.java"}, Feedback: []string{"The requested route is not selected."}}
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	first := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "unknown", VariableConnectivity: "proven", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	updated, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), first, AgentAnalyzer)
	if err != nil || lookups != 2 || len(llm.prompts) != 2 || d.VerificationStatus != "needs_review" || !updated.EvidenceRecovery.Blocked || updated.EvidenceRecovery.StopReason != "incomplete_verification_fields" {
		t.Fatalf("repeated unsupported confirmation escaped bounds: err=%v lookups=%d trace=%+v d=%+v", err, lookups, updated.EvidenceRecovery, d)
	}
	if len(updated.EvidenceRecovery.PendingRequests) != 1 || updated.EvidenceRecovery.PendingRequests[0].FilePath != "Route.java" || !containsRecoveryGap(updated.EvidenceRecovery.RemainingGaps, "outside_scan_selection:Route.java") || !containsRecoveryGap(updated.EvidenceRecovery.RemainingGaps, "route_activation") {
		t.Fatalf("exact unresolved route or original gap lost: %+v", updated.EvidenceRecovery)
	}
}

func TestRecoveryFieldRepairKeepsHostSourceContinuation(t *testing.T) {
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"confirmed","verification_reason":"执行器尾部仍缺失","external_controllability":"unknown","variable_connectivity":"proven","dangerous_call":"proven","defense_effectiveness":"absent"}`,
		`{"verification_status":"rejected","verification_reason":"完整源码尾部只返回输入","dangerous_call":"disproven","defense_effectiveness":"unknown"}`,
	}}
	var lookups [][]EvidenceRequest
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		lookups = append(lookups, append([]EvidenceRequest(nil), requests...))
		if len(lookups) == 1 {
			return EvidenceLookupResult{References: []RepositorySourceReference{recoveryRef("Service")}, Missing: []string{"lookup_source_continuation:Service.java"}, Continuations: []EvidenceRequest{{Kind: "source", FilePath: "Service.java", Line: 6, EndLine: 9}}}
		}
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "Service.java", Line: 6, EndLine: 9, Code: "String finish(String x) {\n  return x;\n}\n"}}}
	}}
	first := findingVerificationDecision{VerificationStatus: "confirmed", ExternalControllability: "unknown", DangerousCall: "proven", DefenseEffectiveness: "absent"}
	updated, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), first, AgentAnalyzer)
	if err != nil || len(lookups) != 2 || d.VerificationStatus != "rejected" || updated.EvidenceRecovery.Blocked {
		t.Fatalf("field repair discarded host continuation: err=%v lookups=%v trace=%+v d=%+v", err, lookups, updated.EvidenceRecovery, d)
	}
	if lookups[1][0] != (EvidenceRequest{Kind: "source", FilePath: "Service.java", Line: 6, EndLine: 9}) {
		t.Fatalf("exact continuation scope broadened: %+v", lookups[1])
	}
}

func TestRecoveryRoundLimitPersistsExactRemainingTargets(t *testing.T) {
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"needs_review","verification_reason":"需要第二页","evidence_requests":[{"kind":"source","file_path":"Second.java","line":10,"end_line":15}],"missing_evidence":["second page"]}`,
		`{"verification_status":"needs_review","verification_reason":"需要第三页","evidence_requests":[{"kind":"source","file_path":"Third.java","line":20,"end_line":25}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要第四页","evidence_requests":[{"kind":"source","file_path":"Fourth.java","line":30,"end_line":35}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要第五页","evidence_requests":[{"kind":"source","file_path":"Fifth.java","line":36,"end_line":38}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要第六页","evidence_requests":[{"kind":"source","file_path":"Sixth.java","line":39,"end_line":39}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要第七页","evidence_requests":[{"kind":"source","file_path":"Seventh.java","line":40,"end_line":40}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要第八页","evidence_requests":[{"kind":"source","file_path":"Eighth.java","line":41,"end_line":41}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要最终守卫","evidence_requests":[{"kind":"source","file_path":"Guard.java","line":40,"end_line":45}],"missing_evidence":["guard activation"]}`,
	}}
	lookups := 0
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		request := requests[0]
		lookups++
		return EvidenceLookupResult{References: []RepositorySourceReference{{FilePath: request.FilePath, Line: request.Line, EndLine: request.Line, Code: "class ActualSource {}" + strings.Repeat(" ", lookups)}}, Missing: []string{"lookup_source_continuation:" + request.FilePath}, Continuations: []EvidenceRequest{{Kind: "source", FilePath: request.FilePath, Line: max(request.Line+6, 50), EndLine: max(request.Line+11, 55)}}}
	}}
	updated, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", FilePath: "First.java", Line: 1}}}, AgentAnalyzer)
	trace := updated.EvidenceRecovery
	// Every round adds source, so the progress allowance applies, and stops.
	if err != nil || len(llm.prompts) != evidenceRecoveryProgressRounds || trace.StopReason != "round_limit" || !trace.Blocked || d.VerificationStatus != "needs_review" {
		t.Fatalf("remaining retrieval bypassed the progress round bound: err=%v trace=%+v d=%+v", err, trace, d)
	}
	if len(trace.PendingRequests) < 2 || trace.PendingRequests[len(trace.PendingRequests)-1] != (EvidenceRequest{Kind: "source", FilePath: "Guard.java", Line: 40, EndLine: 45}) || !containsRecoveryGap(trace.RemainingGaps, "guard_activation") || !containsRecoveryGap(trace.RemainingGaps, "lookup_source_continuation:"+trace.Steps[evidenceRecoveryProgressRounds-1].Requests[0].FilePath) {
		t.Fatalf("round-limit checkpoint lost exact pending target or continuation: %+v", trace)
	}
}

func containsRecoveryGap(gaps []string, target string) bool {
	for _, gap := range gaps {
		if gap == target {
			return true
		}
	}
	return false
}
