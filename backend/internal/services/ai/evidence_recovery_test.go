package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

type recoveryLLM struct {
	mu      sync.Mutex
	replies []string
	prompts []string
	err     error
}

func (l *recoveryLLM) Name() string { return "recovery-test" }
func (l *recoveryLLM) Chat(_ context.Context, messages []Message) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prompts = append(l.prompts, messages[len(messages)-1].Content)
	if l.err != nil {
		return "", l.err
	}
	if len(l.replies) == 0 {
		return `{}`, nil
	}
	r := l.replies[0]
	l.replies = l.replies[1:]
	return r, nil
}
func (l *recoveryLLM) ChatStream(context.Context, []Message, func(string)) error { return nil }
func recoveryCandidate() FindingInput {
	return FindingInput{CandidateID: "c1", FilePath: "Controller.java", LineNumber: 3, EndLine: 3, CWE: "CWE-89", Category: "SQL注入", Title: "SQL注入", Severity: "high", Scanner: "ai_llm", CodeSnippet: "return service.search(name);", FunctionCode: "String run(String name) { return service.search(name); }", Source: "name", Sink: "service.search"}
}
func recoveryAdapter(l *recoveryLLM) LLMAdapter {
	return NewBudgetedAdapter(l, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})
}
func recoveryRef(name string) RepositorySourceReference {
	return RepositorySourceReference{Kind: "requested_method", FilePath: name + ".java", Symbol: name, Line: 5, EndLine: 5, Code: "String " + name + "(String x) { return x; }"}
}

func TestEvidenceRecoveryTwoRoundsAndFreshContext(t *testing.T) {
	first := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "Service"}}}
	llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"需要 Mapper","evidence_requests":[{"kind":"mapper_query","symbol":"Mapper"}]}`, `{"verification_status":"rejected","verification_reason":"绑定参数有效","dangerous_call":"disproven","defense_effectiveness":"effective"}`}}
	calls := 0
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, r []EvidenceRequest) EvidenceLookupResult {
		calls++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef(r[0].Symbol)}}
	}}
	original := recoveryCandidate()
	before, _ := json.Marshal(original)
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, original, first, AgentAnalyzer)
	if err != nil || calls != 2 || len(llm.prompts) != 2 || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "decision_reached" {
		t.Fatalf("closure failed: %v %#v %#v", err, f.EvidenceRecovery, d)
	}
	if !strings.Contains(llm.prompts[1], "Service.java") || !strings.Contains(llm.prompts[1], "Mapper.java") {
		t.Fatal("second round lost earlier source")
	}
	after, _ := json.Marshal(original)
	if string(before) != string(after) {
		t.Fatal("original evidence mutated")
	}
}

func TestEvidenceRecoveryDoesNotCarryStaleFailureIntoNextStage(t *testing.T) {
	f := recoveryCandidate()
	f.MissingEvidence = []string{"evidence_closure_incomplete:round_limit", "automated_verification_incomplete", "cross_repository:https://example.test/repo.git"}
	f.EvidenceRecovery = &EvidenceRecoveryTrace{Blocked: true, StopReason: "round_limit", Stage: string(AgentAnalyzer)}
	d := findingVerificationDecision{VerificationStatus: "needs_review", MissingEvidence: append([]string(nil), f.MissingEvidence...)}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Fatal("a concrete external dependency does not create a local lookup request")
		return EvidenceLookupResult{}
	}}
	updated, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(&recoveryLLM{}), input, f, d, AgentConfirmer)
	if err != nil || updated.EvidenceRecovery == nil || updated.EvidenceRecovery.Blocked || updated.EvidenceRecovery.StopReason != "external_evidence_required" {
		t.Fatalf("new stage did not close previous operational failure: %v %#v", err, updated.EvidenceRecovery)
	}
	for _, gaps := range [][]string{updated.MissingEvidence, decision.MissingEvidence} {
		for _, gap := range gaps {
			if strings.HasPrefix(gap, "evidence_closure_incomplete:") || gap == "automated_verification_incomplete" {
				t.Fatalf("stale operational marker survived: %#v", gaps)
			}
		}
	}
}

func TestRecoveryContinuationDropsBroadRequestWhenExactTargetExists(t *testing.T) {
	requests := prioritizeExactRecoveryRequests([]EvidenceRequest{
		{Kind: "service_callee"},
		{Kind: "service_callee", Symbol: "PortalService.delByAlias", FilePath: "PortalService.java"},
		{Kind: "service_callee"},
	})
	if len(requests) != 1 || requests[0].Symbol != "PortalService.delByAlias" {
		t.Fatalf("stale broad lookup consumed the exact request's window: %#v", requests)
	}
}

func TestRecoveryRepairsExplicitMalformedVerdictWithoutSourceReplay(t *testing.T) {
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"rejected","verification_reason":`,
		`still malformed`,
		`{"verification_status":"rejected","verification_reason":"真实源码中的参数化查询阻断注入","dangerous_call":"disproven","defense_effectiveness":"effective"}`,
	}}
	input := AgentInput{EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6), ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	f, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if err != nil || decision.VerificationStatus != "rejected" || f.EvidenceRecovery == nil || f.EvidenceRecovery.Blocked || len(llm.prompts) != 3 {
		t.Fatalf("malformed explicit verdict was not repaired safely: err=%v decision=%#v trace=%#v prompts=%d", err, decision, f.EvidenceRecovery, len(llm.prompts))
	}
}

func TestEvidenceRecoveryStopsRepeatedEvidence(t *testing.T) {
	repeated := `{"verification_status":"needs_review","verification_reason":"仍需服务","evidence_requests":[{"kind":"service_callee","symbol":"Service"}]}`
	llm := &recoveryLLM{replies: []string{repeated, repeated}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	f, _, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if err != nil || len(llm.prompts) != 2 || f.EvidenceRecovery.StopReason != "no_new_evidence" || !f.EvidenceRecovery.Blocked {
		t.Fatalf("repeated model call: %v %#v calls=%d", err, f.EvidenceRecovery, len(llm.prompts))
	}
}

func TestEvidenceRecoveryInventoryFeedbackReevaluatesOnceWithoutInventingSource(t *testing.T) {
	llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"需要真实配置证据","evidence_requests":[{"kind":"global_auth_config","file_path":"H2ConsoleController.java"}]}`}}
	calls := 0
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		calls++
		return EvidenceLookupResult{Complete: false, Missing: []string{"outside_scan_selection:H2ConsoleController.java"}, Feedback: []string{"路径不在扫描清单，请检查实际框架配置，不要猜测 Controller"}}
	}}
	f, d, validation, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if err != nil || calls != 2 || len(llm.prompts) != 1 || f.EvidenceRecovery == nil || !f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "no_new_evidence" {
		t.Fatalf("feedback repair not bounded: err=%v calls=%d prompts=%d trace=%+v", err, calls, len(llm.prompts), f.EvidenceRecovery)
	}
	if !strings.Contains(llm.prompts[0], "Host inventory feedback") || !strings.Contains(llm.prompts[0], "不要猜测 Controller") || len(f.EvidenceRecovery.Steps[0].Feedback) == 0 {
		t.Fatal("inventory correction not delivered or persisted")
	}
	d, _ = tightenVerificationDecisionForCoverage(f, d, validation)
	if d.VerificationStatus != "needs_review" || len(f.RepositoryEvidence.References) != 0 {
		t.Fatal("inventory diagnostics became source/security proof")
	}
}

func TestEvidenceRecoveryFailureIsNotNegativeEvidence(t *testing.T) {
	for _, reason := range []string{"invalid_output", "no_source", "budget"} {
		t.Run(reason, func(t *testing.T) {
			llm := &recoveryLLM{replies: []string{"not a decision"}}
			input := AgentInput{Context: map[string]string{"verification_source_complete": "true"}, ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{Complete: false, Missing: []string{"local_lookup_unresolved"}, References: []RepositorySourceReference{recoveryRef("Service")}}
			}}
			if reason == "no_source" {
				input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
					return EvidenceLookupResult{Complete: false, Missing: []string{"local_lookup_unresolved"}}
				}
			}
			if reason == "budget" {
				input.EvidenceRecoveryBudget = NewEvidenceRecoveryBudget(0)
			}
			f, d, expanded, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
			if err != nil {
				t.Fatal(err)
			}
			d, _ = tightenVerificationDecisionForCoverage(f, d, expanded)
			if d.VerificationStatus != "needs_review" || f.EvidenceRecovery == nil || !f.EvidenceRecovery.Blocked {
				t.Fatalf("incomplete evidence auto-rejected: %#v %#v", d, f.EvidenceRecovery)
			}
		})
	}
}

func TestEvidenceRecoveryDoesNotInheritPositiveFacets(t *testing.T) {
	llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"执行器未知","variable_connectivity":"unknown","missing_evidence":["external_service:query"]}`}}
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	_, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review", VariableConnectivity: "proven"}, AgentAnalyzer)
	if err != nil || d.VariableConnectivity != "unknown" || d.VerificationStatus != "needs_review" || len(llm.prompts) != 1 {
		t.Fatalf("inherited unsupported positive: %#v %v", d, err)
	}
}

func TestEvidenceRecoveryHighRiskSecondPassAndSafeExclusion(t *testing.T) {
	f := recoveryCandidate()
	if !evidenceRecoveryNeeded(f, findingVerificationDecision{VerificationStatus: "rejected"}) {
		t.Fatal("high-risk unproven chain not eligible")
	}
	for _, d := range []findingVerificationDecision{{VerificationStatus: "rejected", DangerousCall: "disproven"}, {VerificationStatus: "rejected", DefenseEffectiveness: "effective"}} {
		if evidenceRecoveryNeeded(f, d) {
			t.Fatal("definitive safe evidence was retried")
		}
	}
	f.Severity = "low"
	if evidenceRecoveryNeeded(f, findingVerificationDecision{VerificationStatus: "rejected"}) {
		t.Fatal("low-risk rejection triggered second pass")
	}
}

func TestEvidenceRecoveryBudgetAndCancellation(t *testing.T) {
	budget := NewEvidenceRecoveryBudget(7)
	var wg sync.WaitGroup
	var mu sync.Mutex
	count := 0
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if budget.reserve() {
				mu.Lock()
				count++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if count != 7 {
		t.Fatal(count)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		t.Error("read after cancel")
		return EvidenceLookupResult{}
	}}
	_, _, _, err := recoverVerificationEvidence(ctx, recoveryAdapter(&recoveryLLM{}), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestEvidenceRecoveryReservesBudgetForHighRiskChains(t *testing.T) {
	budget := NewEvidenceRecoveryBudget(64)
	low := recoveryCandidate()
	low.Severity = "low"
	for i := 0; i < 48; i++ {
		if !budget.reserveFor(low) {
			t.Fatal("ordinary budget lost")
		}
	}
	if budget.reserveFor(low) {
		t.Fatal("ordinary candidate exhausted high-risk reserve")
	}
	for i := 0; i < 16; i++ {
		if !budget.reserveFor(recoveryCandidate()) {
			t.Fatal("high-risk reserve unavailable")
		}
	}
	if budget.reserveFor(recoveryCandidate()) {
		t.Fatal("task budget exceeded")
	}
}

func TestEvidenceRecoveryAnalyzerAndConfirmerEntry(t *testing.T) {
	for _, stage := range []AgentType{AgentAnalyzer, AgentConfirmer} {
		t.Run(string(stage), func(t *testing.T) {
			llm := &recoveryLLM{replies: []string{`{"verification_status":"needs_review","verification_reason":"缺少服务","evidence_requests":[{"kind":"service_callee","symbol":"Service"}]}`, `{"verification_status":"rejected","verification_reason":"服务仅返回参数，没有执行查询","dangerous_call":"disproven","defense_effectiveness":"effective","chain_nodes":[{"role":"sink","name":"Service","file_path":"Service.java","line":5,"evidence":"String Service(String x) { return x; }"}]}`}}
			var agent Agent = &AnalyzerAgent{llm: recoveryAdapter(llm)}
			f := recoveryCandidate()
			if stage == AgentConfirmer {
				agent = &ConfirmerAgent{llm: recoveryAdapter(llm)}
				f.VerificationStatus = "confirmed"
				f.Status = "confirmed"
				f.ExternalControllability = "proven"
				f.VariableConnectivity = "proven"
				f.DangerousCall = "proven"
				f.DefenseEffectiveness = "absent"
			}
			input := AgentInput{Findings: []FindingInput{f}, ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
				return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
			}}
			out, err := agent.Execute(context.Background(), input)
			if err != nil || len(llm.prompts) != 2 || len(out.Findings) != 1 || out.Findings[0].EvidenceRecovery == nil {
				t.Fatalf("entry did not recover: %v %#v calls=%d", err, out, len(llm.prompts))
			}
		})
	}
}

func TestEvidenceRecoveryBatchKeepsCandidateIdentity(t *testing.T) {
	first, second := recoveryCandidate(), recoveryCandidate()
	first.Description, second.Description = "输入进入查询服务，需检查参数绑定。", "输入进入另一个查询服务，需检查参数绑定。"
	second.FilePath = "Second.java"
	candidates := ensureFindingCandidateIDs([]FindingInput{first, second})
	first, second = candidates[0], candidates[1]
	llm := &recoveryLLM{replies: []string{
		`[{"finding_id":"c2","verification_status":"rejected","verification_reason":"常量查询","dangerous_call":"disproven"},{"finding_id":"c1","verification_status":"needs_review","verification_reason":"缺少服务","evidence_requests":[{"kind":"service_callee","symbol":"Service"}]}]`,
		`{"finding_id":"invented","verification_status":"rejected","verification_reason":"绑定参数有效","dangerous_call":"disproven","defense_effectiveness":"effective"}`,
	}}
	llm.replies[0] = strings.ReplaceAll(strings.ReplaceAll(llm.replies[0], `"c1"`, `"`+first.CandidateID+`"`), `"c2"`, `"`+second.CandidateID+`"`)
	input := AgentInput{Files: []string{"File: Controller.java\nLine 3 | service.search(name)"}, Findings: []FindingInput{first, second}, ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	out, err := (&AnalyzerAgent{llm: recoveryAdapter(llm)}).Execute(context.Background(), input)
	if err != nil || len(out.Findings) != 2 || len(llm.prompts) != 2 {
		t.Fatalf("batch closure failed: %v %#v calls=%d", err, out, len(llm.prompts))
	}
	if out.Findings[0].CandidateID != first.CandidateID || out.Findings[0].FilePath != first.FilePath || out.Findings[0].EvidenceRecovery == nil || out.Findings[1].CandidateID != second.CandidateID || out.Findings[1].EvidenceRecovery != nil {
		t.Fatalf("reordered or relocated candidate: %#v", out.Findings)
	}
}

func TestEvidenceRecoveryRoundLimitRetainsUnsearchedGaps(t *testing.T) {
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"needs_review","verification_reason":"需要 Mapper","evidence_requests":[{"kind":"mapper_query","symbol":"Mapper"}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要实际执行器","evidence_requests":[{"kind":"service_callee","symbol":"Executor"}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要 guard","evidence_requests":[{"kind":"service_callee","symbol":"Guard"}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要 context","evidence_requests":[{"kind":"service_callee","symbol":"Context"}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要 policy","evidence_requests":[{"kind":"service_callee","symbol":"Policy"}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要 config","evidence_requests":[{"kind":"service_callee","symbol":"Config"}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要 auth","evidence_requests":[{"kind":"service_callee","symbol":"Auth"}]}`,
		`{"verification_status":"needs_review","verification_reason":"需要 router","evidence_requests":[{"kind":"service_callee","symbol":"Router"}]}`,
	}}
	input := AgentInput{Context: map[string]string{"verification_source_complete": "true"}, ResolveFindingEvidence: func(_ context.Context, _ FindingInput, r []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef(r[0].Symbol)}}
	}}
	f, d, validation, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "Service"}}}, AgentAnalyzer)
	d, _ = tightenVerificationDecisionForCoverage(f, d, validation)
	if err != nil || !f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "round_limit" || d.VerificationStatus != "needs_review" || len(llm.prompts) != evidenceRecoveryProgressRounds {
		t.Fatalf("unsearched next-round gap disappeared: %v %#v %#v", err, f.EvidenceRecovery, d)
	}
}

// 2026-10-13 and 2026-10-14 idurar AppSettingForm.jsx (CWE-434): the analyzer
// walked form -> module -> redux action -> backend route one hop per round
// and stopped at round 4 while still adding source.
func TestProgressingRecoveryContinuesPastTheBaseRounds(t *testing.T) {
	var replies []string
	for _, hop := range []string{"Module", "Form", "Action", "Route", "Middleware", "Handler"} {
		replies = append(replies, `{"verification_status":"needs_review","verification_reason":"继续追踪上传链路","evidence_requests":[{"kind":"service_callee","symbol":"`+hop+`"}]}`)
	}
	replies = append(replies, `{"verification_status":"rejected","verification_reason":"服务端按魔数和大小校验上传","dangerous_call":"disproven","defense_effectiveness":"effective"}`)
	llm := &recoveryLLM{replies: replies}
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, r []EvidenceRequest) EvidenceLookupResult {
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef(r[0].Symbol)}}
	}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "service_callee", Symbol: "Service"}}}, AgentAnalyzer)
	if err != nil || len(llm.prompts) != evidenceRecoveryRounds+1 || f.EvidenceRecovery.StopReason != "decision_reached" || f.EvidenceRecovery.Blocked || d.VerificationStatus != "rejected" {
		t.Fatalf("a chain still adding source stopped at the base rounds: %v calls=%d %#v %q", err, len(llm.prompts), f.EvidenceRecovery, d.VerificationStatus)
	}
}
