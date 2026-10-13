package ai

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// needsBudgetFixture answers only when the request allows at least need
// tokens; below that a reasoning model spends the whole budget thinking.
type needsBudgetFixture struct {
	need    int
	allowed int
	outputs []int
}

func (a *needsBudgetFixture) Name() string { return SECLLMProvider }
func (a *needsBudgetFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (a *needsBudgetFixture) Chat(ctx context.Context, _ []Message) (string, error) {
	output := requestCompletionTokens(ctx, 8192)
	a.outputs = append(a.outputs, output)
	if a.allowed > 0 && output > a.allowed {
		return "", errors.New("LLM error 400: max_tokens exceeds model limit")
	}
	if output < a.need {
		return "", errEmptyCompletionTruncated
	}
	return "complete", nil
}

func stageBudgetContext(task, stage string, unit int) context.Context {
	return WithLLMRequestMetadata(WithLLMTaskID(context.Background(), task), LLMRequestMetadata{Stage: stage, UnitID: fmt.Sprintf("unit-%d", unit)})
}

// 2026-10-13 idurar scan: half of all requests reached max_tokens=8192 and 37%
// of request time went to first attempts that were re-sent at 16K/32K.
func TestStageLearnsStartingBudgetFromItsOwnFirstAttempts(t *testing.T) {
	base := &needsBudgetFixture{need: 12000}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	for unit := 0; unit < completionStageMinSamples; unit++ {
		if got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", unit), adapter, nil); got != "complete" || err != nil || truncated {
			t.Fatalf("unit %d did not recover: %q %v %t", unit, got, err, truncated)
		}
	}
	if len(base.outputs) != 2*completionStageMinSamples {
		t.Fatalf("each early unit should pay one 8K attempt: %v", base.outputs)
	}
	base.outputs = nil
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "analyzer", 99), adapter, nil)
	if !reflect.DeepEqual(base.outputs, []int{16384}) {
		t.Fatalf("a later unit still started at the exhausted level: %v", base.outputs)
	}
	base.outputs = nil
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "confirmer", 1), adapter, nil)
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name()+"-other-task", "analyzer", 1), adapter, nil)
	if !reflect.DeepEqual(base.outputs, []int{8192, 16384, 8192, 16384}) {
		t.Fatalf("learning crossed stages or tasks: %v", base.outputs)
	}
}

// stageStartAfter replays first attempts in which every exhaustEvery-th unit
// needs more than 8K and reports the level a later unit starts at.
func stageStartAfter(t *testing.T, units, exhaustEvery int) []int {
	t.Helper()
	base := &needsBudgetFixture{}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	for unit := 1; unit <= units; unit++ {
		base.need = 0
		if unit%exhaustEvery == 0 {
			base.need = 12000
		}
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "confirmer", unit), adapter, nil)
	}
	base.outputs, base.need = nil, 0
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "confirmer", 99), adapter, nil)
	return base.outputs
}

func TestStageBudgetStaysWhenExhaustionIsRare(t *testing.T) {
	if got := stageStartAfter(t, 20, 20); !reflect.DeepEqual(got, []int{8192}) {
		t.Fatalf("one exhaustion in 20 raised every unit's budget: %v", got)
	}
}

// 2026-10-13 15:57 idurar scan: 10% of analyzer replies needed more than 16K
// and 36% of business-chain replies; at the former 25% threshold the analyzer
// kept paying a 16K attempt for each of them.
func TestStageBudgetRisesOnceExhaustionReachesTenPercent(t *testing.T) {
	if got := stageStartAfter(t, 16, 8); !reflect.DeepEqual(got, []int{16384}) {
		t.Fatalf("2 exhaustions in 16 first attempts did not raise the start: %v", got)
	}
}

func TestStageBudgetRejectedByRouteFallsBackAndStays(t *testing.T) {
	base := &needsBudgetFixture{need: 12000}
	adapter := &budgetedAdapter{base: base, budget: NewPromptBudget(250000, 8192)}
	for unit := 0; unit < completionStageMinSamples; unit++ {
		_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", unit), adapter, nil)
	}
	base.outputs, base.allowed, base.need = nil, 8192, 0
	got, err, truncated := chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 50), adapter, nil)
	if got != "complete" || err != nil || truncated || !reflect.DeepEqual(base.outputs, []int{16384, 8192}) {
		t.Fatalf("rejected learned budget did not fall back: %q %v %t %v", got, err, truncated, base.outputs)
	}
	base.outputs = nil
	_, _, _ = chatWithTransientRetryObserved(stageBudgetContext(t.Name(), "business_chain_audit", 51), adapter, nil)
	if !reflect.DeepEqual(base.outputs, []int{8192}) {
		t.Fatalf("a rejected level kept being requested: %v", base.outputs)
	}
}

type truncatingChainFixture struct {
	calls   int
	replies []func() (string, error)
}

func (f *truncatingChainFixture) Name() string { return "fixture" }
func (f *truncatingChainFixture) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}
func (f *truncatingChainFixture) Chat(context.Context, []Message) (string, error) {
	reply := f.replies[min(f.calls, len(f.replies)-1)]
	f.calls++
	return reply()
}

// Three idurar jobs had a decided state with a retained candidate, fetched
// more source, and then lost the re-evaluation to reasoning exhaustion.
func TestDecidedCandidateSurvivesTruncatedReevaluationButNotWrongAnswer(t *testing.T) {
	candidate := []FindingInput{{Title: "对象归属校验缺失", Description: "入口参数跨层进入对象读取", FilePath: "repo.java", LineNumber: 7, CodeSnippet: "return database.read(key);", CWE: "CWE-639"}}
	decided := func() (string, error) {
		return decidedChainReply("candidate", []EvidenceRequest{{Kind: "source", FilePath: "Model.java"}}, candidate), nil
	}
	input := func() AgentInput {
		in := chainFixtureInput()
		in.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "Model.java", Line: 1, EndLine: 1, Code: "class Model {}"}}}
		}
		return in
	}
	truncatedReply := func() (string, error) { return "", errEmptyCompletionTruncated }
	r := RunBusinessChainAudits(context.Background(), &truncatingChainFixture{replies: []func() (string, error){decided, truncatedReply}}, input())[0]
	if r.Status != "completed" || r.CompletionBasis != "candidate_verification_deferred" || len(r.Findings) != 1 || r.Findings[0].VerificationStatus != "needs_review" || !containsChainString(r.ValidationErrors, "reevaluation_failed:chain_output_truncated") {
		t.Fatalf("an exhausted re-evaluation discarded a deferrable decided state: %+v", r)
	}

	wrongJob := func() (string, error) { return `{"job_id":"wrong-job","checks":[]}`, nil }
	r = RunBusinessChainAudits(context.Background(), &truncatingChainFixture{replies: []func() (string, error){decided, wrongJob}}, input())[0]
	if r.Status == "completed" {
		t.Fatalf("a contradictory later answer was closed by deferral: %+v", r)
	}

	undecided := func() (string, error) {
		return decidedChainReply("unknown", []EvidenceRequest{{Kind: "source", FilePath: "Model.java"}}, nil), nil
	}
	r = RunBusinessChainAudits(context.Background(), &truncatingChainFixture{replies: []func() (string, error){undecided, truncatedReply}}, input())[0]
	if r.Status == "completed" || r.Gaps[len(r.Gaps)-1] != "chain_output_truncated" {
		t.Fatalf("truncation closed a job that still had an unknown check: %+v", r)
	}
}
