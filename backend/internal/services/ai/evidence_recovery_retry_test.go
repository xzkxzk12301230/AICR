package ai

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const recoveredSafeDecision = `{"verification_status":"rejected","verification_reason":"真实源码只返回输入，不执行查询","dangerous_call":"disproven","defense_effectiveness":"effective"}`

type recoveryRetryReply struct {
	body string
	err  error
}

type recoveryRetryFixture struct {
	replies []recoveryRetryReply
	calls   [][]Message
}

func (l *recoveryRetryFixture) Name() string { return "recovery-retry-test" }
func (l *recoveryRetryFixture) Chat(_ context.Context, messages []Message) (string, error) {
	l.calls = append(l.calls, append([]Message(nil), messages...))
	if len(l.replies) == 0 {
		return "", errors.New("unexpected fixture call")
	}
	r := l.replies[0]
	l.replies = l.replies[1:]
	return r.body, r.err
}
func (l *recoveryRetryFixture) ChatStream(context.Context, []Message, func(string)) error { return nil }

func fastEvidenceRetryFixture(t *testing.T) {
	t.Helper()
	oldQueue, oldTransient := evidenceQueueRetryDelays, llmTransientRetryDelays
	evidenceQueueRetryDelays = []time.Duration{0, 0}
	llmTransientRetryDelays = nil
	t.Cleanup(func() { evidenceQueueRetryDelays, llmTransientRetryDelays = oldQueue, oldTransient })
}

func runRecoveryRetryFixture(l *recoveryRetryFixture, budget *EvidenceRecoveryBudget) (FindingInput, findingVerificationDecision, int, error) {
	lookups := 0
	input := AgentInput{EvidenceRecoveryBudget: budget, ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{recoveryRef("Service")}}
	}}
	adapter := NewBudgetedAdapter(l, RuntimeConfig{ContextWindow: 32768, MaxTokens: 8192})
	f, d, _, err := recoverVerificationEvidence(context.Background(), adapter, input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review"}, AgentAnalyzer)
	return f, d, lookups, err
}

func queueStarvationFixtureError() error {
	return fmt.Errorf("scheduler: %w", &llmQueueTimeoutError{wait: time.Minute})
}

func TestProviderConcurrencyRecoversAfterSixSuccessesAndTenSecondCooldown(t *testing.T) {
	l := &sharedLLMLimiter{activeByTask: map[string]int{}, globalLimit: 12, effectiveLimit: 12, perTaskLimit: 5, perTaskBurst: 12}
	start := time.Now()
	l.releaseWithOutcome("task", errors.New("LLM error 429: rate limit"), time.Second)
	if l.effectiveLimit != 6 || l.pressureUntil.Before(start.Add(10*time.Second)) || l.pressureUntil.After(time.Now().Add(10*time.Second)) {
		t.Fatalf("unexpected pressure cooldown/limit: %+v", l)
	}
	for i := 0; i < 6; i++ {
		l.releaseWithOutcome("task", nil, 3*time.Minute)
	}
	if l.effectiveLimit != 6 || l.successStreak != 0 {
		t.Fatal("successes during cooldown must not trigger recovery")
	}
	l.pressureUntil = time.Now().Add(-time.Second)
	for i := 0; i < 5; i++ {
		l.releaseWithOutcome("task", nil, 3*time.Minute)
	}
	if l.effectiveLimit != 6 {
		t.Fatal("recovered before six successes")
	}
	l.releaseWithOutcome("task", nil, 3*time.Minute)
	if l.effectiveLimit != 7 || l.successStreak != 0 {
		t.Fatal("six successful reasoning calls did not restore exactly one slot")
	}
	for i := 0; i < 100; i++ {
		l.releaseWithOutcome("task", nil, time.Second)
	}
	if l.effectiveLimit != 12 {
		t.Fatal("recovery exceeded or failed to reach configured limit")
	}
	l.effectiveLimit = 1
	l.pressureUntil = time.Now().Add(-time.Second)
	l.releaseWithOutcome("task", errors.New("LLM error 503: overloaded"), time.Second)
	if l.effectiveLimit != 1 || !l.pressureUntil.After(time.Now()) {
		t.Fatal("pressure at the one-slot floor did not renew cooldown")
	}
}

func TestEvidenceQueueRetryRetainsSameSourceAndSingleRequestBudget(t *testing.T) {
	fastEvidenceRetryFixture(t)
	b := NewCandidateEvidenceRecoveryBudget(1)
	l := &recoveryRetryFixture{replies: []recoveryRetryReply{{err: queueStarvationFixtureError()}, {body: recoveredSafeDecision}}}
	f, d, lookups, err := runRecoveryRetryFixture(l, b)
	if err != nil || lookups != 1 || len(l.calls) != 2 || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked || f.EvidenceRecovery.QueueRetries != 1 {
		t.Fatalf("queue starvation aborted closure: err=%v lookups=%d calls=%d trace=%+v decision=%+v", err, lookups, len(l.calls), f.EvidenceRecovery, d)
	}
	if !reflect.DeepEqual(l.calls[0], l.calls[1]) || len(f.EvidenceRecovery.Steps) != 1 || f.EvidenceRecovery.Steps[0].SentReferences != 1 {
		t.Fatal("queue retry lost its evidence or spent a discovery round")
	}
	if b.reserveForStage(recoveryCandidate(), AgentAnalyzer) {
		t.Fatal("a successfully dispatched model call was incorrectly refunded")
	}
}

func TestEvidenceQueueExhaustionRefundsOnlyUnsentRequestsAndKeepsUnknown(t *testing.T) {
	fastEvidenceRetryFixture(t)
	for _, b := range []*EvidenceRecoveryBudget{NewCandidateEvidenceRecoveryBudget(1), NewEvidenceRecoveryBudget(1)} {
		l := &recoveryRetryFixture{replies: []recoveryRetryReply{{err: queueStarvationFixtureError()}, {err: queueStarvationFixtureError()}, {err: queueStarvationFixtureError()}}}
		f, d, lookups, err := runRecoveryRetryFixture(l, b)
		if err != nil || lookups != 1 || len(l.calls) != 3 || !f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != "queue_retry_exhausted" || f.EvidenceRecovery.QueueRetries != 2 || d.VerificationStatus != "needs_review" {
			t.Fatalf("queue retry was unbounded or hid the unknown: err=%v trace=%+v decision=%+v calls=%d", err, f.EvidenceRecovery, d, len(l.calls))
		}
		if len(f.EvidenceRecovery.Seen) != 0 || f.EvidenceRecovery.Steps[0].SentReferences != 0 || f.EvidenceRecovery.Steps[0].AddedReferences != 0 {
			t.Fatal("queued source incorrectly marked as delivered to the model")
		}
		if !b.reserveForStage(recoveryCandidate(), AgentAnalyzer) || b.reserveForStage(recoveryCandidate(), AgentAnalyzer) {
			t.Fatal("unsent request was not refunded exactly once")
		}
	}
}

func TestEvidenceQueueRecoveryIncludesSourceRepairAndNormalizer(t *testing.T) {
	fastEvidenceRetryFixture(t)
	for _, normalize := range []bool{false, true} {
		l := &recoveryRetryFixture{replies: []recoveryRetryReply{{body: `{"verification_status":"rejected",`}}}
		limit := 2
		if normalize {
			l.replies = append(l.replies, recoveryRetryReply{body: "still invalid"})
			limit++
		}
		l.replies = append(l.replies, recoveryRetryReply{err: queueStarvationFixtureError()}, recoveryRetryReply{body: recoveredSafeDecision})
		f, d, _, err := runRecoveryRetryFixture(l, NewCandidateEvidenceRecoveryBudget(limit))
		if err != nil || d.VerificationStatus != "rejected" || f.EvidenceRecovery.Blocked || f.EvidenceRecovery.QueueRetries != 1 || len(l.calls) != limit+1 {
			t.Fatalf("repair queue not recovered: normalize=%v err=%v trace=%+v calls=%d", normalize, err, f.EvidenceRecovery, len(l.calls))
		}
	}
}

func TestEvidenceRepairQueueExhaustionDoesNotBecomeInvalidJSONOrSpendBudget(t *testing.T) {
	fastEvidenceRetryFixture(t)
	b := NewCandidateEvidenceRecoveryBudget(2)
	l := &recoveryRetryFixture{replies: []recoveryRetryReply{{body: `{"verification_status":"rejected",`}, {err: queueStarvationFixtureError()}, {err: queueStarvationFixtureError()}, {err: queueStarvationFixtureError()}}}
	f, _, _, err := runRecoveryRetryFixture(l, b)
	if err != nil || f.EvidenceRecovery.StopReason != "queue_retry_exhausted" || len(l.calls) != 4 || !f.EvidenceRecovery.Blocked {
		t.Fatalf("repair starvation mislabeled: err=%v trace=%+v calls=%d", err, f.EvidenceRecovery, len(l.calls))
	}
	if !b.reserveForStage(recoveryCandidate(), AgentAnalyzer) || b.reserveForStage(recoveryCandidate(), AgentAnalyzer) {
		t.Fatal("only the unsent repair, not the sent malformed answer, may be refunded")
	}
}

func TestEvidenceRealProviderTimeoutIsNotQueueStarvation(t *testing.T) {
	fastEvidenceRetryFixture(t)
	b := NewCandidateEvidenceRecoveryBudget(1)
	l := &recoveryRetryFixture{replies: []recoveryRetryReply{{err: context.DeadlineExceeded}}}
	f, _, _, err := runRecoveryRetryFixture(l, b)
	if err != nil || len(l.calls) != 1 || f.EvidenceRecovery.StopReason != "request_failed" || f.EvidenceRecovery.QueueRetries != 0 || f.EvidenceRecovery.Steps[0].RequestFailure != "provider_timeout" {
		t.Fatalf("provider timeout incorrectly requeued: err=%v trace=%+v", err, f.EvidenceRecovery)
	}
	if b.reserveForStage(recoveryCandidate(), AgentAnalyzer) {
		t.Fatal("sent timeout was refunded")
	}
}

func TestEvidenceQueueRetriesAreSharedAcrossMainAndRepair(t *testing.T) {
	fastEvidenceRetryFixture(t)
	l := &recoveryRetryFixture{replies: []recoveryRetryReply{
		{err: queueStarvationFixtureError()}, {body: "invalid JSON"},
		{err: queueStarvationFixtureError()}, {err: queueStarvationFixtureError()},
	}}
	f, d, _, err := runRecoveryRetryFixture(l, NewCandidateEvidenceRecoveryBudget(2))
	if err != nil || len(l.calls) != 4 || f.EvidenceRecovery.QueueRetries != 2 || f.EvidenceRecovery.StopReason != "queue_retry_exhausted" || d.VerificationStatus != "needs_review" {
		t.Fatalf("format repair reset queue retry allowance: err=%v trace=%+v calls=%d", err, f.EvidenceRecovery, len(l.calls))
	}
}

func TestEvidenceQueuedEmptyRepairRefundsReserveButNotInitialModelCall(t *testing.T) {
	fastEvidenceRetryFixture(t)
	b := NewCandidateEvidenceRecoveryBudget(1)
	l := &recoveryRetryFixture{replies: []recoveryRetryReply{
		{err: errEmptyCompletion}, {err: queueStarvationFixtureError()},
		{err: queueStarvationFixtureError()}, {err: queueStarvationFixtureError()},
	}}
	f, _, _, err := runRecoveryRetryFixture(l, b)
	if err != nil || f.EvidenceRecovery.StopReason != "queue_retry_exhausted" || !f.EvidenceRecovery.Steps[0].EmptyResponseRepair {
		t.Fatalf("empty-body repair queue failed unexpectedly: err=%v trace=%+v", err, f.EvidenceRecovery)
	}
	if b.reserveForStage(recoveryCandidate(), AgentAnalyzer) {
		t.Fatal("initial provider empty response was not an unsent request")
	}
	if !b.reserveEmptyRepair(recoveryCandidate(), AgentAnalyzer) || b.reserveEmptyRepair(recoveryCandidate(), AgentAnalyzer) {
		t.Fatal("queued-only empty repair did not refund exactly one reserved allowance")
	}
}

func TestEvidenceQueueRetryDelayHonorsCancellation(t *testing.T) {
	fastEvidenceRetryFixture(t)
	evidenceQueueRetryDelays = []time.Duration{time.Hour, time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &recoveryRetryFixture{replies: []recoveryRetryReply{{err: queueStarvationFixtureError()}}}
	a := &evidenceRecoveryRetryAdapter{base: l, onRetry: cancel}
	start := time.Now()
	_, err := a.Chat(ctx, nil)
	if !errors.Is(err, context.Canceled) || len(l.calls) != 1 || time.Since(start) > time.Second {
		t.Fatalf("cancellation did not interrupt queue backoff: err=%v calls=%d", err, len(l.calls))
	}
}

func TestEvidenceEmptyBodyHasOneIndependentSourceBoundRepair(t *testing.T) {
	fastEvidenceRetryFixture(t)
	for _, emptyErr := range []error{nil, errEmptyCompletion, errEmptyCompletionTruncated} {
		b := NewCandidateEvidenceRecoveryBudget(1)
		l := &recoveryRetryFixture{replies: []recoveryRetryReply{{err: emptyErr}, {body: recoveredSafeDecision}}}
		f, d, _, err := runRecoveryRetryFixture(l, b)
		if err != nil || len(l.calls) != 2 || f.EvidenceRecovery.Blocked || !f.EvidenceRecovery.Steps[0].EmptyResponseRepair || d.VerificationStatus != "rejected" {
			t.Fatalf("empty response lost dedicated repair: empty=%v err=%v trace=%+v calls=%d", emptyErr, err, f.EvidenceRecovery, len(l.calls))
		}
		if !strings.Contains(l.calls[1][1].Content, "Service.java") || !strings.Contains(l.calls[1][1].Content, recoveryCandidate().CodeSnippet) {
			t.Fatal("empty output repair invented a verdict without the original source")
		}
		if b.reserveForStage(recoveryCandidate(), AgentAnalyzer) || b.reserveEmptyRepair(recoveryCandidate(), AgentAnalyzer) {
			t.Fatal("main or empty-repair budget was not consumed")
		}
	}
}

func TestEvidenceEmptyReserveCannotFundArbitraryRetriesOrDiscovery(t *testing.T) {
	fastEvidenceRetryFixture(t)
	for _, test := range []struct {
		first, second string
		limit, calls  int
		stop          string
	}{
		{"", "", 1, 2, "invalid_output"},
		{"not JSON", recoveredSafeDecision, 1, 1, "invalid_output"},
		{"", recoveredSafeDecision, 0, 0, "request_budget_exhausted"},
	} {
		b := NewEvidenceRecoveryBudget(test.limit)
		l := &recoveryRetryFixture{replies: []recoveryRetryReply{{body: test.first}, {body: test.second}}}
		f, d, _, err := runRecoveryRetryFixture(l, b)
		if err != nil || len(l.calls) != test.calls || !f.EvidenceRecovery.Blocked || f.EvidenceRecovery.StopReason != test.stop || d.VerificationStatus != "needs_review" {
			t.Fatalf("reserved repair bypassed limits: test=%+v err=%v trace=%+v calls=%d", test, err, f.EvidenceRecovery, len(l.calls))
		}
	}
}

func TestEvidenceEmptyReserveIsConcurrentAndCandidateStageScoped(t *testing.T) {
	b := NewCandidateEvidenceRecoveryBudget(1)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.reserveEmptyRepair(recoveryCandidate(), AgentAnalyzer) {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("reserved empty repair was consumed %d times", accepted.Load())
	}
	other := recoveryCandidate()
	other.CandidateID = "another-candidate"
	if !b.reserveEmptyRepair(other, AgentAnalyzer) || !b.reserveEmptyRepair(recoveryCandidate(), AgentConfirmer) {
		t.Fatal("one candidate/stage stole another's empty repair")
	}
	if !b.reserveForStage(recoveryCandidate(), AgentAnalyzer) {
		t.Fatal("empty repair consumed ordinary discovery budget")
	}
}
