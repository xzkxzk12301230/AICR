package ai

import "testing"

func fairShareTestLimiter(global, perTask, burst, fairMin int) *sharedLLMLimiter {
	return &sharedLLMLimiter{activeByTask: map[string]int{}, globalLimit: global, effectiveLimit: global, perTaskLimit: perTask, perTaskBurst: burst, fairShareMin: fairMin}
}

func (l *sharedLLMLimiter) enqueueForTest(task string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := 0; i < n; i++ {
		l.waiting = append(l.waiting, &llmSlotRequest{taskID: task, ready: make(chan struct{})})
	}
	l.dispatchLocked()
}

func (l *sharedLLMLimiter) activeForTest(task string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.activeByTask[task]
}

func TestFairShareSingleTaskKeepsWholeLimit(t *testing.T) {
	l := fairShareTestLimiter(12, 12, 12, 2)
	l.enqueueForTest("big", 20)
	if got := l.activeForTest("big"); got != 12 {
		t.Fatalf("a lone task must keep the configured burst, got %d", got)
	}
}

func TestFairShareLargeScanCannotKeepAllSlotsWhileOthersQueue(t *testing.T) {
	// Production shape: ai_agent_concurrency=12 with per-task=burst=12.
	l := fairShareTestLimiter(12, 12, 12, 2)
	l.enqueueForTest("big", 40)
	l.enqueueForTest("b", 10)
	l.enqueueForTest("c", 10)
	// Big holds every slot; as its calls finish, freed slots go to the
	// queued tasks until all three converge on ceil(12/3)=4.
	for i := 0; i < 8; i++ {
		l.release("big")
	}
	if b, c, big := l.activeForTest("b"), l.activeForTest("c"), l.activeForTest("big"); b != 4 || c != 4 || big != 4 {
		t.Fatalf("freed slots must go to queued tasks first: big=%d b=%d c=%d", big, b, c)
	}
	// Steady state: a finished call of any task is refilled by that task,
	// never by the large scan beyond its share.
	l.release("b")
	l.release("big")
	if b, c, big := l.activeForTest("b"), l.activeForTest("c"), l.activeForTest("big"); b != 4 || c != 4 || big != 4 {
		t.Fatalf("fair share not reached: big=%d b=%d c=%d", big, b, c)
	}
}

func TestFairShareFollowsReducedEffectiveLimitAndFloor(t *testing.T) {
	l := fairShareTestLimiter(12, 12, 12, 2)
	l.effectiveLimit = 6 // gateway 500/502 back-off
	if got := l.contendedTaskLimitLocked(3); got != 2 {
		t.Fatalf("6 slots / 3 tasks = 2, got %d", got)
	}
	if got := l.contendedTaskLimitLocked(5); got != 2 {
		t.Fatalf("share must not drop below the configured floor, got %d", got)
	}
	if got := l.contendedTaskLimitLocked(1); got != 12 {
		t.Fatalf("single task must keep the burst, got %d", got)
	}
	l.perTaskLimit = 1
	if got := l.contendedTaskLimitLocked(2); got != 1 {
		t.Fatalf("an explicit lower per-task limit still wins, got %d", got)
	}
	l.perTaskLimit, l.fairShareMin = 12, 0
	if got := l.contendedTaskLimitLocked(3); got != 12 {
		t.Fatalf("disabled fair sharing must keep the old behaviour, got %d", got)
	}
}

func TestFairShareLendsIdleCapacity(t *testing.T) {
	// Another task is active but not waiting: its unused share is lent.
	l := fairShareTestLimiter(12, 12, 12, 2)
	l.enqueueForTest("small", 1)
	l.enqueueForTest("big", 20)
	if big := l.activeForTest("big"); big != 11 {
		t.Fatalf("idle capacity must be lent up to the burst, got %d", big)
	}
}

func TestFairShareConfiguredFromRuntime(t *testing.T) {
	base := &timingAdapter{}
	limited := withRuntimeConcurrencyLimit(base, RuntimeConfig{Provider: "fair-share-test", BaseURL: "http://fair-share", APIKey: "k1", Concurrent: 12}).(*concurrencyLimitedAdapter)
	if limited.limiter.fairShareMin != DefaultFairShareMin {
		t.Fatalf("default fair share not applied: %d", limited.limiter.fairShareMin)
	}
	limited = withRuntimeConcurrencyLimit(base, RuntimeConfig{Provider: "fair-share-test", BaseURL: "http://fair-share", APIKey: "k1", Concurrent: 12, FairShareMin: -1}).(*concurrencyLimitedAdapter)
	if limited.limiter.fairShareMin != 0 {
		t.Fatalf("fair share not disabled: %d", limited.limiter.fairShareMin)
	}
	if fairShareMinFromConfig(0) != -1 || fairShareMinFromConfig(3) != 3 {
		t.Fatal("environment mapping wrong")
	}
}
