package ai

import (
	"context"
	"sync"
	"testing"
	"time"
)

type deterministicCacheTestLLM struct {
	mu         sync.Mutex
	calls      int
	delay      time.Duration
	truncated  bool
	emptyCalls int
}

func (l *deterministicCacheTestLLM) Chat(ctx context.Context, _ []Message) (string, error) {
	l.mu.Lock()
	l.calls++
	call := l.calls
	l.mu.Unlock()
	if l.delay > 0 {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(l.delay):
		}
	}
	if l.truncated {
		markCompletionTruncated(ctx)
	}
	if call <= l.emptyCalls {
		return "", nil
	}
	return `{"verification_status":"rejected","verification_reason":"stable"}`, nil
}

func TestDeterministicResponseCacheDoesNotCacheEmptyProviderCompletion(t *testing.T) {
	base := &deterministicCacheTestLLM{emptyCalls: 1}
	adapter := withDeterministicResponseCache(base, t.Name())
	messages := []Message{{Role: "user", Content: "retry empty completion"}}
	if response, err := adapter.Chat(context.Background(), messages); err != nil || response != "" {
		t.Fatalf("first empty completion = %q, %v", response, err)
	}
	if response, err := adapter.Chat(context.Background(), messages); err != nil || response == "" {
		t.Fatalf("second provider completion was hidden by an empty cache entry: %q, %v", response, err)
	}
	if calls := base.callCount(); calls != 2 {
		t.Fatalf("empty response was cached: provider calls=%d", calls)
	}
}

func (l *deterministicCacheTestLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (l *deterministicCacheTestLLM) Name() string { return "deterministic-cache-test" }

func (l *deterministicCacheTestLLM) callCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

func TestDeterministicResponseCacheCoalescesIdenticalConcurrentRequests(t *testing.T) {
	base := &deterministicCacheTestLLM{delay: 40 * time.Millisecond}
	adapter := withDeterministicResponseCache(base, t.Name())
	messages := []Message{{Role: "user", Content: "same source and prompt"}}
	ctx, observer := ObserveDeterministicResponseReuse(context.Background())

	var wg sync.WaitGroup
	responses := make([]string, 2)
	errors := make([]error, 2)
	for i := range responses {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			responses[index], errors[index] = adapter.Chat(ctx, messages)
		}(i)
	}
	wg.Wait()

	if errors[0] != nil || errors[1] != nil || responses[0] != responses[1] {
		t.Fatalf("coalesced responses differ: responses=%q errors=%v", responses, errors)
	}
	if calls := base.callCount(); calls != 1 {
		t.Fatalf("identical concurrent requests reached provider %d times, want 1", calls)
	}
	if _, err := adapter.Chat(ctx, messages); err != nil {
		t.Fatal(err)
	}
	if calls := base.callCount(); calls != 1 {
		t.Fatalf("completed response was not cached: calls=%d", calls)
	}
	stats := observer.Snapshot()
	if stats.CoalescedWaiters != 1 || stats.CacheHits != 1 {
		t.Fatalf("response reuse stats = %+v, want one coalesced waiter and one cache hit", stats)
	}
}

func TestDeterministicResponseCacheReplaysTruncationControlFlow(t *testing.T) {
	base := &deterministicCacheTestLLM{truncated: true}
	adapter := withDeterministicResponseCache(base, t.Name())
	messages := []Message{{Role: "user", Content: "truncated response"}}

	for i := 0; i < 2; i++ {
		ctx, observation := observeCompletion(context.Background())
		if _, err := adapter.Chat(ctx, messages); err != nil {
			t.Fatal(err)
		}
		if !observation.truncated {
			t.Fatal("test provider did not expose truncation")
		}
	}
	if calls := base.callCount(); calls != 1 {
		t.Fatalf("identical truncated output reached the provider more than once: calls=%d want=1", calls)
	}
}

func TestDeterministicResponseCacheSeparatesDifferentPrompts(t *testing.T) {
	base := &deterministicCacheTestLLM{}
	adapter := withDeterministicResponseCache(base, t.Name())
	for _, content := range []string{"first", "second"} {
		if _, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: content}}); err != nil {
			t.Fatal(err)
		}
	}
	if calls := base.callCount(); calls != 2 {
		t.Fatalf("different prompts shared one response: calls=%d", calls)
	}
}

func TestDeterministicResponseNamespaceSeparatesCredentialsAndGenerationSettings(t *testing.T) {
	base := RuntimeConfig{
		Provider: "openai", Model: "security-model", BaseURL: "https://llm.example.invalid/v1",
		APIKey: "tenant-a", ContextWindow: 32000, MaxTokens: 8000, Temperature: 0, TopP: 1,
	}
	same := base
	if deterministicResponseNamespace(base) != deterministicResponseNamespace(same) {
		t.Fatal("identical runtime configurations produced different cache namespaces")
	}
	differentCredential := base
	differentCredential.APIKey = "tenant-b"
	if deterministicResponseNamespace(base) == deterministicResponseNamespace(differentCredential) {
		t.Fatal("different API credentials shared one deterministic response cache namespace")
	}
	differentPenalty := base
	differentPenalty.PresencePenalty = 0.25
	if deterministicResponseNamespace(base) == deterministicResponseNamespace(differentPenalty) {
		t.Fatal("different generation settings shared one deterministic response cache namespace")
	}
}

func TestExportedDeterministicResponseCacheRequiresDeterministicRuntimeAndSeparatesScopes(t *testing.T) {
	base := &deterministicCacheTestLLM{}
	runtime := RuntimeConfig{Provider: "test", Model: "scanner", BaseURL: "test://cache", APIKey: t.Name(), Deterministic: true}
	messages := []Message{{Role: "user", Content: "same source"}}
	scanner := WithDeterministicResponseCache(base, runtime, "scanner")
	for index := 0; index < 2; index++ {
		if _, err := scanner.Chat(context.Background(), messages); err != nil {
			t.Fatal(err)
		}
	}
	if calls := base.callCount(); calls != 1 {
		t.Fatalf("deterministic Scanner response was not reused: %d calls", calls)
	}
	otherScope := WithDeterministicResponseCache(base, runtime, "recon")
	if _, err := otherScope.Chat(context.Background(), messages); err != nil {
		t.Fatal(err)
	}
	if calls := base.callCount(); calls != 2 {
		t.Fatalf("different Agent scopes shared a cache entry: %d calls", calls)
	}
	nondeterministic := runtime
	nondeterministic.Deterministic = false
	uncached := WithDeterministicResponseCache(base, nondeterministic, "scanner")
	if uncached != base {
		t.Fatal("non-deterministic runtime was unexpectedly wrapped with response reuse")
	}
}
