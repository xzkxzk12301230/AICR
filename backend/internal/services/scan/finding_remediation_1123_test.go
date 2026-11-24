package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	configpkg "github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/services/ai"
)

func TestRemediationRuntimeConfigRespectsAgentCapAndPreservesActiveScanLimiter(t *testing.T) {
	var inFlight atomic.Int32
	var maxRemInFlight atomic.Int32
	scanStarted := make(chan struct{}, 2)
	scanRelease := make(chan struct{})
	remStarted := make(chan struct{}, 8)
	remRelease := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("role") == "scan" || r.Header.Get("X-Test-Role") == "scan" {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`))
			return
		}
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		if cur == 1 {
			select {
			case scanStarted <- struct{}{}:
				<-scanRelease
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"scan_ok"},"finish_reason":"stop"}]}`))
				return
			default:
			}
		}
		remCur := cur - 1
		for {
			prev := maxRemInFlight.Load()
			if remCur <= prev || maxRemInFlight.CompareAndSwap(prev, remCur) {
				break
			}
		}
		remStarted <- struct{}{}
		<-remRelease
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"fix_ok"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()

	previous := configpkg.Config
	configpkg.Config = &configpkg.AppConfig{
		LLMProvider:               "openai",
		LLMBaseURL:                server.URL,
		LLMAPIKey:                 fmt.Sprintf("remediation-key-%d", time.Now().UnixNano()),
		LLMModel:                  "base-model",
		AIAgentAnalyzerModel:      "analyzer-model",
		LLMConcurrent:             20,
		LLMTimeout:                1200,
		LLMContextWindow:          128000,
		AIAgentGlobalConcurrency:  12,
		AIAgentConcurrency:        12,
		AIAgentPerTaskConcurrency: 4,
		AIAgentPerTaskBurst:       8,
	}
	t.Cleanup(func() { configpkg.Config = previous })

	// 1. Verify remediation runtime config uses Agent cap (12, NOT 20),
	// sets PreserveSharedLimits=true, and caps AdapterMaxConcurrent to min(4, agentConcurrency).
	remCfg := remediationRuntimeConfig(nil, "")
	if remCfg.Concurrent != 12 {
		t.Fatalf("remediationRuntimeConfig Concurrent = %d, want 12 (never generic 20)", remCfg.Concurrent)
	}
	if remCfg.Model != "analyzer-model" {
		t.Fatalf("remediationRuntimeConfig Model = %q, want analyzer-model", remCfg.Model)
	}
	if !remCfg.PreserveSharedLimits {
		t.Fatal("remediationRuntimeConfig must set PreserveSharedLimits=true")
	}
	if remCfg.AdapterMaxConcurrent != 4 {
		t.Fatalf("remediationRuntimeConfig AdapterMaxConcurrent = %d, want 4", remCfg.AdapterMaxConcurrent)
	}
	if got := remediationWorkerLimit(remCfg, 10); got != 4 {
		t.Fatalf("remediationWorkerLimit(10) = %d, want 4", got)
	}
	if got := remediationFindingTimeout(remCfg.Timeout); got != 25*time.Minute {
		t.Fatalf("remediationFindingTimeout(1200) = %s, want 25m", got)
	}

	// Verify smaller agent concurrency caps remediation to min(4, agentConcurrency).
	smallCfg := ai.RuntimeConfig{Concurrent: 2, PerTaskConcurrent: 2, PerTaskBurst: 2}
	if got := remediationConcurrencyCap(smallCfg); got != 2 {
		t.Fatalf("remediationConcurrencyCap(2) = %d, want 2", got)
	}
	if got := remediationWorkerLimit(smallCfg, 10); got != 2 {
		t.Fatalf("remediationWorkerLimit(agent=2, jobs=10) = %d, want 2", got)
	}

	// 2. Active Agent scan starts with shared limiter limit=12.
	agentCfg := ai.AgentRuntimeConfig(ai.EffectiveRuntimeConfig(nil, ""))
	scanAdapter := ai.NewAdapterWithRuntimeConfig(agentCfg)
	scanTaskID := fmt.Sprintf("scan-task-%d", time.Now().UnixNano())

	scanDone := make(chan error, 1)
	go func() {
		_, err := scanAdapter.Chat(ai.WithLLMTaskID(context.Background(), scanTaskID), []ai.Message{{Role: "user", Content: "scan"}})
		scanDone <- err
	}()
	select {
	case <-scanStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("active scan request did not reach server")
	}
	if snap := ai.CurrentLLMTaskConcurrency(scanTaskID); snap.Limit != 12 {
		close(scanRelease)
		t.Fatalf("active scan initial limit = %d, want 12", snap.Limit)
	}

	// 3. Remediation adapter created while Agent scan is active must NOT overwrite
	// the shared limiter to 20 (or lower it to 4), and must cap its own concurrency at 4.
	remAdapter := ai.NewAdapterWithRuntimeConfig(remediationRuntimeConfig(nil, ""))
	if snap := ai.CurrentLLMTaskConcurrency(scanTaskID); snap.Limit != 12 {
		close(scanRelease)
		t.Fatalf("creating remediation adapter mutated active scan limit to %d, want 12", snap.Limit)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = remAdapter.Chat(ai.WithLLMTaskID(context.Background(), fmt.Sprintf("rem-task-%d", idx)), []ai.Message{{Role: "user", Content: "fix"}})
		}(i)
	}
	for i := 0; i < 4; i++ {
		select {
		case <-remStarted:
		case <-time.After(2 * time.Second):
			close(remRelease)
			close(scanRelease)
			t.Fatalf("only %d/4 remediation calls reached server", i)
		}
	}
	select {
	case <-remStarted:
		close(remRelease)
		close(scanRelease)
		t.Fatal("remediation exceeded its 4-slot concurrency cap")
	case <-time.After(150 * time.Millisecond):
	}
	if snap := ai.CurrentLLMTaskConcurrency(scanTaskID); snap.Limit != 12 {
		close(remRelease)
		close(scanRelease)
		t.Fatalf("during remediation execution, active scan limit mutated to %d, want 12", snap.Limit)
	}

	close(remRelease)
	wg.Wait()
	close(scanRelease)
	if err := <-scanDone; err != nil {
		t.Fatalf("active scan failed: %v", err)
	}
	if maxRemInFlight.Load() > 4 {
		t.Fatalf("max concurrent remediation calls = %d, want <= 4", maxRemInFlight.Load())
	}
}
