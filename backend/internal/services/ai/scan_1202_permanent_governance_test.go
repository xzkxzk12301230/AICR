package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestScan1202EndToEndOpenAIDeepSeekReplayGovernance verifies the full integrated
// 4-layer pipeline (OpenAI-compatible reasoning route -> empty truncation ->
// thinking-disabled negotiation -> lexical unescaped-quote JSON repair ->
// business-chain 6-dimension closure) AND verifies deterministic offline CI
// replay via llmReplayAdapter with zero live provider calls.
func TestScan1202EndToEndOpenAIDeepSeekReplayGovernance(t *testing.T) {
	ref := RepositorySourceReference{
		Kind:     "entry_source",
		FilePath: "backend/src/routes/coreRoutes/coreApi.js",
		Line:     1,
		EndLine:  4,
		Code:     "router.post('/setting/create', catchErrors(create));\nmodule.exports = router;",
	}
	evID := sourceEvidenceID(ref)

	var networkCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		networkCalls.Add(1)
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)

		thinkingDisabled := false
		if kwargs, ok := req["chat_template_kwargs"].(map[string]interface{}); ok {
			if v, ok := kwargs["enable_thinking"].(bool); ok && !v {
				thinkingDisabled = true
			}
		}
		if th, ok := req["thinking"].(map[string]interface{}); ok && th["type"] == "disabled" {
			thinkingDisabled = true
		}

		w.Header().Set("Content-Type", "application/json")
		if !thinkingDisabled {
			// Simulate 1202-1654: DeepSeek reasoning consumes the entire output budget
			// with empty content (finish_reason="length").
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"choices": []map[string]interface{}{
					{
						"finish_reason": "length",
						"message": map[string]interface{}{
							"role":              "assistant",
							"content":           "",
							"reasoning_content": "deep reasoning exhausting budget...",
						},
					},
				},
				"usage": map[string]interface{}{
					"prompt_tokens":     2500,
					"completion_tokens": 32768,
					"completion_tokens_details": map[string]interface{}{
						"reasoning_tokens": 32768,
					},
				},
			})
			return
		}

		// Thinking-disabled fallback returns a complete 6-dimension JSON response
		// containing an unescaped inner quote inside reason (reproducing 7fba33c3/8528ae10).
		malformedButComplete := `{"job_id":"job_1202_e2e","checks":[` +
			`{"dimension":"object_ownership","status":"not_applicable","reason":"路由调用 catchErrors("create") 处理全局配置","evidence":[{"evidence_id":"` + evID + `","evidence_line":1}]},` +
			`{"dimension":"tenant_isolation","status":"not_applicable","reason":"单租户仓库","evidence":[{"evidence_id":"` + evID + `","evidence_line":1}]},` +
			`{"dimension":"amount_integrity","status":"not_applicable","reason":"无金额字段","evidence":[{"evidence_id":"` + evID + `","evidence_line":1}]},` +
			`{"dimension":"state_transition","status":"not_applicable","reason":"无状态迁移","evidence":[{"evidence_id":"` + evID + `","evidence_line":1}]},` +
			`{"dimension":"idempotency","status":"no_issue_observed","reason":"单次写入","evidence":[{"evidence_id":"` + evID + `","evidence_line":1}]},` +
			`{"dimension":"transaction_boundary","status":"no_issue_observed","reason":"单表原子操作","evidence":[{"evidence_id":"` + evID + `","evidence_line":1}]}],` +
			`"findings":[],"evidence_requests":[]}`

		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{
					"finish_reason": "stop",
					"message": map[string]interface{}{
						"role":    "assistant",
						"content": malformedButComplete,
					},
				},
			},
			"usage": map[string]interface{}{
				"prompt_tokens":     2500,
				"completion_tokens": 420,
			},
		})
	}))
	defer server.Close()

	replayDir := t.TempDir()
	runtimeCfg := RuntimeConfig{
		Provider:      "openai",
		BaseURL:       server.URL,
		APIKey:        "test-key",
		Model:         "deepseek-v4.1-flash",
		ContextWindow: 600000,
		MaxTokens:     16384,
		Timeout:       30,
	}

	job := BusinessChainJob{
		ID: "job_1202_e2e",
		Entry: FunctionSecuritySummary{
			ID:        "entry_core_api",
			Name:      "create",
			Entry:     true,
			EntryKind: "http_or_registered_entry",
			FilePath:  ref.FilePath,
			Line:      1,
		},
		SourceFingerprint: "fp_1202_e2e",
	}
	input := AgentInput{
		BusinessChainJobs: []BusinessChainJob{job},
		PrepareBusinessChain: func(context.Context, BusinessChainJob, int) BusinessChainPacket {
			return BusinessChainPacket{
				References: []RepositorySourceReference{ref},
			}
		},
	}

	// Phase 1: Record against simulated OpenAI-compatible DeepSeek endpoint.
	t.Setenv(LLMReplayModeEnv, "record")
	t.Setenv(LLMReplayDirEnv, replayDir)
	t.Setenv("AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS", "32768")

	baseAdapter := &OpenAIAdapter{
		provider: "openai",
		baseURL:  server.URL,
		apiKey:   "test-key",
		model:    "deepseek-v4.1-flash",
		timeout:  15 * time.Second,
		params:   llmParams{MaxTokens: 16384, TopP: 1},
	}
	recordedAdapter := withLLMReplayFromEnv(baseAdapter, runtimeCfg)
	scanner := &ScannerAgent{llm: recordedAdapter}
	ctx := WithLLMTaskID(context.Background(), "task-1202-record")

	res1 := scanner.auditBusinessChain(ctx, input, job)
	if res1.Status != "completed" {
		t.Fatalf("expected recorded chain to complete via recovery + lexical repair, got status=%s gaps=%v errs=%v", res1.Status, res1.Gaps, res1.ValidationErrors)
	}
	if networkCalls.Load() < 2 {
		t.Fatalf("expected initial empty-truncated call + thinking-disabled fallback call, got %d network calls", networkCalls.Load())
	}

	// Phase 2: Strict offline replay with unreachable base adapter (0 network calls).
	prevCalls := networkCalls.Load()
	t.Setenv(LLMReplayModeEnv, "replay")
	offlineBase := &OpenAIAdapter{
		provider: "openai",
		baseURL:  "http://127.0.0.1:1",
		apiKey:   "offline",
		model:    "deepseek-v4.1-flash",
		timeout:  15 * time.Second,
		params:   llmParams{MaxTokens: 16384, TopP: 1},
	}
	replayedAdapter := withLLMReplayFromEnv(offlineBase, runtimeCfg)
	replayScanner := &ScannerAgent{llm: replayedAdapter}
	res2 := replayScanner.auditBusinessChain(WithLLMTaskID(context.Background(), "task-1202-replay"), input, job)
	if res2.Status != "completed" {
		t.Fatalf("expected strict offline replay to complete deterministically, got status=%s gaps=%v errs=%v", res2.Status, res2.Gaps, res2.ValidationErrors)
	}
	if networkCalls.Load() != prevCalls {
		t.Fatalf("expected 0 live network calls during strict replay, delta=%d", networkCalls.Load()-prevCalls)
	}
}
