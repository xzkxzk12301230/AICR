package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLLMTokenUsageSeparatesReportedAndEstimatedCounts(t *testing.T) {
	ctx := WithLLMTaskID(context.Background(), "scan-123")
	ctx = WithLLMRequestMetadata(ctx, LLMRequestMetadata{Stage: "analyzer"})
	messages := []Message{{Role: "user", Content: "检查此代码"}}
	reported := buildLLMTokenUsage(ctx, "sec", "model-a", messages, "结论", 120, 45, true)
	if reported.TaskID != "scan-123" || reported.Stage != "analyzer" || reported.InputTokens != 120 || reported.OutputTokens != 45 ||
		reported.InputEstimated || reported.OutputEstimated || !reported.Stream {
		t.Fatalf("provider usage was not preserved: %#v", reported)
	}
	estimated := buildLLMTokenUsage(ctx, "sec", "model-a", messages, "结论", 0, 0, true)
	if !estimated.InputEstimated || !estimated.OutputEstimated || estimated.InputTokens != int64(EstimateMessageTokens(messages)) ||
		estimated.OutputTokens != int64(EstimateTextTokens("结论")) {
		t.Fatalf("missing provider usage was not labeled as estimated: %#v", estimated)
	}
}

func TestOpenAIStreamUsageRecordedOnceAfterCompatibilityRetry(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if requests == 1 {
			if _, ok := body["stream_options"]; !ok {
				t.Error("stream usage request was omitted")
			}
			http.Error(w, `unknown field "stream_options"`, http.StatusBadRequest)
			return
		}
		if _, ok := body["stream_options"]; ok {
			t.Error("unsupported stream option was sent again")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"完成\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"usage\":{\"prompt_tokens\":37,\"completion_tokens\":8},\"choices\":[]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer server.Close()
	var usage []LLMTokenUsage
	SetLLMUsageRecorder(func(entry LLMTokenUsage) error { usage = append(usage, entry); return nil })
	t.Cleanup(func() { SetLLMUsageRecorder(nil) })
	adapter := &OpenAIAdapter{provider: "openai", baseURL: server.URL, model: "unit-model", apiKey: "unit-key", streamResponses: true, timeout: time.Second,
		params: llmParams{MaxTokens: 128, TopP: 1}}
	response, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: "hello"}})
	if err != nil || response != "完成" || requests != 2 {
		t.Fatalf("stream fallback failed: response=%q err=%v requests=%d", response, err, requests)
	}
	if len(usage) != 1 || usage[0].InputTokens != 37 || usage[0].OutputTokens != 8 ||
		usage[0].InputEstimated || usage[0].OutputEstimated || !usage[0].Stream {
		t.Fatalf("SSE usage was not recorded exactly once: %#v", usage)
	}
}

func TestOpenAIStreamWithoutUsageIsExplicitlyEstimated(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"推理内容\",\"content\":\"完成\"}}]}\n\ndata: [DONE]\n\n"))
	}))
	defer server.Close()
	var usage []LLMTokenUsage
	SetLLMUsageRecorder(func(entry LLMTokenUsage) error { usage = append(usage, entry); return nil })
	t.Cleanup(func() { SetLLMUsageRecorder(nil) })
	adapter := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, model: "unit-sec", apiKey: secFixtureKey,
		streamResponses: true, timeout: time.Second, params: llmParams{MaxTokens: 128, TopP: 1}}
	response, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: "hello"}})
	if err != nil || strings.TrimSpace(response) != "完成" || len(usage) != 1 || !usage[0].InputEstimated || !usage[0].OutputEstimated {
		t.Fatalf("missing SEC usage was not identified as an estimate: response=%q err=%v usage=%#v", response, err, usage)
	}
	if usage[0].OutputTokens != int64(EstimateTextTokens("完成")+EstimateTextTokens("推理内容")) {
		t.Fatalf("reasoning tokens were not included in estimated output: %#v", usage[0])
	}
}
