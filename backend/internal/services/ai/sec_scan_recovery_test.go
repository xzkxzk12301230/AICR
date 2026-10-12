package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type emptyTruncatedLLM struct{ calls int }

func (l *emptyTruncatedLLM) Name() string                                              { return "fixture" }
func (l *emptyTruncatedLLM) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (l *emptyTruncatedLLM) Chat(ctx context.Context, _ []Message) (string, error) {
	l.calls++
	if l.calls == 1 {
		return readCompletionStream(ctx, strings.NewReader("data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"private reasoning\"},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n"))
	}
	return "[]", nil
}
func TestEmptyTruncationEntersObservedRecovery(t *testing.T) {
	fixture := &emptyTruncatedLLM{}
	got, err, truncated := chatWithTransientRetryObserved(context.Background(), fixture, nil)
	if got != "" || err != nil || !truncated || fixture.calls != 1 {
		t.Fatalf("%q %v %t calls=%d", got, err, truncated, fixture.calls)
	}
	_, err = readCompletionStream(context.Background(), strings.NewReader("data: [DONE]\n\n"))
	if err == nil || errors.Is(err, errEmptyCompletionTruncated) {
		t.Fatal("unknown empty response misclassified")
	}
}
func TestEmptyTruncationScannerSplitsBatch(t *testing.T) {
	fixture := &emptyTruncatedLLM{}
	agent := &ScannerAgent{llm: fixture}
	out, err := agent.Execute(context.Background(), AgentInput{Files: []string{"File: a.go\n1 | package a\n2 | func A() {}", "File: b.go\n1 | package b\n2 | func B() {}"}, Context: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	if partial, _ := agentOutputPartial(out); partial {
		t.Fatalf("recovery stayed partial: %#v", out)
	}
	if fixture.calls < 3 {
		t.Fatalf("batch was not retried in smaller pieces: %d", fixture.calls)
	}
}
func TestSECScanProbeUsesScanSettings(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := body["chat_template_kwargs"]; ok {
			t.Error("scan probe disabled thinking")
		}
		if body["max_tokens"] != float64(DynamicMaxOutputTokens(32768)) {
			t.Error("incorrect scan budget")
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[{\"title\":\"SQL injection\",\"evidence\":\"userInput concatenation\"}]}"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()
	result := TestSECScanConnection(context.Background(), server.URL, secFixtureKey, SECLLMDefaultModel, false, 30, 32768)
	if !result.Success {
		t.Fatal(result)
	}
	for _, raw := range []string{"OK", `{}`, `{"findings":null}`, `{"findings":[]}`, `{"findings":[{"title":"x"}]}`} {
		if validateScanProbe(raw) == nil {
			t.Fatal("accepted invalid probe", raw)
		}
	}
}
func TestReconReportsFallbackMetadata(t *testing.T) {
	out, err := (&ReconAgent{llm: lifecycleFailingLLM{}}).Execute(context.Background(), AgentInput{FilePaths: []string{"a.java"}, Context: map[string]string{}})
	if err != nil || out.Metadata["degraded"] != true || out.Metadata["fallback"] != true {
		t.Fatalf("missing degradation %v %#v", err, out)
	}
}
