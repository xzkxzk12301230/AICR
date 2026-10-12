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

func TestOpenAIProviderErrorExplainsXFYunThrottle(t *testing.T) {
	err := openAIProviderError(http.StatusTooManyRequests, []byte(`{"error":{"code":11203,"message":"authorization failed"}}`))
	message := err.Error()
	if !strings.Contains(message, "LLM error 429") || !strings.Contains(message, "并发流控超限") || !strings.Contains(message, "不是 API Key 失效") {
		t.Fatalf("XFYun 11203 was not explained as provider throttling: %q", message)
	}
	if !isTransientLLMError(err) {
		t.Fatalf("XFYun 11203 should remain retryable: %q", message)
	}
}

func TestOpenAIAdapterSendsDeterministicSeed(t *testing.T) {
	var received map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[]"},"finish_reason":"stop"}],"usage":{},"system_fingerprint":"stable-backend"}`))
	}))
	defer server.Close()

	adapter := withDeterministicSeed(&OpenAIAdapter{
		params:  llmParams{Temperature: 0, MaxTokens: 1024, TopP: 1},
		baseURL: server.URL,
		model:   "test-model",
		timeout: time.Second,
	}, 0)
	if _, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: "scan"}}); err != nil {
		t.Fatal(err)
	}
	if seed, ok := received["seed"].(float64); !ok || seed != 0 {
		t.Fatalf("deterministic seed was not sent: %#v", received)
	}
}

func TestOpenAIAdapterFallsBackWhenSeedIsUnsupported(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var request map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if _, seeded := request["seed"]; seeded {
			http.Error(w, `unknown field "seed"`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[]"},"finish_reason":"stop"}],"usage":{}}`))
	}))
	defer server.Close()

	adapter := withDeterministicSeed(&OpenAIAdapter{
		params:  llmParams{Temperature: 0, MaxTokens: 1024, TopP: 1},
		baseURL: server.URL,
		model:   "test-model",
		timeout: time.Second,
	}, 0)
	if _, err := adapter.Chat(context.Background(), []Message{{Role: "user", Content: "scan"}}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("seed compatibility fallback calls = %d, want 2", calls)
	}
}

func TestObservedChatMarksLengthTruncation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[]"},"finish_reason":"length"}],"usage":{"prompt_tokens":10,"completion_tokens":20,"total_tokens":30}}`))
	}))
	defer server.Close()

	adapter := &OpenAIAdapter{
		params:  llmParams{Temperature: 0, MaxTokens: 1024, TopP: 1},
		apiKey:  "test-key",
		baseURL: server.URL,
		model:   "test-model",
		timeout: time.Second,
	}
	_, err, truncated := chatWithTransientRetryObserved(
		context.Background(),
		adapter,
		[]Message{{Role: "user", Content: "test"}},
	)
	if err != nil {
		t.Fatalf("observed chat failed: %v", err)
	}
	if !truncated {
		t.Fatal("finish_reason=length should mark the completion as truncated")
	}
}

func TestGeminiGenerateURLNormalizesVersion(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		want    string
	}{
		{
			name:    "empty base",
			baseURL: "",
			want:    "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=test-key",
		},
		{
			name:    "root base",
			baseURL: "https://generativelanguage.googleapis.com",
			want:    "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=test-key",
		},
		{
			name:    "versioned base",
			baseURL: "https://generativelanguage.googleapis.com/v1beta",
			want:    "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=test-key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := geminiGenerateURL(tt.baseURL, "gemini-1.5-flash", "test-key")
			if got != tt.want {
				t.Fatalf("geminiGenerateURL() = %q, want %q", got, tt.want)
			}
		})
	}
}
