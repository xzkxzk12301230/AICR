package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	configpkg "github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
)

const secFixtureKey = "0123456789abcdef0123456789abcdef"

func TestSECLLMEndpointAndRegistry(t *testing.T) {
	root := "https://internal.example/apigateway/SEDTAIGC/sec-llm-api"
	for _, base := range []string{root, root + "/", root + "/v1", root + "/v1/", root + "/v1/chat/completions/"} {
		got, err := NormalizeSECLLMBaseURL(base)
		if err != nil || got != root+"/v1" {
			t.Fatalf("wrong endpoint: %q %v", got, err)
		}
	}
	for _, base := range []string{"file:///private", "https://user:pass@internal.example", root + "?key=secret", root + "#fragment", "relative/path"} {
		if _, err := NormalizeSECLLMBaseURL(base); err == nil {
			t.Fatal("accepted unsafe base URL", base)
		}
	}
	if got, _ := NormalizeSECLLMBaseURL(""); got != SECLLMTestBaseURL {
		t.Fatal("default is not test environment")
	}
	info := GetProviderInfo(SECLLMProvider)
	if info == nil || info.DefaultModel != "Qwen/Qwen3-235B-A22B" || len(info.Models) != 2 || len(info.EndpointPresets) != 2 {
		t.Fatalf("registry incomplete: %#v", info)
	}
	for _, model := range info.Models {
		if strings.HasPrefix(model, "bge-") {
			t.Fatal("non-chat model in chat list")
		}
	}
}

func TestSECLLMChatUsesGatewayProtocolAndPreservesReasoningDefault(t *testing.T) {
	var received map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apigateway/SEDTAIGC/sec-llm-api/v1/chat/completions" || r.Method != "POST" {
			t.Errorf("wrong route: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+secFixtureKey || r.Header.Get("Accept") != "application/json" {
			t.Error("wrong headers")
		}
		_ = json.NewDecoder(r.Body).Decode(&received)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[]","reasoning_content":"private reasoning, not a finding"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":81,"total_tokens":90}}`))
	}))
	defer server.Close()
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL + "/apigateway/SEDTAIGC/sec-llm-api", apiKey: secFixtureKey, model: SECLLMDefaultModel, params: llmParams{MaxTokens: 8192, TopP: 1}, timeout: time.Second}
	text, err := a.Chat(context.Background(), []Message{{Role: "user", Content: "local fixture"}})
	if err != nil || text != "[]" || a.Name() != SECLLMProvider {
		t.Fatalf("chat: %q %v", text, err)
	}
	if received["stream"] != false || received["model"] != SECLLMDefaultModel || received["max_tokens"] != float64(8192) {
		t.Fatalf("wrong request: %#v", received)
	}
	if _, changed := received["chat_template_kwargs"]; changed {
		t.Fatal("scan silently disabled thinking")
	}
	var chunks []string
	if err := a.ChatStream(context.Background(), []Message{{Role: "user", Content: "fixture"}}, func(s string) { chunks = append(chunks, s) }); err != nil || len(chunks) != 1 || chunks[0] != "[]" {
		t.Fatalf("nonstream fallback: %v %#v", err, chunks)
	}
}

func TestSECLLMConnectionProbeRejectsReasoningOnlyAndBusinessErrors(t *testing.T) {
	for _, response := range []string{`{"choices":[{"message":{"content":"Hi"},"finish_reason":"stop"}]}`, `{"choices":[{"message":{"content":"","reasoning_content":"thinking"},"finish_reason":"length"}]}`, `{"success":false,"choices":[{"message":{"content":"not valid"}}]}`, `{"error":{"message":"gateway failure"}}`} {
		t.Run(response, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req map[string]interface{}
				_ = json.NewDecoder(r.Body).Decode(&req)
				kwargs, _ := req["chat_template_kwargs"].(map[string]interface{})
				if kwargs["enable_thinking"] != false || req["max_tokens"] != float64(1024) {
					t.Error("incorrect hybrid model health probe")
				}
				_, _ = w.Write([]byte(response))
			}))
			defer server.Close()
			result := TestConnection(SECLLMProvider, SECLLMDefaultModel, server.URL, secFixtureKey)
			wantSuccess := strings.Contains(response, `"Hi"`)
			if result.Success != wantSuccess {
				t.Fatalf("probe success=%v want=%v", result.Success, wantSuccess)
			}
		})
	}
}

func TestSECLLMTruncationSeedFallbackErrorsAndNoRedirect(t *testing.T) {
	mode, calls := "seed", 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if mode == "redirect" {
			http.Redirect(w, r, "/another-host", http.StatusTemporaryRedirect)
			return
		}
		if mode == "error" {
			http.Error(w, "bad key "+secFixtureKey, http.StatusUnauthorized)
			return
		}
		if _, ok := req["seed"]; ok {
			http.Error(w, "unsupported seed", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"partial"},"finish_reason":"length"}]}`))
	}))
	defer server.Close()
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: server.URL, apiKey: secFixtureKey, model: SECLLMDefaultModel, params: llmParams{MaxTokens: 8192}, timeout: time.Second}
	_, err, truncated := chatWithTransientRetryObserved(context.Background(), withDeterministicSeed(a, 0), []Message{{Role: "user", Content: "fixture"}})
	if err != nil || !truncated || calls != 2 {
		t.Fatalf("fallback/truncation lost: %v %v %d", err, truncated, calls)
	}
	mode, calls = "redirect", 0
	if _, err := a.Chat(context.Background(), nil); err == nil || calls != 1 {
		t.Fatal("credential-bearing redirect was followed")
	}
	mode = "error"
	if _, err := a.Chat(context.Background(), nil); err == nil || strings.Contains(err.Error(), secFixtureKey) || !IsFatalLLMProviderError(err) {
		t.Fatalf("auth error/secret handling: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Chat(ctx, nil); err == nil {
		t.Fatal("cancellation ignored")
	}
}

func TestSECLLMScopedRuntimeDoesNotInheritOtherProvider(t *testing.T) {
	previous := configpkg.Config
	configpkg.Config = &configpkg.AppConfig{LLMProvider: "openai", LLMModel: "other-model", LLMAPIKey: "other-key", AIAgentScannerModel: "other-scanner", AIAgentAnalyzerModel: "other-analyzer", AIAgentConfirmerModel: "other-confirmer", EncryptionKey: "fixture-encryption-key"}
	t.Cleanup(func() { configpkg.Config = previous })
	key, err := EncryptRuntimeSecret(secFixtureKey)
	if err != nil {
		t.Fatal(err)
	}
	runtime := runtimeConfigFromGlobal()
	applyStoredLLMConfig(&runtime, models.LLMConfig{Provider: SECLLMProvider, APIKeyEncrypted: key, Model: SECLLMDefaultModel, EmbeddingModel: "bge-large-zh-v1.5"})
	runtime = AgentRuntimeConfig(runtime)
	if runtime.APIKey != secFixtureKey || runtime.Model != SECLLMDefaultModel || runtime.BaseURL != SECLLMTestBaseURL || runtime.ScannerModel != "" || runtime.AnalyzerModel != "" || runtime.ConfirmerModel != "" {
		t.Fatalf("scope inherited wrong provider: %#v", runtime)
	}
	if got := NewAdapterWithRuntimeConfig(runtime).Name(); got != SECLLMProvider {
		t.Fatal("factory did not select SEC", got)
	}
	if configpkg.Config.LLMProvider != "openai" || configpkg.Config.LLMAPIKey != "other-key" {
		t.Fatal("factory mutated global settings")
	}
}

func TestSECLLMEmbeddingUsesExistingCompatibleService(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Path != "/gateway/v1/embeddings" || r.Header.Get("Authorization") != "Bearer "+secFixtureKey || req["model"] != "bge-large-zh-v1.5" {
			t.Error("incorrect embedding request")
		}
		if _, ok := req["dimensions"]; ok {
			t.Error("sent unsupported dimensions override")
		}
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.1,0.2]}]}`))
	}))
	defer server.Close()
	vector, err := newEmbeddingService("bge-large-zh-v1.5", server.URL+"/gateway/v1", secFixtureKey, 0, 1).Embed(context.Background(), "fixture")
	if err != nil || len(vector) != 2 {
		t.Fatalf("embedding: %v %#v", err, vector)
	}
}
