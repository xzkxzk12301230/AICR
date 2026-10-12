package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/gin-gonic/gin"
)

func secRequestContext(body string) (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest("POST", "/api/v1/llm/test-connection", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	return c, recorder
}

func TestSECLLMHandlerEnvironmentConnectionAndProviderListing(t *testing.T) {
	previous := config.Config
	t.Cleanup(func() { config.Config = previous })
	key := "0123456789abcdef0123456789abcdef"
	expectedAuthorization := "Bearer " + key
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Header.Get("Authorization") != expectedAuthorization || r.URL.Path != "/gateway/v1/chat/completions" {
			t.Error("incorrect SEC connection request")
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"hello"}}]}`))
	}))
	defer server.Close()
	config.Config = &config.AppConfig{LLMProvider: ai.SECLLMProvider, LLMAPIKey: key, LLMBaseURL: server.URL + "/gateway", LLMModel: ai.SECLLMDefaultModel}
	c, response := secRequestContext(`{}`)
	(&Handler{}).TestLLMConnection(c)
	var result ai.TestConnectionResult
	_ = json.Unmarshal(response.Body.Bytes(), &result)
	if !result.Success || !called {
		t.Fatalf("environment connection: %s", response.Body.String())
	}
	c, response = secRequestContext(`{}`)
	c.Set("user_role", "super_admin")
	(&Handler{}).GetLLMProviders(c)
	if !strings.Contains(response.Body.String(), `"sec_llm"`) || strings.Contains(response.Body.String(), key) {
		t.Fatal("provider list missing or leaked key")
	}
	expectedAuthorization = ""
	body, _ := json.Marshal(map[string]string{"provider": "ollama", "model": "test-model", "base_url": server.URL + "/gateway/v1"})
	c, response = secRequestContext(string(body))
	(&Handler{}).TestLLMConnection(c)
	_ = json.Unmarshal(response.Body.Bytes(), &result)
	if !result.Success {
		t.Fatalf("keyless Ollama transition failed: %s", response.Body.String())
	}
}

func TestSECLLMHandlerStreamingOverride(t *testing.T) {
	previous := config.Config
	t.Cleanup(func() { config.Config = previous })
	expected := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["stream"] != expected {
			t.Errorf("stream=%v, want %v", body["stream"], expected)
		}
		if expected {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\ndata: [DONE]\n\n"))
		} else {
			w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}]}`))
		}
	}))
	defer server.Close()
	config.Config = &config.AppConfig{LLMProvider: ai.SECLLMProvider, LLMBaseURL: server.URL, LLMAPIKey: "0123456789abcdef0123456789abcdef", LLMModel: ai.SECLLMDefaultModel, LLMStream: true}
	for _, body := range []string{`{}`, `{"stream":false}`, `{"stream":true}`} {
		expected = body != `{"stream":false}`
		c, recorder := secRequestContext(body)
		(&Handler{}).TestLLMConnection(c)
		var result ai.TestConnectionResult
		_ = json.Unmarshal(recorder.Body.Bytes(), &result)
		if !result.Success {
			t.Fatal(recorder.Body.String())
		}
	}
}

func TestSECLLMHandlerRejectsCrossProviderOrEndpointSecretReuse(t *testing.T) {
	previous := config.Config
	t.Cleanup(func() { config.Config = previous })
	for _, provider := range []string{"openai", ai.SECLLMProvider} {
		config.Config = &config.AppConfig{LLMProvider: provider, LLMAPIKey: "0123456789abcdef0123456789abcdef", LLMBaseURL: "http://localhost:1/saved", LLMModel: ai.SECLLMDefaultModel}
		for _, requestedProvider := range []string{ai.SECLLMProvider, "", "openai"} {
			if provider != ai.SECLLMProvider && requestedProvider != ai.SECLLMProvider {
				continue
			}
			body, _ := json.Marshal(map[string]string{"provider": requestedProvider, "base_url": "http://localhost:2/changed"})
			c, response := secRequestContext(string(body))
			(&Handler{}).TestLLMConnection(c)
			var result ai.TestConnectionResult
			_ = json.Unmarshal(response.Body.Bytes(), &result)
			if result.Success || !strings.Contains(result.Message, "密钥") && !strings.Contains(result.Message, "API Key") {
				t.Fatalf("secret reuse not blocked: %s", response.Body.String())
			}
		}
	}
}

func TestSECLLMHandlerValidatesBeforeSavingSecrets(t *testing.T) {
	previous := config.Config
	config.Config = &config.AppConfig{}
	t.Cleanup(func() { config.Config = previous })
	for _, invalidKey := range []string{"Bearer 0123456789abcdef0123456789abcdef", "UPPERCASEKEY", "short"} {
		body, _ := json.Marshal(map[string]string{"scope": "personal", "provider": ai.SECLLMProvider, "api_key": invalidKey})
		c, response := secRequestContext(string(body))
		(&Handler{}).SaveLLMConfig(c)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid_api_key") || strings.Contains(response.Body.String(), invalidKey) {
			t.Fatalf("key validation failed: %s", response.Body.String())
		}
	}
}
