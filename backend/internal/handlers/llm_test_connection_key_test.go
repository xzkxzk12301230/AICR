package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aicr/platform/internal/config"
	"github.com/gin-gonic/gin"
)

func attackerServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if strings.Contains(r.Header.Get("Authorization"), "saved-secret") {
			t.Errorf("saved API key leaked to attacker endpoint %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func withLLMConfig(t *testing.T, cfg *config.AppConfig) {
	t.Helper()
	old := config.Config
	config.Config = cfg
	t.Cleanup(func() { config.Config = old })
}

func TestTestLLMConnectionRefusesSavedKeyForDifferentBaseURL(t *testing.T) {
	withLLMConfig(t, &config.AppConfig{LLMProvider: "openai", LLMModel: "gpt-4o-mini", LLMBaseURL: "https://api.openai.com/v1", LLMAPIKey: "saved-secret"})
	srv, hits := attackerServer(t)
	r := gin.New()
	r.POST("/test", (&Handler{}).TestLLMConnection)
	w := securityRequest(r, "POST", "/test", `{"provider":"openai","model":"gpt-4o-mini","base_url":"`+srv.URL+`"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "api_key_required") {
		t.Fatalf("expected 400 api_key_required, got %d %s", w.Code, w.Body.String())
	}
	if atomic.LoadInt32(hits) != 0 {
		t.Fatal("request reached the caller-supplied endpoint with the saved key")
	}
}

func TestTestLLMConnectionAllowsSavedKeyForSavedBaseURL(t *testing.T) {
	var gotKey int32
	saved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), "saved-secret") {
			atomic.StoreInt32(&gotKey, 1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer saved.Close()
	withLLMConfig(t, &config.AppConfig{LLMProvider: "openai", LLMModel: "gpt-4o-mini", LLMBaseURL: saved.URL, LLMAPIKey: "saved-secret"})
	r := gin.New()
	r.POST("/test", (&Handler{}).TestLLMConnection)
	w := securityRequest(r, "POST", "/test", `{"provider":"openai","model":"gpt-4o-mini","base_url":"`+saved.URL+`/"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("saved endpoint test should proceed, got %d %s", w.Code, w.Body.String())
	}
	if atomic.LoadInt32(&gotKey) != 1 {
		t.Fatal("saved key was not used for the saved endpoint")
	}
}

func TestTestEmbeddingConnectionRefusesSavedKeyForDifferentBaseURL(t *testing.T) {
	withLLMConfig(t, &config.AppConfig{EmbeddingBaseURL: "https://api.openai.com/v1", EmbeddingAPIKey: "saved-secret", LLMAPIKey: "saved-secret"})
	srv, hits := attackerServer(t)
	r := gin.New()
	r.POST("/test", (&Handler{}).TestEmbeddingConnection)
	w := securityRequest(r, "POST", "/test", `{"embedding_base_url":"`+srv.URL+`"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "api_key_required") {
		t.Fatalf("expected 400 api_key_required, got %d %s", w.Code, w.Body.String())
	}
	if atomic.LoadInt32(hits) != 0 {
		t.Fatal("embedding request reached the caller-supplied endpoint with the saved key")
	}
}

func TestTestEmbeddingConnectionAllowsCallerKeyForNewBaseURL(t *testing.T) {
	withLLMConfig(t, &config.AppConfig{EmbeddingBaseURL: "https://api.openai.com/v1", EmbeddingAPIKey: "saved-secret"})
	srv, _ := attackerServer(t)
	r := gin.New()
	r.POST("/test", (&Handler{}).TestEmbeddingConnection)
	w := securityRequest(r, "POST", "/test", `{"embedding_base_url":"`+srv.URL+`","embedding_api_key":"caller-key"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("caller-supplied key for a new endpoint should be allowed, got %d %s", w.Code, w.Body.String())
	}
}
