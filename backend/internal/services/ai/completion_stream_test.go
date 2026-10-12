package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	configpkg "github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
)

func TestCompletionStreamValidation(t *testing.T) {
	for _, tc := range []struct {
		name, wire, want string
		bad              bool
	}{
		{"normal", ": heartbeat\r\n\r\ndata:{\"choices\":[{\"delta\":{\"reasoning_content\":\"private\"}}]}\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"中文\"}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", "中文", false},
		{"interrupted", "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n", "", true},
		{"invalid", "data: not-json\n\ndata: [DONE]\n\n", "", true},
		{"business-error", "data: {\"error\":{\"message\":\"secret\"}}\n\n", "", true},
		{"empty", "data: [DONE]\n\n", "", true},
		{"unfinished-event", "data: [DONE]\n", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readCompletionStream(context.Background(), strings.NewReader(tc.wire))
			if (err != nil) != tc.bad || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestSECStreamingScanAndProbe(t *testing.T) {
	previous := configpkg.Config
	t.Cleanup(func() { configpkg.Config = previous })
	expectedStream := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["stream"] != expectedStream {
			t.Errorf("stream=%v want %v", body["stream"], expectedStream)
		}
		if r.UserAgent() != "AICR-Client/1.0" {
			t.Errorf("unexpected User-Agent: %q", r.UserAgent())
		}
		if r.Header.Get("Authorization") != "Bearer "+secFixtureKey {
			t.Error("missing credential")
		}
		if expectedStream {
			if r.Header.Get("Accept") != "text/event-stream" {
				t.Error("missing SSE accept")
			}
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"完成\"}}]}\n\ndata: [DONE]\n\n"))
		} else {
			w.Write([]byte(`{"choices":[{"message":{"content":"完成"}}]}`))
		}
	}))
	defer server.Close()
	configpkg.Config = &configpkg.AppConfig{LLMProvider: SECLLMProvider, LLMAPIKey: secFixtureKey, LLMBaseURL: server.URL, LLMModel: SECLLMDefaultModel, LLMStream: true, LLMTimeout: 30}
	got, err := NewSECLLMAdapter().Chat(context.Background(), []Message{{Role: "user", Content: "test"}})
	if err != nil || got != "完成" {
		t.Fatalf("scan %q %v", got, err)
	}
	probe := TestConnection(SECLLMProvider, SECLLMDefaultModel, server.URL, secFixtureKey, true)
	if !probe.Success {
		t.Fatal(probe)
	}
	expectedStream = false
	configpkg.Config.LLMStream = false
	got, err = NewSECLLMAdapter().Chat(context.Background(), nil)
	if err != nil || got != "完成" {
		t.Fatalf("non-stream %q %v", got, err)
	}
}

func TestStoredStreamingFalseOverridesGlobal(t *testing.T) {
	runtime := RuntimeConfig{Stream: true}
	applyStoredLLMConfig(&runtime, models.LLMConfig{Stream: false})
	if runtime.Stream {
		t.Fatal("false did not override inherited true")
	}
}

func TestCompletionStreamTruncationAndCancellation(t *testing.T) {
	ctx, observation := observeCompletion(context.Background())
	_, err := readCompletionStream(ctx, strings.NewReader("data: {\"choices\":[{\"delta\":{\"content\":\"partial\"},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n"))
	if err != nil || !observation.truncated {
		t.Fatalf("lost truncation signal: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := readCompletionStream(canceled, strings.NewReader("data: [DONE]\n\n")); err == nil || got != "" {
		t.Fatal("accepted canceled stream")
	}
}
