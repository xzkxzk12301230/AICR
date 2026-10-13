package ai

// Regression cases recorded on 2026-10-13 (formerly llm_replay_1013_test.go).

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

type replayCountingLLM struct {
	calls    atomic.Int32
	response string
}

func (l *replayCountingLLM) Chat(ctx context.Context, messages []Message) (string, error) {
	l.calls.Add(1)
	return l.response, nil
}

func (l *replayCountingLLM) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	return nil
}

func (l *replayCountingLLM) Name() string { return "replay-test" }

func TestLLMReplayRecordsThenReplaysWithoutProvider(t *testing.T) {
	dir := t.TempDir()
	runtime := RuntimeConfig{Provider: "openai", Model: "m"}
	messages := []Message{{Role: "user", Content: "audit this"}}

	t.Setenv(LLMReplayDirEnv, dir)
	t.Setenv(LLMReplayModeEnv, "record")
	live := &replayCountingLLM{response: `{"findings":[]}`}
	recorder := withLLMReplayFromEnv(live, runtime)
	if response, err := recorder.Chat(context.Background(), messages); err != nil || response != live.response {
		t.Fatalf("record: %q %v", response, err)
	}

	t.Setenv(LLMReplayModeEnv, "replay")
	offline := &replayCountingLLM{response: "provider must not be called"}
	replayer := withLLMReplayFromEnv(offline, runtime)
	response, err := replayer.Chat(context.Background(), messages)
	if err != nil || response != live.response || offline.calls.Load() != 0 {
		t.Fatalf("replay: %q %v calls=%d", response, err, offline.calls.Load())
	}
	if _, err := replayer.Chat(context.Background(), []Message{{Role: "user", Content: "different"}}); !errors.Is(err, ErrLLMReplayMiss) {
		t.Fatalf("strict replay of an unrecorded prompt must fail, got %v", err)
	}
	// A sampled request at another temperature is a different request.
	sampled := WithSamplingTemperature(context.Background(), 0.4)
	if _, err := replayer.Chat(sampled, messages); !errors.Is(err, ErrLLMReplayMiss) {
		t.Fatalf("temperature must be part of the replay key, got %v", err)
	}
}

func TestLLMReplayDisabledWithoutEnvironment(t *testing.T) {
	t.Setenv(LLMReplayModeEnv, "")
	base := &replayCountingLLM{}
	if wrapped := withLLMReplayFromEnv(base, RuntimeConfig{}); wrapped != LLMAdapter(base) {
		t.Fatal("production adapters must not be wrapped")
	}
}

func TestRequestTemperatureOverride(t *testing.T) {
	if requestTemperature(context.Background(), 0.1) != 0.1 {
		t.Fatal("configured temperature must be used by default")
	}
	if requestTemperature(WithSamplingTemperature(context.Background(), 5), 0) != 2 {
		t.Fatal("override must be clamped")
	}
}

func TestScannerInputPrimaryPathUnderstandsEntrySlices(t *testing.T) {
	if got := scannerInputPrimaryPath("Entry slice: [http/express] /a — handler at web/routes.js:3"); got != "web/routes.js" {
		t.Fatalf("got %q", got)
	}
	if got := scannerInputPrimaryPath("File: src/a.java (part 1, lines 1-20)"); got != "src/a.java (part 1, lines 1-20)" {
		t.Fatalf("file chunks keep their header: %q", got)
	}
}
