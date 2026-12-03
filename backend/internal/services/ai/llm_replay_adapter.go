package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Record/replay of LLM responses makes evaluation runs reproducible and cheap:
// a regression gate can re-run the full pipeline against a labeled corpus with
// recorded responses, so a prompt or rule change is measured without paying for
// (or being perturbed by) fresh provider calls. Only the process environment
// enables it; production scans never read or write recordings.
const (
	LLMReplayModeEnv = "AICR_LLM_REPLAY_MODE"
	LLMReplayDirEnv  = "AICR_LLM_REPLAY_DIR"

	llmReplayRecord        = "record"
	llmReplayReplay        = "replay"
	llmReplayRecordMissing = "record_missing"
)

// ErrLLMReplayMiss reports a strict replay without a recording. It is not
// retryable and must not be mistaken for a provider error.
var ErrLLMReplayMiss = errors.New("llm replay: no recorded response for this request")

type llmReplayRecordFile struct {
	Response       string    `json:"response"`
	Truncated      bool      `json:"truncated"`
	EmptyTruncated bool      `json:"empty_truncated,omitempty"`
	ReasoningChars int       `json:"reasoning_chars,omitempty"`
	Model          string    `json:"model"`
	CreatedAt      time.Time `json:"created_at"`
}

type llmReplayAdapter struct {
	base      LLMAdapter
	dir       string
	mode      string
	namespace string
}

func llmReplayModeFromEnv() (string, string) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(LLMReplayModeEnv)))
	dir := strings.TrimSpace(os.Getenv(LLMReplayDirEnv))
	switch mode {
	case llmReplayRecord, llmReplayReplay, llmReplayRecordMissing:
	default:
		return "", ""
	}
	if dir == "" {
		return "", ""
	}
	return mode, dir
}

// withLLMReplayFromEnv wraps an adapter when replay is configured. The key
// excludes credentials so recordings are portable between API keys.
func withLLMReplayFromEnv(base LLMAdapter, runtime RuntimeConfig) LLMAdapter {
	mode, dir := llmReplayModeFromEnv()
	if base == nil || mode == "" {
		return base
	}
	identity, _ := json.Marshal(struct {
		Provider, Model                   string
		ContextWindow, MaxTokens          int
		Temperature, TopP                 float64
		FrequencyPenalty, PresencePenalty float64
	}{runtime.Provider, runtime.Model, runtime.ContextWindow, runtime.MaxTokens, runtime.Temperature, runtime.TopP, runtime.FrequencyPenalty, runtime.PresencePenalty})
	sum := sha256.Sum256(identity)
	return &llmReplayAdapter{base: base, dir: dir, mode: mode, namespace: fmt.Sprintf("%x", sum[:])}
}

func (a *llmReplayAdapter) Name() string { return a.base.Name() }

func (a *llmReplayAdapter) PromptBudget() PromptBudget { return AdapterPromptBudget(a.base) }

func (a *llmReplayAdapter) key(ctx context.Context, messages []Message) string {
	namespace := fmt.Sprintf("%s:output=%d:verification_json=%t:temperature=%s", a.namespace,
		requestCompletionTokens(ctx, a.PromptBudget().MaxOutput), verificationJSONRequested(ctx), requestDecodingKey(ctx))
	return deterministicResponseKey(namespace, messages)
}

func (a *llmReplayAdapter) path(key string) string {
	return filepath.Join(a.dir, key[:2], key+".json")
}

func (a *llmReplayAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	key := a.key(ctx, messages)
	if a.mode != llmReplayRecord {
		if raw, err := os.ReadFile(a.path(key)); err == nil {
			var record llmReplayRecordFile
			if json.Unmarshal(raw, &record) == nil {
				if record.ReasoningChars > 0 {
					markCompletionReasoning(ctx, record.ReasoningChars)
				}
				if record.Truncated || record.EmptyTruncated {
					markCompletionTruncated(ctx)
				}
				if record.EmptyTruncated {
					return "", errEmptyCompletionTruncated
				}
				return record.Response, nil
			}
		}
		if a.mode == llmReplayReplay {
			return "", ErrLLMReplayMiss
		}
	}
	response, err := a.base.Chat(ctx, messages)
	isEmptyTruncated := errors.Is(err, errEmptyCompletionTruncated)
	if !isEmptyTruncated && (err != nil || strings.TrimSpace(response) == "") {
		return response, err
	}
	reasoningChars := 0
	if ctx != nil {
		if obs, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok && obs != nil {
			reasoningChars = obs.reasoningChars
		}
	}
	if isEmptyTruncated && reasoningChars == 0 {
		reasoningChars = 1
	}
	record := llmReplayRecordFile{
		Response:       response,
		Truncated:      completionWasTruncated(ctx) || isEmptyTruncated,
		EmptyTruncated: isEmptyTruncated,
		ReasoningChars: reasoningChars,
		Model:          a.base.Name(),
		CreatedAt:      time.Now().UTC(),
	}
	if raw, marshalErr := json.Marshal(record); marshalErr == nil {
		target := a.path(key)
		if mkdirErr := os.MkdirAll(filepath.Dir(target), 0o755); mkdirErr == nil {
			temporary := target + ".tmp"
			if os.WriteFile(temporary, raw, 0o644) == nil {
				_ = os.Rename(temporary, target)
			}
		}
	}
	if isEmptyTruncated {
		return "", err
	}
	return response, nil
}

func (a *llmReplayAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	response, err := a.Chat(ctx, messages)
	if err != nil {
		return err
	}
	if onChunk != nil && response != "" {
		onChunk(response)
	}
	return nil
}
