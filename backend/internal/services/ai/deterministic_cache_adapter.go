package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	deterministicResponseCacheLimit    = 4096
	deterministicResponseCacheMaxBytes = 64 << 20
	deterministicResponseCacheTTL      = 12 * time.Hour
)

type deterministicResponseCacheEntry struct {
	response  string
	createdAt time.Time
	truncated bool
}

type deterministicResponseFlight struct {
	done      chan struct{}
	response  string
	err       error
	truncated bool
}

var sharedDeterministicResponses = struct {
	sync.Mutex
	entries  map[string]deterministicResponseCacheEntry
	inflight map[string]*deterministicResponseFlight
	order    []string
	bytes    int
}{
	entries:  make(map[string]deterministicResponseCacheEntry),
	inflight: make(map[string]*deterministicResponseFlight),
}

var deterministicResponseReuseCount atomic.Uint64

type deterministicResponseCacheAdapter struct {
	base      LLMAdapter
	namespace string
}

type deterministicResponseReuseContextKey struct{}

type DeterministicResponseReuseSnapshot struct {
	CacheHits        uint64 `json:"cache_hits"`
	CoalescedWaiters uint64 `json:"coalesced_waiters"`
	TruncatedReuses  uint64 `json:"truncated_reuses"`
}

type DeterministicResponseReuseObserver struct {
	cacheHits        atomic.Uint64
	coalescedWaiters atomic.Uint64
	truncatedReuses  atomic.Uint64
}

func ObserveDeterministicResponseReuse(ctx context.Context) (context.Context, *DeterministicResponseReuseObserver) {
	if ctx == nil {
		ctx = context.Background()
	}
	observer := &DeterministicResponseReuseObserver{}
	return context.WithValue(ctx, deterministicResponseReuseContextKey{}, observer), observer
}

func (o *DeterministicResponseReuseObserver) Snapshot() DeterministicResponseReuseSnapshot {
	if o == nil {
		return DeterministicResponseReuseSnapshot{}
	}
	return DeterministicResponseReuseSnapshot{
		CacheHits: o.cacheHits.Load(), CoalescedWaiters: o.coalescedWaiters.Load(), TruncatedReuses: o.truncatedReuses.Load(),
	}
}

func withDeterministicResponseCache(base LLMAdapter, namespace string) LLMAdapter {
	if base == nil {
		return nil
	}
	return &deterministicResponseCacheAdapter{base: base, namespace: namespace}
}

// WithDeterministicResponseCache enables bounded, process-local exact-response
// reuse for a non-final Agent stage. Runtime/model/credential settings and the
// full message payload are both part of the key. Callers must not use this for
// Analyzer or Confirmer verdicts, and stability scans deliberately bypass it.
func WithDeterministicResponseCache(base LLMAdapter, runtime RuntimeConfig, scope string) LLMAdapter {
	if !runtime.Deterministic {
		return base
	}
	namespace := deterministicResponseNamespace(runtime) + ":" + strings.TrimSpace(scope)
	return withDeterministicResponseCache(base, namespace)
}

func deterministicResponseNamespace(runtime RuntimeConfig) string {
	credentialHash := sha256.Sum256([]byte(runtime.APIKey))
	identity := struct {
		Provider              string
		Model                 string
		BaseURL               string
		CredentialFingerprint string
		ContextWindow         int
		MaxTokens             int
		Temperature           float64
		TopP                  float64
		FrequencyPenalty      float64
		PresencePenalty       float64
	}{
		Provider:              runtime.Provider,
		Model:                 runtime.Model,
		BaseURL:               runtime.BaseURL,
		CredentialFingerprint: fmt.Sprintf("%x", credentialHash[:]),
		ContextWindow:         runtime.ContextWindow,
		MaxTokens:             runtime.MaxTokens,
		Temperature:           runtime.Temperature,
		TopP:                  runtime.TopP,
		FrequencyPenalty:      runtime.FrequencyPenalty,
		PresencePenalty:       runtime.PresencePenalty,
	}
	raw, _ := json.Marshal(identity)
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum[:])
}

func (a *deterministicResponseCacheAdapter) Name() string { return a.base.Name() }

func (a *deterministicResponseCacheAdapter) PromptBudget() PromptBudget {
	return AdapterPromptBudget(a.base)
}

func (a *deterministicResponseCacheAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	// A larger completion budget is a different request. Replaying a cached
	// 8K truncation into a 16K/32K retry defeats recovery without contacting SEC.
	namespace := fmt.Sprintf("%s:output=%d:verification_json=%t:temperature=%s", a.namespace, requestCompletionTokens(ctx, a.PromptBudget().MaxOutput), verificationJSONRequested(ctx), requestTemperatureKey(ctx))
	key := deterministicResponseKey(namespace, messages)
	waitStarted := time.Now()
	for {
		now := time.Now()
		sharedDeterministicResponses.Lock()
		if entry, ok := sharedDeterministicResponses.entries[key]; ok {
			if now.Sub(entry.createdAt) <= deterministicResponseCacheTTL {
				sharedDeterministicResponses.Unlock()
				if entry.truncated {
					markCompletionTruncated(ctx)
					recordDeterministicResponseReuse(ctx, "cache", key, now.Sub(entry.createdAt), time.Since(waitStarted), len(entry.response), true)
				} else {
					recordDeterministicResponseReuse(ctx, "cache", key, now.Sub(entry.createdAt), time.Since(waitStarted), len(entry.response), false)
				}
				return entry.response, nil
			}
			sharedDeterministicResponses.bytes -= len(entry.response)
			delete(sharedDeterministicResponses.entries, key)
			removeDeterministicResponseOrderKeyLocked(key)
		}
		if flight, ok := sharedDeterministicResponses.inflight[key]; ok {
			sharedDeterministicResponses.Unlock()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-flight.done:
				// Failed requests remain retryable. A truncated completion is
				// deterministic control flow: every identical caller must see
				// the same truncation and take the same batch-splitting or safe
				// downgrade path.
				if flight.err != nil {
					continue
				}
				if flight.truncated {
					markCompletionTruncated(ctx)
					recordDeterministicResponseReuse(ctx, "singleflight", key, 0, time.Since(waitStarted), len(flight.response), true)
				} else {
					recordDeterministicResponseReuse(ctx, "singleflight", key, 0, time.Since(waitStarted), len(flight.response), false)
				}
				return flight.response, nil
			}
		}
		flight := &deterministicResponseFlight{done: make(chan struct{})}
		sharedDeterministicResponses.inflight[key] = flight
		sharedDeterministicResponses.Unlock()

		response, err := a.base.Chat(ctx, messages)
		truncated := completionWasTruncated(ctx)

		sharedDeterministicResponses.Lock()
		delete(sharedDeterministicResponses.inflight, key)
		flight.response, flight.err, flight.truncated = response, err, truncated
		// Empty provider completions are operational failures handled by the
		// transient retry layer. Never cache one, otherwise every retry becomes an
		// immediate replay of the same empty value and cannot reach the provider.
		if err == nil && strings.TrimSpace(response) != "" {
			if previous, ok := sharedDeterministicResponses.entries[key]; ok {
				sharedDeterministicResponses.bytes -= len(previous.response)
				removeDeterministicResponseOrderKeyLocked(key)
			}
			sharedDeterministicResponses.entries[key] = deterministicResponseCacheEntry{
				response:  response,
				createdAt: time.Now(),
				truncated: truncated,
			}
			sharedDeterministicResponses.bytes += len(response)
			sharedDeterministicResponses.order = append(sharedDeterministicResponses.order, key)
			evictDeterministicResponsesLocked()
		}
		close(flight.done)
		sharedDeterministicResponses.Unlock()
		return response, err
	}
}

func (a *deterministicResponseCacheAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	// Streaming consumers need incremental delivery semantics. Agent scans use
	// Chat, so streaming remains a transparent pass-through.
	return a.base.ChatStream(ctx, messages, onChunk)
}

func deterministicResponseKey(namespace string, messages []Message) string {
	raw, _ := json.Marshal(messages)
	hash := sha256.New()
	_, _ = hash.Write([]byte(namespace))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(raw)
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func completionWasTruncated(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	observation, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation)
	return ok && observation != nil && observation.truncated
}

func recordDeterministicResponseReuse(ctx context.Context, kind, key string, age, wait time.Duration, responseBytes int, truncated bool) {
	count := deterministicResponseReuseCount.Add(1)
	if ctx != nil {
		if observer, ok := ctx.Value(deterministicResponseReuseContextKey{}).(*DeterministicResponseReuseObserver); ok && observer != nil {
			if kind == "singleflight" {
				observer.coalescedWaiters.Add(1)
			} else {
				observer.cacheHits.Add(1)
			}
			if truncated {
				observer.truncatedReuses.Add(1)
			}
		}
	}
	if count <= 10 || count%100 == 0 {
		shortKey := key
		if len(shortKey) > 12 {
			shortKey = shortKey[:12]
		}
		metadata := llmRequestMetadata(ctx)
		log.Printf("[LLM cache] event=%s task=%s stage=%s unit=%s key=%s age_ms=%d wait_ms=%d response_bytes=%d truncated=%t reuse_count=%d",
			kind, llmTaskID(ctx), firstNonEmpty(metadata.Stage, "unlabeled"), firstNonEmpty(metadata.UnitID, "-"), shortKey,
			age.Milliseconds(), wait.Milliseconds(), responseBytes, truncated, count)
	}
}

func removeDeterministicResponseOrderKeyLocked(key string) {
	filtered := sharedDeterministicResponses.order[:0]
	for _, candidate := range sharedDeterministicResponses.order {
		if candidate != key {
			filtered = append(filtered, candidate)
		}
	}
	sharedDeterministicResponses.order = filtered
}

func evictDeterministicResponsesLocked() {
	for (len(sharedDeterministicResponses.entries) > deterministicResponseCacheLimit ||
		sharedDeterministicResponses.bytes > deterministicResponseCacheMaxBytes) &&
		len(sharedDeterministicResponses.order) > 0 {
		key := sharedDeterministicResponses.order[0]
		sharedDeterministicResponses.order = sharedDeterministicResponses.order[1:]
		if entry, ok := sharedDeterministicResponses.entries[key]; ok {
			sharedDeterministicResponses.bytes -= len(entry.response)
			delete(sharedDeterministicResponses.entries, key)
		}
	}
}
