package ai

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	configpkg "github.com/aicr/platform/internal/config"
)

const (
	defaultContextWindow = 32768
	defaultMaxOutput     = 4096
)

// PromptBudget is the effective request budget after reserving output and a
// safety margin for provider-specific message framing and tokenizer variance.
type PromptBudget struct {
	ContextWindow int `json:"context_window"`
	MaxOutput     int `json:"max_output_tokens"`
	SafetyMargin  int `json:"safety_margin_tokens"`
	MaxInput      int `json:"max_input_tokens"`
}

func NewPromptBudget(contextWindow, maxOutput int) PromptBudget {
	if contextWindow <= 0 {
		contextWindow = defaultContextWindow
	}
	if maxOutput <= 0 {
		maxOutput = defaultMaxOutput
	}
	safety := contextWindow / 10
	if safety < 1024 {
		safety = 1024
	}
	maxInput := contextWindow - maxOutput - safety
	if maxInput < 512 {
		maxInput = 512
	}
	return PromptBudget{ContextWindow: contextWindow, MaxOutput: maxOutput, SafetyMargin: safety, MaxInput: maxInput}
}

func PromptBudgetForRuntime(runtime RuntimeConfig) PromptBudget {
	runtime = NormalizeRuntimeTokenBudget(runtime)
	return NewPromptBudget(runtime.ContextWindow, runtime.MaxTokens)
}

// EstimateTextTokens is a conservative provider-neutral tokenizer estimate.
// Exact tokenizers differ between vendors, so CJK and punctuation are counted
// individually while ASCII word runs are charged in four-byte groups. The
// 10% PromptBudget safety margin absorbs normal model-tokenizer differences.
func EstimateTextTokens(value string) int {
	if value == "" {
		return 0
	}
	tokens := 0
	wordRun := 0
	spaceRun := 0
	flushWord := func() {
		if wordRun > 0 {
			tokens += (wordRun + 3) / 4
			wordRun = 0
		}
	}
	flushSpace := func() {
		if spaceRun > 0 {
			tokens += (spaceRun + 7) / 8
			spaceRun = 0
		}
	}
	for _, r := range value {
		if r <= unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
			flushSpace()
			wordRun++
			continue
		}
		flushWord()
		if unicode.IsSpace(r) {
			spaceRun++
			continue
		}
		flushSpace()
		if isCJKRune(r) || unicode.IsPunct(r) || unicode.IsSymbol(r) {
			tokens++
			continue
		}
		size := utf8.RuneLen(r)
		if size < 1 {
			size = 1
		}
		tokens += (size + 2) / 3
	}
	flushWord()
	flushSpace()
	return tokens
}

func isCJKRune(r rune) bool {
	return (r >= 0x3400 && r <= 0x9fff) || (r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0x3040 && r <= 0x30ff) || (r >= 0xac00 && r <= 0xd7af)
}

func EstimateMessageTokens(messages []Message) int {
	tokens := 3
	for _, message := range messages {
		tokens += 4 + EstimateTextTokens(message.Role) + EstimateTextTokens(message.Content)
	}
	return tokens
}

func TruncateTextToTokens(value string, maxTokens int) string {
	if maxTokens <= 0 {
		return ""
	}
	if EstimateTextTokens(value) <= maxTokens {
		return value
	}
	prefix := PrefixTextToTokens(value, maxTokens)
	return strings.TrimSpace(prefix) + "\n[truncated to token budget]"
}

func PrefixTextToTokens(value string, maxTokens int) string {
	if maxTokens <= 0 {
		return ""
	}
	if EstimateTextTokens(value) <= maxTokens {
		return value
	}
	runes := []rune(value)
	low, high := 0, len(runes)
	for low < high {
		mid := (low + high + 1) / 2
		if EstimateTextTokens(string(runes[:mid])) <= maxTokens {
			low = mid
		} else {
			high = mid - 1
		}
	}
	return string(runes[:low])
}

func TruncateTextMiddleToTokens(value string, maxTokens int) string {
	if maxTokens <= 0 {
		return ""
	}
	if EstimateTextTokens(value) <= maxTokens {
		return value
	}
	marker := "\n[context compacted automatically]\n"
	markerTokens := EstimateTextTokens(marker)
	if maxTokens <= markerTokens+16 {
		return TruncateTextToTokens(value, maxTokens)
	}
	headBudget := (maxTokens - markerTokens) * 2 / 3
	tailBudget := maxTokens - markerTokens - headBudget
	head := TruncateTextToTokens(value, headBudget)
	runes := []rune(value)
	low, high := 0, len(runes)
	for low < high {
		mid := (low + high) / 2
		if EstimateTextTokens(string(runes[mid:])) <= tailBudget {
			high = mid
		} else {
			low = mid + 1
		}
	}
	return strings.TrimSuffix(head, "\n[truncated to token budget]") + marker + strings.TrimSpace(string(runes[low:]))
}

type promptBudgetProvider interface {
	PromptBudget() PromptBudget
}

type completionObservationContextKey struct{}

type completionObservation struct {
	reportedInputTokens, reportedOutputTokens, reportedReasoningTokens *int
	truncated                                                          bool
	reasoningChars                                                     int // thinking text the provider returned for this request
}

func observeCompletion(ctx context.Context) (context.Context, *completionObservation) {
	observation := &completionObservation{}
	return context.WithValue(ctx, completionObservationContextKey{}, observation), observation
}

func markCompletionTruncated(ctx context.Context) {
	if ctx == nil {
		return
	}
	if observation, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok && observation != nil {
		observation.truncated = true
	}
}

func markCompletionReasoning(ctx context.Context, chars int) {
	if ctx == nil || chars <= 0 {
		return
	}
	if observation, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok && observation != nil {
		observation.reasoningChars += chars
	}
}

func AdapterPromptBudget(adapter LLMAdapter) PromptBudget {
	if provider, ok := adapter.(promptBudgetProvider); ok {
		return provider.PromptBudget()
	}
	return NewPromptBudget(defaultContextWindow, defaultMaxOutput)
}

// PromptLimitError is deliberately verbose because it is propagated into the
// scan task error shown by the UI.
type PromptLimitError struct {
	Provider       string
	EstimatedInput int
	Budget         PromptBudget
	Cause          error
}

func (e *PromptLimitError) Error() string {
	message := fmt.Sprintf("LLM_CONTEXT_OVERFLOW provider=%s estimated_input_tokens=%d max_input_tokens=%d context_window=%d max_output_tokens=%d safety_margin_tokens=%d",
		e.Provider, e.EstimatedInput, e.Budget.MaxInput, e.Budget.ContextWindow, e.Budget.MaxOutput, e.Budget.SafetyMargin)
	if e.Cause != nil {
		message += ": " + e.Cause.Error()
	}
	return message
}

func (e *PromptLimitError) Unwrap() error { return e.Cause }

func IsContextOverflow(err error) bool {
	if err == nil {
		return false
	}
	var limitErr *PromptLimitError
	if errors.As(err, &limitErr) {
		return true
	}
	var providerErr *completionProviderError
	if errors.As(err, &providerErr) {
		return providerErr.kind == "context_overflow"
	}
	message := strings.ToLower(err.Error())
	for _, fragment := range []string{"context_length_exceeded", "context length", "maximum context", "too many tokens", "token limit", "prompt is too long", "request too large", "上下文长度", "输入过长", "token数量超过"} {
		if strings.Contains(message, fragment) {
			return true
		}
	}
	return false
}

type budgetedAdapter struct {
	base   LLMAdapter
	budget PromptBudget
}

func NewBudgetedAdapter(base LLMAdapter, runtime RuntimeConfig) LLMAdapter {
	if base == nil {
		return nil
	}
	if _, ok := base.(*budgetedAdapter); ok {
		return base
	}
	return &budgetedAdapter{base: base, budget: PromptBudgetForRuntime(runtime)}
}

func (a *budgetedAdapter) Name() string               { return a.base.Name() }
func (a *budgetedAdapter) PromptBudget() PromptBudget { return a.budget }

// Every production adapter is budgeted, so this is the one place all model
// traffic passes: outbound messages get the untrusted-source policy here and
// no stage can forget it.
func (a *budgetedAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	estimated := EstimateMessageTokens(messages)
	budget := NewPromptBudget(a.budget.ContextWindow, requestCompletionTokens(ctx, a.budget.MaxOutput))
	if estimated > budget.MaxInput {
		return "", &PromptLimitError{Provider: a.Name(), EstimatedInput: estimated, Budget: budget}
	}
	log.Printf("[LLM budget] provider=%s estimated_input_tokens=%d max_input_tokens=%d context_window=%d max_output_tokens=%d", a.Name(), estimated, budget.MaxInput, budget.ContextWindow, budget.MaxOutput)
	outbound, redaction := prepareOutboundMessages(messages)
	response, err := a.base.Chat(withCachedTokenSlot(ctx), outbound)
	if err != nil && IsContextOverflow(err) {
		return "", &PromptLimitError{Provider: a.Name(), EstimatedInput: estimated, Budget: budget, Cause: err}
	}
	return redaction.Restore(response), err
}

func (a *budgetedAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	estimated := EstimateMessageTokens(messages)
	if estimated > a.budget.MaxInput {
		return &PromptLimitError{Provider: a.Name(), EstimatedInput: estimated, Budget: a.budget}
	}
	outbound, redaction := prepareOutboundMessages(messages)
	restorer := &streamingRestorer{redaction: redaction, emit: onChunk}
	err := a.base.ChatStream(withCachedTokenSlot(ctx), outbound, restorer.write)
	restorer.flush()
	if err != nil && IsContextOverflow(err) {
		return &PromptLimitError{Provider: a.Name(), EstimatedInput: estimated, Budget: a.budget, Cause: err}
	}
	return err
}

// prepareOutboundMessages redacts secrets (unless disabled) and attaches the
// untrusted-source policy. The returned redaction restores the reply.
func prepareOutboundMessages(messages []Message) ([]Message, *SecretRedaction) {
	var redaction *SecretRedaction
	if configpkg.Config == nil || configpkg.Config.LLMRedactSecrets {
		messages, redaction = RedactMessages(messages)
	}
	if stableInstructionHoistingEnabled() {
		messages = hoistStableInstructions(messages)
	}
	return applyUntrustedSourcePolicy(messages, redaction.Count()), redaction
}

// ChatWithOverflowRetry retries once after compacting the longest non-system
// messages. Batch-aware agents reduce their batches before using this fallback.
func ChatWithOverflowRetry(ctx context.Context, adapter LLMAdapter, messages []Message) (string, error) {
	response, err := ChatWithTransientRetry(ctx, adapter, messages)
	if requestCompletionTokens(ctx, 0) > 0 && completionLimitRejected(err) {
		return response, err // a provider output ceiling cannot be fixed by deleting source
	}
	if !IsContextOverflow(err) {
		return response, err
	}
	budget := AdapterPromptBudget(adapter)
	compacted := CompactMessagesToBudget(messages, budget.MaxInput*8/10)
	if EstimateMessageTokens(compacted) >= EstimateMessageTokens(messages) {
		return "", err
	}
	log.Printf("[LLM budget] context overflow; retrying once after compaction old_tokens=%d new_tokens=%d", EstimateMessageTokens(messages), EstimateMessageTokens(compacted))
	return ChatWithTransientRetry(ctx, adapter, compacted)
}

func chatWithOverflowRetryObserved(ctx context.Context, adapter LLMAdapter, messages []Message) (string, error, bool) {
	return chatWithCompletionRecoveryObserved(ctx, adapter, messages, ChatWithOverflowRetry)
}

// Provider throttling is commonly enforced in multi-second windows. The old
// 250ms/750ms retries exhausted all attempts inside one throttling window and
// turned a short 429 burst into a partial Agent stage. Keep the retry count
// bounded, but allow enough time for the provider quota to recover.
var llmTransientRetryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}

// Gateways can return 403 for temporary routing/policy failures as well as
// authorization failures. The operator explicitly opts to retry these codes.
// 502/503/504 come from the gateway itself (an upstream restart or outage);
// on 2026-10-12 a 2.6 minute 502 window failed every unit whose short 2/5/10s
// retries all fell inside it, so they share this outage-length backoff.
var llmGatewayRetryDelays = []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}

func httpPeerReset(err error) bool {
	var requestError *url.Error
	return errors.As(err, &requestError) && errors.Is(requestError.Err, syscall.ECONNRESET)
}

func isPeerResetError(err error) bool {
	if err == nil {
		return false
	}
	return httpPeerReset(err) || strings.Contains(strings.ToLower(err.Error()), "connection reset by peer")
}

func isPlainHTTPRequestError(err error) bool {
	var requestError *url.Error
	return errors.As(err, &requestError) && strings.HasPrefix(strings.ToLower(strings.TrimSpace(requestError.URL)), "http://")
}

type llmPhysicalAttemptTimingKey struct{}

// llmPhysicalAttemptTiming records the physical HTTP round-trip duration for a
// single adapter attempt so upstream local queue wait does not hide a sub-second
// plain-HTTP middlebox/WAF TCP reset.
type llmPhysicalAttemptTiming struct {
	mu               sync.Mutex
	elapsed          time.Duration
	recoveryAttempts int
}

func withLLMPhysicalAttemptTiming(ctx context.Context) (context.Context, *llmPhysicalAttemptTiming) {
	if ctx == nil {
		ctx = context.Background()
	}
	if existing, ok := ctx.Value(llmPhysicalAttemptTimingKey{}).(*llmPhysicalAttemptTiming); ok && existing != nil {
		return ctx, existing
	}
	timing := &llmPhysicalAttemptTiming{}
	return context.WithValue(ctx, llmPhysicalAttemptTimingKey{}, timing), timing
}

func (t *llmPhysicalAttemptTiming) Reset() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.elapsed = 0
	t.mu.Unlock()
}

func (t *llmPhysicalAttemptTiming) Set(elapsed time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.elapsed = elapsed
	t.mu.Unlock()
}

func (t *llmPhysicalAttemptTiming) Get() time.Duration {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.elapsed
}

func (t *llmPhysicalAttemptTiming) RecoveryAttempts() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.recoveryAttempts
}

func noteLLMRecoveryAttempt(ctx context.Context) {
	if ctx == nil {
		return
	}
	if timing, ok := ctx.Value(llmPhysicalAttemptTimingKey{}).(*llmPhysicalAttemptTiming); ok && timing != nil {
		timing.mu.Lock()
		timing.recoveryAttempts++
		timing.mu.Unlock()
	}
}

func noteLLMCallFallbackDuration(ctx context.Context, elapsed time.Duration) {
	if ctx == nil || elapsed <= 0 {
		return
	}
	if timing, ok := ctx.Value(llmPhysicalAttemptTimingKey{}).(*llmPhysicalAttemptTiming); ok && timing != nil {
		timing.mu.Lock()
		if timing.elapsed <= 0 {
			timing.elapsed = elapsed
		}
		timing.mu.Unlock()
	}
}

func recordLLMPhysicalAttemptDuration(ctx context.Context, elapsed time.Duration) {
	if ctx == nil || elapsed <= 0 {
		return
	}
	if timing, ok := ctx.Value(llmPhysicalAttemptTimingKey{}).(*llmPhysicalAttemptTiming); ok && timing != nil {
		timing.Set(elapsed)
	}
}

var llmHTTPStatusPattern = regexp.MustCompile(`(?i)(?:LLM error|Claude error|Gemini error|API 错误|HTTP(?: error| status)?)\s+([0-9]{3})(?:[^0-9]|$)`)

func IsRetryableGatewayError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var providerErr *completionProviderError
	if errors.As(err, &providerErr) {
		return providerErr.kind == "gateway"
	}
	lowerText := strings.ToLower(err.Error())
	for _, marker := range []string{"无可用渠道", "上游负载已饱和", "负载已饱和", "no available channel", "no_available_channel", "channel_not_found"} {
		if strings.Contains(lowerText, marker) {
			return true
		}
	}
	// Use the first (outer) status, not an upstream status quoted in its body.
	match := llmHTTPStatusPattern.FindStringSubmatch(err.Error())
	if len(match) < 2 {
		return false
	}
	switch match[1] {
	case "403", "500", "502", "503", "504", "520", "521", "522", "523", "524":
		return true
	}
	return false
}

const (
	providerBreakerMaxInPlaceWait = 15 * time.Minute
	providerBreakerMaxTaskWaits   = 2
	providerBreakerWaitStateTTL   = 2 * time.Hour
)

type inPlaceCooldownWaitContextKey struct{}

// WithInPlaceCooldownWait explicitly enables or disables in-place waiting on
// short (<=15m) provider circuit breaker cooldowns. Production scans already
// enable waiting automatically via WithLLMTaskID(ctx, task.ID).
func WithInPlaceCooldownWait(ctx context.Context, enabled bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, inPlaceCooldownWaitContextKey{}, enabled)
}

func inPlaceCooldownWaitEnabledFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	enabled, ok := ctx.Value(inPlaceCooldownWaitContextKey{}).(bool)
	return ok && enabled
}

func canPerformInPlaceCooldownWait(ctx context.Context, cooldownErr *ProviderCooldownError) bool {
	if ctx == nil || cooldownErr == nil {
		return false
	}
	if cooldownErr.Kind == "hard_quota" {
		return false
	}
	if cooldownErr.Cooldown <= 0 || cooldownErr.Cooldown > providerBreakerMaxInPlaceWait {
		return false
	}
	if cooldownErr.ReportedSeconds > int(providerBreakerMaxInPlaceWait/time.Second) {
		return false
	}
	if explicitVal, hasExplicit := ctx.Value(inPlaceCooldownWaitContextKey{}).(bool); hasExplicit {
		return explicitVal
	}
	taskID := llmTaskID(ctx)
	return (taskID != "" && taskID != "unscoped") || inPlaceCooldownWaitEnabledFromContext(ctx)
}

type taskCooldownWaitState struct {
	epochs    []int64
	updatedAt time.Time
}

var taskCooldownWaitRegistry = struct {
	mu      sync.Mutex
	entries map[string]*taskCooldownWaitState
}{
	entries: make(map[string]*taskCooldownWaitState),
}

func resetTaskCooldownWaitsForTest() {
	taskCooldownWaitRegistry.mu.Lock()
	taskCooldownWaitRegistry.entries = make(map[string]*taskCooldownWaitState)
	taskCooldownWaitRegistry.mu.Unlock()
}

func claimTaskCooldownWaitEpoch(taskID, breakerScope string, openSeq int64, openUntil, now time.Time) bool {
	if strings.TrimSpace(taskID) == "" {
		taskID = "unscoped"
	}
	key := taskID + "|" + breakerScope
	epoch := openUntil.Round(time.Second).UnixNano()
	if openSeq > 0 {
		epoch = -openSeq
	}

	taskCooldownWaitRegistry.mu.Lock()
	defer taskCooldownWaitRegistry.mu.Unlock()

	for k, state := range taskCooldownWaitRegistry.entries {
		if state == nil || now.Sub(state.updatedAt) > providerBreakerWaitStateTTL {
			delete(taskCooldownWaitRegistry.entries, k)
		}
	}

	state := taskCooldownWaitRegistry.entries[key]
	if state == nil {
		state = &taskCooldownWaitState{}
		taskCooldownWaitRegistry.entries[key] = state
	}
	for _, existing := range state.epochs {
		if existing == epoch {
			state.updatedAt = now
			return true
		}
	}
	if len(state.epochs) >= providerBreakerMaxTaskWaits {
		return false
	}
	state.epochs = append(state.epochs, epoch)
	state.updatedAt = now
	return true
}

func tryWaitOutProviderCooldown(ctx context.Context, breakerScope string, cooldownErr *ProviderCooldownError) (bool, error) {
	if !canPerformInPlaceCooldownWait(ctx, cooldownErr) {
		return false, nil
	}
	now := time.Now()
	openUntil := cooldownErr.OpenUntil
	if openUntil.IsZero() {
		openUntil = now.Add(cooldownErr.Cooldown)
	}
	waitDur := openUntil.Sub(now)
	if waitDur > providerBreakerMaxInPlaceWait {
		return false, nil
	}
	if !claimTaskCooldownWaitEpoch(llmTaskID(ctx), breakerScope, cooldownErr.OpenSeq, openUntil, now) {
		return false, nil
	}
	metadata := llmRequestMetadata(ctx)
	if waitDur > 0 {
		log.Printf("[LLM cooldown wait] task=%s stage=%s unit=%s scope=%s kind=%s wait=%s",
			llmTaskID(ctx), metadata.Stage, metadata.UnitID, breakerScope, firstNonEmpty(cooldownErr.Kind, "rate_limit"), waitDur.Round(time.Second))
	}
	for {
		remaining := time.Until(openUntil)
		if remaining <= 0 {
			return true, nil
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ctx.Done():
			timer.Stop()
			return true, ctx.Err()
		case <-timer.C:
		}
	}
}

// ChatWithTransientRetry retries only transport/provider failures that are
// expected to be short-lived, including gateway 403/500/502/503/504. Validation, HTTP 401, context overflow,
// and caller cancellation errors are returned immediately.
func ChatWithTransientRetry(ctx context.Context, adapter LLMAdapter, messages []Message) (string, error) {
	if adapter == nil {
		return "", errors.New("LLM adapter is nil")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	providerName, modelName, breakerScope := adapterCircuitBreakerIdentity(adapter)
	var response string
	var err error
	previousReset := false
	consecutiveFastPlainHTTPResets := 0
	retryCtx, physicalTiming := withLLMPhysicalAttemptTiming(ctx)
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if cooldownErr := defaultProviderCircuitBreaker.checkBeforeAttempt(providerName, modelName, breakerScope, time.Now()); cooldownErr != nil {
			waited, waitErr := tryWaitOutProviderCooldown(ctx, breakerScope, cooldownErr)
			if waitErr != nil {
				return "", waitErr
			}
			if waited {
				attempt = -1
				previousReset = false
				consecutiveFastPlainHTTPResets = 0
				continue
			}
			rememberFatalOnAdapter(adapter, cooldownErr)
			return "", cooldownErr
		}
		physicalTiming.Reset()
		attemptCtx := withLLMRetryAttempt(retryCtx, attempt+1)
		// Only the final physical request describes this returned response.
		// A failed SSE attempt must not leave a sticky truncation flag after a
		// successful transport retry and trigger an unnecessary budget restart.
		if observed, ok := attemptCtx.Value(completionObservationContextKey{}).(*completionObservation); ok && observed != nil {
			observed.truncated = false
			observed.reasoningChars = 0
		}
		attemptStart := time.Now()
		response, err = adapter.Chat(attemptCtx, messages)
		attemptElapsed := time.Since(attemptStart)
		networkElapsed := attemptElapsed
		if physical := physicalTiming.Get(); physical > 0 {
			networkElapsed = physical
		} else {
			physicalTiming.Set(attemptElapsed)
		}
		if shouldHandOffRunawayFinishOtherToRecovery(attemptCtx, adapter, response, err) {
			return response, err
		}
		// A successful HTTP/SSE exchange without any assistant content is not a
		// usable model result. Treat it as transient provider pressure so Scanner,
		// Analyzer and Confirmer retry it instead of recording a completed but
		// empty batch and later flooding the manual-review queue.
		if err == nil && strings.TrimSpace(response) == "" {
			err = errors.New("LLM provider returned an empty response")
		}
		delays := llmTransientRetryDelays
		// An isolated stale connection gets a quick retry. Consecutive socket
		// resets from the HTTP peer need the upstream outage interval, except
		// repeated sub-3s plain-HTTP resets which indicate middlebox/WAF RST.
		reset := httpPeerReset(err)
		fastPlainReset := (reset || isPeerResetError(err)) && networkElapsed < 3*time.Second && isPlainHTTPRequestError(err)
		if fastPlainReset {
			consecutiveFastPlainHTTPResets++
			if consecutiveFastPlainHTTPResets >= 2 {
				return response, fmt.Errorf("%w [gateway_content_reset: 疑似明文 HTTP 链路被网关 WAF/IPS 规则阻断代码内容，请为 LLM API 路径配置 WAF/IPS 请求体白名单]", err)
			}
		} else {
			consecutiveFastPlainHTTPResets = 0
		}
		if !fastPlainReset && (IsRetryableGatewayError(err) || (reset && previousReset)) {
			delays = llmGatewayRetryDelays
		}
		previousReset = reset
		var shortRetryAfter time.Duration
		is429 := false
		if err == nil {
			defaultProviderCircuitBreaker.recordSuccess(breakerScope)
		} else {
			finalAttempt := !isTransientLLMError(err) || attempt >= len(delays)
			var cooldownErr *ProviderCooldownError
			cooldownErr, shortRetryAfter, is429 = defaultProviderCircuitBreaker.recordFailure(providerName, modelName, breakerScope, err, finalAttempt, time.Now())
			if cooldownErr != nil {
				waited, waitErr := tryWaitOutProviderCooldown(ctx, breakerScope, cooldownErr)
				if waitErr != nil {
					return "", waitErr
				}
				if waited {
					attempt = -1
					previousReset = false
					consecutiveFastPlainHTTPResets = 0
					continue
				}
				rememberFatalOnAdapter(adapter, cooldownErr)
				return "", cooldownErr
			}
		}
		if err == nil || !isTransientLLMError(err) || attempt >= len(delays) {
			return response, err
		}
		delay := delays[attempt]
		if fastPlainReset && len(llmTransientRetryDelays) > 0 {
			delay = llmTransientRetryDelays[0]
		}
		if providerDiskOverloaded(err) {
			// Infrastructure saturation is not a bad prompt. Give the upstream
			// time to recover instead of repeatedly resending within 19 seconds.
			delay = time.Duration(15*(1<<min(attempt, 2))) * time.Second
		}
		if is429 && shortRetryAfter >= time.Second && shortRetryAfter < providerBreakerLongCooldownThreshold {
			delay = minDuration(providerBreakerMaxShortRetryDelay, maxDuration(delay, shortRetryAfter))
		}
		metadata := llmRequestMetadata(ctx)
		log.Printf("[LLM retry] task=%s stage=%s unit=%s provider=%s transient_error=%q attempt=%d/%d delay=%s", llmTaskID(ctx), metadata.Stage, metadata.UnitID, adapter.Name(), compactLLMLogError(err), attempt+2, len(delays)+1, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}
}

func shouldHandOffRunawayFinishOtherToRecovery(ctx context.Context, adapter LLMAdapter, response string, err error) bool {
	if err == nil || ctx == nil || ctx.Err() != nil || strings.TrimSpace(response) != "" {
		return false
	}
	var finishErr *completionFinishError
	if !errors.As(err, &finishErr) || finishErr.reason != "other" {
		return false
	}
	observed, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation)
	if !ok || observed == nil || observed.reasoningChars < 32000 {
		return false
	}
	if _, inRecovery := ctx.Value(completionDiagnosticKey{}).(completionDiagnosticContext); !inRecovery {
		return false
	}
	budget := AdapterPromptBudget(adapter)
	scope := completionRecoveryScope(ctx, adapter, budget)
	route := completionRecoveryAdapterIdentity(ctx, adapter)
	return thinkingFirstRecoveryEligible(ctx, adapter, scope, route)
}

func chatWithTransientRetryObserved(ctx context.Context, adapter LLMAdapter, messages []Message) (string, error, bool) {
	return chatWithCompletionRecoveryObserved(ctx, adapter, messages, ChatWithTransientRetry)
}

func isTransientLLMError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var cooldownErr *ProviderCooldownError
	if errors.As(err, &cooldownErr) || IsFatalLLMProviderError(err) {
		return false
	}
	var finishErr *completionFinishError
	if errors.As(err, &finishErr) {
		return finishErr.retryable()
	}
	// A persistence outage must not become a provider retry just because its
	// underlying database error mentions a reset/timeout.
	if strings.Contains(err.Error(), "checkpoint_write_failed:") {
		return false
	}
	var providerErr *completionProviderError
	if errors.As(err, &providerErr) {
		switch providerErr.kind {
		case "unknown", "gateway", "rate_limit", "timeout":
			return true
		default:
			return false
		}
	}
	if IsRetryableGatewayError(err) {
		return true
	}
	if httpPeerReset(err) {
		return true
	}
	if IsContextOverflow(err) {
		return false
	}
	if isRateLimit429Error(err) {
		return true
	}
	if errors.Is(err, errEmptyCompletion) {
		return true
	}
	if errors.Is(err, errCompletionProtocol) {
		return true
	}
	if errors.Is(err, errLLMStreamIdle) {
		return true // the stalled attempt was abandoned; resend it
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"unexpected eof", " eof", "eof", "server misbehaving", "no such host",
		"temporary failure", "connection reset", "connection refused", "broken pipe",
		"tls handshake timeout", "i/o timeout", "timeout awaiting response headers",
		// A stream that dies mid-reply (gateway or TCP keepalive gave up) is a
		// transport failure for every stage, not a model or prompt failure.
		"connection timed out", "read timeout", "llm sse 读取中断",
		"llm error 429", "llm error 500", "llm error 502", "llm error 503", "llm error 504",
		"admission_rejected", "admission rejected", "no endpoint satisfies capacity limits",
		"provider returned an empty response",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func providerDiskOverloaded(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "llm error 503") && (strings.Contains(text, "system_disk_overload") || strings.Contains(text, "system disk overloaded"))
}

// IsFatalLLMProviderError reports provider failures that cannot be repaired by
// retrying a source batch. In particular, authentication/authorization and
// exhausted-account errors must abort the AI stage: treating them as ordinary
// batch failures produces thousands of identical requests and a misleading
// "completed with warnings" task whose findings were never reviewed by AI.
func IsFatalLLMProviderError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || IsContextOverflow(err) {
		return false
	}
	var cooldownErr *ProviderCooldownError
	if errors.As(err, &cooldownErr) {
		return true
	}
	var fatalMarker interface{ IsFatalLLMProviderError() bool }
	if errors.As(err, &fatalMarker) && fatalMarker.IsFatalLLMProviderError() {
		return true
	}
	var providerErr *completionProviderError
	if errors.As(err, &providerErr) {
		return providerErr.kind == "authentication" || providerErr.kind == "quota"
	}
	// Status takes precedence over "forbidden"/"authorization failed" text in
	// a gateway body; do not latch a transient 403/500 in the fatal circuit.
	if IsRetryableGatewayError(err) {
		return false
	}
	message := strings.ToLower(err.Error())
	// XFYun uses the text "authorization failed" for its 11202/11203 rate
	// limits. openAIProviderError adds this explicit explanation; these remain
	// transient 429s and must not open the fatal-error circuit.
	if strings.Contains(message, "llm error 429") &&
		(strings.Contains(message, "11202") || strings.Contains(message, "11203") || strings.Contains(message, "不是 api key 失效")) {
		return false
	}
	for _, marker := range []string{
		"llm error 401", "llm error 403", "api 错误 401", "api 错误 403",
		"invalid api key", "invalid_api_key", "api key is invalid", "api key invalid",
		"authentication failed", "authorization failed", "unauthorized", "forbidden",
		"insufficient_quota", "billing_hard_limit_reached", "billing hard limit", "account quota exhausted",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// FatalLLMTrackingAdapter remembers the first fatal provider failure and
// short-circuits later calls. The tracker is also checked after orchestration,
// so a repair/fallback helper cannot accidentally swallow an authentication
// error and turn an incomplete AI scan into a successful task.
type FatalLLMTrackingAdapter struct {
	base LLMAdapter
	mu   sync.RWMutex
	err  error
}

func NewFatalLLMTrackingAdapter(base LLMAdapter) *FatalLLMTrackingAdapter {
	return &FatalLLMTrackingAdapter{base: base}
}

func (a *FatalLLMTrackingAdapter) Name() string {
	if a == nil || a.base == nil {
		return "unconfigured"
	}
	return a.base.Name()
}

func (a *FatalLLMTrackingAdapter) PromptBudget() PromptBudget {
	if a == nil {
		return NewPromptBudget(defaultContextWindow, defaultMaxOutput)
	}
	return AdapterPromptBudget(a.base)
}

func (a *FatalLLMTrackingAdapter) FatalError() error {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.err
}

func (a *FatalLLMTrackingAdapter) remember(err error) {
	if !IsFatalLLMProviderError(err) {
		return
	}
	a.mu.Lock()
	if a.err == nil {
		a.err = err
	}
	a.mu.Unlock()
}

func (a *FatalLLMTrackingAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	if err := a.FatalError(); err != nil {
		return "", err
	}
	if a == nil || a.base == nil {
		return "", errors.New("LLM adapter is nil")
	}
	response, err := a.base.Chat(ctx, messages)
	a.remember(err)
	return response, err
}

func (a *FatalLLMTrackingAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	if err := a.FatalError(); err != nil {
		return err
	}
	if a == nil || a.base == nil {
		return errors.New("LLM adapter is nil")
	}
	outbound, redaction := prepareOutboundMessages(messages)
	restorer := &streamingRestorer{redaction: redaction, emit: onChunk}
	err := a.base.ChatStream(ctx, outbound, restorer.write)
	restorer.flush()
	a.remember(err)
	return err
}

func CompactMessagesToBudget(messages []Message, targetTokens int) []Message {
	result := append([]Message(nil), messages...)
	for EstimateMessageTokens(result) > targetTokens {
		longest := -1
		longestTokens := 0
		for i := range result {
			if strings.EqualFold(result[i].Role, "system") && len(result) > 1 {
				continue
			}
			if tokens := EstimateTextTokens(result[i].Content); tokens > longestTokens {
				longest, longestTokens = i, tokens
			}
		}
		if longest < 0 || longestTokens < 64 {
			break
		}
		excess := EstimateMessageTokens(result) - targetTokens
		newLimit := longestTokens - excess - 32
		if newLimit < longestTokens/2 {
			newLimit = longestTokens / 2
		}
		result[longest].Content = TruncateTextMiddleToTokens(result[longest].Content, newLimit)
	}
	return result
}

// BudgetAgentContext caps optional enrichment before it is appended to every
// scanner/analyzer request. Prompt templates are left intact so administrators
// receive an explicit budget error instead of a silently corrupted template.
func BudgetAgentContext(values map[string]string, totalTokens int) map[string]string {
	if values == nil {
		return nil
	}
	result := make(map[string]string, len(values))
	for key, value := range values {
		result[key] = value
	}
	if totalTokens <= 0 {
		return result
	}
	remaining := totalTokens
	order := []struct {
		key     string
		percent int
	}{
		{"custom_rules", 15},
		{"audit_info", 10},
		{"framework_profile", 8},
		{"recon_plan", 12},
		{"recon_summary", 12},
		{"change_risk_profile", 8},
		{"knowledge_context", 20},
		{"logic_context", 25},
		{"rag_context", 35},
	}
	for _, item := range order {
		value := strings.TrimSpace(result[item.key])
		if value == "" {
			continue
		}
		capTokens := totalTokens * item.percent / 100
		if capTokens > remaining {
			capTokens = remaining
		}
		if capTokens <= 0 {
			result[item.key] = ""
			continue
		}
		result[item.key] = TruncateTextToTokens(value, capTokens)
		used := EstimateTextTokens(result[item.key])
		remaining -= used
		if remaining < 0 {
			remaining = 0
		}
	}
	return result
}

// Optional provider usage is not inferred from characters or reserved output.
func noteCompletionReportedUsage(ctx context.Context, input, output int, present bool, reasoning int, reasoningPresent bool) {
	if ctx == nil || !present {
		return
	}
	if o, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok && o != nil {
		if input >= 0 {
			o.reportedInputTokens = &input
		}
		if output >= 0 {
			o.reportedOutputTokens = &output
		}
		if reasoningPresent && reasoning >= 0 && reasoning <= output {
			o.reportedReasoningTokens = &reasoning
		}
	}
}
