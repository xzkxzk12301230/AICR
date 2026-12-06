package ai

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	providerBreakerLongCooldownThreshold = 120 * time.Second
	providerBreakerMaxOpenTTL            = 15 * time.Minute
	providerBreakerDefaultOpenTTL        = 5 * time.Minute
	providerBreakerSlidingWindow         = 60 * time.Second
	providerBreakerExhaustedWindow       = 180 * time.Second
	providerBreakerConsecutiveThreshold  = 12
	providerBreakerMaxShortRetryDelay    = 60 * time.Second
)

var (
	providerRetryInPattern    = regexp.MustCompile(`(?i)retry\s+in\s+(\d+(?:\.\d+)?)\s*(?:s|sec|secs|second|seconds)\b`)
	providerRetryAfterPattern = regexp.MustCompile(`(?i)retry[-_]after(?:_seconds)?["'\s:=]+(\d+(?:\.\d+)?)`)
	providerRetryDelayPattern = regexp.MustCompile(`(?i)"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"`)
	providerRealmCoolingRegex = regexp.MustCompile(`(?i)every\s+usable\s+account\s+in\s+realm\s+.*\s+is\s+cooling`)
	providerHTTP429Regex      = regexp.MustCompile(`(?i)(?:LLM error|Claude error|Gemini error|API 错误|HTTP(?: error| status)?|status(?:_code)?["'\s:=]+)\s*429(?:[^0-9]|$)`)
)

// ProviderCooldownError represents an upstream long-horizon HTTP 429 cooldown
// or tripped gateway / (provider, model) circuit breaker that must either wait
// out a short window in-place or abort the active scan fast while preserving
// completed checkpoints for later resume.
type ProviderCooldownError struct {
	Provider        string
	Model           string
	Kind            string
	Cooldown        time.Duration
	OpenUntil       time.Time
	OpenSeq         int64
	ReportedSeconds int
	Cause           error
}

func (e *ProviderCooldownError) ReportedCooldownSeconds() int {
	if e == nil {
		return 0
	}
	return e.ReportedSeconds
}

func (e *ProviderCooldownError) Error() string {
	if e == nil {
		return "LLM_PROVIDER_COOLDOWN"
	}
	provider := strings.TrimSpace(e.Provider)
	if provider == "" {
		provider = "unknown"
	}
	model := strings.TrimSpace(e.Model)
	if model == "" {
		model = "default"
	}
	kindPart := ""
	if kind := strings.TrimSpace(e.Kind); kind != "" {
		kindPart = " kind=" + kind
	}
	var msg string
	if e.ReportedSeconds > 0 {
		msg = fmt.Sprintf("LLM_PROVIDER_COOLDOWN provider=%s model=%s%s reported_cooldown_seconds=%d breaker_ttl=%s",
			provider, model, kindPart, e.ReportedSeconds, e.Cooldown.Round(time.Second))
	} else {
		msg = fmt.Sprintf("LLM_PROVIDER_COOLDOWN provider=%s model=%s%s breaker_ttl=%s",
			provider, model, kindPart, e.Cooldown.Round(time.Second))
	}
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

func (e *ProviderCooldownError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

type providerBreakerEntry struct {
	coolingFailures   []time.Time
	exhaustedFailures []time.Time
	gatewayFailures   []time.Time
	openUntil         time.Time
	openSeq           int64
	reportedSeconds   int
	kind              string
	lastCause         error
}

type providerCircuitBreakerRegistry struct {
	mu      sync.Mutex
	entries map[string]*providerBreakerEntry
}

var defaultProviderCircuitBreaker = &providerCircuitBreakerRegistry{
	entries: make(map[string]*providerBreakerEntry),
}

// ResetProviderCircuitBreakersForTest clears all in-memory gateway /
// (provider, model) circuit breaker and task wait states between unit tests.
func ResetProviderCircuitBreakersForTest() {
	defaultProviderCircuitBreaker.mu.Lock()
	defaultProviderCircuitBreaker.entries = make(map[string]*providerBreakerEntry)
	defaultProviderCircuitBreaker.mu.Unlock()
	resetTaskCooldownWaitsForTest()
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

type llmModelProvider interface {
	Model() string
}

type llmBaseURLProvider interface {
	BaseURL() string
}

func normalizeBreakerBaseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
		host := strings.ToLower(strings.TrimSpace(u.Host))
		cleanPath := strings.TrimRight(u.Path, "/")
		return scheme + "://" + host + cleanPath
	}
	return strings.TrimRight(strings.ToLower(trimmed), "/")
}

func formatAdapterBreakerIdentity(provider, model, baseURL string) (string, string, string) {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		p = "unknown"
	}
	m := strings.TrimSpace(model)
	if normURL := normalizeBreakerBaseURL(baseURL); normURL != "" {
		return p, m, p + "|url:" + normURL
	}
	return p, m, p + "|" + strings.ToLower(m)
}

func adapterCircuitBreakerIdentity(adapter LLMAdapter) (provider, model, scopeKey string) {
	if adapter == nil {
		return "unknown", "", "unknown|"
	}
	provider = strings.ToLower(strings.TrimSpace(adapter.Name()))
	curr := adapter
	for depth := 0; curr != nil && depth < 16; depth++ {
		switch a := curr.(type) {
		case *businessChainBudgetAdapter:
			curr = a.LLMAdapter
		case *budgetedAdapter:
			curr = a.base
		case *concurrencyLimitedAdapter:
			curr = a.base
		case *deterministicResponseCacheAdapter:
			curr = a.base
		case *evidenceRecoveryRetryAdapter:
			curr = a.base
		case *FatalLLMTrackingAdapter:
			curr = a.base
		case *deterministicSeedAdapter:
			curr = a.base
		case *llmReplayAdapter:
			curr = a.base
		case *OpenAIAdapter:
			return formatAdapterBreakerIdentity(a.Name(), a.model, a.baseURL)
		case *ClaudeAdapter:
			return formatAdapterBreakerIdentity(a.Name(), a.model, a.baseURL)
		case *GeminiAdapter:
			return formatAdapterBreakerIdentity(a.Name(), a.model, a.baseURL)
		case *BaiduAdapter:
			return formatAdapterBreakerIdentity(a.Name(), a.model, a.baseURL)
		case *MinimaxAdapter:
			return formatAdapterBreakerIdentity(a.Name(), a.model, a.baseURL)
		default:
			if p := strings.ToLower(strings.TrimSpace(curr.Name())); p != "" {
				provider = p
			}
			var m string
			hasModel := false
			if mp, ok := curr.(llmModelProvider); ok {
				m = strings.TrimSpace(mp.Model())
				hasModel = true
			}
			if bu, ok := curr.(llmBaseURLProvider); ok && strings.TrimSpace(bu.BaseURL()) != "" {
				return formatAdapterBreakerIdentity(provider, m, bu.BaseURL())
			}
			if hasModel {
				return provider, m, provider + "|" + strings.ToLower(m)
			}
			// Unmodeled test stubs are scoped per leaf adapter instance so
			// independent unit tests never leak 429 counts into one another.
			return provider, "", fmt.Sprintf("%s|mock:%p", provider, curr)
		}
	}
	return provider, model, provider + "|" + strings.ToLower(model)
}

func rememberFatalOnAdapter(adapter LLMAdapter, err error) {
	if adapter == nil || !IsFatalLLMProviderError(err) {
		return
	}
	curr := adapter
	for depth := 0; curr != nil && depth < 16; depth++ {
		switch a := curr.(type) {
		case *FatalLLMTrackingAdapter:
			a.remember(err)
			curr = a.base
		case *businessChainBudgetAdapter:
			curr = a.LLMAdapter
		case *budgetedAdapter:
			curr = a.base
		case *concurrencyLimitedAdapter:
			curr = a.base
		case *deterministicResponseCacheAdapter:
			curr = a.base
		case *evidenceRecoveryRetryAdapter:
			curr = a.base
		case *deterministicSeedAdapter:
			curr = a.base
		case *llmReplayAdapter:
			curr = a.base
		default:
			return
		}
	}
}

type parsedRateLimitHint struct {
	is429           bool
	retryDuration   time.Duration
	reportedSeconds int
	realmCooling    bool
	hardQuota       bool
}

func parseProviderRateLimitHint(err error) parsedRateLimitHint {
	var hint parsedRateLimitHint
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || IsContextOverflow(err) {
		return hint
	}
	var existingCooldown *ProviderCooldownError
	if errors.As(err, &existingCooldown) {
		return parsedRateLimitHint{
			is429:           existingCooldown.Kind != "gateway_outage",
			retryDuration:   existingCooldown.Cooldown,
			reportedSeconds: existingCooldown.ReportedSeconds,
			hardQuota:       existingCooldown.Kind == "hard_quota",
		}
	}
	text := err.Error()
	lower := strings.ToLower(text)

	var providerErr *completionProviderError
	if errors.As(err, &providerErr) {
		if providerErr.kind == "rate_limit" || providerErr.status == http.StatusTooManyRequests {
			hint.is429 = true
		}
		if providerErr.kind == "quota" && providerErr.status == http.StatusTooManyRequests {
			hint.is429 = true
			hint.hardQuota = true
		}
	}

	if providerHTTP429Regex.MatchString(text) ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "rate_limit_exceeded") ||
		strings.Contains(lower, "rate limit exceeded") {
		hint.is429 = true
	}

	if providerRealmCoolingRegex.MatchString(text) {
		hint.is429 = true
		hint.realmCooling = true
	}

	// Parse Retry-After / retry in Ns / retryDelay hints.
	for _, re := range []*regexp.Regexp{providerRetryInPattern, providerRetryAfterPattern, providerRetryDelayPattern} {
		if m := re.FindStringSubmatch(text); len(m) == 2 {
			if secs, parseErr := strconv.ParseFloat(m[1], 64); parseErr == nil && secs > 0 && !math.IsNaN(secs) && !math.IsInf(secs, 0) {
				dur := time.Duration(secs * float64(time.Second))
				if dur > hint.retryDuration {
					hint.retryDuration = dur
					hint.reportedSeconds = int(math.Ceil(secs))
				}
				hint.is429 = true
			}
		}
	}

	// Hard quota / billing markers. Bare "quota exceeded" without explicit
	// billing/account exhaustion is commonly emitted by OpenAI/Gemini gateways
	// for routine RPM/window limits; long cooldowns (>=120s) still trip via
	// tripLongCooldown, while short/medium windows remain eligible for <=15m wait.
	if strings.Contains(lower, "insufficient_quota") ||
		strings.Contains(lower, "billing_hard_limit_reached") ||
		strings.Contains(lower, "billing hard limit") ||
		strings.Contains(lower, "account_quota_exhausted") ||
		strings.Contains(lower, "account quota exhausted") {
		if hint.is429 {
			hint.hardQuota = true
		}
	} else if strings.Contains(lower, "quota exceeded") {
		hint.is429 = true
	}

	return hint
}

func isRateLimit429Error(err error) bool {
	return parseProviderRateLimitHint(err).is429
}

func attachHTTPRetryAfter(err error, header http.Header) error {
	if err == nil || header == nil {
		return err
	}
	raw := strings.TrimSpace(header.Get("Retry-After"))
	if raw == "" {
		return err
	}
	msg := err.Error()
	if providerRetryInPattern.MatchString(msg) || providerRetryAfterPattern.MatchString(msg) {
		return err
	}
	if secs, parseErr := strconv.ParseFloat(raw, 64); parseErr == nil && secs > 0 {
		return fmt.Errorf("%w (retry_after: %d)", err, int(math.Ceil(secs)))
	}
	if retryAt, parseErr := http.ParseTime(raw); parseErr == nil {
		if wait := time.Until(retryAt); wait > 0 {
			return fmt.Errorf("%w (retry_after: %d)", err, int(math.Ceil(wait.Seconds())))
		}
	}
	return err
}

func isGatewayOrConnectOutageError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || IsContextOverflow(err) {
		return false
	}
	var queueErr *llmQueueTimeoutError
	if errors.As(err, &queueErr) {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "context deadline exceeded") ||
		strings.Contains(lower, "client.timeout") ||
		strings.Contains(lower, "gateway_content_reset:") ||
		strings.Contains(lower, "checkpoint_write_failed:") {
		return false
	}
	if IsRetryableGatewayError(err) || httpPeerReset(err) || isPeerResetError(err) {
		return true
	}
	for _, marker := range []string{
		"connection refused",
		"no such host",
		"tls handshake timeout",
		"bad gateway",
		"service unavailable",
		"gateway timeout",
		"connection reset",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func decayFailureSlice(timestamps []time.Time, count int) []time.Time {
	if len(timestamps) <= count {
		return nil
	}
	return append([]time.Time(nil), timestamps[count:]...)
}

func (r *providerCircuitBreakerRegistry) checkBeforeAttempt(provider, model, scopeKey string, now time.Time) *ProviderCooldownError {
	if scopeKey == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.entries[scopeKey]
	if !ok || entry.openUntil.IsZero() {
		return nil
	}
	if !now.Before(entry.openUntil) {
		entry.openUntil = time.Time{}
		entry.coolingFailures = nil
		entry.exhaustedFailures = nil
		entry.gatewayFailures = nil
		entry.reportedSeconds = 0
		entry.kind = ""
		entry.lastCause = nil
		return nil
	}
	return &ProviderCooldownError{
		Provider:        provider,
		Model:           model,
		Kind:            entry.kind,
		Cooldown:        entry.openUntil.Sub(now),
		OpenUntil:       entry.openUntil,
		OpenSeq:         entry.openSeq,
		ReportedSeconds: entry.reportedSeconds,
		Cause:           entry.lastCause,
	}
}

func (r *providerCircuitBreakerRegistry) recordSuccess(scopeKey string) {
	r.recordSuccessAt(scopeKey, time.Now())
}

func (r *providerCircuitBreakerRegistry) recordSuccessAt(scopeKey string, now time.Time) {
	if scopeKey == "" {
		return
	}
	r.mu.Lock()
	if entry, ok := r.entries[scopeKey]; ok {
		entry.coolingFailures = decayFailureSlice(entry.coolingFailures, 2)
		entry.exhaustedFailures = decayFailureSlice(entry.exhaustedFailures, 2)
		entry.gatewayFailures = decayFailureSlice(entry.gatewayFailures, 2)
		allEmpty := len(entry.coolingFailures) == 0 && len(entry.exhaustedFailures) == 0 && len(entry.gatewayFailures) == 0
		if (!entry.openUntil.IsZero() && !now.Before(entry.openUntil)) || allEmpty {
			entry.openUntil = time.Time{}
			entry.reportedSeconds = 0
			entry.kind = ""
			entry.lastCause = nil
		}
	}
	r.mu.Unlock()
}

func pruneFailureTimestamps(timestamps []time.Time, cutoff time.Time) []time.Time {
	kept := timestamps[:0]
	for _, ts := range timestamps {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	return kept
}

func (r *providerCircuitBreakerRegistry) recordFailure(provider, model, scopeKey string, err error, finalAttempt bool, now time.Time) (*ProviderCooldownError, time.Duration, bool) {
	var alreadyCooldown *ProviderCooldownError
	if errors.As(err, &alreadyCooldown) {
		return alreadyCooldown, 0, alreadyCooldown.Kind != "gateway_outage"
	}
	hint := parseProviderRateLimitHint(err)
	if !hint.is429 {
		if !finalAttempt || !isGatewayOrConnectOutageError(err) {
			return nil, 0, false
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		entry := r.entries[scopeKey]
		if entry == nil {
			entry = &providerBreakerEntry{}
			r.entries[scopeKey] = entry
		}
		entry.gatewayFailures = append(pruneFailureTimestamps(entry.gatewayFailures, now.Add(-providerBreakerExhaustedWindow)), now)
		if len(entry.gatewayFailures) >= providerBreakerConsecutiveThreshold {
			ttl := providerBreakerDefaultOpenTTL
			alreadyOpen := !entry.openUntil.IsZero() && now.Before(entry.openUntil)
			if !alreadyOpen {
				entry.openSeq++
				entry.openUntil = now.Add(ttl)
				entry.reportedSeconds = 0
			}
			if entry.kind != "hard_quota" {
				entry.kind = "gateway_outage"
			}
			entry.lastCause = err
			return &ProviderCooldownError{
				Provider:        provider,
				Model:           model,
				Kind:            entry.kind,
				Cooldown:        entry.openUntil.Sub(now),
				OpenUntil:       entry.openUntil,
				OpenSeq:         entry.openSeq,
				ReportedSeconds: entry.reportedSeconds,
				Cause:           err,
			}, 0, false
		}
		return nil, 0, false
	}

	// Explicit short RPM retry hints (0 < retryDuration < 120s) without hard
	// billing exhaustion or realm-wide cooling tell the caller exactly how long
	// to sleep on transient retry; never accumulate them toward a fatal scan abort.
	if hint.retryDuration > 0 && hint.retryDuration < providerBreakerLongCooldownThreshold && !hint.hardQuota && !hint.realmCooling {
		return nil, hint.retryDuration, true
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.entries[scopeKey]
	if entry == nil {
		entry = &providerBreakerEntry{}
		r.entries[scopeKey] = entry
	}

	tripLongCooldown := hint.retryDuration >= providerBreakerLongCooldownThreshold
	tripHardQuota := hint.hardQuota
	tripConsecutive := false

	if hint.realmCooling {
		entry.coolingFailures = append(pruneFailureTimestamps(entry.coolingFailures, now.Add(-providerBreakerSlidingWindow)), now)
		if len(entry.coolingFailures) >= providerBreakerConsecutiveThreshold {
			tripConsecutive = true
		}
	} else if finalAttempt && !tripLongCooldown && !tripHardQuota {
		// For generic unannotated 429s, only count complete outer retry-loop
		// exhaustions so 3-4 concurrent workers hitting a brief RPM spike do not
		// multiply inner attempts (3 * 4 = 12) into a false fatal abort.
		entry.exhaustedFailures = append(pruneFailureTimestamps(entry.exhaustedFailures, now.Add(-providerBreakerExhaustedWindow)), now)
		if len(entry.exhaustedFailures) >= providerBreakerConsecutiveThreshold {
			tripConsecutive = true
		}
	}

	if tripLongCooldown || tripConsecutive || tripHardQuota {
		ttl := providerBreakerDefaultOpenTTL
		if hint.retryDuration >= providerBreakerLongCooldownThreshold {
			ttl = minDuration(hint.retryDuration, providerBreakerMaxOpenTTL)
		}
		kind := "rate_limit"
		if tripHardQuota {
			kind = "hard_quota"
		}
		alreadyOpen := !entry.openUntil.IsZero() && now.Before(entry.openUntil)
		if !alreadyOpen {
			entry.openSeq++
			entry.openUntil = now.Add(ttl)
			entry.reportedSeconds = hint.reportedSeconds
			entry.kind = kind
		} else {
			if tripLongCooldown {
				candidateUntil := now.Add(ttl)
				if candidateUntil.After(entry.openUntil) {
					entry.openUntil = candidateUntil
				}
			}
			if hint.reportedSeconds > entry.reportedSeconds {
				entry.reportedSeconds = hint.reportedSeconds
			}
			if kind == "hard_quota" || entry.kind == "" || entry.kind == "gateway_outage" {
				entry.kind = kind
			}
		}
		entry.lastCause = err
		return &ProviderCooldownError{
			Provider:        provider,
			Model:           model,
			Kind:            entry.kind,
			Cooldown:        entry.openUntil.Sub(now),
			OpenUntil:       entry.openUntil,
			OpenSeq:         entry.openSeq,
			ReportedSeconds: entry.reportedSeconds,
			Cause:           err,
		}, 0, true
	}

	return nil, hint.retryDuration, true
}
