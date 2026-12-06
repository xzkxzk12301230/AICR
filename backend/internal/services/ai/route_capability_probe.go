package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ThinkingDisableDialect enumerates OpenAI-compatible request dialects used to
// suppress or bound chain-of-thought when a reasoning model exhausts output
// budgets on thinking tokens alone.
type ThinkingDisableDialect int

const (
	// ThinkingDialectChatTemplateKwargs is Dialect 1 (vLLM / SGLang / SEC / private Qwen & DeepSeek).
	ThinkingDialectChatTemplateKwargs ThinkingDisableDialect = iota
	// ThinkingDialectThinkingDisabled is Dialect 2 (DeepSeek official / newer compatible gateways).
	ThinkingDialectThinkingDisabled
	// ThinkingDialectReasoningEffortLow is Dialect 3 (OpenAI o-series / reasoning-effort gateways).
	ThinkingDialectReasoningEffortLow
	// ThinkingDialectExhausted marks a route where all three dialects were rejected or ignored.
	ThinkingDialectExhausted
)

func (d ThinkingDisableDialect) String() string {
	switch d {
	case ThinkingDialectChatTemplateKwargs:
		return "chat_template_kwargs"
	case ThinkingDialectThinkingDisabled:
		return "thinking.disabled"
	case ThinkingDialectReasoningEffortLow:
		return "reasoning_effort.low"
	default:
		return "none"
	}
}

func (d ThinkingDisableDialect) requestField() string {
	switch d {
	case ThinkingDialectChatTemplateKwargs:
		return "chat_template_kwargs"
	case ThinkingDialectThinkingDisabled:
		return "thinking"
	case ThinkingDialectReasoningEffortLow:
		return "reasoning_effort"
	default:
		return ""
	}
}

func clearThinkingDisableDialectFields(reqBody map[string]interface{}) {
	delete(reqBody, "chat_template_kwargs")
	delete(reqBody, "thinking")
	delete(reqBody, "reasoning_effort")
}

func applyThinkingDisableDialect(reqBody map[string]interface{}, dialect ThinkingDisableDialect, secHealthProbeOnly bool) string {
	clearThinkingDisableDialectFields(reqBody)
	switch dialect {
	case ThinkingDialectChatTemplateKwargs:
		if secHealthProbeOnly {
			reqBody["chat_template_kwargs"] = map[string]bool{"enable_thinking": false}
		} else {
			reqBody["chat_template_kwargs"] = map[string]bool{"enable_thinking": false, "thinking": false}
		}
		return "chat_template_kwargs"
	case ThinkingDialectThinkingDisabled:
		reqBody["thinking"] = map[string]string{"type": "disabled"}
		return "thinking"
	case ThinkingDialectReasoningEffortLow:
		reqBody["reasoning_effort"] = "low"
		return "reasoning_effort"
	default:
		return ""
	}
}

// RouteCapabilitySnapshot summarizes observed protocol capabilities for an
// OpenAI-compatible route (keyed by provider|baseURL|model hash, no secrets).
type RouteCapabilitySnapshot struct {
	RouteKey                  string                 `json:"route_key"`
	Provider                  string                 `json:"provider"`
	Model                     string                 `json:"model"`
	EmitsReasoning            bool                   `json:"emits_reasoning"`
	MaxAcceptedOutputTokens   int                    `json:"max_accepted_output_tokens"`
	MaxRejectedOutputTokens   int                    `json:"max_rejected_output_tokens,omitempty"`
	JSONObjectKnown           bool                   `json:"json_object_known"`
	JSONObjectSupported       bool                   `json:"json_object_supported"`
	ThinkingDialect           ThinkingDisableDialect `json:"thinking_dialect"`
	ThinkingDialectVerified   bool                   `json:"thinking_dialect_verified"`
	ThinkingSwitchUnusable    bool                   `json:"thinking_switch_unusable"`
	SeedUnsupported           bool                   `json:"seed_unsupported,omitempty"`
	SpuriousToolCallsObserved bool                   `json:"spurious_tool_calls_observed,omitempty"`
	Probed                    bool                   `json:"probed"`
	UpdatedAt                 time.Time              `json:"updated_at"`
}

const (
	routeCapabilitySnapshotTTL = 7 * 24 * time.Hour
	routeCapabilityCacheEnvVar = "AICR_ROUTE_CAPABILITY_CACHE_FILE"
)

type persistedRouteCapabilityFile struct {
	Version int                                `json:"version"`
	Entries map[string]RouteCapabilitySnapshot `json:"entries"`
}

var routeCapabilityCache = struct {
	sync.Mutex
	entries      map[string]RouteCapabilitySnapshot
	loopbackKeys map[string]bool
	loadedPath   string
}{
	entries:      make(map[string]RouteCapabilitySnapshot),
	loopbackKeys: make(map[string]bool),
}

// ResetRouteCapabilityMemoryForTest clears in-memory route capability state so
// tests can simulate a fresh backend process reload from disk.
func ResetRouteCapabilityMemoryForTest() {
	routeCapabilityCache.Lock()
	clear(routeCapabilityCache.entries)
	clear(routeCapabilityCache.loopbackKeys)
	routeCapabilityCache.loadedPath = ""
	routeCapabilityCache.Unlock()
}

func isLoopbackRouteURL(baseURL string) bool {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		lower := strings.ToLower(trimmed)
		return strings.Contains(lower, "://localhost") || strings.Contains(lower, "://127.0.0.1") || strings.Contains(lower, "://[::1]")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func routeCapabilityCacheFilePath() string {
	if envPath := strings.TrimSpace(os.Getenv(routeCapabilityCacheEnvVar)); envPath != "" {
		if strings.EqualFold(envPath, "off") || strings.EqualFold(envPath, "none") {
			return ""
		}
		return envPath
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		return filepath.Join(cacheDir, "aicr", "route_capabilities_v1.json")
	}
	return filepath.Join(os.TempDir(), "aicr_route_capabilities_v1.json")
}

func ensureRouteCapabilityDiskLoadedLocked(now time.Time) {
	cachePath := routeCapabilityCacheFilePath()
	if cachePath == "" || routeCapabilityCache.loadedPath == cachePath {
		return
	}
	routeCapabilityCache.loadedPath = cachePath
	raw, err := os.ReadFile(cachePath)
	if err != nil || len(raw) == 0 {
		return
	}
	var persisted persistedRouteCapabilityFile
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return
	}
	for k, snap := range persisted.Entries {
		if k == "" || snap.UpdatedAt.IsZero() || now.Sub(snap.UpdatedAt) > routeCapabilitySnapshotTTL {
			continue
		}
		if existing, ok := routeCapabilityCache.entries[k]; ok && !existing.UpdatedAt.Before(snap.UpdatedAt) {
			continue
		}
		if len(routeCapabilityCache.entries) >= completionRecoveryStateLimit {
			break
		}
		snap.RouteKey = k
		routeCapabilityCache.entries[k] = snap
	}
}

func persistRouteCapabilityCacheLocked(now time.Time) {
	cachePath := routeCapabilityCacheFilePath()
	if cachePath == "" {
		return
	}
	out := persistedRouteCapabilityFile{
		Version: 1,
		Entries: make(map[string]RouteCapabilitySnapshot, len(routeCapabilityCache.entries)),
	}
	for k, snap := range routeCapabilityCache.entries {
		if routeCapabilityCache.loopbackKeys[k] || now.Sub(snap.UpdatedAt) > routeCapabilitySnapshotTTL {
			continue
		}
		out.Entries[k] = snap
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return
	}
	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		// Fall back to os.TempDir() only when default cache dir is unwritable.
		if strings.TrimSpace(os.Getenv(routeCapabilityCacheEnvVar)) != "" {
			return
		}
		cachePath = filepath.Join(os.TempDir(), "aicr_route_capabilities_v1.json")
		dir = filepath.Dir(cachePath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return
		}
	}
	tmpFile, err := os.CreateTemp(dir, "route_capabilities_*.tmp")
	if err != nil {
		return
	}
	tmpName := tmpFile.Name()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	_ = os.Chmod(tmpName, 0o600)
	if err := os.Rename(tmpName, cachePath); err != nil {
		_ = os.Remove(tmpName)
	}
}

func isCompatibleOpenAIProviderName(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	return normalized == SECLLMProvider || normalized == "openai"
}

func unwrapOpenAIAdapter(adapter LLMAdapter) *OpenAIAdapter {
	for depth := 0; adapter != nil && depth < 16; depth++ {
		switch a := adapter.(type) {
		case *businessChainBudgetAdapter:
			adapter = a.LLMAdapter
		case *budgetedAdapter:
			adapter = a.base
		case *concurrencyLimitedAdapter:
			adapter = a.base
		case *deterministicResponseCacheAdapter:
			adapter = a.base
		case *evidenceRecoveryRetryAdapter:
			adapter = a.base
		case *FatalLLMTrackingAdapter:
			adapter = a.base
		case *deterministicSeedAdapter:
			adapter = a.base
		case *llmReplayAdapter:
			adapter = a.base
		case *OpenAIAdapter:
			return a
		default:
			return nil
		}
	}
	return nil
}

// supportsCompatibleCompletionRecovery reports whether adapter uses a compatible
// chat-completions transport eligible for adaptive token escalation and
// thinking-switch recovery. Single-attempt frozen probes (modelprobe) are excluded.
func supportsCompatibleCompletionRecovery(adapter LLMAdapter) bool {
	if adapter == nil {
		return false
	}
	if oa := unwrapOpenAIAdapter(adapter); oa != nil {
		if oa.singleAttempt {
			return false
		}
		return isCompatibleOpenAIProviderName(oa.Name())
	}
	return isCompatibleOpenAIProviderName(adapter.Name())
}

func normalizeCompatibleRouteProvider(provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	switch p {
	case "", "openai":
		return "openai"
	case SECLLMProvider:
		return SECLLMProvider
	case "claude", "anthropic", "gemini", "baidu", "minimax":
		return p
	default:
		// deepseek, qwen, zhipu, moonshot, doubao, xfyun, ollama all map to OpenAIAdapter ("openai").
		return "openai"
	}
}

func completionRouteKeyFromParts(provider, baseURL, model string) string {
	p := normalizeCompatibleRouteProvider(provider)
	b := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if p == SECLLMProvider {
		if normalized, err := NormalizeSECLLMBaseURL(b); err == nil {
			b = normalized
		}
	} else if b == "" {
		b = "https://api.openai.com/v1"
	}
	m := strings.TrimSpace(model)
	if m == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("route-cap-v1|" + p + "|" + b + "|" + m))
	return fmt.Sprintf("%x", sum)
}

func completionRouteKey(a *OpenAIAdapter) string {
	if a == nil {
		return ""
	}
	return completionRouteKeyFromParts(a.Name(), a.baseURL, a.model)
}

func updateRouteCapability(provider, baseURL, model string, mutate func(*RouteCapabilitySnapshot)) (RouteCapabilitySnapshot, bool) {
	key := completionRouteKeyFromParts(provider, baseURL, model)
	if key == "" {
		return RouteCapabilitySnapshot{}, false
	}
	loopback := isLoopbackRouteURL(baseURL)
	routeCapabilityCache.Lock()
	defer routeCapabilityCache.Unlock()
	now := time.Now()
	if !loopback {
		ensureRouteCapabilityDiskLoadedLocked(now)
	}
	for k, entry := range routeCapabilityCache.entries {
		if now.Sub(entry.UpdatedAt) > routeCapabilitySnapshotTTL {
			delete(routeCapabilityCache.entries, k)
			delete(routeCapabilityCache.loopbackKeys, k)
		}
	}
	entry, exists := routeCapabilityCache.entries[key]
	prevUpdatedAt := entry.UpdatedAt
	prevComparable := entry
	prevComparable.UpdatedAt = time.Time{}
	if !exists {
		entry = RouteCapabilitySnapshot{
			RouteKey: key,
			Provider: normalizeCompatibleRouteProvider(provider),
			Model:    strings.TrimSpace(model),
		}
	}
	mutate(&entry)
	nextComparable := entry
	nextComparable.UpdatedAt = time.Time{}
	entry.UpdatedAt = now
	routeCapabilityCache.entries[key] = entry
	if loopback {
		routeCapabilityCache.loopbackKeys[key] = true
	}
	if len(routeCapabilityCache.entries) > completionRecoveryStateLimit {
		oldestKey, oldest := "", now
		for k, item := range routeCapabilityCache.entries {
			if oldestKey == "" || item.UpdatedAt.Before(oldest) {
				oldestKey, oldest = k, item.UpdatedAt
			}
		}
		if oldestKey != "" && oldestKey != key {
			delete(routeCapabilityCache.entries, oldestKey)
			delete(routeCapabilityCache.loopbackKeys, oldestKey)
		}
	}
	if !loopback && (!exists || prevComparable != nextComparable || now.Sub(prevUpdatedAt) > time.Hour) {
		persistRouteCapabilityCacheLocked(now)
	}
	return entry, true
}

// GetRouteCapabilitySnapshot returns the cached capability state for a route if present and unexpired.
func GetRouteCapabilitySnapshot(provider, baseURL, model string) (RouteCapabilitySnapshot, bool) {
	key := completionRouteKeyFromParts(provider, baseURL, model)
	if key == "" {
		return RouteCapabilitySnapshot{}, false
	}
	loopback := isLoopbackRouteURL(baseURL)
	routeCapabilityCache.Lock()
	defer routeCapabilityCache.Unlock()
	now := time.Now()
	if !loopback {
		ensureRouteCapabilityDiskLoadedLocked(now)
	}
	entry, ok := routeCapabilityCache.entries[key]
	if !ok {
		return RouteCapabilitySnapshot{}, false
	}
	if now.Sub(entry.UpdatedAt) > routeCapabilitySnapshotTTL {
		delete(routeCapabilityCache.entries, key)
		delete(routeCapabilityCache.loopbackKeys, key)
		return RouteCapabilitySnapshot{}, false
	}
	return entry, true
}

func routeJSONObjectUnsupported(a *OpenAIAdapter) bool {
	if a == nil {
		return false
	}
	if a.verificationJSONUnsupported.Load() {
		return true
	}
	snap, ok := GetRouteCapabilitySnapshot(a.Name(), a.baseURL, a.model)
	return ok && snap.JSONObjectKnown && !snap.JSONObjectSupported
}

func markRouteJSONObjectSupport(a *OpenAIAdapter, supported bool) {
	if a == nil {
		return
	}
	if !supported {
		a.verificationJSONUnsupported.Store(true)
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		if s.JSONObjectKnown && !s.JSONObjectSupported && supported {
			return // explicit rejection wins over an unrequested response
		}
		s.JSONObjectKnown = true
		s.JSONObjectSupported = supported
	})
}

func currentRouteThinkingDialect(a *OpenAIAdapter) (ThinkingDisableDialect, bool) {
	if a == nil {
		return ThinkingDialectChatTemplateKwargs, true
	}
	snap, ok := GetRouteCapabilitySnapshot(a.Name(), a.baseURL, a.model)
	if !ok {
		return ThinkingDialectChatTemplateKwargs, true
	}
	if snap.ThinkingSwitchUnusable || snap.ThinkingDialect >= ThinkingDialectExhausted {
		return ThinkingDialectExhausted, false
	}
	return snap.ThinkingDialect, true
}

// advanceRouteThinkingDialect moves the route past a rejected or ignored
// thinking-disable dialect. When allowMultiDialect is false (e.g. legacy SEC
// ignore path), the switch is marked unusable immediately.
func advanceRouteThinkingDialect(a *OpenAIAdapter, failed ThinkingDisableDialect, allowMultiDialect bool) (ThinkingDisableDialect, bool) {
	if a == nil {
		return ThinkingDialectExhausted, false
	}
	snap, ok := updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		if s.ThinkingSwitchUnusable || s.ThinkingDialect >= ThinkingDialectExhausted {
			s.ThinkingSwitchUnusable = true
			s.ThinkingDialect = ThinkingDialectExhausted
			return
		}
		if !allowMultiDialect {
			s.ThinkingSwitchUnusable = true
			s.ThinkingDialect = ThinkingDialectExhausted
			s.ThinkingDialectVerified = false
			return
		}
		// Guard against concurrent workers advancing past the same failed dialect twice.
		if s.ThinkingDialect > failed {
			return
		}
		next := failed + 1
		if next >= ThinkingDialectExhausted {
			s.ThinkingDialect = ThinkingDialectExhausted
			s.ThinkingSwitchUnusable = true
			s.ThinkingDialectVerified = false
			return
		}
		s.ThinkingDialect = next
		s.ThinkingDialectVerified = false
	})
	if !ok || snap.ThinkingSwitchUnusable || snap.ThinkingDialect >= ThinkingDialectExhausted {
		return ThinkingDialectExhausted, false
	}
	log.Printf("[LLM route capability] provider=%s model=%s event=thinking_dialect_advanced from=%s to=%s", a.Name(), a.model, failed.String(), snap.ThinkingDialect.String())
	return snap.ThinkingDialect, true
}

func markRouteThinkingSwitchUnusable(a *OpenAIAdapter) {
	if a == nil {
		return
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		s.ThinkingSwitchUnusable = true
		s.ThinkingDialect = ThinkingDialectExhausted
		s.ThinkingDialectVerified = false
	})
}

func markRouteThinkingDialectVerified(a *OpenAIAdapter, dialect ThinkingDisableDialect) {
	if a == nil || dialect >= ThinkingDialectExhausted {
		return
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		if !s.ThinkingSwitchUnusable {
			s.ThinkingDialect = dialect
			s.ThinkingDialectVerified = true
		}
	})
}

func markRouteEmitsReasoning(a *OpenAIAdapter) {
	if a == nil {
		return
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		s.EmitsReasoning = true
	})
}

func routeSeedUnsupported(a *OpenAIAdapter) bool {
	if a == nil {
		return false
	}
	if a.seedUnsupported.Load() {
		return true
	}
	if a.singleAttempt || !isCompatibleOpenAIProviderName(a.Name()) {
		return false
	}
	snap, ok := GetRouteCapabilitySnapshot(a.Name(), a.baseURL, a.model)
	return ok && snap.SeedUnsupported
}

func markRouteSeedUnsupported(a *OpenAIAdapter) {
	if a == nil {
		return
	}
	a.seedUnsupported.Store(true)
	if a.singleAttempt || !isCompatibleOpenAIProviderName(a.Name()) {
		return
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		s.SeedUnsupported = true
	})
}

func routeSpuriousToolCallsObserved(a *OpenAIAdapter) bool {
	if a == nil {
		return false
	}
	if a.spuriousToolCallsObserved.Load() {
		return true
	}
	if a.singleAttempt || !isCompatibleOpenAIProviderName(a.Name()) {
		return false
	}
	snap, ok := GetRouteCapabilitySnapshot(a.Name(), a.baseURL, a.model)
	return ok && snap.SpuriousToolCallsObserved
}

func markRouteSpuriousToolCallsObserved(a *OpenAIAdapter) {
	if a == nil {
		return
	}
	a.spuriousToolCallsObserved.Store(true)
	if a.singleAttempt || !isCompatibleOpenAIProviderName(a.Name()) {
		return
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		s.SpuriousToolCallsObserved = true
	})
}

func recordRouteAcceptedMaxTokens(a *OpenAIAdapter, tokens int) {
	if a == nil || tokens <= 0 {
		return
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		if tokens > s.MaxAcceptedOutputTokens {
			s.MaxAcceptedOutputTokens = tokens
		}
	})
}

func recordRouteRejectedMaxTokens(a *OpenAIAdapter, rejected int) {
	if a == nil || rejected <= 0 {
		return
	}
	updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		if s.MaxRejectedOutputTokens == 0 || rejected < s.MaxRejectedOutputTokens {
			s.MaxRejectedOutputTokens = rejected
		}
	})
}

func adapterRouteThinkingSwitchUnusable(adapter LLMAdapter, route string) bool {
	if routeLimitMarked(completionRouteLimits.thinkingSwitchUnusable, route) {
		return true
	}
	if oa := unwrapOpenAIAdapter(adapter); oa != nil {
		if snap, ok := GetRouteCapabilitySnapshot(oa.Name(), oa.baseURL, oa.model); ok && snap.ThinkingSwitchUnusable {
			return true
		}
	}
	return false
}

func adapterRouteOutputCeilingCap(adapter LLMAdapter) int {
	oa := unwrapOpenAIAdapter(adapter)
	if oa == nil {
		return 0
	}
	snap, ok := GetRouteCapabilitySnapshot(oa.Name(), oa.baseURL, oa.model)
	if !ok || snap.MaxRejectedOutputTokens <= 0 {
		return 0
	}
	switch {
	case snap.MaxRejectedOutputTokens > completionStandardCeiling:
		return max(snap.MaxAcceptedOutputTokens, completionStandardCeiling)
	case snap.MaxRejectedOutputTokens > 16384:
		return max(snap.MaxAcceptedOutputTokens, 16384)
	case snap.MaxRejectedOutputTokens > 8192:
		return max(snap.MaxAcceptedOutputTokens, 8192)
	default:
		return max(snap.MaxAcceptedOutputTokens, 4096)
	}
}

func isTokenOrContextRejectionBody(lowerBody string) bool {
	for _, tokenKey := range []string{
		"max_tokens", "max_completion_tokens", "max_output_tokens",
		"context_length", "maximum context", "prompt is too long",
		"response_format", "stream_options",
	} {
		if strings.Contains(lowerBody, tokenKey) {
			return true
		}
	}
	return false
}

func thinkingDialectRejectedByErrorBody(dialect ThinkingDisableDialect, statusCode int, body []byte) bool {
	if statusCode != http.StatusBadRequest && statusCode != http.StatusUnprocessableEntity {
		return false
	}
	lower := strings.ToLower(string(body))
	if isTokenOrContextRejectionBody(lower) {
		return false
	}
	field := dialect.requestField()
	if field != "" && strings.Contains(lower, field) {
		return true
	}
	for _, generic := range []string{
		"enable_thinking", "thinking", "reasoning_effort",
		"extra_forbidden", "extra inputs", "unrecognized",
		"unknown field", "unknown parameter", "unexpected",
		"additional properties", "unsupported parameter",
	} {
		if strings.Contains(lower, generic) {
			return true
		}
	}
	return false
}

func ensureCompletionObservation(ctx context.Context) (context.Context, *completionObservation) {
	if ctx == nil {
		ctx = context.Background()
	}
	if existing, ok := ctx.Value(completionObservationContextKey{}).(*completionObservation); ok && existing != nil {
		return ctx, existing
	}
	return observeCompletion(ctx)
}

func recordCompatibleRouteObservation(a *OpenAIAdapter, sentMaxTokens int, requestedJSONMode bool, activeDialect ThinkingDisableDialect, activeField string, obs *completionObservation, err error) {
	if a == nil || a.singleAttempt {
		return
	}
	var finishErr *completionFinishError
	if errors.As(err, &finishErr) && (finishErr.reason == "tool_calls" || finishErr.reason == "function_call") {
		markRouteSpuriousToolCallsObserved(a)
	}
	if !isCompatibleOpenAIProviderName(a.Name()) {
		return
	}
	if requestedJSONMode {
		markRouteJSONObjectSupport(a, true)
	}
	if err == nil || errors.Is(err, errEmptyCompletionTruncated) {
		recordRouteAcceptedMaxTokens(a, sentMaxTokens)
	}
	reasoningObserved := obs != nil && (obs.reasoningChars > 0 || (obs.reportedReasoningTokens != nil && *obs.reportedReasoningTokens > 0))
	if reasoningObserved {
		markRouteEmitsReasoning(a)
	}
	if activeField != "" && err == nil && (obs == nil || !obs.truncated) {
		if !reasoningObserved || activeDialect == ThinkingDialectReasoningEffortLow {
			markRouteThinkingDialectVerified(a, activeDialect)
		}
	}
}

// FormatRouteCapabilitySummary formats a human-readable capability summary for UI/logs.
func FormatRouteCapabilitySummary(snap RouteCapabilitySnapshot) string {
	var parts []string
	if snap.EmitsReasoning {
		parts = append(parts, "思考输出:已检测(reasoning_content)")
	} else {
		parts = append(parts, "思考输出:未检测")
	}
	if snap.JSONObjectKnown {
		if snap.JSONObjectSupported {
			parts = append(parts, "json_object:支持")
		} else {
			parts = append(parts, "json_object:不支持(已自动降级)")
		}
	}
	if snap.MaxAcceptedOutputTokens >= completionStandardCeiling {
		parts = append(parts, fmt.Sprintf("最大输出预算:%d(32K+已验证)", snap.MaxAcceptedOutputTokens))
	} else if snap.MaxAcceptedOutputTokens > 0 {
		parts = append(parts, fmt.Sprintf("最大输出预算:%d", snap.MaxAcceptedOutputTokens))
	}
	switch {
	case snap.ThinkingSwitchUnusable:
		parts = append(parts, "关思考方言:不可用(已自动回退)")
	case snap.ThinkingDialectVerified:
		parts = append(parts, "关思考方言:"+snap.ThinkingDialect.String())
	}
	return strings.Join(parts, "，")
}
