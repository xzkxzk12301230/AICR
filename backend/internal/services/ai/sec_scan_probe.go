package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// MaxLLMRequestTimeoutSeconds bounds one LLM request. 1200 s lets a reasoning
// model deliver up to a 64K-token reply (or finish slow 32K thinking under
// gateway load) without premature request timeout (see completionTimeoutCeiling);
// the settings form uses the same limit.
const MaxLLMRequestTimeoutSeconds = 1200

const syntheticScanProbeSystemPrompt = `You are a code security auditor. Return a JSON object with a findings array. Each finding must contain title and evidence strings. Do not include markdown.`

const syntheticScanProbeUserPrompt = "Audit this synthetic Java example. Assess SQL injection and give code evidence: class Example { void lookup(String userInput, java.sql.Statement stmt) throws Exception { stmt.executeQuery(\"SELECT * FROM users WHERE name='\" + userInput + \"'\"); } }"

// Scan probe deliberately retains the model's default thinking behavior and
// scan output budget. Only synthetic code is sent; no repository is uploaded.
func TestSECScanConnection(ctx context.Context, base, key, model string, stream bool, timeout, contextWindow int) TestConnectionResult {
	started := time.Now()
	if model == "" {
		model = SECLLMDefaultModel
	}
	if timeout < 30 {
		timeout = 150
	}
	if timeout > MaxLLMRequestTimeoutSeconds {
		timeout = MaxLLMRequestTimeoutSeconds
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	a := &OpenAIAdapter{provider: SECLLMProvider, baseURL: base, apiKey: strings.TrimSpace(key), model: model, streamResponses: stream, timeout: time.Duration(timeout) * time.Second, params: llmParams{MaxTokens: DynamicMaxOutputTokens(contextWindow), TopP: 1}}
	messages := []Message{
		{Role: "system", Content: `You are a code security auditor. Return exactly a JSON object with a findings array. Each finding must contain title and evidence strings. Do not include markdown.`},
		{Role: "user", Content: syntheticScanProbeUserPrompt},
	}
	observed, observation := observeCompletion(ctx)
	response, err := a.Chat(observed, messages)
	if err == nil && observation.truncated {
		err = fmt.Errorf("扫描式测试输出被截断")
	}
	if err == nil {
		err = validateScanProbe(response)
	}
	result := TestConnectionResult{
		Success: err == nil,
		Latency: time.Since(started).Milliseconds(),
		Message: "扫描式测试通过：使用所选模型默认思考行为和扫描输出预算；不代表大项目必然成功",
	}
	if err == nil {
		snap, ok := updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
			s.Probed = true
		})
		if ok {
			if summary := FormatRouteCapabilitySummary(snap); summary != "" {
				result.Message += "（" + summary + "）"
			}
		}
	} else {
		result.Message = "扫描式测试失败：" + err.Error()
	}
	return result
}

// TestOpenAICompatibleScanConnection runs the scan-style synthetic SQLi audit
// and capability discovery against any OpenAI-compatible or SEC route,
// recording reasoning emission, json_object support, 32K max_tokens acceptance,
// and usable thinking-disable dialect into the route capability cache.
func TestOpenAICompatibleScanConnection(ctx context.Context, provider, base, key, model string, stream bool, timeout, contextWindow int) TestConnectionResult {
	if strings.EqualFold(strings.TrimSpace(provider), SECLLMProvider) && contextWindow > 0 && contextWindow < 131072 {
		return TestSECScanConnection(ctx, base, key, model, stream, timeout, contextWindow)
	}
	started := time.Now()
	p := normalizeCompatibleRouteProvider(provider)
	if strings.TrimSpace(model) == "" {
		if info := GetProviderInfo(strings.ToLower(strings.TrimSpace(provider))); info != nil {
			model = info.DefaultModel
		}
		if model == "" && p == SECLLMProvider {
			model = SECLLMDefaultModel
		}
	}
	if strings.TrimSpace(base) == "" {
		if info := GetProviderInfo(strings.ToLower(strings.TrimSpace(provider))); info != nil {
			base = info.BaseURL
		}
		if base == "" && p != SECLLMProvider {
			base = "https://api.openai.com/v1"
		}
	}
	if timeout < 15 {
		timeout = 150
	}
	if timeout > MaxLLMRequestTimeoutSeconds {
		timeout = MaxLLMRequestTimeoutSeconds
	}
	snap, err := ProbeRouteCapabilities(ctx, p, base, key, model, stream, timeout)
	latency := time.Since(started).Milliseconds()
	if err != nil {
		return TestConnectionResult{
			Success: false,
			Latency: latency,
			Message: "扫描式测试失败：" + err.Error(),
		}
	}
	msg := "扫描式测试通过：已完成兼容路由能力预检"
	if summary := FormatRouteCapabilitySummary(snap); summary != "" {
		msg += "（" + summary + "）"
	}
	return TestConnectionResult{
		Success: true,
		Latency: latency,
		Message: msg,
	}
}

// ProbeRouteCapabilities executes a bounded capability check against an
// OpenAI-compatible route, recording reasoning_content observation, json_object
// acceptance, 32768 max_tokens acceptance, and thinking-disable dialect support.
func ProbeRouteCapabilities(ctx context.Context, provider, base, key, model string, stream bool, timeoutSeconds int) (RouteCapabilitySnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 15
	}
	if timeoutSeconds > MaxLLMRequestTimeoutSeconds {
		timeoutSeconds = MaxLLMRequestTimeoutSeconds
	}
	probeCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()

	p := normalizeCompatibleRouteProvider(provider)
	if strings.TrimSpace(base) == "" && p != SECLLMProvider {
		base = "https://api.openai.com/v1"
	}
	adapterProvider := ""
	if p == SECLLMProvider {
		adapterProvider = SECLLMProvider
	} else {
		adapterProvider = "openai"
	}
	a := &OpenAIAdapter{
		provider:        adapterProvider,
		baseURL:         strings.TrimRight(strings.TrimSpace(base), "/"),
		apiKey:          strings.TrimSpace(key),
		model:           strings.TrimSpace(model),
		streamResponses: stream,
		timeout:         time.Duration(timeoutSeconds) * time.Second,
		params:          llmParams{MaxTokens: completionStandardCeiling, TopP: 1},
	}

	messages := []Message{
		{Role: "system", Content: syntheticScanProbeSystemPrompt},
		{Role: "user", Content: syntheticScanProbeUserPrompt},
	}

	var response string
	var callErr error
	var lastObs *completionObservation
	for _, candidateTokens := range []int{completionStandardCeiling, 16384, 8192} {
		a.params.MaxTokens = candidateTokens
		observed, obs := observeCompletion(withVerificationJSON(probeCtx))
		response, callErr = a.Chat(observed, messages)
		lastObs = obs
		if callErr != nil && completionLimitRejected(callErr) {
			recordRouteRejectedMaxTokens(a, candidateTokens)
			continue
		}
		break
	}
	if callErr != nil {
		return RouteCapabilitySnapshot{}, callErr
	}
	if lastObs != nil && lastObs.truncated {
		return RouteCapabilitySnapshot{}, fmt.Errorf("扫描式测试输出被截断")
	}
	if err := validateScanProbe(response); err != nil {
		return RouteCapabilitySnapshot{}, err
	}

	snap, _ := GetRouteCapabilitySnapshot(a.Name(), a.baseURL, a.model)
	if snap.EmitsReasoning && !snap.ThinkingDialectVerified && !snap.ThinkingSwitchUnusable {
		dialectMessages := []Message{
			{Role: "system", Content: "Return JSON object {\"ok\":true} only."},
			{Role: "user", Content: "Ping JSON"},
		}
		a.params.MaxTokens = 128
		for tries := 0; tries < 3; tries++ {
			dialect, usable := currentRouteThinkingDialect(a)
			if !usable {
				break
			}
			dCtx, dObs := observeCompletion(withThinkingDisabled(withVerificationJSON(probeCtx)))
			_, dErr := a.Chat(dCtx, dialectMessages)
			if dErr != nil {
				break
			}
			reasoningSeen := dObs.reasoningChars > 0 || (dObs.reportedReasoningTokens != nil && *dObs.reportedReasoningTokens > 0)
			if !reasoningSeen || (dialect == ThinkingDialectReasoningEffortLow && !dObs.truncated) {
				markRouteThinkingDialectVerified(a, dialect)
				break
			}
			if _, nextUsable := advanceRouteThinkingDialect(a, dialect, true); !nextUsable {
				markRouteThinkingSwitchUnusable(a)
				break
			}
		}
	}

	finalSnap, _ := updateRouteCapability(a.Name(), a.baseURL, a.model, func(s *RouteCapabilitySnapshot) {
		s.Probed = true
	})
	return finalSnap, nil
}

func validateScanProbe(response string) error {
	parse := func(raw string) bool {
		var value struct {
			Findings *[]struct {
				Title    string `json:"title"`
				Evidence string `json:"evidence"`
			} `json:"findings"`
		}
		if json.Unmarshal([]byte(raw), &value) != nil || value.Findings == nil || len(*value.Findings) == 0 {
			return false
		}
		for _, finding := range *value.Findings {
			if strings.TrimSpace(finding.Title) == "" || strings.TrimSpace(finding.Evidence) == "" {
				return false
			}
		}
		return true
	}
	if parse(response) {
		return nil
	}
	if extracted := extractJSON(response); extracted != "" && parse(extracted) {
		return nil
	}
	if repaired, ok := lexicallyRepairJSONEnvelope(response); ok && parse(repaired) {
		return nil
	}
	return fmt.Errorf("未返回有效结构化 findings 或未识别合成样例风险")
}
