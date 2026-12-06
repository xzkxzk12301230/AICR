// Package ai 提供 AI/LLM 相关服务
// 包含：LLM 适配器、Agent 系统、RAG 检索增强
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aicr/platform/internal/config"
)

// ==================== LLM 适配器接口 ====================

// LLMAdapter LLM 适配器接口
type LLMAdapter interface {
	// Chat 对话
	Chat(ctx context.Context, messages []Message) (string, error)
	// ChatStream 流式对话
	ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error
	// Name 适配器名称
	Name() string
}

// Message 消息结构
type Message struct {
	Role    string `json:"role"` // system, user, assistant
	Content string `json:"content"`
}
type llmParams struct {
	Temperature      float64
	MaxTokens        int
	TopP             float64
	FrequencyPenalty float64
	PresencePenalty  float64
}

func currentLLMParams() llmParams {
	return llmParams{Temperature: config.Config.LLMTemperature, MaxTokens: DynamicMaxOutputTokens(config.Config.LLMContextWindow), TopP: config.Config.LLMTopP, FrequencyPenalty: config.Config.LLMFrequencyPenalty, PresencePenalty: config.Config.LLMPresencePenalty}
}

// ==================== OpenAI 兼容适配器 ====================
// 支持 OpenAI、Azure OpenAI、以及所有兼容 OpenAI API 格式的服务
// 包括: DeepSeek, Qwen, Zhipu, Moonshot, Doubao, Ollama 等

// OpenAIAdapter OpenAI 兼容适配器
type OpenAIAdapter struct {
	provider                    string
	disableThinking             bool // used only by the SEC hybrid-model connection probe
	streamResponses             bool
	singleAttempt               bool // fixed-condition probes must not resend rejected optional parameters
	params                      llmParams
	apiKey                      string
	baseURL                     string
	model                       string
	timeout                     time.Duration
	verificationJSONUnsupported atomic.Bool
	reasoningBudgetUnsupported  atomic.Bool // the route refused the opt-in reasoning cap field
	seedUnsupported             atomic.Bool
	spuriousToolCallsObserved   atomic.Bool
}

// NewOpenAIAdapter 创建 OpenAI 适配器
func NewOpenAIAdapter() *OpenAIAdapter {
	baseURL := config.Config.LLMBaseURL
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}

	return &OpenAIAdapter{
		apiKey:          config.Config.LLMAPIKey,
		streamResponses: config.Config.LLMStream,
		params:          currentLLMParams(),
		baseURL:         baseURL,
		model:           config.Config.LLMModel,
		timeout:         time.Duration(config.Config.LLMTimeout) * time.Second,
	}
}

// Name 适配器名称
func (a *OpenAIAdapter) Name() string {
	if a.provider != "" {
		return a.provider
	}
	return "openai"
}

// Chat 对话
// RequestTimeout is the HTTP client limit on one request.
func (a *OpenAIAdapter) RequestTimeout() time.Duration { return a.timeout }

const noToolCallsSystemInstruction = "Do not emit tool_calls or function calls; reply in plain message content JSON only."

func withNoToolCallsInstruction(messages []Message) []Message {
	copied := make([]Message, len(messages))
	copy(copied, messages)
	for i := range copied {
		if strings.EqualFold(strings.TrimSpace(copied[i].Role), "system") {
			if !strings.Contains(copied[i].Content, noToolCallsSystemInstruction) {
				if strings.TrimSpace(copied[i].Content) == "" {
					copied[i].Content = noToolCallsSystemInstruction
				} else {
					copied[i].Content = strings.TrimRight(copied[i].Content, "\n") + "\n" + noToolCallsSystemInstruction
				}
			}
			return copied
		}
	}
	return append([]Message{{Role: "system", Content: noToolCallsSystemInstruction}}, copied...)
}

func (a *OpenAIAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	baseURL := a.baseURL
	if a.provider == SECLLMProvider {
		var err error
		baseURL, err = NormalizeSECLLMBaseURL(baseURL)
		if err != nil {
			return "", err
		}
		if err := ValidateSECLLMAPIKey(a.apiKey); err != nil {
			return "", err
		}
	}
	compatibleRoute := isCompatibleOpenAIProviderName(a.Name()) && !a.singleAttempt
	outboundMessages := messages
	if (compatibleRoute && routeSpuriousToolCallsObserved(a)) || a.spuriousToolCallsObserved.Load() {
		outboundMessages = withNoToolCallsInstruction(messages)
	}
	sentMaxTokens := requestCompletionTokens(ctx, a.params.MaxTokens)
	effectiveTemp := requestTemperature(ctx, a.params.Temperature)
	reqBody := map[string]interface{}{
		"model":       a.model,
		"messages":    outboundMessages,
		"temperature": effectiveTemp,
		"max_tokens":  sentMaxTokens,
		"top_p":       a.params.TopP,
	}
	if a.provider == SECLLMProvider {
		reqBody["stream"] = false
	}
	activeThinkingDialect := ThinkingDialectExhausted
	activeThinkingField := ""
	secHealthProbeOnly := a.provider == SECLLMProvider && a.disableThinking && !thinkingDisabledRequested(ctx)
	if compatibleRoute {
		if verificationJSONRequested(ctx) && !routeJSONObjectUnsupported(a) {
			// Capability-negotiated: some compatible routes support JSON output,
			// others reject this optional parameter with 400/422.
			reqBody["response_format"] = map[string]string{"type": "json_object"}
		}
		if a.disableThinking || thinkingDisabledRequested(ctx) {
			if secHealthProbeOnly {
				activeThinkingDialect = ThinkingDialectChatTemplateKwargs
				activeThinkingField = applyThinkingDisableDialect(reqBody, activeThinkingDialect, true)
			} else if dialect, usable := currentRouteThinkingDialect(a); usable {
				activeThinkingDialect = dialect
				activeThinkingField = applyThinkingDisableDialect(reqBody, dialect, false)
			}
		}
	}
	reasoningField := ""
	if field, tokens := requestReasoningBudget(ctx, sentMaxTokens); field != "" && tokens > 0 && !a.reasoningBudgetUnsupported.Load() {
		// Opt-in, see reasoning_budget.go: leave room for the JSON answer.
		reasoningField = field
		reqBody[field] = tokens
	}
	if seed, ok := deterministicSeedFromContext(ctx); ok {
		if !routeSeedUnsupported(a) {
			// Optional deterministic seed applies to both transports.
			reqBody["seed"] = seed
		}
	} else if compatibleRoute && effectiveTemp == 0 && !routeSeedUnsupported(a) {
		reqBody["seed"] = 42
	}
	if a.params.FrequencyPenalty != 0 {
		reqBody["frequency_penalty"] = a.params.FrequencyPenalty
	}
	if a.params.PresencePenalty != 0 {
		reqBody["presence_penalty"] = a.params.PresencePenalty
	}

	client := newLLMHTTPClient(a.timeout)
	if a.streamResponses {
		reqBody["stream"] = true
		// Ask compatible providers for the final usage event. The response
		// parser also handles gateways that omit it and marks estimates.
		parsedBase, _ := url.Parse(baseURL)
		if a.provider == "openai" || parsedBase != nil && strings.EqualFold(parsedBase.Hostname(), "api.openai.com") {
			reqBody["stream_options"] = map[string]bool{"include_usage": true}
		}
	}
	if a.provider == SECLLMProvider || a.singleAttempt {
		// A changed gateway must not receive a stored credential via redirect.
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	for attempt := 0; attempt < 8; attempt++ {
		jsonBody, _ := json.Marshal(reqBody)
		req, err := newLLMRequest(ctx, "POST", baseURL+"/chat/completions", bytes.NewReader(jsonBody))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if a.streamResponses {
			req.Header.Set("Accept", "text/event-stream")
		}
		req.Header.Set("Authorization", "Bearer "+a.apiKey)

		httpStart := time.Now()
		resp, err := client.Do(req)
		httpElapsed := time.Since(httpStart)
		if httpElapsed <= 0 {
			httpElapsed = time.Nanosecond
		}
		recordLLMPhysicalAttemptDuration(ctx, httpElapsed)
		if err != nil {
			return "", fmt.Errorf("LLM request failed: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			if a.provider == SECLLMProvider {
				body = []byte(strings.ReplaceAll(string(body), a.apiKey, "[REDACTED]"))
			}
			if a.singleAttempt {
				return "", attachHTTPRetryAfter(openAIProviderError(resp.StatusCode, body), resp.Header)
			}
			if _, requested := reqBody["response_format"]; requested && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity) && strings.Contains(strings.ToLower(string(body)), "response_format") {
				delete(reqBody, "response_format")
				markRouteJSONObjectSupport(a, false)
				log.Printf("[LLM verification] provider=%s model=%s JSON output parameter rejected; preserving source-bound prompt verification", a.Name(), a.model)
				continue
			}
			if _, requested := reqBody[reasoningField]; requested && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity) && strings.Contains(strings.ToLower(string(body)), reasoningField) {
				delete(reqBody, reasoningField)
				a.reasoningBudgetUnsupported.Store(true)
				log.Printf("[LLM reasoning budget] provider=%s model=%s field=%s rejected; retrying without a reasoning cap", a.Name(), a.model, reasoningField)
				continue
			}
			// seed is optional in the OpenAI-compatible ecosystem. Preserve
			// compatibility with providers which reject that field while still
			// using it wherever it is supported.
			if _, seeded := reqBody["seed"]; seeded && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity) && strings.Contains(strings.ToLower(string(body)), "seed") {
				delete(reqBody, "seed")
				markRouteSeedUnsupported(a)
				log.Printf("[LLM determinism] provider=%s model=%s does not support seed; retrying without it", a.Name(), a.model)
				continue
			}
			if _, requested := reqBody["stream_options"]; requested && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity) &&
				strings.Contains(strings.ToLower(string(body)), "stream_options") {
				delete(reqBody, "stream_options")
				log.Printf("[LLM usage] provider=%s model=%s does not support stream_options; retrying without usage request", a.Name(), a.model)
				continue
			}
			if activeThinkingField != "" {
				if _, requested := reqBody[activeThinkingField]; requested && thinkingDialectRejectedByErrorBody(activeThinkingDialect, resp.StatusCode, body) {
					clearThinkingDisableDialectFields(reqBody)
					allowMulti := !secHealthProbeOnly
					nextDialect, usable := advanceRouteThinkingDialect(a, activeThinkingDialect, allowMulti)
					if usable {
						activeThinkingDialect = nextDialect
						activeThinkingField = applyThinkingDisableDialect(reqBody, nextDialect, false)
						log.Printf("[LLM thinking switch] provider=%s model=%s rejected_field=true next_dialect=%s", a.Name(), a.model, nextDialect.String())
						continue
					}
					activeThinkingDialect = ThinkingDialectExhausted
					activeThinkingField = ""
					markRouteThinkingSwitchUnusable(a)
					log.Printf("[LLM thinking switch] provider=%s model=%s all thinking-disable dialects rejected; continuing without switch", a.Name(), a.model)
					continue
				}
			}
			return "", attachHTTPRetryAfter(openAIProviderError(resp.StatusCode, body), resp.Header)
		}

		_, requestedJSONMode := reqBody["response_format"]
		observedCtx, obs := ensureCompletionObservation(ctx)
		body := newIdleTimeoutBody(resp.Body)
		resp.Body = body
		reader, wire, sniffErr := completionWireReader(observedCtx, resp.Body)
		if sniffErr != nil {
			resp.Body.Close()
			log.Printf("[LLM transport] provider=%s requested_stream=%t response_format=invalid", a.Name(), a.streamResponses)
			return "", sniffErr
		}
		if wire == "sse" {
			defer resp.Body.Close()
			body.arm(llmSSEIdleTimeout())
			started := time.Now()
			log.Printf("[LLM transport] provider=%s stream=true requested_stream=%t headers_received=true", a.Name(), a.streamResponses)
			promptTokens, completionTokens, reasoningEstimate := 0, 0, 0
			content, streamErr := readCompletionStreamObserved(observedCtx, reader, func(input, output, reasoning int, _ bool) {
				promptTokens, completionTokens, reasoningEstimate = input, output, reasoning
			}, a.Name(), a.model)
			if totalElapsed := time.Since(httpStart); totalElapsed > httpElapsed {
				recordLLMPhysicalAttemptDuration(ctx, totalElapsed)
			}
			recordCompatibleRouteObservation(a, sentMaxTokens, requestedJSONMode, activeThinkingDialect, activeThinkingField, obs, streamErr)
			recordLLMTokenUsageWithReasoning(ctx, a.Name(), a.model, outboundMessages, content, promptTokens, completionTokens, reasoningEstimate, true)
			log.Printf("[LLM transport] provider=%s stream=true complete=%t body_duration_ms=%d content_bytes=%d", a.Name(), streamErr == nil, time.Since(started).Milliseconds(), len(content))
			return content, streamErr
		}
		if a.streamResponses {
			log.Printf("[LLM transport] provider=%s requested_stream=true response_format=json event=buffered_compatible_response", a.Name())
		}
		content, bodyErr := a.readCompletionBody(observedCtx, reader, outboundMessages)
		if totalElapsed := time.Since(httpStart); totalElapsed > httpElapsed {
			recordLLMPhysicalAttemptDuration(ctx, totalElapsed)
		}
		recordCompatibleRouteObservation(a, sentMaxTokens, requestedJSONMode, activeThinkingDialect, activeThinkingField, obs, bodyErr)
		resp.Body.Close()
		return content, bodyErr
	}
	return "", fmt.Errorf("LLM request failed after deterministic seed fallback")
}

// ChatStream 流式对话
func (a *OpenAIAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	if a.provider == SECLLMProvider || a.streamResponses {
		// Scan callers consume only a complete, validated response.
		content, err := a.Chat(ctx, messages)
		if err == nil && onChunk != nil {
			onChunk(content)
		}
		return err
	}
	reqBody := map[string]interface{}{
		"model":       a.model,
		"messages":    messages,
		"stream":      true,
		"temperature": requestTemperature(ctx, a.params.Temperature),
		"max_tokens":  a.params.MaxTokens,
		"top_p":       a.params.TopP,
	}

	jsonBody, _ := json.Marshal(reqBody)

	req, err := newLLMRequest(ctx, "POST", a.baseURL+"/chat/completions", bytes.NewReader(jsonBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.apiKey)

	client := newLLMHTTPClient(a.timeout)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return attachHTTPRetryAfter(openAIProviderError(resp.StatusCode, body), resp.Header)
	}
	idleBody := newIdleTimeoutBody(resp.Body)
	idleBody.arm(llmSSEIdleTimeout())
	resp.Body = idleBody
	promptTokens, completionTokens, reasoningEstimate := 0, 0, 0
	var streamedContent strings.Builder
	defer func() {
		recordLLMTokenUsageWithReasoning(ctx, a.Name(), a.model, messages, streamedContent.String(),
			promptTokens, completionTokens, reasoningEstimate, true)
	}()

	// 读取 SSE 流
	buf := make([]byte, 4096)
	var lineBuf strings.Builder

	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			lineBuf.Write(buf[:n])
			lines := strings.Split(lineBuf.String(), "\n")
			lineBuf.Reset()
			// 最后一段可能不完整，保留
			lineBuf.WriteString(lines[len(lines)-1])
			lines = lines[:len(lines)-1]

			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" || !strings.HasPrefix(line, "data: ") {
					continue
				}
				data := strings.TrimPrefix(line, "data: ")
				if data == "[DONE]" {
					return nil
				}

				var chunk struct {
					Usage   *completionUsage `json:"usage"`
					Choices []struct {
						Delta struct {
							Content          string `json:"content"`
							ReasoningContent string `json:"reasoning_content"`
						} `json:"delta"`
					} `json:"choices"`
				}
				if err := json.Unmarshal([]byte(data), &chunk); err != nil {
					continue
				}
				if chunk.Usage != nil {
					promptTokens = max(promptTokens, chunk.Usage.PromptTokens)
					completionTokens = max(completionTokens, chunk.Usage.CompletionTokens)
					noteCachedInputTokens(ctx, chunk.Usage.cachedTokens())
				}
				if len(chunk.Choices) > 0 {
					reasoningEstimate += EstimateTextTokens(chunk.Choices[0].Delta.ReasoningContent)
				}
				if len(chunk.Choices) > 0 && chunk.Choices[0].Delta.Content != "" {
					streamedContent.WriteString(chunk.Choices[0].Delta.Content)
					onChunk(chunk.Choices[0].Delta.Content)
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func openAIProviderError(statusCode int, body []byte) error {
	detail := strings.TrimSpace(string(body))
	if statusCode != http.StatusTooManyRequests {
		return fmt.Errorf("LLM error %d: %s", statusCode, detail)
	}

	var envelope struct {
		Error struct {
			Code json.RawMessage `json:"code"`
		} `json:"error"`
	}
	code := ""
	if json.Unmarshal(body, &envelope) == nil {
		code = strings.Trim(strings.TrimSpace(string(envelope.Error.Code)), `"`)
	}
	hint := "LLM 服务商请求限流，请降低并发或稍后重试"
	switch code {
	case "11202":
		hint = "讯飞秒级流控超限（不是 API Key 失效），请降低请求速率或提升授权路数"
	case "11203":
		hint = "讯飞并发流控超限（不是 API Key 失效），请降低 AI Agent 并发或提升授权路数"
	}
	return fmt.Errorf("LLM error %d（%s）: %s", statusCode, hint, detail)
}

// ==================== Claude 适配器 ====================

// ClaudeAdapter Anthropic Claude 适配器
type ClaudeAdapter struct {
	params  llmParams
	apiKey  string
	baseURL string
	model   string
	timeout time.Duration
}

func NewClaudeAdapter() *ClaudeAdapter {
	return &ClaudeAdapter{
		apiKey:  config.Config.LLMAPIKey,
		params:  currentLLMParams(),
		baseURL: "https://api.anthropic.com/v1",
		model:   config.Config.LLMModel,
		timeout: time.Duration(config.Config.LLMTimeout) * time.Second,
	}
}

func (a *ClaudeAdapter) Name() string { return "claude" }

func (a *ClaudeAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	// Claude API 格式与 OpenAI 不同
	// 提取 system message
	var systemPrompt string
	var chatMessages []map[string]string
	for _, m := range messages {
		if m.Role == "system" {
			systemPrompt += m.Content + "\n"
		} else {
			chatMessages = append(chatMessages, map[string]string{
				"role":    m.Role,
				"content": m.Content,
			})
		}
	}

	reqBody := map[string]interface{}{
		"model":      a.model,
		"max_tokens": a.params.MaxTokens,
		"system":     claudeSystemBlocks(systemPrompt),
		"messages":   chatMessages,
	}
	if temperature := requestTemperature(ctx, a.params.Temperature); temperature != 0 {
		reqBody["temperature"] = temperature
	}
	if a.params.TopP > 0 && a.params.TopP < 1 {
		reqBody["top_p"] = a.params.TopP
	}

	jsonBody, _ := json.Marshal(reqBody)
	req, _ := newLLMRequest(ctx, "POST", a.baseURL+"/messages", bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", a.apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	client := newLLMHTTPClient(a.timeout)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", attachHTTPRetryAfter(fmt.Errorf("Claude error %d: %s", resp.StatusCode, string(body)), resp.Header)
	}

	var result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens              int `json:"input_tokens"`
			OutputTokens             int `json:"output_tokens"`
			CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     int `json:"cache_read_input_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}

	if len(result.Content) > 0 {
		// Anthropic input_tokens excludes cache reads and writes; meter the
		// whole prompt and report the cached share separately.
		noteCachedInputTokens(ctx, result.Usage.CacheReadInputTokens)
		recordLLMTokenUsage(ctx, a.Name(), a.model, messages, result.Content[0].Text,
			result.Usage.InputTokens+result.Usage.CacheCreationInputTokens+result.Usage.CacheReadInputTokens, result.Usage.OutputTokens, false)
		if strings.EqualFold(strings.TrimSpace(result.StopReason), "max_tokens") {
			markCompletionTruncated(ctx)
		}
		log.Printf("[LLM usage] provider=claude model=%s prompt_tokens=%d completion_tokens=%d finish_reason=%s", a.model, result.Usage.InputTokens, result.Usage.OutputTokens, result.StopReason)
		return result.Content[0].Text, nil
	}
	return "", fmt.Errorf("empty response")
}

// claudeSystemBlocks marks a long, stable system prefix as cacheable. Below
// roughly 1024 tokens Anthropic does not cache, so short prompts stay a plain
// string. Request-specific notes follow the cache breakpoint.
func claudeSystemBlocks(system string) interface{} {
	stable, notes := splitCacheableSystem(strings.TrimSpace(system))
	if EstimateTextTokens(stable) < 1100 {
		return strings.TrimSpace(system)
	}
	blocks := []map[string]interface{}{{"type": "text", "text": stable, "cache_control": map[string]string{"type": "ephemeral"}}}
	if notes != "" {
		blocks = append(blocks, map[string]interface{}{"type": "text", "text": notes})
	}
	return blocks
}

func (a *ClaudeAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	// 简化：调用 Chat
	result, err := a.Chat(ctx, messages)
	if err != nil {
		return err
	}
	onChunk(result)
	return nil
}

// ==================== 适配器工厂 ====================

// NewAdapter 根据配置创建 LLM 适配器
func NewAdapter() LLMAdapter {
	provider := strings.ToLower(strings.TrimSpace(config.Config.LLMProvider))
	var adapter LLMAdapter
	switch provider {
	case SECLLMProvider:
		adapter = NewSECLLMAdapter()
	case "claude", "anthropic":
		adapter = NewClaudeAdapter()
	case "gemini":
		adapter = NewGeminiAdapter()
	case "baidu":
		adapter = NewBaiduAdapter()
	case "minimax":
		adapter = NewMinimaxAdapter()
	default:
		// openai, deepseek, qwen, zhipu, moonshot, doubao, ollama 等都兼容 OpenAI 格式
		adapter = NewOpenAIAdapter()
	}
	return NewBudgetedAdapter(adapter, runtimeConfigFromGlobal())
}

// ==================== 连接测试 ====================

// TestConnectionResult 测试连接结果
type TestConnectionResult struct {
	Success  bool   `json:"success"`
	Message  string `json:"message"`
	Latency  int64  `json:"latency_ms"` // 响应耗时（毫秒）
	Response string `json:"response"`   // LLM 返回内容（截断）
}

// TestConnection 测试 LLM 连接是否可用
// 使用传入的参数（而非全局配置）发起一次极简对话请求
func TestConnection(provider, model, baseURL, apiKey string, stream ...bool) TestConnectionResult {
	start := time.Now()
	provider = strings.ToLower(strings.TrimSpace(provider))

	// 补全默认值
	if baseURL == "" {
		info := GetProviderInfo(provider)
		if info != nil {
			baseURL = info.BaseURL
		}
	}
	if model == "" {
		info := GetProviderInfo(provider)
		if info != nil {
			model = info.DefaultModel
		}
	}

	// 构造极简测试消息
	testMessages := []Message{
		{Role: "user", Content: "Hi"},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var resp string
	var err error

	switch provider {
	case SECLLMProvider:
		resp, err = testSECLLM(ctx, baseURL, apiKey, model, testMessages, stream...)
	case "claude", "anthropic":
		resp, err = testClaude(ctx, baseURL, apiKey, model, testMessages)
	case "gemini":
		resp, err = testGemini(ctx, baseURL, apiKey, model, testMessages)
	case "baidu":
		resp, err = testBaidu(ctx, apiKey, model, testMessages)
	case "minimax":
		resp, err = testMinimax(ctx, baseURL, apiKey, model, testMessages)
	default:
		// OpenAI 兼容协议
		resp, err = testOpenAI(ctx, baseURL, apiKey, model, testMessages)
	}

	latency := time.Since(start).Milliseconds()

	if err != nil {
		return TestConnectionResult{
			Success: false,
			Message: fmt.Sprintf("连接失败: %v", err),
			Latency: latency,
		}
	}

	// 截断响应内容
	runes := []rune(strings.ToValidUTF8(resp, "\uFFFD"))
	if len(runes) > 200 {
		resp = string(runes[:200]) + "..."
	} else {
		resp = string(runes)
	}

	return TestConnectionResult{
		Success:  true,
		Message:  "连接成功，模型已正常响应",
		Latency:  latency,
		Response: resp,
	}
}

// testOpenAI 测试 OpenAI 兼容接口
func testOpenAI(ctx context.Context, baseURL, apiKey, model string, messages []Message) (string, error) {
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}

	reqBody := map[string]interface{}{
		"model":      model,
		"messages":   messages,
		"max_tokens": 16,
	}
	jsonBody, _ := json.Marshal(reqBody)

	req, err := newLLMRequest(ctx, "POST", baseURL+"/chat/completions", bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if len(result.Choices) == 0 {
		return "", fmt.Errorf("响应中没有 choices")
	}
	return result.Choices[0].Message.Content, nil
}

// testClaude 测试 Claude 接口
func testClaude(ctx context.Context, baseURL, apiKey, model string, messages []Message) (string, error) {
	if baseURL == "" {
		baseURL = "https://api.anthropic.com"
	}
	if model == "" {
		model = "claude-sonnet-4-20250514"
	}

	reqBody := map[string]interface{}{
		"model":      model,
		"max_tokens": 16,
		"messages":   messages,
	}
	jsonBody, _ := json.Marshal(reqBody)

	req, err := newLLMRequest(ctx, "POST", baseURL+"/v1/messages", bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if len(result.Content) == 0 {
		return "", fmt.Errorf("响应中没有 content")
	}
	return result.Content[0].Text, nil
}

// testGemini 测试 Gemini 接口
func testGemini(ctx context.Context, baseURL, apiKey, model string, messages []Message) (string, error) {
	if baseURL == "" {
		baseURL = "https://generativelanguage.googleapis.com"
	}
	if model == "" {
		model = "gemini-1.5-flash"
	}

	// 构造 Gemini 格式请求
	contents := make([]map[string]interface{}, len(messages))
	for i, m := range messages {
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		contents[i] = map[string]interface{}{
			"role":  role,
			"parts": []map[string]string{{"text": m.Content}},
		}
	}

	reqBody := map[string]interface{}{
		"contents": contents,
		"generationConfig": map[string]interface{}{
			"maxOutputTokens": 16,
		},
	}
	jsonBody, _ := json.Marshal(reqBody)

	reqURL := geminiGenerateURL(baseURL, model, apiKey)
	req, err := newLLMRequest(ctx, "POST", reqURL, bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
			FinishReason string `json:"finishReason"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
			TotalTokenCount      int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if len(result.Candidates) == 0 || len(result.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("响应中没有 candidates")
	}
	return result.Candidates[0].Content.Parts[0].Text, nil
}

func geminiGenerateURL(baseURL, model, apiKey string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = "https://generativelanguage.googleapis.com/v1beta"
	}
	if !strings.HasSuffix(base, "/v1") && !strings.HasSuffix(base, "/v1beta") {
		base += "/v1beta"
	}
	return fmt.Sprintf("%s/models/%s:generateContent?key=%s", base, url.PathEscape(model), url.QueryEscape(apiKey))
}

// testBaidu 测试百度文心一言接口
func testBaidu(ctx context.Context, apiKey, model string, messages []Message) (string, error) {
	if model == "" {
		model = "ernie-speed-128k"
	}

	// 百度需要用 api_key:secret_key 获取 access_token
	parts := strings.SplitN(apiKey, ":", 2)
	if len(parts) != 2 {
		return "", fmt.Errorf("百度 API Key 格式应为 api_key:secret_key")
	}
	apiKeyPart := parts[0]
	secretKey := parts[1]

	// 获取 access_token
	tokenURL := fmt.Sprintf("https://aip.baidubce.com/oauth/2.0/token?grant_type=client_credentials&client_id=%s&client_secret=%s", apiKeyPart, secretKey)
	tokenReq, _ := newLLMRequest(ctx, "POST", tokenURL, nil)
	tokenClient := &http.Client{Timeout: 15 * time.Second}
	tokenResp, err := tokenClient.Do(tokenReq)
	if err != nil {
		return "", fmt.Errorf("获取 access_token 失败: %w", err)
	}
	var tokenResult struct {
		AccessToken string `json:"access_token"`
	}
	json.NewDecoder(tokenResp.Body).Decode(&tokenResult)
	tokenResp.Body.Close()
	if tokenResult.AccessToken == "" {
		return "", fmt.Errorf("获取 access_token 失败")
	}

	// 构造百度格式的消息
	baiduMessages := make([]map[string]string, len(messages))
	for i, m := range messages {
		baiduMessages[i] = map[string]string{"role": m.Role, "content": m.Content}
	}

	reqBody := map[string]interface{}{
		"messages": baiduMessages,
	}
	jsonBody, _ := json.Marshal(reqBody)

	url := fmt.Sprintf("https://aip.baidubce.com/rpc/2.0/ai_custom/v1/wenxinworkshop/chat/%s?access_token=%s", model, tokenResult.AccessToken)
	req, err := newLLMRequest(ctx, "POST", url, bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Result string `json:"result"`
		Err    string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if result.Err != "" {
		return "", fmt.Errorf("%s", result.Err)
	}
	return result.Result, nil
}

// testMinimax 测试 MiniMax 接口
func testMinimax(ctx context.Context, baseURL, apiKey, model string, messages []Message) (string, error) {
	if baseURL == "" {
		baseURL = "https://api.minimax.chat"
	}
	if model == "" {
		model = "abab6.5s-chat"
	}

	// MiniMax 格式
	mmMessages := make([]map[string]string, len(messages))
	for i, m := range messages {
		mmMessages[i] = map[string]string{"role": m.Role, "content": m.Content}
	}

	reqBody := map[string]interface{}{
		"model":      model,
		"messages":   mmMessages,
		"max_tokens": 16,
	}
	jsonBody, _ := json.Marshal(reqBody)

	req, err := newLLMRequest(ctx, "POST", baseURL+"/v1/text/chatcompletion_v2", bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		BaseResp struct {
			StatusMsg string `json:"statusMsg"`
		} `json:"base_resp"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if result.BaseResp.StatusMsg != "" {
		return "", fmt.Errorf("%s", result.BaseResp.StatusMsg)
	}
	if len(result.Choices) == 0 {
		return "", fmt.Errorf("响应中没有 choices")
	}
	return result.Choices[0].Message.Content, nil
}

// ==================== 供应商元数据 ====================

// ProviderInfo 供应商信息
type ProviderInfo struct {
	Value           string             `json:"value"`         // 供应商标识
	Label           string             `json:"label"`         // 显示名称
	DefaultModel    string             `json:"default_model"` // 默认模型
	BaseURL         string             `json:"base_url"`      // 默认 API 端点
	Models          []string           `json:"models"`        // 可用模型列表
	Native          bool               `json:"native"`        // 是否需要原生适配器（API 格式特殊）
	HelpText        string             `json:"help_text"`     // 帮助说明
	EndpointPresets []ProviderEndpoint `json:"endpoint_presets,omitempty"`
}

type ProviderEndpoint struct {
	Label   string `json:"label"`
	BaseURL string `json:"base_url"`
}

// GetProviders 获取所有支持的 LLM 供应商信息
func GetProviders() []ProviderInfo {
	return []ProviderInfo{
		{
			Value: SECLLMProvider, Label: "公司内部 LLM（SEC）", DefaultModel: SECLLMDefaultModel,
			BaseURL: secLLMTestEndpoint(), Models: []string{"DeepSeek-V3.1-Terminus", "Qwen/Qwen3-235B-A22B"},
			HelpText:        "公司内部 SEC LLM 网关；默认测试环境，可切换生产或填写公司 HTTPS 代理地址。保留模型 ID 大小写。实际扫描保持模型默认思考行为，仅当某个审计单元推理失控且采样重试仍失控时，最后一次请求要求关闭思考；连接测试对 Qwen 关闭思考。支持在下方开启 SSE 流式响应。",
			EndpointPresets: []ProviderEndpoint{{Label: "测试环境", BaseURL: secLLMTestEndpoint()}, {Label: "生产环境", BaseURL: secLLMProductionEndpoint()}},
		},
		{
			Value:        "openai",
			Label:        "OpenAI",
			DefaultModel: "gpt-5",
			BaseURL:      "https://api.openai.com/v1",
			Models: []string{
				"gpt-5", "gpt-5.1", "gpt-5.1-instant", "gpt-5.1-codex-max",
				"gpt-4o", "gpt-4o-mini", "gpt-4.5",
				"o4-mini", "o3", "o3-mini",
				"gpt-oss-120b", "gpt-oss-20b",
			},
			Native:   false,
			HelpText: "OpenAI 官方 API，支持 GPT 系列",
		},
		{
			Value:        "claude",
			Label:        "Anthropic Claude",
			DefaultModel: "claude-sonnet-4.5",
			BaseURL:      "https://api.anthropic.com/v1",
			Models: []string{
				"claude-opus-4.5", "claude-sonnet-4.5", "claude-haiku-4.5",
				"claude-sonnet-4", "claude-opus-4",
				"claude-3.7-sonnet", "claude-3.5-sonnet", "claude-3.5-haiku",
				"claude-3-opus",
			},
			Native:   true,
			HelpText: "Anthropic Claude，使用原生 Messages API",
		},
		{
			Value:        "gemini",
			Label:        "Google Gemini",
			DefaultModel: "gemini-3-pro",
			BaseURL:      "https://generativelanguage.googleapis.com/v1beta",
			Models: []string{
				"gemini-3-pro", "gemini-3.0-deep-think",
				"gemini-2.5-flash", "gemini-2.5-pro",
				"gemini-2.5-flash-lite", "gemini-2.5-flash-live-api",
				"veo-3.1", "veo-3.1-fast",
			},
			Native:   true,
			HelpText: "Google Gemini，使用原生 generateContent API",
		},
		{
			Value:        "deepseek",
			Label:        "DeepSeek",
			DefaultModel: "deepseek-v3.1-terminus",
			BaseURL:      "https://api.deepseek.com",
			Models: []string{
				"deepseek-v3.1-terminus", "deepseek-r1-70b", "deepseek-r1-zero",
				"deepseek-v3.2-exp", "deepseek-chat", "deepseek-reasoner", "deepseek-ocr",
			},
			Native:   false,
			HelpText: "DeepSeek 深度求索，兼容 OpenAI 格式",
		},
		{
			Value:        "qwen",
			Label:        "通义千问 (Qwen)",
			DefaultModel: "qwen3-max-instruct",
			BaseURL:      "https://dashscope.aliyuncs.com/compatible-mode/v1",
			Models: []string{
				"qwen3-max-instruct", "qwen3-235b-a22b", "qwen3-turbo",
				"qwen3-32b", "qwen3-4b", "qwen3-embedding-8b",
				"qwen-image", "qwen-vl", "qwen-audio",
			},
			Native:   false,
			HelpText: "阿里云通义千问，兼容 OpenAI 格式",
		},
		{
			Value:        "zhipu",
			Label:        "智谱 (Zhipu GLM)",
			DefaultModel: "glm-4.6",
			BaseURL:      "https://open.bigmodel.cn/api/paas/v4",
			Models: []string{
				"glm-4.6", "glm-4.6-reap-218b", "glm-4.5", "glm-4.5v",
				"glm-4.5-air-106b", "glm-4-flash", "glm-4v-flash",
				"glm-4.1v-thinking",
			},
			Native:   false,
			HelpText: "智谱 AI GLM 系列，兼容 OpenAI 格式",
		},
		{
			Value:        "moonshot",
			Label:        "Moonshot (Kimi)",
			DefaultModel: "kimi-k2",
			BaseURL:      "https://api.moonshot.cn/v1",
			Models: []string{
				"kimi-k2", "kimi-k2-thinking", "kimi-k2-instruct-0905",
				"kimi-k1.5", "kimi-vl", "kimi-dev-72b",
				"kimi-researcher", "kimi-linear",
			},
			Native:   false,
			HelpText: "月之暗面 Kimi，兼容 OpenAI 格式",
		},
		{
			Value:        "baidu",
			Label:        "百度文心一言 (Baidu)",
			DefaultModel: "ernie-4.5",
			BaseURL:      "https://aip.baidubce.com/rpc/2.0/ai_custom/v1",
			Models: []string{
				"ernie-4.5", "ernie-4.5-21b-a3b-thinking",
				"ernie-4.0-8k", "ernie-3.5-8k", "ernie-vl",
			},
			Native:   true,
			HelpText: "百度文心一言，API Key 格式：api_key:secret_key",
		},
		{
			Value:        "minimax",
			Label:        "MiniMax",
			DefaultModel: "minimax-m2",
			BaseURL:      "https://api.minimax.chat/v1",
			Models: []string{
				"minimax-m2", "minimax-01-text", "minimax-01-vl",
				"minimax-m1", "speech-2.6", "hailuo-02", "music-1.5",
			},
			Native:   true,
			HelpText: "MiniMax，使用原生 chatcompletion_v2 接口",
		},
		{
			Value:        "doubao",
			Label:        "字节豆包 (Doubao)",
			DefaultModel: "doubao-1.6-pro",
			BaseURL:      "https://ark.cn-beijing.volces.com/api/v3",
			Models: []string{
				"doubao-1.6-pro", "doubao-1.5-pro",
				"doubao-seed-code", "doubao-seed-1.6",
				"doubao-vision-language",
			},
			Native:   false,
			HelpText: "字节跳动豆包，兼容 OpenAI 格式",
		},
		{
			Value:        "xfyun",
			Label:        "科大讯飞星火 (iFlyTek Spark)",
			DefaultModel: "4.0Ultra",
			BaseURL:      "https://spark-api-open.xf-yun.com/v1",
			Models: []string{
				"4.0Ultra", "xdeepseekv3", "generalv3.5",
				"max-32k", "generalv3", "pro-128k", "lite",
			},
			Native:   false,
			HelpText: "科大讯飞星火大模型，兼容 OpenAI 格式，支持 Ultra/Max/Pro/Lite 全系列",
		},
		{
			Value:        "ollama",
			Label:        "Ollama (本地)",
			DefaultModel: "llama3.3-70b",
			BaseURL:      "http://localhost:11434/v1",
			Models: []string{
				"llama3.3-70b", "qwen3-8b", "gemma3-27b",
				"dolphin-3.0-llama3.1-8b", "cogito-v1", "deepseek-r1",
				"gpt-oss-120b", "llama3.1-405b", "mistral-nemo", "phi-3",
			},
			Native:   false,
			HelpText: "Ollama 本地大模型，无需 API Key",
		},
	}
}

// GetProviderInfo 根据供应商标识获取信息
func GetProviderInfo(provider string) *ProviderInfo {
	for _, p := range GetProviders() {
		if p.Value == provider {
			return &p
		}
	}
	return nil
}

// ==================== Gemini 适配器 ====================

// GeminiAdapter Google Gemini 适配器
type GeminiAdapter struct {
	params  llmParams
	apiKey  string
	baseURL string
	model   string
	timeout time.Duration
}

func NewGeminiAdapter() *GeminiAdapter {
	baseURL := config.Config.LLMBaseURL
	if baseURL == "" {
		baseURL = "https://generativelanguage.googleapis.com/v1beta"
	}
	return &GeminiAdapter{
		apiKey:  config.Config.LLMAPIKey,
		params:  currentLLMParams(),
		baseURL: baseURL,
		model:   config.Config.LLMModel,
		timeout: time.Duration(config.Config.LLMTimeout) * time.Second,
	}
}

func (a *GeminiAdapter) Name() string { return "gemini" }

func (a *GeminiAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	if strings.TrimSpace(a.apiKey) == "" {
		return "", fmt.Errorf("gemini api key is required")
	}
	model := strings.TrimSpace(a.model)
	if model == "" {
		model = "gemini-1.5-flash"
	}

	var systemParts []map[string]string
	contents := make([]map[string]interface{}, 0, len(messages))
	for _, m := range messages {
		content := strings.TrimSpace(m.Content)
		if content == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(m.Role)) {
		case "system":
			systemParts = append(systemParts, map[string]string{"text": content})
		case "assistant", "model":
			contents = append(contents, map[string]interface{}{
				"role":  "model",
				"parts": []map[string]string{{"text": content}},
			})
		default:
			contents = append(contents, map[string]interface{}{
				"role":  "user",
				"parts": []map[string]string{{"text": content}},
			})
		}
	}
	if len(contents) == 0 && len(systemParts) > 0 {
		contents = append(contents, map[string]interface{}{
			"role":  "user",
			"parts": systemParts,
		})
		systemParts = nil
	}

	generationConfig := map[string]interface{}{
		"temperature":     requestTemperature(ctx, a.params.Temperature),
		"maxOutputTokens": a.params.MaxTokens,
	}
	if a.params.TopP > 0 {
		generationConfig["topP"] = a.params.TopP
	}
	reqBody := map[string]interface{}{
		"contents":         contents,
		"generationConfig": generationConfig,
	}
	if len(systemParts) > 0 {
		reqBody["systemInstruction"] = map[string]interface{}{"parts": systemParts}
	}

	jsonBody, _ := json.Marshal(reqBody)
	req, err := newLLMRequest(ctx, "POST", geminiGenerateURL(a.baseURL, model, a.apiKey), bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	client := newLLMHTTPClient(a.timeout)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Gemini request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", attachHTTPRetryAfter(fmt.Errorf("Gemini error %d: %s", resp.StatusCode, string(body)), resp.Header)
	}

	var result struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
			FinishReason string `json:"finishReason"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
			TotalTokenCount      int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if len(result.Candidates) == 0 || len(result.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("no candidates in Gemini response")
	}
	var out strings.Builder
	for _, part := range result.Candidates[0].Content.Parts {
		out.WriteString(part.Text)
	}
	if strings.TrimSpace(out.String()) == "" {
		return "", fmt.Errorf("empty Gemini response")
	}
	if strings.EqualFold(strings.TrimSpace(result.Candidates[0].FinishReason), "MAX_TOKENS") {
		markCompletionTruncated(ctx)
	}
	recordLLMTokenUsage(ctx, a.Name(), model, messages, out.String(),
		result.UsageMetadata.PromptTokenCount, result.UsageMetadata.CandidatesTokenCount, false)
	log.Printf("[LLM usage] provider=gemini model=%s prompt_tokens=%d completion_tokens=%d total_tokens=%d finish_reason=%s", model, result.UsageMetadata.PromptTokenCount, result.UsageMetadata.CandidatesTokenCount, result.UsageMetadata.TotalTokenCount, result.Candidates[0].FinishReason)
	return out.String(), nil
}

func (a *GeminiAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	resp, err := a.Chat(ctx, messages)
	if err != nil {
		return err
	}
	if onChunk != nil {
		onChunk(resp)
	}
	return nil
}

// ==================== 百度文心一言适配器 ====================
// 百度 API 使用 access_token 认证，API Key 格式为 "api_key:secret_key"

// BaiduAdapter 百度文心一言适配器
type BaiduAdapter struct {
	params      llmParams
	apiKey      string
	model       string
	baseURL     string
	timeout     time.Duration
	accessToken string
}

// 百度模型名称到 API 端点的映射
var baiduModelEndpoints = map[string]string{
	"ernie-4.5":                  "ernie-4.0-8k",
	"ernie-4.5-21b-a3b-thinking": "ernie-4.0-8k",
	"ernie-4.0-8k":               "completions_pro",
	"ernie-3.5-8k":               "completions",
	"ernie-vl":                   "ernie-4.0-8k",
}

func NewBaiduAdapter() *BaiduAdapter {
	baseURL := config.Config.LLMBaseURL
	if baseURL == "" {
		baseURL = "https://aip.baidubce.com"
	}
	return &BaiduAdapter{
		apiKey:  config.Config.LLMAPIKey,
		params:  currentLLMParams(),
		model:   config.Config.LLMModel,
		baseURL: baseURL,
		timeout: time.Duration(config.Config.LLMTimeout) * time.Second,
	}
}

func (a *BaiduAdapter) Name() string { return "baidu" }

// getAccessToken 获取百度 API access_token
// API Key 格式：api_key:secret_key
func (a *BaiduAdapter) getAccessToken(ctx context.Context) (string, error) {
	if a.accessToken != "" {
		return a.accessToken, nil
	}

	if !strings.Contains(a.apiKey, ":") {
		return "", fmt.Errorf("百度 API 需要同时提供 API Key 和 Secret Key，格式：api_key:secret_key")
	}

	parts := strings.SplitN(a.apiKey, ":", 2)
	apiKey, secretKey := parts[0], parts[1]

	url := fmt.Sprintf("%s/oauth/2.0/token?grant_type=client_credentials&client_id=%s&client_secret=%s",
		a.baseURL, apiKey, secretKey)

	req, err := newLLMRequest(ctx, "POST", url, nil)
	if err != nil {
		return "", err
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("获取百度 access_token 失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("获取百度 access_token 失败 %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if result.AccessToken == "" {
		return "", fmt.Errorf("百度 API 返回的 access_token 为空")
	}

	a.accessToken = result.AccessToken
	return a.accessToken, nil
}

func (a *BaiduAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	accessToken, err := a.getAccessToken(ctx)
	if err != nil {
		return "", err
	}

	// 获取模型对应的 API 端点
	model := a.model
	if model == "" {
		model = "ernie-3.5-8k"
	}
	endpoint := baiduModelEndpoints[model]
	if endpoint == "" {
		endpoint = "completions"
	}

	url := fmt.Sprintf("%s/rpc/2.0/ai_custom/v1/wenxinworkshop/chat/%s?access_token=%s",
		a.baseURL, endpoint, accessToken)

	// 百度 API 不支持 system role，需要合并到第一条 user 消息
	var baiduMessages []map[string]string
	var systemPrompt string
	for _, m := range messages {
		if m.Role == "system" {
			systemPrompt += m.Content + "\n"
		} else {
			content := m.Content
			if systemPrompt != "" && m.Role == "user" {
				content = systemPrompt + content
				systemPrompt = ""
			}
			baiduMessages = append(baiduMessages, map[string]string{
				"role":    m.Role,
				"content": content,
			})
		}
	}

	reqBody := map[string]interface{}{
		"messages":          baiduMessages,
		"temperature":       requestTemperature(ctx, a.params.Temperature),
		"top_p":             a.params.TopP,
		"max_output_tokens": a.params.MaxTokens,
	}
	jsonBody, _ := json.Marshal(reqBody)

	req, err := newLLMRequest(ctx, "POST", url, bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	client := newLLMHTTPClient(a.timeout)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("百度 API 请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var result struct {
		Result    string `json:"result"`
		ErrorCode int    `json:"error_code"`
		ErrorMsg  string `json:"error_msg"`
		Usage     struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", err
	}

	if result.ErrorCode != 0 {
		return "", fmt.Errorf("百度 API 错误 [%d]: %s", result.ErrorCode, result.ErrorMsg)
	}
	recordLLMTokenUsage(ctx, a.Name(), model, messages, result.Result,
		result.Usage.PromptTokens, result.Usage.CompletionTokens, false)

	return result.Result, nil
}

func (a *BaiduAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	// 简化：调用 Chat
	result, err := a.Chat(ctx, messages)
	if err != nil {
		return err
	}
	onChunk(result)
	return nil
}

// ==================== MiniMax 适配器 ====================
// MiniMax 使用原生 chatcompletion_v2 接口

// MinimaxAdapter MiniMax 适配器
type MinimaxAdapter struct {
	params  llmParams
	apiKey  string
	model   string
	baseURL string
	timeout time.Duration
}

func NewMinimaxAdapter() *MinimaxAdapter {
	baseURL := config.Config.LLMBaseURL
	if baseURL == "" {
		baseURL = "https://api.minimax.chat/v1"
	}
	return &MinimaxAdapter{
		apiKey:  config.Config.LLMAPIKey,
		params:  currentLLMParams(),
		model:   config.Config.LLMModel,
		baseURL: baseURL,
		timeout: time.Duration(config.Config.LLMTimeout) * time.Second,
	}
}

func (a *MinimaxAdapter) Name() string { return "minimax" }

func (a *MinimaxAdapter) Chat(ctx context.Context, messages []Message) (string, error) {
	model := a.model
	if model == "" {
		model = "minimax-m2"
	}

	url := a.baseURL + "/text/chatcompletion_v2"

	chatMessages := make([]map[string]string, 0, len(messages))
	for _, m := range messages {
		chatMessages = append(chatMessages, map[string]string{
			"role":    m.Role,
			"content": m.Content,
		})
	}

	reqBody := map[string]interface{}{
		"model":       model,
		"messages":    chatMessages,
		"temperature": requestTemperature(ctx, a.params.Temperature),
		"max_tokens":  a.params.MaxTokens,
		"top_p":       a.params.TopP,
	}
	jsonBody, _ := json.Marshal(reqBody)

	req, err := newLLMRequest(ctx, "POST", url, bytes.NewReader(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.apiKey)

	client := newLLMHTTPClient(a.timeout)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("MiniMax API 请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return "", attachHTTPRetryAfter(fmt.Errorf("MiniMax API 错误 %d: %s", resp.StatusCode, string(body)), resp.Header)
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		BaseResp struct {
			StatusCode int    `json:"status_code"`
			StatusMsg  string `json:"status_msg"`
		} `json:"base_resp"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", err
	}

	// MiniMax 特殊错误处理
	if result.BaseResp.StatusCode != 0 {
		return "", fmt.Errorf("MiniMax API 错误 [%d]: %s", result.BaseResp.StatusCode, result.BaseResp.StatusMsg)
	}

	if len(result.Choices) == 0 {
		return "", fmt.Errorf("MiniMax API 返回空响应")
	}
	recordLLMTokenUsage(ctx, a.Name(), model, messages, result.Choices[0].Message.Content,
		result.Usage.PromptTokens, result.Usage.CompletionTokens, false)

	return result.Choices[0].Message.Content, nil
}

func (a *MinimaxAdapter) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	// 简化：调用 Chat
	result, err := a.Chat(ctx, messages)
	if err != nil {
		return err
	}
	onChunk(result)
	return nil
}
