package ai

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"strings"
	"unicode/utf8"
)

var errEmptyCompletionTruncated = errors.New("LLM 输出预算耗尽，未产生正文")
var errEmptyCompletion = errors.New("LLM 流已结束但没有返回正文 content")

type completionUsage struct {
	PromptTokens            int             `json:"prompt_tokens"`
	CompletionTokens        int             `json:"completion_tokens"`
	TotalTokens             int             `json:"total_tokens"`
	CompletionTokensDetails json.RawMessage `json:"completion_tokens_details"`
	// OpenAI-compatible prompt caching reports prompt_tokens_details.cached_tokens;
	// DeepSeek reports prompt_cache_hit_tokens.
	PromptTokensDetails  json.RawMessage `json:"prompt_tokens_details"`
	PromptCacheHitTokens int             `json:"prompt_cache_hit_tokens"`
}

func (u *completionUsage) cachedTokens() int {
	if u == nil {
		return 0
	}
	if u.PromptCacheHitTokens > 0 {
		return u.PromptCacheHitTokens
	}
	var details struct {
		CachedTokens int `json:"cached_tokens"`
	}
	if len(u.PromptTokensDetails) > 0 && json.Unmarshal(u.PromptTokensDetails, &details) == nil && details.CachedTokens > 0 {
		return details.CachedTokens
	}
	return 0
}

func (u *completionUsage) reasoningTokens() (int, bool) {
	if u == nil || len(u.CompletionTokensDetails) == 0 {
		return 0, false
	}
	var details struct {
		ReasoningTokens json.RawMessage `json:"reasoning_tokens"`
	}
	if json.Unmarshal(u.CompletionTokensDetails, &details) != nil || len(details.ReasoningTokens) == 0 || string(details.ReasoningTokens) == "null" {
		return 0, false
	}
	var tokens int
	if json.Unmarshal(details.ReasoningTokens, &tokens) != nil || tokens < 0 {
		// Diagnostic-only optional metadata must not reject an otherwise valid
		// content response when a gateway uses an unfamiliar details format.
		return 0, false
	}
	return tokens, true
}

type completionMessage struct {
	Content          string `json:"content"`
	ReasoningContent string `json:"reasoning_content"`
	// Some SEC routes stream thinking as "reasoning". It is counted for budget
	// telemetry only, never returned as content; a non-string value is ignored.
	Reasoning json.RawMessage `json:"reasoning"`
}

func (m completionMessage) reasoningText() string {
	var alternate string
	if len(m.Reasoning) > 0 && json.Unmarshal(m.Reasoning, &alternate) == nil {
		return m.ReasoningContent + alternate
	}
	return m.ReasoningContent
}

// Only fixed protocol keys and JSON types enter telemetry. Unknown field names
// can themselves contain source or secrets, so they are represented by a count.
type completionFieldShapes struct {
	fields     map[string]map[string]bool
	unknownMax int
}

func (s *completionFieldShapes) observe(raw json.RawMessage) {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return
	}
	unknown := 0
	for key, value := range fields {
		switch key {
		case "content", "reasoning_content", "reasoning", "thinking", "text", "role", "tool_calls", "function_call", "refusal", "analysis", "thought", "thoughts":
			if s.fields == nil {
				s.fields = make(map[string]map[string]bool)
			}
			if s.fields[key] == nil {
				s.fields[key] = make(map[string]bool)
			}
			s.fields[key][completionJSONType(value)] = true
		default:
			unknown++
		}
	}
	s.unknownMax = max(s.unknownMax, unknown)
}

func completionJSONType(raw json.RawMessage) string {
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return "absent"
	}
	switch value[0] {
	case 'n':
		return "null"
	case '"':
		return "string"
	case '{':
		return "object"
	case '[':
		return "array"
	case 't', 'f':
		return "boolean"
	default:
		return "number"
	}
}

func (s *completionFieldShapes) summary() string {
	var fields []string
	for key, seen := range s.fields {
		var types []string
		for kind := range seen {
			types = append(types, kind)
		}
		sort.Strings(types)
		fields = append(fields, key+":"+strings.Join(types, "|"))
	}
	sort.Strings(fields)
	return "[" + strings.Join(fields, ",") + fmt.Sprintf("] unknown_keys_max=%d", s.unknownMax)
}

func completionFinishReasonForLog(reason string) string {
	switch reason {
	case "", "stop", "length", "tool_calls", "function_call", "content_filter":
		return reason
	default:
		return "other"
	}
}

// Buffer complete SSE events, not HTTP read chunks. Reasoning is never used
// as findings. On interruption discard the partial response so retries cannot
// accidentally accept or concatenate incomplete JSON.
func readCompletionStream(ctx context.Context, body io.Reader, identity ...string) (string, error) {
	return readCompletionStreamObserved(ctx, body, nil, identity...)
}

func readCompletionStreamObserved(ctx context.Context, body io.Reader, onUsage func(input, output, reasoningEstimate int, reported bool), identity ...string) (string, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 4096), 2<<20)
	var result strings.Builder
	finish := ""
	truncated := false
	contentChars, reasoningChars, events, promptTokens, completionTokens := 0, 0, 0, 0, 0
	doneSeen := false
	usagePresent := false
	reasoningEstimate := 0
	reportedReasoningTokens, reasoningUsagePresent := 0, false
	var deltaShapes, messageShapes completionFieldShapes
	defer func() {
		if reasoningUsagePresent {
			reasoningEstimate = reportedReasoningTokens
		}
		noteCompletionReportedUsage(ctx, promptTokens, completionTokens, usagePresent, reportedReasoningTokens, reasoningUsagePresent)
		if onUsage != nil {
			onUsage(promptTokens, completionTokens, reasoningEstimate, usagePresent)
		}
		recoveryID, effectiveOutput := completionDiagnosticFields(ctx)
		log.Printf("[LLM SSE summary] task=%q provider_model=%q stage=%q unit=%q events=%d done=%t finish_reason=%q content_chars=%d reasoning_chars=%d usage_present=%t prompt_tokens=%d completion_tokens=%d reasoning_tokens_present=%t reasoning_tokens=%d delta_shape=%q message_shape=%q recovery_id=%q effective_output_tokens=%d", llmTaskID(ctx), identity, llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, events, doneSeen, completionFinishReasonForLog(finish), contentChars, reasoningChars, usagePresent, promptTokens, completionTokens, reasoningUsagePresent, reportedReasoningTokens, deltaShapes.summary(), messageShapes.summary(), recoveryID, effectiveOutput)
	}()
	var data []string
	size := 0
	dispatch := func() (bool, error) {
		if len(data) == 0 {
			return false, nil
		}
		payload := strings.Join(data, "\n")
		data, size = nil, 0
		if strings.TrimSpace(payload) == "[DONE]" {
			doneSeen = true
			if strings.TrimSpace(result.String()) == "" {
				if truncated {
					return false, errEmptyCompletionTruncated
				}
				return false, errEmptyCompletion
			}
			return true, nil
		}
		var event struct {
			completionErrorEnvelope
			Usage   *completionUsage `json:"usage"`
			Choices []struct {
				Index        int             `json:"index"`
				Delta        json.RawMessage `json:"delta"`
				Message      json.RawMessage `json:"message"`
				FinishReason string          `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(payload), &event); err != nil {
			return false, fmt.Errorf("LLM SSE 事件不是有效 JSON")
		}
		events++
		if event.Usage != nil {
			usagePresent = true
			if event.Usage.PromptTokens > 0 {
				promptTokens = event.Usage.PromptTokens
			}
			if event.Usage.CompletionTokens > 0 {
				completionTokens = event.Usage.CompletionTokens
			}
			if tokens, present := event.Usage.reasoningTokens(); present {
				reportedReasoningTokens, reasoningUsagePresent = tokens, true
			}
			noteCachedInputTokens(ctx, event.Usage.cachedTokens())
		}
		if err := event.providerError(); err != nil {
			return false, err
		}
		for _, choice := range event.Choices {
			deltaShapes.observe(choice.Delta)
			messageShapes.observe(choice.Message)
			if choice.Index != 0 {
				continue
			}
			var delta completionMessage
			if len(choice.Delta) > 0 && json.Unmarshal(choice.Delta, &delta) != nil {
				return false, fmt.Errorf("LLM SSE delta 正文字段类型不兼容，请检查字段形状诊断")
			}
			if choice.FinishReason != "" {
				finish = strings.ToLower(strings.TrimSpace(choice.FinishReason))
			}
			switch strings.ToLower(strings.TrimSpace(choice.FinishReason)) {
			case "length":
				truncated = true
				markCompletionTruncated(ctx)
			case "", "stop":
			default:
				return false, abnormalCompletionFinish(finish)
			}
			contentChars += utf8.RuneCountInString(delta.Content)
			reasoningChars += utf8.RuneCountInString(delta.reasoningText())
			markCompletionReasoning(ctx, utf8.RuneCountInString(delta.reasoningText()))
			reasoningEstimate += EstimateTextTokens(delta.reasoningText())
			if result.Len()+len(delta.Content) > 32<<20 {
				return false, fmt.Errorf("LLM SSE 正文超过安全接收上限")
			}
			result.WriteString(delta.Content)
		}
		return false, nil
	}
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		line := scanner.Text()
		if line == "" {
			done, err := dispatch()
			if err != nil {
				return "", err
			}
			if done {
				return result.String(), nil
			}
		} else if strings.HasPrefix(line, "data:") {
			value := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
			size += len(value)
			if size > 2<<20 {
				return "", fmt.Errorf("LLM SSE 事件过大")
			}
			data = append(data, value)
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("LLM SSE 读取中断: %w", err)
	}
	markCompletionTruncated(ctx)
	return "", fmt.Errorf("LLM SSE 未收到完整结束标记: %w", io.ErrUnexpectedEOF)
}
