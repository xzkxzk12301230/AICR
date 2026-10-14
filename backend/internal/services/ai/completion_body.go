package ai

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"unicode/utf8"
)

const CompletionTransportPolicy = "compatible-sse-json-strict-v1"
const maxCompletionBodyBytes = 32 << 20

var errCompletionProtocol = errors.New("LLM 网关响应格式异常：未返回完整 SSE 或兼容 JSON 正文，请检查网关日志")

// Inspect the actual framing: gateways can buffer a stream into one compatible
// JSON response or mislabel SSE as JSON. Never resend or disable thinking to
// compensate, and never interpret HTML/plaintext/reasoning as model content.
func completionWireReader(ctx context.Context, body io.Reader) (*bufio.Reader, string, error) {
	reader := bufio.NewReaderSize(body, 4096)
	for prefix := 0; prefix < 512; prefix++ {
		if err := ctx.Err(); err != nil {
			return reader, "", err
		}
		first, err := reader.Peek(1)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return reader, "", errEmptyCompletion
			}
			return reader, "", err
		}
		if first[0] == ' ' || first[0] == '\t' || first[0] == '\r' || first[0] == '\n' {
			_, _ = reader.Discard(1)
			continue
		}
		if first[0] == 0xef {
			bom, _ := reader.Peek(3)
			if string(bom) == "\xef\xbb\xbf" {
				_, _ = reader.Discard(3)
				continue
			}
		}
		if first[0] == '{' {
			return reader, "json", nil
		}
		if first[0] == ':' {
			return reader, "sse", nil
		}
		for _, field := range []string{"data:", "event:", "id:", "retry:"} {
			probe, _ := reader.Peek(len(field))
			if string(probe) == field {
				return reader, "sse", nil
			}
		}
		return reader, "", errCompletionProtocol
	}
	return reader, "", errCompletionProtocol
}

func (a *OpenAIAdapter) readCompletionBody(ctx context.Context, body io.Reader, messages []Message) (string, error) {
	limited := &io.LimitedReader{R: body, N: maxCompletionBodyBytes + 1}
	decoder := json.NewDecoder(limited)
	var result struct {
		Success *bool           `json:"success"`
		Error   json.RawMessage `json:"error"`
		Choices []struct {
			Message      json.RawMessage `json:"message"`
			FinishReason string          `json:"finish_reason"`
		} `json:"choices"`
		Usage *completionUsage `json:"usage"`
	}
	if err := decoder.Decode(&result); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errCompletionProtocol
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF || limited.N <= 0 {
		return "", errCompletionProtocol
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var shapes completionFieldShapes
	for _, choice := range result.Choices {
		shapes.observe(choice.Message)
	}
	var message completionMessage
	finish := ""
	var decodeErr error
	if len(result.Choices) > 0 {
		finish = strings.TrimSpace(result.Choices[0].FinishReason)
		if len(result.Choices[0].Message) > 0 {
			decodeErr = json.Unmarshal(result.Choices[0].Message, &message)
		}
	}
	usage := completionUsage{}
	if result.Usage != nil {
		usage = *result.Usage
	}
	reasoningTokens, reasoningPresent := usage.reasoningTokens()
	log.Printf("[LLM body summary] task=%q provider=%q model=%q stage=%q unit=%q choices=%d finish_reason=%q content_chars=%d reasoning_chars=%d usage_present=%t prompt_tokens=%d completion_tokens=%d reasoning_tokens_present=%t reasoning_tokens=%d message_shape=%q", llmTaskID(ctx), a.Name(), a.model, llmRequestMetadata(ctx).Stage, llmRequestMetadata(ctx).UnitID, len(result.Choices), completionFinishReasonForLog(finish), utf8.RuneCountInString(message.Content), utf8.RuneCountInString(message.reasoningText()), result.Usage != nil, usage.PromptTokens, usage.CompletionTokens, reasoningPresent, reasoningTokens, shapes.summary())
	if decodeErr != nil {
		return "", fmt.Errorf("LLM message 正文字段类型不兼容，请检查字段形状诊断")
	}
	if result.Success != nil && !*result.Success || len(result.Error) > 0 && string(result.Error) != "null" {
		return "", fmt.Errorf("LLM 网关返回业务错误（HTTP 200），请检查模型授权和网关日志")
	}
	if len(result.Choices) == 0 {
		return "", errCompletionProtocol
	}
	markCompletionReasoning(ctx, utf8.RuneCountInString(message.reasoningText()))
	reasoningEstimate := EstimateTextTokens(message.reasoningText())
	if reasoningPresent {
		reasoningEstimate = reasoningTokens
	}
	noteCachedInputTokens(ctx, usage.cachedTokens())
	recordLLMTokenUsageWithReasoning(ctx, a.Name(), a.model, messages, message.Content, usage.PromptTokens, usage.CompletionTokens, reasoningEstimate, false)
	switch strings.ToLower(finish) {
	case "length":
		markCompletionTruncated(ctx)
	case "", "stop":
	default:
		return "", fmt.Errorf("LLM 返回非正常完成原因，请检查网关完成状态")
	}
	if strings.TrimSpace(message.Content) == "" {
		if strings.EqualFold(finish, "length") {
			return "", errEmptyCompletionTruncated
		}
		return "", errEmptyCompletion
	}
	return message.Content, nil
}
