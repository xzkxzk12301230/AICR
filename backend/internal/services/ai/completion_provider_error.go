package ai

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// HTTP 200 can still carry a provider failure, including inside an SSE event.
// Keep classification separate from its text: upstream messages may contain
// credentials or source, and must never become scan warnings or retry logs.
type completionErrorEnvelope struct {
	Success    *bool           `json:"success"`
	Error      json.RawMessage `json:"error"`
	Code       json.RawMessage `json:"code"`
	Type       json.RawMessage `json:"type"`
	Status     json.RawMessage `json:"status"`
	StatusCode json.RawMessage `json:"status_code"`
	Message    json.RawMessage `json:"message"`
}

type completionProviderError struct {
	kind   string
	status int
}

func (e *completionProviderError) Error() string {
	if e.status > 0 {
		return fmt.Sprintf("LLM 网关返回业务错误（类别=%s，状态=%d），请检查网关日志", e.kind, e.status)
	}
	return fmt.Sprintf("LLM 网关返回业务错误（类别=%s），请检查网关日志", e.kind)
}

func completionErrorScalar(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return strings.ToLower(strings.TrimSpace(text))
	}
	var number int
	if json.Unmarshal(raw, &number) == nil {
		return strconv.Itoa(number)
	}
	return ""
}

func (e completionErrorEnvelope) providerError() error {
	hasError := len(e.Error) > 0 && strings.TrimSpace(string(e.Error)) != "null"
	if !hasError && (e.Success == nil || *e.Success) {
		return nil
	}
	var nested completionErrorEnvelope
	_ = json.Unmarshal(e.Error, &nested)
	status := 0
	for _, raw := range []json.RawMessage{e.StatusCode, e.Status, nested.StatusCode, nested.Status, nested.Code, e.Code} {
		if n, err := strconv.Atoi(completionErrorScalar(raw)); err == nil && n >= 400 && n <= 599 {
			status = n
			break
		}
	}
	kind := "unknown"
	// Preserve the existing gateway-status override: a gateway 403/5xx that
	// mentions authorization is still an outage, not a fatal credential error.
	if status == 403 || status >= 500 {
		kind = "gateway"
	} else if status == 401 {
		kind = "authentication"
	} else if status == 402 {
		kind = "quota"
	} else {
		invalidRequest := false
		for _, raw := range []json.RawMessage{nested.Code, e.Code, nested.Type, e.Type} {
			switch completionErrorScalar(raw) {
			case "11202", "11203", "rate_limit_exceeded", "rate_limit_error", "too_many_requests", "admission_rejected", "overloaded_error", "server_overloaded":
				kind = "rate_limit"
			case "context_length_exceeded", "context_window_exceeded", "prompt_too_long":
				kind = "context_overflow"
			case "invalid_api_key", "authentication_error", "authentication_failed", "unauthorized", "permission_denied", "permission_error":
				kind = "authentication"
			case "insufficient_quota", "billing_hard_limit_reached", "account_quota_exhausted":
				kind = "quota"
			case "server_error", "internal_error", "internal_server_error", "service_unavailable", "upstream_error", "gateway_timeout", "no_available_channel", "channel_not_found":
				kind = "gateway"
			case "request_timeout", "timeout_error":
				kind = "timeout"
			case "invalid_request_error", "invalid_request", "invalid_parameter", "model_not_found":
				invalidRequest = true
			}
			if kind != "unknown" {
				break
			}
		}
		if kind == "unknown" {
			// Some compatible providers supply only a message. Inspect it locally,
			// but retain only a fixed category in the returned error.
			message := completionErrorScalar(nested.Message) + " " + completionErrorScalar(e.Message) + " " + completionErrorScalar(e.Error)
			switch {
			case containsCompletionErrorMarker(message, "context_length_exceeded", "context length", "maximum context", "prompt is too long", "too many tokens", "上下文长度", "输入过长"):
				kind = "context_overflow"
			case containsCompletionErrorMarker(message, "insufficient_quota", "billing hard limit", "account quota exhausted"):
				kind = "quota"
			case containsCompletionErrorMarker(message, "无可用渠道", "上游负载已饱和", "负载已饱和", "no available channel", "no_available_channel", "channel_not_found", "bad gateway", "service unavailable", "gateway timeout"):
				kind = "gateway"
			case status == 429 || containsCompletionErrorMarker(message, "rate limit", "too many requests", "admission_rejected", "admission rejected", "no endpoint satisfies capacity limits", "overloaded"):
				kind = "rate_limit"
			case containsCompletionErrorMarker(message, "invalid api key", "invalid_api_key", "api key is invalid", "api key invalid", "authentication failed", "authorization failed", "unauthorized", "forbidden"):
				kind = "authentication"
			case status == 408:
				kind = "timeout"
			case status >= 400 || invalidRequest:
				kind = "invalid_request"
			}
		}
	}
	return &completionProviderError{kind: kind, status: status}
}

func containsCompletionErrorMarker(message string, markers ...string) bool {
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}
