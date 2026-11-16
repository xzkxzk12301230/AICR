package ai

import (
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Thinking models share max_tokens between reasoning and the JSON answer. In
// production most failures of the structured stages were replies whose
// reasoning consumed the whole budget (finish_reason=length, no content).
// OpenAI-compatible gateways expose no common way to cap reasoning, so the
// request field is opt-in instead of guessed: AICR_LLM_REASONING_BUDGET_FIELD
// names a top-level request field (for example "thinking_budget" on routes
// that accept it) that receives AICR_LLM_REASONING_BUDGET_PERCENT (default
// 65) of the request's max_tokens, leaving the rest for the answer. Unset
// means no field is sent and requests are unchanged. A route that rejects
// the field with 400/422 is asked once more without it, like seed.
const llmReasoningBudgetPercentDefault = 65

var llmReasoningBudgetFieldPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Request fields this adapter already owns cannot be repurposed.
var llmReservedRequestFields = map[string]bool{
	"model": true, "messages": true, "temperature": true, "max_tokens": true, "top_p": true,
	"stream": true, "stream_options": true, "response_format": true, "seed": true,
	"frequency_penalty": true, "presence_penalty": true, "chat_template_kwargs": true,
}

func llmReasoningBudgetField() string {
	field := strings.TrimSpace(os.Getenv("AICR_LLM_REASONING_BUDGET_FIELD"))
	if !llmReasoningBudgetFieldPattern.MatchString(field) || llmReservedRequestFields[field] {
		return ""
	}
	return field
}

func llmReasoningBudgetPercent() int {
	percent, err := strconv.Atoi(strings.TrimSpace(os.Getenv("AICR_LLM_REASONING_BUDGET_PERCENT")))
	if err != nil || percent < 10 || percent > 90 {
		return llmReasoningBudgetPercentDefault
	}
	return percent
}

// structuredJSONStage reports the stages whose reply is a JSON document that
// reasoning must leave room for.
func structuredJSONStage(stage string) bool {
	switch stage {
	case string(AgentScanner), string(AgentAnalyzer), string(AgentConfirmer), "business_chain_audit":
		return true
	}
	return false
}

// requestReasoningBudget returns the field and token cap to send for this
// request, or "" when none applies: not configured, not a structured stage,
// or thinking is already disabled for it.
func requestReasoningBudget(ctx context.Context, maxTokens int) (string, int) {
	field := llmReasoningBudgetField()
	if field == "" || maxTokens <= 0 || thinkingDisabledRequested(ctx) || !structuredJSONStage(llmRequestMetadata(ctx).Stage) {
		return "", 0
	}
	return field, maxTokens * llmReasoningBudgetPercent() / 100
}
