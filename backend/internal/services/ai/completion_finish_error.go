package ai

import "fmt"

// Never include arbitrary upstream reason text: some gateways place error
// bodies/source in this field. The stable category survives wrapping/logging.
type completionFinishError struct{ reason string }

func (e *completionFinishError) Error() string {
	return fmt.Sprintf("LLM 返回非正常完成原因（finish_reason=%s）", e.reason)
}

func abnormalCompletionFinish(reason string) error {
	return &completionFinishError{reason: completionFinishReasonForLog(reason)}
}

func (e *completionFinishError) retryable() bool {
	// This protocol requests JSON, with no provider tool execution. Unexpected
	// tool/unknown endings may be resampled by the existing bounded retry loop.
	// A policy filter is terminal, never a reason to repeat or bypass filtering.
	return e.reason != "content_filter"
}
