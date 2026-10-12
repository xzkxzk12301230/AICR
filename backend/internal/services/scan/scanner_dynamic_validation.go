package scan

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/aicr/platform/internal/services/sandbox"
)

type pocRepairFunc func(ctx context.Context, code, language string, result sandbox.CodeExecutionResult) (string, string, error)

func runPOCWithRetry(ctx context.Context, executor *sandbox.CodeExecutor, code, language, projectRoot string, repairers ...pocRepairFunc) (sandbox.CodeExecutionResult, int) {
	var result sandbox.CodeExecutionResult
	if executor == nil {
		return result, 0
	}
	currentCode := code
	currentLanguage := language
	attempts := 0
	for attempts < 3 {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		attempts++
		result = executor.RunCodeWithProject(ctx, currentCode, currentLanguage, projectRoot, 120)
		if result.Vulnerable || result.Success || !retryablePOCExecution(result) {
			break
		}
		if len(repairers) == 0 || repairers[0] == nil {
			break
		}
		repairedCode, repairedLanguage, err := repairers[0](ctx, currentCode, currentLanguage, result)
		if err != nil || strings.TrimSpace(repairedCode) == "" || repairedCode == currentCode {
			break
		}
		currentCode = repairedCode
		if strings.TrimSpace(repairedLanguage) != "" {
			currentLanguage = repairedLanguage
		}
	}
	return result, attempts
}

func retryablePOCExecution(result sandbox.CodeExecutionResult) bool {
	text := strings.ToLower(strings.Join([]string{result.Error, result.Stderr}, " "))
	for _, marker := range []string{"unsupported", "not supported", "syntax error", "permission denied", "invalid"} {
		if strings.Contains(text, marker) {
			return false
		}
	}
	return !result.Success
}

func mergeFindingEvidenceSection(existing, section string, value interface{}) string {
	root := map[string]interface{}{}
	if strings.TrimSpace(existing) != "" && json.Unmarshal([]byte(existing), &root) != nil {
		root["legacy_evidence"] = existing
	}
	root[strings.TrimSpace(section)] = value
	encoded, err := json.Marshal(root)
	if err != nil {
		return existing
	}
	return string(encoded)
}
