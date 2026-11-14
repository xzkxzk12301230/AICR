package scan

import "strings"

const benchmarkConditionsPolicy = "scan-conditions-v2-prompts-and-build"

// Missing metadata is unknown, not evidence of a controlled experiment. In
// particular old fingerprints omitted both built-in and custom prompt versions.
func benchmarkConditionsFingerprint(snapshot map[string]interface{}, scanType string) string {
	for _, key := range []string{"llm", "task_config", "limits"} {
		if _, ok := snapshot[key].(map[string]interface{}); !ok {
			return ""
		}
	}
	for _, key := range []string{"prompt_version", "app_version"} {
		value, ok := snapshot[key].(string)
		if !ok || strings.TrimSpace(value) == "" {
			return ""
		}
	}
	if _, ok := snapshot["custom_prompts"].(string); !ok || scanType == "" {
		return ""
	}
	return benchmarkDigest(map[string]interface{}{
		"policy": benchmarkConditionsPolicy, "scan_type": scanType,
		"llm": snapshot["llm"], "task_config": snapshot["task_config"], "limits": snapshot["limits"],
		"prompt_version": snapshot["prompt_version"], "custom_prompts": snapshot["custom_prompts"],
		"app_version": snapshot["app_version"],
	})
}
