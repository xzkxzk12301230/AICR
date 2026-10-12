package scan

import (
	"reflect"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestBaseAIAgentPromptContextExcludesVolatileTaskIdentity(t *testing.T) {
	first := &models.ScanTask{Base: models.Base{ID: "task-one"}, ScanType: "agent", Config: `{"dimensions":["security"]}`}
	second := &models.ScanTask{Base: models.Base{ID: "task-two"}, ScanType: "agent", Config: first.Config}

	left := baseAIAgentPromptContext(first)
	right := baseAIAgentPromptContext(second)
	if !reflect.DeepEqual(left, right) {
		t.Fatalf("identical scan configuration produced different prompt context: left=%v right=%v", left, right)
	}
	if _, exists := left["scan_task_id"]; exists {
		t.Fatal("volatile scan task ID leaked into the LLM prompt context")
	}
}

func TestStabilityCheckpointHashesIgnoreInputOrder(t *testing.T) {
	findings := []models.Finding{
		{FilePath: "b.go", LineNumber: 2, VulnerabilityType: "xss", Scanner: "ai_llm", Status: "open", VerificationStatus: "needs_review"},
		{FilePath: "a.go", LineNumber: 1, VulnerabilityType: "sql injection", Scanner: "semgrep", Status: "false_positive", VerificationStatus: "rejected"},
	}
	identities := func(values []models.Finding) []string {
		result := make([]string, 0, len(values))
		for _, finding := range values {
			result = append(result, findingFingerprint(finding))
		}
		return result
	}
	left := stableFindingSetHash(identities(findings))
	right := stableFindingSetHash(identities([]models.Finding{findings[1], findings[0]}))
	if left != right {
		t.Fatalf("checkpoint hash depends on input order: %s != %s", left, right)
	}
}

func TestCompactAIEventMessageUsesChineseOperationalText(t *testing.T) {
	degraded := compactAIEventMessage(ai.Event{Type: "agent_complete", Agent: "recon", Message: `{}`, Metadata: map[string]interface{}{"fallback": true, "model_reviewed_paths": 0, "fallback_reviewed_paths": 186}})
	if !strings.Contains(degraded, "降级完成") || !strings.Contains(degraded, "186") {
		t.Fatal(degraded)
	}
	message := compactAIEventMessage(ai.Event{
		Type:     "agent_complete",
		Agent:    "recon",
		Findings: 3,
		Message:  `{"summary":"structured"}`,
	})
	if strings.Contains(message, "completed") || strings.Contains(message, "structured output") {
		t.Fatalf("English operational text leaked into the event message: %q", message)
	}
	if !strings.Contains(message, "已完成") || !strings.Contains(message, "发现数=3") {
		t.Fatalf("Chinese completion summary missing: %q", message)
	}
}

func TestPartialAIStageWarningIncludesConcreteReason(t *testing.T) {
	warning := partialAIStageWarning(ai.Event{
		Agent:   string(ai.AgentAnalyzer),
		Partial: true,
		Failed:  4,
	}, "分析 Agent 跳过了 4 个失败批次：LLM error 429: authorization failed")
	if !strings.Contains(warning, "4 个审计单元") || !strings.Contains(warning, "LLM error 429") {
		t.Fatalf("partial-stage warning hid its concrete cause: %q", warning)
	}
}

func TestPartialAIStageWarningPrefersFailureMetadataToSuccessfulSummary(t *testing.T) {
	warning := partialAIStageWarning(ai.Event{Agent: string(ai.AgentAnalyzer), Partial: true, Failed: 1,
		Metadata: map[string]interface{}{"partial_reasons": []interface{}{"missing chain role: effect"}}}, "Analyzer 流水线完成：3068 个批次")
	if !strings.Contains(warning, "missing chain role: effect") || strings.Contains(warning, "3068 个批次") {
		t.Fatalf("warning substituted a success summary for the cause: %s", warning)
	}
}
