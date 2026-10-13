package scan

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

// 2026-10-13 java scan: the perspective re-audit reported x/64 requests as
// scanner_batch "源码分片" events, replacing the 232/232 source chunk counters.
func TestPerspectiveProgressIsReportedSeparatelyFromSourceChunks(t *testing.T) {
	perspective := ai.AgentProgress{Agent: ai.AgentScanner, UnitID: ai.PerspectiveUnitPrefix + "authz/1/001", Status: "completed", PlannedInputs: 64, CompletedInputs: 10}
	source := ai.AgentProgress{Agent: ai.AgentScanner, UnitID: "batch-15", Status: "completed", PlannedInputs: 232, CompletedInputs: 232, FindingsTotal: 45}
	if eventType, _, toolName := agentProgressEventIdentity(perspective); eventType != "scanner_perspective" || toolName != "llm_perspective_pass" {
		t.Fatalf("perspective progress kept the source chunk event: %s %s", eventType, toolName)
	}
	if eventType, _, _ := agentProgressEventIdentity(source); eventType != "scanner_batch" {
		t.Fatalf("source chunk progress changed event type: %s", eventType)
	}
	if message := agentWorkProgressMessage(perspective); !strings.HasPrefix(message, "LLM 专项视角补扫：已完成 10/64 个请求") || strings.Contains(message, "源码分片") {
		t.Fatalf("perspective progress described as source chunks: %s", message)
	}
	if message := agentWorkProgressMessage(source); !strings.HasPrefix(message, "LLM 源码扫描：已处理 232/232 个源码分片") {
		t.Fatalf("source chunk message changed: %s", message)
	}
	if eventType, _, _ := agentProgressEventIdentity(ai.AgentProgress{Agent: ai.AgentAnalyzer, UnitID: ai.PerspectiveUnitPrefix + "x"}); eventType != "analyzer_progress" {
		t.Fatalf("only Scanner units are perspective progress: %s", eventType)
	}
}
