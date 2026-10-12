package scan

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestShouldPersistScanProgressBatchesDatabaseWrites(t *testing.T) {
	if shouldPersistScanProgress(1, 100, 0) {
		t.Fatal("first file should not force a database write")
	}
	if !shouldPersistScanProgress(scanProgressFileBatch, 100, 0) {
		t.Fatal("batch boundary should persist progress")
	}
	if !shouldPersistScanProgress(100, 100, 90) {
		t.Fatal("final file should always persist progress")
	}
	if shouldPersistScanProgress(50, 100, 50) {
		t.Fatal("unchanged progress should not be persisted")
	}
}

func TestAgentWorkProgressMessageUsesConcreteCounters(t *testing.T) {
	message := agentWorkProgressMessage(ai.AgentProgress{
		Agent: ai.AgentScanner, PlannedInputs: 1444, CompletedInputs: 321,
		FailedInputs: 2, ActiveUnits: 4, FindingsTotal: 17, UnitIndex: 65, UnitTotal: 289,
	})
	for _, expected := range []string{"323/1444", "失败 2", "活跃工作线程 4", "模型执行中 0", "排队 0", "65/289", "累计候选 17"} {
		if !strings.Contains(message, expected) {
			t.Fatalf("progress message %q is missing %q", message, expected)
		}
	}

	dynamic := agentWorkProgressMessage(ai.AgentProgress{Agent: ai.AgentAnalyzer, CompletedInputs: 9, PlannedInputs: 12, TotalDynamic: true})
	if !strings.Contains(dynamic, "9/动态规划中") {
		t.Fatalf("dynamic plan was presented as an exact total: %q", dynamic)
	}
}
