package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestScanDatabaseOperationRetriesTransientFailure(t *testing.T) {
	original := scanDatabaseRetryDelays
	scanDatabaseRetryDelays = []time.Duration{0, 0}
	defer func() { scanDatabaseRetryDelays = original }()

	attempts := 0
	err := retryScanDatabaseOperation(context.Background(), "task", "test", func() error {
		attempts++
		if attempts < 3 {
			return errors.New("database system is not yet accepting connections (SQLSTATE 57P03)")
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("database retry err=%v attempts=%d, want success on attempt 3", err, attempts)
	}
}

func TestScanDatabaseOperationDoesNotRetryPermanentFailure(t *testing.T) {
	original := scanDatabaseRetryDelays
	scanDatabaseRetryDelays = []time.Duration{0, 0}
	defer func() { scanDatabaseRetryDelays = original }()

	attempts := 0
	err := retryScanDatabaseOperation(context.Background(), "task", "test", func() error {
		attempts++
		return errors.New("duplicate key violates unique constraint")
	})
	if err == nil || attempts != 1 {
		t.Fatalf("permanent database failure err=%v attempts=%d, want one attempt", err, attempts)
	}
}

func TestSinkDiscoveryCandidateRequiresConfirmedSourceBackedFlow(t *testing.T) {
	functionCode := `func find(name string) []Row {
    query := "SELECT * FROM users WHERE name='" + name + "'"
    return db.Query(query)
}`
	base := models.Finding{
		FilePath: "repository.go", LineNumber: 3, Severity: "high", Category: "SQL injection", CWE: "CWE-89",
		Title: "SQL injection candidate", Scanner: "sink_discovery", Confidence: 0.58,
		FunctionCode: functionCode, CodeSnippet: `3 |     return db.Query(query)`,
		ChainNodes: `[{"role":"source","name":"name","line":1,"evidence":"func find(name string) []Row {"},{"role":"propagation","name":"query","line":2,"evidence":"query := \"SELECT * FROM users WHERE name='\" + name + \"'\""},{"role":"sink","name":"db.Query","line":3,"evidence":"return db.Query(query)"}]`,
	}

	unverified := base
	unverified.VerificationStatus = "needs_review"
	decision := evaluateFindingEvidenceContract(unverified)
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("unconfirmed sink candidate escaped the evidence gate: %#v", decision)
	}

	confirmed := base
	confirmed.Status = "confirmed"
	confirmed.VerificationStatus = "confirmed"
	decision = evaluateFindingEvidenceContract(confirmed)
	if decision.Action != "pass" {
		t.Fatalf("confirmed source-backed sink flow was rejected: %#v", decision)
	}
}

func TestEvidenceReviewCannotResurrectRejectedFinding(t *testing.T) {
	finding := models.Finding{
		FilePath: "handler.go", LineNumber: 20, Severity: "high", Category: "SQL injection", CWE: "CWE-89",
		Title: "SQL injection", Scanner: "ai_llm", Status: "false_positive", VerificationStatus: "rejected",
	}
	result := applyFindingEvidenceContract([]models.Finding{finding})
	if len(result) != 1 || result[0].VerificationStatus != "rejected" || result[0].Status != "false_positive" {
		t.Fatalf("evidence review resurrected rejected finding: %#v", result)
	}
}

func TestRejectedFindingsDoNotInflateRiskScore(t *testing.T) {
	findings := []models.Finding{
		{Severity: "critical", Status: "false_positive", VerificationStatus: "rejected", Scanner: "sink_discovery"},
		{Severity: "high", Status: "confirmed", VerificationStatus: "confirmed", Scanner: "ai_llm"},
	}
	_, risk, metrics := computeScanQualityMetrics(findings)
	if risk != 7 {
		t.Fatalf("risk includes rejected findings: got=%v want=7", risk)
	}
	if got, ok := metrics["reportable_findings"].(int); !ok || got != 1 {
		t.Fatalf("unexpected reportable finding count: %#v", metrics["reportable_findings"])
	}
}

func TestAgentEventStatusReflectsLifecycle(t *testing.T) {
	if got := agentEventStatus("agent_start"); got != "running" {
		t.Fatalf("agent_start status=%q", got)
	}
	if got := agentEventStatus("agent_complete"); got != "completed" {
		t.Fatalf("agent_complete status=%q", got)
	}
	if got := agentEventStatus("agent_error"); got != "failed" {
		t.Fatalf("agent_error status=%q", got)
	}
}

func TestAgentLifecycleAllowsAutomatedEvidenceReview(t *testing.T) {
	tests := []struct {
		name     string
		event    models.AgentEvent
		found    bool
		optional bool
		want     bool
	}{
		{
			name:  "completed",
			event: models.AgentEvent{EventType: "agent_complete", Status: "completed", MetadataJSON: `{}`},
			found: true,
			want:  true,
		},
		{
			name:  "failed",
			event: models.AgentEvent{EventType: "agent_error", Status: "failed", MetadataJSON: `{}`},
			found: true,
			want:  false,
		},
		{
			name:  "started but incomplete",
			event: models.AgentEvent{EventType: "agent_start", Status: "running", MetadataJSON: `{}`},
			found: true,
			want:  false,
		},
		{
			name:  "partial completion",
			event: models.AgentEvent{EventType: "agent_complete", Status: "completed", MetadataJSON: `{"partial":true}`},
			found: true,
			want:  false,
		},
		{
			name:     "optional confirmer not invoked",
			found:    false,
			optional: true,
			want:     true,
		},
		{
			name:     "required agent missing",
			found:    false,
			optional: false,
			want:     false,
		},
		{
			name:  "orchestrator plan is not a lifecycle terminal",
			event: models.AgentEvent{EventType: "orchestrator_plan", Status: "running", MetadataJSON: `{}`},
			found: true,
			want:  false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := agentLifecycleAllowsAutomatedEvidenceReview(test.event, test.found, test.optional); got != test.want {
				t.Fatalf("agent lifecycle verdict=%t want=%t event=%#v", got, test.want, test.event)
			}
		})
	}
}

func TestMetadataStringSetReadsScannerCoverageJSON(t *testing.T) {
	got := metadataStringSet(map[string]interface{}{
		"source_uncovered_files": `["src/Unreadable.java","SRC/Second.java"]`,
	}, "source_uncovered_files")
	if !got["src/unreadable.java"] || !got["src/second.java"] || len(got) != 2 {
		t.Fatalf("scanner uncovered paths were not normalized: %#v", got)
	}
}

func TestAgentLifecycleQueryExcludesOrchestratorPlan(t *testing.T) {
	db, err := gorm.Open(postgres.Open("host=localhost user=test password=test dbname=test sslmode=disable"), &gorm.Config{
		DryRun:               true,
		DisableAutomaticPing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	statement := agentLifecycleEventQuery(db, "task-id", "confirmer").Limit(1).Find(&models.AgentEvent{}).Statement
	query := strings.ToLower(statement.SQL.String())
	variables := strings.ToLower(fmt.Sprint(statement.Vars))
	if !strings.Contains(query, "event_type in") || !strings.Contains(query, "sequence desc") {
		t.Fatalf("lifecycle query lost its terminal-event filter/order: %s", query)
	}
	for _, eventType := range []string{"agent_start", "agent_complete", "agent_error"} {
		if !strings.Contains(variables, eventType) {
			t.Fatalf("lifecycle query does not include %s: vars=%s", eventType, variables)
		}
	}
	if strings.Contains(variables, "orchestrator_plan") {
		t.Fatalf("orchestrator plan can interfere with lifecycle completion: vars=%s", variables)
	}
}

func TestFinalVerdictReadsEvidenceContractReasons(t *testing.T) {
	finding := ApplyFindingEvidenceDecisionMetadata(models.Finding{}, "review", "缺少可复现的传播链", []string{"source", "dataflow_path"})
	action, reason, missing := findingEvidenceContractSummary(finding)
	if action != "review" || reason != "缺少可复现的传播链" || len(missing) != 2 || missing[0] != "source" || missing[1] != "dataflow_path" {
		t.Fatalf("evidence-contract observability summary lost detail: action=%q reason=%q missing=%#v", action, reason, missing)
	}
	counts := map[string]int{"次要原因": 1, "主要原因": 3}
	if got := topFinalVerdictReasons(counts, 1); len(got) != 1 || got[0] != "主要原因(3)" {
		t.Fatalf("top review reasons are not deterministic: %#v", got)
	}
}

func TestInterruptedScanRecoveryHonorsRetryLimit(t *testing.T) {
	if got := normalizedScanMaxAttempts(0); got != 2 {
		t.Fatalf("default max attempts = %d, want 2", got)
	}
	if got := normalizedScanMaxAttempts(4); got != 4 {
		t.Fatalf("configured max attempts changed to %d", got)
	}
}

func TestProviderAuthenticationFailureIsNotRetried(t *testing.T) {
	for _, message := range []string{
		"LLM authentication failed: invalid API key",
		"LLM authorization failed: provider denied the request",
		"LLM error 401: unauthorized",
	} {
		if retryableScanFailure(message) {
			t.Fatalf("provider credential failure should be terminal: %q", message)
		}
	}
}

func TestScanWarningsAreDeduplicated(t *testing.T) {
	existing := "sandbox unavailable\nprovider timeout"
	if got, added := appendUniqueScanWarning(existing, "provider timeout"); added || got != existing {
		t.Fatalf("duplicate warning was appended: %q", got)
	}
	if got, added := appendUniqueScanWarning(existing, "neo4j unavailable"); !added || got != existing+"\nneo4j unavailable" {
		t.Fatalf("new warning was not appended once: %q", got)
	}
}

func TestOnlyResumableAgentPlansCreateLargeCheckpoints(t *testing.T) {
	if shouldRecordAgentResumeCheckpoint(ai.Event{Type: "agent_start", Agent: "scanner"}) {
		t.Fatal("agent lifecycle event should not create a snapshot checkpoint")
	}
	if !shouldRecordAgentResumeCheckpoint(ai.Event{Type: "orchestrator_plan", NextAgent: ai.AgentAnalyzer, Snapshot: []ai.FindingInput{{FilePath: "app.go"}}}) {
		t.Fatal("resumable orchestrator plan was not checkpointed")
	}
}
