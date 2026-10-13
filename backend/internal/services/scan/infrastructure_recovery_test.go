package scan

// Regression cases recorded on 2026-09-16 (formerly scan_0916_regression_test.go).

import (
	"github.com/aicr/platform/internal/models"
	"testing"
)

func TestInfrastructureRecoveryDoesNotConsumeFailureAttempts(t *testing.T) {
	task := models.ScanTask{Attempts: 1, MaxAttempts: 2}
	for recovery := 0; recovery < maxInterruptedRecoveries; recovery++ {
		task.InterruptedRecoveries++
		if scanFailureAttempts(task) >= task.MaxAttempts {
			t.Fatal("restart exhausted scan retry budget")
		}
		task.Attempts++
		if scanFailureAttempts(task) != 1 {
			t.Fatalf("recovered execution should still be first failure-budget attempt: %+v", task)
		}
	}
	// A genuine failed execution followed by a new attempt DOES consume budget.
	task.Attempts++
	if scanFailureAttempts(task) != task.MaxAttempts {
		t.Fatal("real failures can now retry forever")
	}
	if task.InterruptedRecoveries != maxInterruptedRecoveries {
		t.Fatal("interruption cap lost")
	}
}

func TestJavaResourceAndMonitorStatementsAreNotMissingCallees(t *testing.T) {
	_, _, index := semanticFixture(t, map[string]string{"Example.java": `class Example {
 void run(Response response, Object lock, String input) {
   try (Writer out = response.getWriter()) { out.println(input); }
   synchronized(lock) { dangerous(input); }
 }
 void dangerous(String input) {}
}`})
	m := semanticMethodNamed(t, index, "Example", "run")
	calls := map[string]bool{}
	for _, call := range m.calls {
		calls[call.name] = true
	}
	if calls["try"] || calls["synchronized"] {
		t.Fatal("control statement became an unresolved method")
	}
	for _, required := range []string{"getWriter", "println", "dangerous"} {
		if !calls[required] {
			t.Fatalf("real call in resource/monitor scope was lost: %s", required)
		}
	}
}
