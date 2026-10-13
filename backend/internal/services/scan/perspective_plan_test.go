package scan

// Regression cases recorded on 2026-10-13 (formerly perspective_plan_1013_test.go).

import (
	"encoding/json"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestScannerPerspectivePlanUsesSinkModelsAndPrioritizesEntries(t *testing.T) {
	library := builtinSecurityModelLibrary()
	chunk := "File: src/main/java/app/Dao.java (part 1, lines 1-3)\n```java\nLine 1 | class Dao {\nLine 2 |   List q(String n) { return jdbcTemplate.queryForList(\"select * from t where n='\" + n + \"'\"); }\nLine 3 | }\n```"
	comment := "File: src/main/java/app/Doc.java\n```java\nLine 1 | // jdbcTemplate.queryForList(sql)\n```"
	plain := "File: src/main/java/app/Util.java\n```java\nLine 1 | class Util { int add(int a, int b) { return a + b; } }\n```"
	slice := "Entry slice: [http/spring] GET /orders/{id} — handler at src/main/java/app/OrderController.java:5\nSource: src/main/java/app/OrderController.java (lines 5-7)\nLine src/main/java/app/OrderController.java:5 | public Order get(@PathVariable Long id) {\nLine src/main/java/app/OrderController.java:6 |   return orderRepository.findById(id);\nLine src/main/java/app/OrderController.java:7 | }"
	task := &models.ScanTask{Config: `{}`}
	plan := buildScannerPerspectivePlan(task, []string{chunk, comment, plain, slice}, library, "")
	if plan == nil || len(plan.Inputs) != 2 {
		t.Fatalf("only inputs with sink matches or entry-level object access qualify: %+v", plan)
	}
	if plan.Inputs[0].Reason != "entry_slice" || plan.Inputs[0].Categories[0] != "object_authorization" {
		t.Fatalf("entry slices come first and get an access-control pass: %+v", plan.Inputs[0])
	}
	if plan.Inputs[1].Fingerprint != ai.ScannerInputFingerprint(chunk) || plan.Inputs[1].Categories[0] != "sql_injection" {
		t.Fatalf("chunk sink categories come from the model library: %+v", plan.Inputs[1])
	}
	if plan.Samples != defaultPerspectiveSamples || plan.Temperature != defaultPerspectiveTemperature {
		t.Fatalf("defaults: %+v", plan)
	}
	if stable := buildScannerPerspectivePlan(task, []string{chunk}, library, "stability"); stable.Temperature != 0 {
		t.Fatal("stability scans keep perspectives deterministic")
	}
	if buildScannerPerspectivePlan(&models.ScanTask{Config: `{"perspective_passes":false}`}, []string{chunk}, library, "") != nil {
		t.Fatal("perspective passes can be disabled per task")
	}
	if buildScannerPerspectivePlan(&models.ScanTask{Config: `{"dimensions":["performance"]}`}, []string{chunk}, library, "") != nil {
		t.Fatal("perspective passes are security-only")
	}
	t.Setenv("AI_AGENT_PERSPECTIVE_SAMPLES", "0")
	if buildScannerPerspectivePlan(task, []string{chunk}, library, "") != nil {
		t.Fatal("zero samples disables the passes")
	}
	raw := scannerPerspectivePlanJSON(plan)
	var decoded ai.ScannerPerspectivePlan
	if json.Unmarshal([]byte(raw), &decoded) != nil || len(decoded.Inputs) != 2 || perspectivePlanSummary(plan)["entry_slices"] != 1 {
		t.Fatal("plan round-trips through the agent context")
	}
}
