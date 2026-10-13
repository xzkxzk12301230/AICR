package ai

// Regression cases recorded on 2026-10-13 (formerly scanner_perspectives_1013_test.go).

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

type perspectiveRoutingLLM struct {
	mu           sync.Mutex
	primary      int
	perspectives []string
	temperatures []float64
}

func (l *perspectiveRoutingLLM) Chat(ctx context.Context, messages []Message) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prompt := messages[len(messages)-1].Content
	if !strings.Contains(prompt, "视角）") {
		l.primary++
		return `[{"file_path":"src/Dao.java","line_number":3,"severity":"high","dimension":"security","category":"SQL注入","title":"SQL 注入","description":"concat","cwe":"CWE-89","confidence":0.8}]`, nil
	}
	l.perspectives = append(l.perspectives, prompt)
	l.temperatures = append(l.temperatures, requestTemperature(ctx, -1))
	// The second sample finds a different sink; both samples also return an
	// off-topic hard-coded key that a query-injection pass must not add.
	line := "3"
	if strings.Contains(prompt, "第 2/2 视角") {
		line = "4"
	}
	return `[{"file_path":"src/Dao.java","line_number":` + line + `,"severity":"high","dimension":"security","category":"SQL注入","title":"SQL 注入","description":"order by","cwe":"CWE-89","confidence":0.6},` +
		`{"file_path":"src/Dao.java","line_number":2,"severity":"high","dimension":"security","category":"硬编码密钥","title":"硬编码密钥","description":"key","cwe":"CWE-798","confidence":0.6}]`, nil
}

func (l *perspectiveRoutingLLM) ChatStream(ctx context.Context, messages []Message, onChunk func(string)) error {
	return nil
}
func (l *perspectiveRoutingLLM) Name() string { return "perspective-test" }

func perspectiveTestInput(t *testing.T) (AgentInput, string) {
	t.Helper()
	fileInput := "File: src/Dao.java\n```java\nLine 1 | class Dao {\nLine 2 | String key = \"k\";\nLine 3 | List q(String n) { return jdbc.query(\"select * from t where n='\" + n + \"'\"); }\nLine 4 | List s(String o) { return jdbc.query(\"select * from t order by \" + o); }\nLine 5 | }\n```"
	plan, _ := json.Marshal(ScannerPerspectivePlan{Samples: 2, Temperature: 0.4, MaxRequests: 10, Inputs: []ScannerPerspectiveInput{{Fingerprint: scannerInputFingerprint(fileInput), Categories: []string{"sql_injection"}, Reason: "sink_model"}}})
	return AgentInput{Files: []string{fileInput}, Context: map[string]string{ScannerPerspectivePlanContextKey: string(plan)}}, fileInput
}

func TestScannerPerspectivePassesUnionSampledFindings(t *testing.T) {
	llm := &perspectiveRoutingLLM{}
	input, _ := perspectiveTestInput(t)
	var progress []AgentProgress
	input.Progress = func(p AgentProgress) { progress = append(progress, p) }
	output, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if llm.primary != 1 || len(llm.perspectives) != 2 {
		t.Fatalf("one primary request plus one request per sample: primary=%d perspectives=%d", llm.primary, len(llm.perspectives))
	}
	for _, temperature := range llm.temperatures {
		if temperature != 0.4 {
			t.Fatalf("perspective requests sample at the planned temperature: %v", llm.temperatures)
		}
	}
	if !strings.Contains(llm.perspectives[0], "查询注入") || strings.Contains(llm.perspectives[0], "【命令执行") {
		t.Fatal("perspective prompt is specific to the planned family")
	}
	byLine := map[int]FindingInput{}
	for _, finding := range output.Findings {
		byLine[finding.LineNumber] = finding
	}
	if _, offTopic := byLine[2]; offTopic {
		t.Fatal("findings outside the perspective family are dropped")
	}
	if len(byLine) != 2 {
		t.Fatalf("union keeps the primary finding and the new sampled sink: %#v", output.Findings)
	}
	if tags := strings.Join(byLine[4].Tags, ","); !strings.Contains(tags, "perspective:query_injection") || !strings.Contains(tags, TagPerspectiveOnly) {
		t.Fatalf("new candidates are tagged with their perspective: %s", tags)
	}
	if strings.Contains(strings.Join(byLine[3].Tags, ","), TagPerspectiveOnly) {
		t.Fatal("a candidate the primary pass already found is not perspective_only")
	}
	stats := output.Metadata["perspective_passes"].(map[string]interface{})
	if stats["new_candidates"] != 1 || stats["completed_requests"] != 2 {
		t.Fatalf("stats=%#v", stats)
	}
	checkpointed := 0
	for _, p := range progress {
		if strings.HasPrefix(p.UnitID, "perspective/") && p.Status == "completed" && len(p.InputFingerprints) == 1 {
			checkpointed++
		}
	}
	if checkpointed != 2 {
		t.Fatalf("each completed perspective request is checkpointed: %d", checkpointed)
	}
}

func TestScannerPerspectivePassesResumeAndCap(t *testing.T) {
	llm := &perspectiveRoutingLLM{}
	input, fileInput := perspectiveTestInput(t)
	input.ScannerCompletedInputs = map[string]bool{
		scannerInputFingerprint(fileInput):                                                   true,
		perspectiveUnitFingerprint(scannerInputFingerprint(fileInput), "query_injection", 0): true,
	}
	if _, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if llm.primary != 0 || len(llm.perspectives) != 1 || !strings.Contains(llm.perspectives[0], "第 2/2 视角") {
		t.Fatalf("resume repeats neither the primary input nor completed samples: primary=%d perspectives=%d", llm.primary, len(llm.perspectives))
	}

	plan := ScannerPerspectivePlan{Samples: 2, MaxRequests: 3, Inputs: []ScannerPerspectiveInput{
		{Fingerprint: scannerInputFingerprint("a"), Categories: []string{"sql_injection", "xss", "nosql_injection"}},
		{Fingerprint: scannerInputFingerprint("b"), Categories: []string{"ssrf"}},
	}}
	units, dropped := planScannerPerspectiveUnits(AgentInput{Files: []string{"a", "b"}}, plan)
	if len(units) != 3 || dropped != 3 || units[2].sample != 0 || units[2].perspective.ID != "outbound_request" {
		t.Fatalf("families are deduplicated and first samples fill the cap first: %+v dropped=%d", units, dropped)
	}
}

func TestScannerBatchFocusUsesPlanInsteadOfKeywords(t *testing.T) {
	input, fileInput := perspectiveTestInput(t)
	focus := scannerBatchSpecializedAudit(input, []string{fileInput})
	if !strings.Contains(focus, "查询注入") || strings.Contains(focus, "越权") {
		t.Fatalf("focus comes from matched sink categories only: %s", focus)
	}
	unplanned := "File: src/User.java\n```java\nLine 1 | class UserOrderController {}\n```"
	if scannerBatchSpecializedAudit(input, []string{unplanned}) != "" {
		t.Fatal("keyword-only batches get no focus block when a plan exists")
	}
	if !containsCWEToken("cwe-89 sql", "cwe-89") || containsCWEToken("cwe-893", "cwe-89") {
		t.Fatal("CWE tokens match whole numbers")
	}
}
