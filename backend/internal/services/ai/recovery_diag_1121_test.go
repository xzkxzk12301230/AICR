package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestRecoveryNoActionableRequestDoesNotCopyHistoricalRepositoryGaps(t *testing.T) {
	if !strings.Contains(evidenceRecoveryInstruction, "cross_repository:<pkg>:<symbol>") ||
		!strings.Contains(evidenceRecoveryInstruction, "runtime_configuration:<fact>") {
		t.Fatalf("evidenceRecoveryInstruction should reinforce explicit cross_repository:<pkg>:<symbol> and runtime_configuration:<fact> syntax")
	}

	f := FindingInput{
		CandidateID: "jsh-tenant-noise",
		FilePath:    "jshERP-boot/src/main/java/com/jsh/erp/controller/RoleController.java",
		LineNumber:  173,
		CWE:         "CWE-639",
		Category:    "越权访问",
		Title:       "角色接口缺少租户隔离校验",
		RepositoryEvidence: &RepositoryEvidence{
			Complete: false,
			Gaps: []string{
				"jshERP-boot/src/main/java/com/jsh/erp/config/TenantConfig.java:nested_execution_scope_not_resolved:31",
				"jshERP-boot/src/main/java/com/jsh/erp/service/RoleService.java:219 toString receiver_type_unresolved",
				"jshERP-boot/src/main/java/com/jsh/erp/controller/RoleController.java:173 returnJson method_signature_unresolved:com.jsh.erp.controller.RoleController#returnJson",
				"recovered_intervals_not_whole_repository_coverage",
				"repository_reference_window",
			},
			References: []RepositorySourceReference{{
				FilePath: "jshERP-boot/src/main/java/com/jsh/erp/controller/RoleController.java",
				Line:     170,
				EndLine:  178,
				Code:     "public String deleteRole(String ids) {\n  roleService.batchDeleteRoleByIds(ids);\n  return returnJson(map, \"ok\");\n}",
			}},
		},
	}

	lookupCalls := 0
	llm := &recoveryLLM{replies: []string{
		`{"verification_status":"needs_review","verification_reason":"仍需核验租户拦截器细节","missing_evidence":["缺少租户隔离实现说明"],"evidence_requests":[]}`,
	}}
	input := AgentInput{
		EvidenceRecoveryBudget: NewCandidateEvidenceRecoveryBudget(6),
		ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
			lookupCalls++
			return EvidenceLookupResult{Complete: true}
		},
	}

	gotF, gotD, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, findingVerificationDecision{
		VerificationStatus: "needs_review",
		MissingEvidence:    []string{"缺少租户隔离实现说明"},
	}, AgentConfirmer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lookupCalls != 0 {
		t.Fatalf("expected 0 redundant lookup calls when candidate line is supplied and no requests proposed, got %d", lookupCalls)
	}
	if len(llm.prompts) != 1 || !strings.Contains(llm.prompts[0], "REQUEST PLAN REPAIR") {
		t.Fatalf("expected 1 bounded reconciliation prompt with REQUEST PLAN REPAIR, got %d prompts", len(llm.prompts))
	}
	if gotF.EvidenceRecovery == nil || !gotF.EvidenceRecovery.Blocked || gotF.EvidenceRecovery.StopReason != "no_new_evidence" {
		t.Fatalf("non-external prose gap must stop as blocked no_new_evidence, got %+v", gotF.EvidenceRecovery)
	}
	if gotD.VerificationStatus != "needs_review" {
		t.Fatalf("expected needs_review, got %+v", gotD)
	}
	steps := gotF.EvidenceRecovery.Steps
	if len(steps) != 2 {
		t.Fatalf("expected 2 steps (reconciliation + terminal no_new_evidence), got %d: %+v", len(steps), steps)
	}
	for i, step := range steps {
		if step.RepairKind != "no_actionable_request" {
			t.Fatalf("step %d RepairKind = %q, want no_actionable_request", i, step.RepairKind)
		}
		if len(step.Requests) != 0 {
			t.Fatalf("step %d unexpected requests: %+v", i, step.Requests)
		}
		if len(step.Missing) != 0 {
			t.Fatalf("step %d must not copy historical RepositoryEvidence.Gaps into Missing, got %v", i, step.Missing)
		}
	}
	if steps[1].Outcome != "no_new_evidence" {
		t.Fatalf("terminal step Outcome = %q, want no_new_evidence", steps[1].Outcome)
	}
}

func TestBusinessChainDetailKindFiltersHistoricalSemanticIndexNotes(t *testing.T) {
	historicalNotes := []string{
		"recovered_intervals_not_whole_repository_coverage",
		"nested_execution_scope_not_resolved:31",
		"jshERP-boot/src/main/java/com/jsh/erp/config/TenantConfig.java:nested_execution_scope_not_resolved:31",
		"nested_type_not_indexed:66",
		"jshERP-boot/src/main/java/com/jsh/erp/datasource/entities/RoleExample.java:nested_type_not_indexed:66",
		"receiver_type_unresolved",
		"monica-main/app/Domains/Contact/ManageGroups/Services/AddContactToGroup.php:73 groupTypes receiver_type_unresolved",
		"method_signature_unresolved:App\\Models\\User#hasMany",
		"monica-main/app/Models/User.php:222 hasMany method_signature_unresolved:App\\Models\\User#hasMany",
		"declaration_only",
		"jshERP-boot/src/main/java/com/jsh/erp/service/AccountService.java:377 findAccountInOutList declaration_only",
		"repository_call_window",
		"repository_method_window",
		"repository_reference_window",
		"repository_call_depth",
		"repository_caller_depth",
		"repository_value_transfer_window",
		"jshERP-boot/src/main/java/com/jsh/erp/service/DepotHeadService.java:1270 getDepotHead ambiguous_implementation_or_overload",
		"monica-main/app/Services/BaseService.php:100 collect global_function_unresolved:collect",
	}
	for _, note := range historicalNotes {
		if !IsHistoricalSemanticIndexGap(note) {
			t.Errorf("IsHistoricalSemanticIndexGap(%q) = false, want true", note)
		}
		if kind := businessChainDetailKind(note); kind != "" {
			t.Errorf("businessChainDetailKind(%q) = %q, want empty (must not map to other_source_gap)", note, kind)
		}
		if label := EvidenceLookupGapLabel(note); label != "" {
			t.Errorf("EvidenceLookupGapLabel(%q) = %q, want empty", note, label)
		}
	}

	// Real lookup failures and unknown host reasons keep their exact classifications.
	realCases := map[string]string{
		"local_lookup_unresolved:source:declaration_only":         "local_lookup_unresolved",
		"reference_not_found:com.jsh.erp.utils.FileUtils#delFile": "reference_not_found",
		"reference_dispatch_ambiguous:Service#execute":            "reference_dispatch_ambiguous",
		"outside_scan_selection:receiver_type_unresolved.php":     "outside_scan_selection",
		"src/controller.php:update:route_unresolved":              "route_unresolved",
		"src/model0.php:unknown_host_reason_0":                    "other_source_gap",
	}
	for gap, want := range realCases {
		if got := businessChainDetailKind(gap); got != want {
			t.Errorf("businessChainDetailKind(%q) = %q, want %q", gap, got, want)
		}
	}

	counts, summary := businessChainIncompleteDetails([]BusinessChainResult{{
		Status:        "incomplete",
		Gaps:          []string{"no_new_chain_source"},
		RecoverySteps: []EvidenceRecoveryStep{{Missing: historicalNotes}},
	}})
	if len(counts) != 0 || summary != "" {
		t.Fatalf("historical semantic-index notes polluted businessChainIncompleteDetails: counts=%v summary=%q", counts, summary)
	}
}

type perspectiveFailureLLM struct {
	mu                 sync.Mutex
	failPrimaryBatch   bool
	failPerspectiveIdx map[string]error
}

func (l *perspectiveFailureLLM) Chat(_ context.Context, messages []Message) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prompt := messages[len(messages)-1].Content
	if !strings.Contains(prompt, "视角）") {
		if l.failPrimaryBatch && strings.Contains(prompt, "src/FailPrimary.java") {
			return "", errors.New("simulated primary batch error")
		}
		return `[]`, nil
	}
	for marker, err := range l.failPerspectiveIdx {
		if strings.Contains(prompt, marker) {
			return "", err
		}
	}
	return `[]`, nil
}

func (l *perspectiveFailureLLM) ChatStream(context.Context, []Message, func(string)) error {
	return nil
}

func (l *perspectiveFailureLLM) Name() string { return "perspective-failure-test" }

func TestPerspectiveScannerFailureSurfacesPartialMetadata(t *testing.T) {
	fileOK := "File: src/Dao.java\n```java\nLine 1 | class Dao {\nLine 2 | List q(String n) { return jdbc.query(\"select * from t where n='\" + n + \"'\"); }\nLine 3 | }\n```"
	fileFailPrimary := "File: src/FailPrimary.java\n```java\nLine 1 | class FailPrimary { void run() {} }\n```"

	t.Run("all perspective units succeed leaves partial unset", func(t *testing.T) {
		plan, _ := json.Marshal(ScannerPerspectivePlan{
			Samples: 2, Temperature: 0.4, MaxRequests: 10,
			Inputs: []ScannerPerspectiveInput{{Fingerprint: scannerInputFingerprint(fileOK), Categories: []string{"sql_injection"}, Reason: "sink_model"}},
		})
		input := AgentInput{
			Files:   []string{fileOK},
			Context: map[string]string{ScannerPerspectivePlanContextKey: string(plan)},
		}
		out, err := (&ScannerAgent{llm: &perspectiveFailureLLM{}}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if partial, failedBatches := agentOutputPartial(out); partial || failedBatches != 0 {
			t.Fatalf("expected clean output with no partial metadata, got partial=%v failed_batches=%d meta=%+v", partial, failedBatches, out.Metadata)
		}
		if _, exists := out.Metadata["partial"]; exists {
			t.Fatalf("partial key must remain unset when all perspective units succeed: %+v", out.Metadata)
		}
		if _, exists := out.Metadata["partial_reasons"]; exists {
			t.Fatalf("partial_reasons must remain unset when all perspective units succeed: %+v", out.Metadata)
		}
	})

	t.Run("perspective unit failure sets partial metadata and reason", func(t *testing.T) {
		plan, _ := json.Marshal(ScannerPerspectivePlan{
			Samples: 2, Temperature: 0.4, MaxRequests: 10,
			Inputs: []ScannerPerspectiveInput{{Fingerprint: scannerInputFingerprint(fileOK), Categories: []string{"sql_injection"}, Reason: "sink_model"}},
		})
		input := AgentInput{
			Files:   []string{fileOK},
			Context: map[string]string{ScannerPerspectivePlanContextKey: string(plan)},
		}
		llm := &perspectiveFailureLLM{
			failPerspectiveIdx: map[string]error{
				"第 2/2 视角": errors.New("simulated upstream bad response"),
			},
		}
		out, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		partial, failedBatches := agentOutputPartial(out)
		if !partial || failedBatches != 1 {
			t.Fatalf("expected partial=true failed_batches=1, got partial=%v failed_batches=%d meta=%+v", partial, failedBatches, out.Metadata)
		}
		reasons := agentOutputPartialReasons(out)
		joined := strings.Join(reasons, " | ")
		if !strings.Contains(joined, "1/2") || !strings.Contains(joined, "query_injection#2") || !strings.Contains(joined, "simulated upstream bad response") {
			t.Fatalf("partial_reasons missing failed count or error sample: %v", reasons)
		}
		stats := out.Metadata["perspective_passes"].(map[string]interface{})
		if stats["failed_requests"] != 1 || stats["completed_requests"] != 1 {
			t.Fatalf("unexpected perspective stats: %+v", stats)
		}
	})

	t.Run("perspective failure preserves existing primary failed_batches and reasons", func(t *testing.T) {
		plan, _ := json.Marshal(ScannerPerspectivePlan{
			Samples: 2, Temperature: 0.4, MaxRequests: 10,
			Inputs: []ScannerPerspectiveInput{{Fingerprint: scannerInputFingerprint(fileOK), Categories: []string{"sql_injection"}, Reason: "sink_model"}},
		})
		input := AgentInput{
			Files: []string{fileOK, fileFailPrimary},
			Context: map[string]string{
				ScannerPerspectivePlanContextKey: string(plan),
				"scanner_batch_max_items":        "1",
			},
		}
		llm := &perspectiveFailureLLM{
			failPrimaryBatch: true,
			failPerspectiveIdx: map[string]error{
				"第 1/2 视角": errors.New("perspective pass 1 failed"),
			},
		}
		out, err := (&ScannerAgent{llm: llm}).Execute(context.Background(), input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		partial, failedBatches := agentOutputPartial(out)
		if !partial || failedBatches != 2 {
			t.Fatalf("expected partial=true failed_batches=2 (1 primary + 1 perspective), got partial=%v failed_batches=%d meta=%+v", partial, failedBatches, out.Metadata)
		}
		reasons := agentOutputPartialReasons(out)
		if len(reasons) < 2 {
			t.Fatalf("expected both primary and perspective partial_reasons to be preserved, got %v", reasons)
		}
		joined := strings.Join(reasons, " | ")
		if !strings.Contains(joined, "simulated primary batch error") || !strings.Contains(joined, "专项视角补扫 1/2 个请求失败") {
			t.Fatalf("partial_reasons lost primary or perspective reason: %v", reasons)
		}
	})
}
