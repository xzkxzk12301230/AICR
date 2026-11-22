package ai

import (
	"context"
	"strings"
	"testing"
)

func TestBusinessChainUnknownAlertCountsOnlyIncompleteJobs(t *testing.T) {
	// One completed job that retains an unknown check, one incomplete job.
	input := chainFixtureInput()
	input.BusinessChainJobs = append(input.BusinessChainJobs, BusinessChainJob{ID: "done-chain", Entry: input.BusinessChainJobs[0].Entry})
	completed := BusinessChainResult{JobID: "done-chain", Status: "completed", CompletionBasis: "candidate_verification_deferred",
		Checks: []BusinessChainCheck{{Dimension: "object_ownership", Status: "unknown"}, {Dimension: "idempotency", Status: "unknown"}}}
	input.CompletedBusinessChains = map[string]BusinessChainResult{"done-chain": completed}
	adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainFixtureReply(id, "unknown", nil) }}
	output, err := (&ScannerAgent{llm: adapter}).executeWithBusinessChains(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	meta := output.Metadata["business_chain_audit"].(map[string]interface{})
	if meta["incomplete"] != 1 || meta["unknown_checks"] != 1 || meta["unknown_checks_all"] != 3 {
		t.Fatalf("unknown checks must be counted on incomplete jobs only: %+v", meta)
	}
	reasons := strings.Join(agentOutputPartialReasons(output), "\n")
	if !strings.Contains(reasons, "1 个独立业务链审计任务未完成") || !strings.Contains(reasons, "未完成任务中的未知检查=1") {
		t.Fatalf("alert text not on incomplete basis: %s", reasons)
	}
}

func TestBusinessChainDiagnosticGapsShareOneBasis(t *testing.T) {
	results := []BusinessChainResult{
		// Input-window gap only in the final round's packing, not a terminal gap.
		{Status: "incomplete", Gaps: []string{"no_new_chain_source"}, RecoverySteps: []EvidenceRecoveryStep{{InputGaps: []string{"repository_evidence_prompt_budget"}}}},
		{Status: "incomplete", Gaps: []string{"unclosed_business_checks", "repository_evidence_prompt_budget"}, RecoverySteps: []EvidenceRecoveryStep{{InputGaps: []string{"repository_evidence_prompt_budget"}}}},
		{Status: "completed", RecoverySteps: []EvidenceRecoveryStep{{InputGaps: []string{"repository_evidence_prompt_budget"}}}},
	}
	counts, summary := businessChainIncompleteDetails(results)
	membership := 0
	for _, result := range results {
		for _, gap := range BusinessChainDiagnosticGaps(result) {
			if gap == "repository_evidence_prompt_budget" {
				membership++
			}
		}
	}
	if counts["repository_evidence_prompt_budget"] != 2 || membership != 2 || !strings.Contains(summary, "源码输入窗口不足=2") {
		t.Fatalf("detail text and exported membership disagree: counts=%v membership=%d %s", counts, membership, summary)
	}
}

func TestAnalyzerConstraintFailureAlwaysHasConcreteReason(t *testing.T) {
	input := AgentInput{Files: []string{"// File: a.java\nclass A {}"}}
	negative := FindingInput{Title: "无漏洞", Category: "无漏洞", FilePath: "a.java", LineNumber: 1, Description: "代码安全"}
	normalized, errs := validateFindingInputs([]FindingInput{negative}, input)
	if len(normalized) != 0 || len(errs) != 0 {
		t.Fatalf("fixture must reproduce the silent drop: %v %v", normalized, errs)
	}
	if reason := findingValidationDropReason(negative, input); !strings.Contains(reason, "negative identity") {
		t.Fatalf("negative identity drop unexplained: %q", reason)
	}
	generic := FindingInput{Title: "Security", Category: "general", FilePath: "a.java", LineNumber: 1, Description: "x"}
	if reason := findingValidationDropReason(generic, input); !strings.Contains(reason, "generic") {
		t.Fatalf("generic identity drop unexplained: %q", reason)
	}
	bad := FindingInput{Title: "SQL注入", Category: "SQL注入", FilePath: "../etc/passwd", LineNumber: 1, Description: "x"}
	if reason := findingValidationDropReason(bad, input); !strings.Contains(reason, "file_path") {
		t.Fatalf("validation error not reported: %q", reason)
	}
}

func TestBusinessChainExternalOnlyIncompleteDoesNotMarkScanPartial(t *testing.T) {
	t.Run("pure external_only_incomplete emits notice without partial warning", func(t *testing.T) {
		input := chainFixtureInput()
		input.BusinessChainJobs[0].ID = "external-only-chain"
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
			const missing = "external_evidence_required:database_constraint:orders"
			return EvidenceLookupResult{
				Complete:        false,
				Missing:         []string{missing},
				RequestStatuses: []EvidenceRequestStatus{{Request: requests[0], Status: "not_found", Missing: []string{missing}}},
			}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			return chainExternalDatabaseConstraintReply(id, "database_constraint:orders 表是否存在唯一约束")
		}}
		output, err := (&ScannerAgent{llm: adapter}).executeWithBusinessChains(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		meta := output.Metadata["business_chain_audit"].(map[string]interface{})
		if meta["incomplete"] != 1 || meta["local_incomplete"] != 0 || meta["external_only_incomplete"] != 1 ||
			meta["unknown_checks"] != 1 || meta["external_unknown_checks"] != 1 {
			t.Fatalf("unexpected external-only metadata counts: %+v", meta)
		}
		notice, _ := output.Metadata["business_chain_external_notice"].(string)
		if !strings.Contains(notice, "1 个任务的本地代码已审毕") {
			t.Fatalf("missing external scope notice: %q (%+v)", notice, output.Metadata)
		}
		if partial, failed := agentOutputPartial(output); partial || failed != 0 {
			t.Fatalf("pure external_only_incomplete marked scan partial: partial=%v failed=%d meta=%+v", partial, failed, output.Metadata)
		}
		if _, hasReasons := output.Metadata["partial_reasons"]; hasReasons {
			t.Fatalf("unexpected partial_reasons on pure external-only result: %+v", output.Metadata["partial_reasons"])
		}
	})

	t.Run("mixed local and external incomplete sets partial from local only with trailing notice", func(t *testing.T) {
		input := chainFixtureInput()
		input.BusinessChainJobs[0].ID = "external-chain"
		input.BusinessChainJobs = append(input.BusinessChainJobs,
			BusinessChainJob{ID: "local-chain", Entry: input.BusinessChainJobs[0].Entry},
			BusinessChainJob{ID: "done-chain", Entry: input.BusinessChainJobs[0].Entry},
		)
		input.CompletedBusinessChains = map[string]BusinessChainResult{
			"done-chain": {
				JobID:           "done-chain",
				Status:          "completed",
				CompletionBasis: "candidate_verification_deferred",
				Checks: []BusinessChainCheck{
					{Dimension: "object_ownership", Status: "unknown"},
					{Dimension: "idempotency", Status: "unknown"},
				},
			},
		}
		input.ResolveFindingEvidence = func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
			const missing = "external_evidence_required:database_constraint:orders"
			return EvidenceLookupResult{
				Complete:        false,
				Missing:         []string{missing},
				RequestStatuses: []EvidenceRequestStatus{{Request: requests[0], Status: "not_found", Missing: []string{missing}}},
			}
		}
		adapter := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
			if id == "external-chain" {
				return chainExternalDatabaseConstraintReply(id, "database_constraint:orders 表是否存在唯一约束")
			}
			return chainFixtureReply(id, "unknown", nil)
		}}
		output, err := (&ScannerAgent{llm: adapter}).executeWithBusinessChains(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		meta := output.Metadata["business_chain_audit"].(map[string]interface{})
		if meta["incomplete"] != 2 || meta["local_incomplete"] != 1 || meta["external_only_incomplete"] != 1 ||
			meta["unknown_checks"] != 2 || meta["unknown_checks_all"] != 4 || meta["external_unknown_checks"] != 1 {
			t.Fatalf("unexpected mixed metadata counts: %+v", meta)
		}
		if partial, failed := agentOutputPartial(output); !partial || failed != 1 {
			t.Fatalf("expected partial=true and failed_batches=1, got partial=%v failed=%d meta=%+v", partial, failed, output.Metadata)
		}
		reasons := strings.Join(agentOutputPartialReasons(output), "\n")
		if !strings.Contains(reasons, "1 个独立业务链审计任务未完成") ||
			!strings.Contains(reasons, "未完成任务中的未知检查=1") ||
			!strings.Contains(reasons, "（另有 1 个任务仅缺扫描范围外的外部/部署事实，已转为范围提示）") {
			t.Fatalf("mixed partial_reasons missing local count or trailing external note: %s", reasons)
		}
		if strings.Contains(reasons, "external_evidence=1") {
			t.Fatalf("external_only_incomplete should be stripped from local partial summary: %s", reasons)
		}
	})
}
