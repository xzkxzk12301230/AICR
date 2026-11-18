package scan

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestBlindContractFailureIsAutomaticWorkNotConfirmedOrRejected(t *testing.T) {
	for _, cwe := range []string{"CWE-89", "CWE-532", "CWE-639", "CWE-841"} {
		f := models.Finding{Title: "源码证据待补齐", CWE: cwe, Scanner: "ai_llm", FilePath: "handler.js", LineNumber: 10,
			CodeSnippet: "run(input);", Status: "open", VerificationStatus: "needs_review", MissingEvidence: `["independent_confirmation_evidence_incomplete"]`}
		if d := evaluateFindingEvidenceContractWithPolicy(f, findingEvidencePolicy{AutoRejectUnproven: true}); d.Action != "review" {
			t.Fatalf("unknown contract converted into verdict: %+v", d)
		}
		if !findingHasAutomatedVerificationFailure(f) {
			t.Fatal("blind proof gap is not recognized as automatic retry work")
		}
		if FindingIsFormal(f) {
			t.Fatal("incomplete independent review is a formal vulnerability")
		}
		if c := ClassifyManualReviewCandidate(f); c.Eligible || c.Category != "rerun_required" {
			t.Fatalf("proof gap sent to human queue: %+v", c)
		}
		if !strings.Contains(automatedEvidenceGapLabel(f), "独立盲审") {
			t.Fatal("specific failure hidden by generic coverage warning")
		}
	}
}

func TestRecoveryContractInvalidatesOldVerdictPolicy(t *testing.T) {
	const currentPolicy = "aicr-exact-verdict-v28-project-rules-and-sql-binding"
	if automatedVerdictContractVersion != currentPolicy {
		t.Fatal("legacy cached verdicts can bypass updated recovery, blind and framework guard review")
	}
	finding := models.Finding{Scanner: "ai_llm", MatchedRuleCode: "CWE-89"}
	version := automatedVerdictRuleVersion(finding, nil)
	if !strings.HasPrefix(version, currentPolicy+":") {
		t.Fatalf("verdict identity does not include the current recovery policy: %s", version)
	}
	legacyVersion := strings.Replace(version, currentPolicy, "aicr-exact-verdict-v27-source-integrity-repair", 1)
	if exactVerdictCacheKey("same-source-candidate", version) == exactVerdictCacheKey("same-source-candidate", legacyVersion) {
		t.Fatal("previous recovery verdict can be reused under the new evidence contract")
	}
	if automatedVerdictRuleVersion(finding, &models.ScanTask{Config: `{"business_invariants":["drafts require approval"]}`}) == version {
		t.Fatal("changed project rules reused a previous verdict")
	}
}

func TestIncompleteBlindCounterevidenceCannotBeRejectedAtPersistence(t *testing.T) {
	f := models.Finding{Scanner: "ai_llm", CWE: "CWE-89", Title: "SQL 注入", VerificationMethod: "independent_blind_review", VerificationStatus: "needs_review", VerificationReason: "不存在漏洞，绑定有效", MissingEvidence: `["evidence_closure_incomplete:incomplete_verification_fields"]`}
	if got := evaluateFindingEvidenceContractWithPolicy(f, findingEvidencePolicy{AutoRejectUnproven: true}); got.Action != "review" {
		t.Fatalf("unvalidated negative prose became rejected: %+v", got)
	}
}
