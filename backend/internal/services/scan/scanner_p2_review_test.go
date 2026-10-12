package scan

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestScanTaskSourceFingerprintRequiresExactSHA256(t *testing.T) {
	valid := strings.Repeat("a", 64)
	task := &models.ScanTask{SnapshotJSON: `{"source":{"fingerprint":"` + strings.ToUpper(valid) + `"}}`}
	if got := scanTaskSourceFingerprint(task); got != valid {
		t.Fatalf("valid source fingerprint mismatch: %q", got)
	}
	for _, snapshot := range []string{
		`{}`,
		`{"source":{"fingerprint":"short"}}`,
		`{"source":{"fingerprint":"` + strings.Repeat("z", 64) + `"}}`,
		`not-json`,
	} {
		if got := scanTaskSourceFingerprint(&models.ScanTask{SnapshotJSON: snapshot}); got != "" {
			t.Fatalf("invalid source fingerprint was accepted: %q", got)
		}
	}
}

func TestExactAutomatedVerdictIdentityRequiresAllThreeExactInputs(t *testing.T) {
	task := &models.ScanTask{SnapshotJSON: `{"source":{"fingerprint":"` + strings.Repeat("1", 64) + `"}}`}
	base := models.Finding{
		Fingerprint: strings.Repeat("2", 64), Scanner: "semgrep", MatchedRuleCode: "java.lang.security.audit.sqli",
	}
	source, candidate, version, ok := exactAutomatedVerdictIdentity(task, base)
	if !ok || source != strings.Repeat("1", 64) || candidate != strings.Repeat("2", 64) || version == "" {
		t.Fatalf("exact identity missing: source=%q candidate=%q version=%q ok=%v", source, candidate, version, ok)
	}
	if _, _, changedVersion, _ := exactAutomatedVerdictIdentity(task, models.Finding{
		Fingerprint: base.Fingerprint, Scanner: base.Scanner, MatchedRuleCode: "java.lang.security.audit.xss",
	}); changedVersion == version {
		t.Fatal("rule change did not invalidate exact verdict identity")
	}
	if _, _, _, ok := exactAutomatedVerdictIdentity(&models.ScanTask{SnapshotJSON: `{}`}, base); ok {
		t.Fatal("identity without source fingerprint was reusable")
	}
}

func TestApplyExactAutomatedVerdictRecordRestoresStableVerdict(t *testing.T) {
	base := models.Finding{Status: "open", VerificationStatus: "needs_review", Confidence: 0.6, FixCode: "unsafe fix"}
	confirmed := applyExactAutomatedVerdictRecord(base, models.FindingReviewKnowledge{
		Verdict: "confirmed", Signature: "sig", Title: "SQL注入", EvidenceJSON: `{"data_flow":"request -> query","chain_nodes":[{"role":"source","name":"request"}]}`,
	})
	if confirmed.Status != "confirmed" || confirmed.VerificationStatus != "confirmed" || confirmed.Confidence < 0.85 {
		t.Fatalf("confirmed exact verdict was not restored: %#v", confirmed)
	}
	if confirmed.DataFlow != "request -> query" || confirmed.ChainNodes == "" || confirmed.ChainNodes == "[]" {
		t.Fatalf("cached evidence was not restored: %#v", confirmed)
	}

	rejected := applyExactAutomatedVerdictRecord(base, models.FindingReviewKnowledge{Verdict: "false_positive", Signature: "sig"})
	if rejected.Status != "false_positive" || rejected.VerificationStatus != "rejected" || rejected.Confidence > 0.35 || rejected.FixCode != "" {
		t.Fatalf("rejected exact verdict was not restored: %#v", rejected)
	}
}

func TestClassifyManualReviewCandidateUsesOnlyP2Boundaries(t *testing.T) {
	tests := []struct {
		name     string
		finding  models.Finding
		eligible bool
		category string
	}{
		{name: "external", finding: models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["external_service_runtime_evidence"]`}, eligible: true, category: "external_evidence_gap"},
		{name: "stage", finding: models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["confirmer_stage_partial_or_truncated"]`}, eligible: false, category: "rerun_required"},
		{name: "uncovered", finding: models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["candidate-scoped uncovered source"]`}, eligible: false, category: "coverage_required"},
		{name: "local caller mislabeled as cross repository", finding: models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["cross_repository:service.findCallers"]`}, eligible: false, category: "evidence_acquisition_required"},
		{name: "actual other repository", finding: models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["cross_repository:https://github.com/example/shared-auth.git"]`}, eligible: true, category: "external_evidence_gap"},
		{name: "local configuration mislabeled as runtime", finding: models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["runtime_configuration:SecurityConfig#getAuth"]`}, eligible: false, category: "evidence_acquisition_required"},
		{name: "real deployment evidence", finding: models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["runtime_configuration:deployment_gateway_header"]`}, eligible: true, category: "external_evidence_gap"},
		{name: "generic local uncertainty", finding: models.Finding{VerificationStatus: "needs_review", VerificationReason: "Analyzer 未返回可落库的确定结论。"}},
		{name: "already rejected", finding: models.Finding{Status: "false_positive", VerificationStatus: "rejected", MissingEvidence: `["confirmer_stage_partial_or_truncated"]`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyManualReviewCandidate(tc.finding)
			if got.Eligible != tc.eligible || got.Category != tc.category {
				t.Fatalf("classification=%#v, want eligible=%v category=%q", got, tc.eligible, tc.category)
			}
		})
	}
}

func TestFindingReviewClusterGroupsOneCallChainAndSeparatesDifferentSinks(t *testing.T) {
	base := models.Finding{
		ProjectID: "project-1", Category: "SQL注入", FilePath: "src/Controller.java", FunctionName: "search",
		ChainNodes: `[{"role":"source","name":"request","file_path":"src/Controller.java","line":10},{"role":"sink","name":"jdbc.query","file_path":"src/Dao.java","line":30}]`,
	}
	same := base
	same.LineNumber = 99
	if left, right := FindingReviewCluster(base), FindingReviewCluster(same); left.ID != right.ID || left.Kind != "call_chain" {
		t.Fatalf("same call chain was split: left=%#v right=%#v", left, right)
	}
	different := base
	different.ChainNodes = `[{"role":"source","name":"request","file_path":"src/Controller.java","line":10},{"role":"sink","name":"runtime.exec","file_path":"src/Exec.java","line":30}]`
	if FindingReviewCluster(base).ID == FindingReviewCluster(different).ID {
		t.Fatal("different call-chain sink was merged into one review cluster")
	}
}

func TestFindingReviewClusterGroupsSameDependencyAcrossManifestFiles(t *testing.T) {
	base := models.Finding{
		ProjectID: "project-1", Category: "依赖漏洞", CVE: "CVE-2026-1234", FilePath: "backend/pom.xml",
		EvidenceJSON: `{"tool":"trivy","finding_type":"dependency","rule_id":"CVE-2026-1234","package_name":"io.example:core","installed_version":"1.0.0"}`,
	}
	otherManifest := base
	otherManifest.FilePath = "service/pom.xml"
	left, right := FindingReviewCluster(base), FindingReviewCluster(otherManifest)
	if left.Kind != "dependency" || left.ID != right.ID {
		t.Fatalf("same dependency advisory was split across manifests: left=%#v right=%#v", left, right)
	}
}

func TestStageReviewBlockerIsPersistedForQueueClassification(t *testing.T) {
	base := models.Finding{
		Status: "open", VerificationStatus: "needs_review", Scanner: "ai_llm",
		FilePath: "src/Service.java", LineNumber: 12, Title: "访问控制缺陷", Category: "访问控制缺陷", CWE: "CWE-284",
	}
	result := applyFindingEvidenceContractWithPolicy([]models.Finding{base}, findingEvidencePolicy{
		AutoRejectUnproven: false, ReviewBlockers: []string{"confirmer_stage_partial_or_truncated"},
	})[0]
	if !strings.Contains(result.MissingEvidence, "confirmer_stage_partial_or_truncated") {
		t.Fatalf("stage blocker was not persisted: %#v", result)
	}
	classification := ClassifyManualReviewCandidate(result)
	if classification.Eligible || classification.Category != "rerun_required" {
		t.Fatalf("persisted stage blocker was not routed to stage rerun: %#v", classification)
	}
}

func TestAutomatedVerificationFailureIsProtectedButNotSentToHumanReview(t *testing.T) {
	base := models.Finding{
		Status: "open", VerificationStatus: "needs_review", Scanner: "ai_llm",
		FilePath: "src/Service.java", LineNumber: 12, Title: "访问控制缺陷", Category: "访问控制缺陷", CWE: "CWE-284",
		FunctionCode: `authorize(input)`, MissingEvidence: `["automated_verification_incomplete"]`,
	}
	policy := findingEvidencePolicy{AutoRejectUnproven: true}
	if policy.autoRejectUnprovenForFinding(base) {
		t.Fatal("candidate whose model verification failed was eligible for automatic rejection")
	}
	result := applyFindingEvidenceContractWithPolicy([]models.Finding{base}, policy)[0]
	if result.VerificationStatus != "needs_review" || result.Status != "open" {
		t.Fatalf("failed verification candidate was silently promoted/rejected: %#v", result)
	}
	classification := ClassifyManualReviewCandidate(result)
	if classification.Eligible || classification.Category != "rerun_required" {
		t.Fatalf("operational failure entered the human review queue: %#v", classification)
	}
}

func TestBudgetDeferredSinkRemainsPendingMachineReview(t *testing.T) {
	f := models.Finding{Status: "open", VerificationStatus: "needs_review", Scanner: "sink_discovery",
		FilePath: "src/Service.java", LineNumber: 12, Title: "SQL 注入", Category: "SQL 注入", CWE: "CWE-89",
		CodeSnippet: "jdbc.query(sql);", MissingEvidence: `["analyzer_budget_deferred"]`}
	result := applyFindingEvidenceContractWithPolicy([]models.Finding{f}, findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true})[0]
	if result.VerificationStatus != "needs_review" || result.Status != "open" {
		t.Fatalf("never-reviewed sink was wrongly rejected or confirmed: %#v", result)
	}
	if classification := ClassifyManualReviewCandidate(result); classification.Eligible || classification.Category != "review_capacity_required" {
		t.Fatalf("machine review capacity was passed to security analysts: %#v", classification)
	}
}
