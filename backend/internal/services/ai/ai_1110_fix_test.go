package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestOutsideScanSelectionRecognizedInAbsence(t *testing.T) {
	requests := []EvidenceRequest{
		{Kind: "source", FilePath: "EspoCRM-10.0.9/vendor/laminas/laminas-ldap/.ci/certs/root-ca.key", Line: 1},
	}
	missing := []string{
		"outside_scan_selection:EspoCRM-10.0.9/vendor/laminas/laminas-ldap/.ci/certs/root-ca.key",
		"source_not_in_scan:EspoCRM-10.0.9/vendor/laminas/laminas-ldap/.ci/certs/root-ca.key",
	}
	files, ok := sourceNotInScanOnly(requests, missing)
	if !ok {
		t.Fatalf("sourceNotInScanOnly failed to recognize outside_scan_selection, returned ok=false")
	}
	if len(files) != 1 || !strings.Contains(files[0], "root-ca.key") {
		t.Fatalf("sourceNotInScanOnly returned unexpected files: %v", files)
	}
}

func TestPackRecoveryEvidencePinsAnchorAndCompactsOversize(t *testing.T) {
	entryRef := RepositorySourceReference{
		Kind:          "business_chain_source",
		FilePath:      "CRMEB-6.0.0/crmeb/app/adminapi/controller/UpgradeController.php",
		Line:          21,
		EndLine:       50,
		Code:          "public function executeRollback() {\n    // entry code\n}",
		Applicability: "entry navigation target; inspect actual call binding and guards",
	}
	guardRef := RepositorySourceReference{
		Kind:          "source",
		FilePath:      "CRMEB-6.0.0/crmeb/app/adminapi/middleware/AuthTokenMiddleware.php",
		Line:          10,
		EndLine:       25,
		Code:          "public function handle($request, \\Closure $next) {\n    $this->checkAuth($request);\n}",
		Applicability: "navigation target; inspect actual call binding and guards",
	}
	noiseRef := RepositorySourceReference{
		Kind:          "source",
		FilePath:      "CRMEB-6.0.0/crmeb/app/common/Helper.php",
		Line:          1,
		EndLine:       200,
		Code:          strings.Repeat("function helper_noop() { return 1; }\n", 180),
		Applicability: "navigation target; inspect actual call binding and guards",
	}
	retained := []RepositorySourceReference{entryRef, guardRef, noiseRef}

	// Oversized fresh source (e.g. 2000 lines of SQL migration data)
	hugeFresh := []RepositorySourceReference{
		{
			Kind:     "source",
			FilePath: "CRMEB-6.0.0/crmeb/app/adminapi/controller/UpgradeController.php",
			Line:     594,
			EndLine:  2753,
			Code:     strings.Repeat("(99, 'app/adminapi/controller/v1/setting/SystemMenus.php', '5a2645...'),\n", 500),
		},
	}

	dependent := []FindingChainNode{
		{FilePath: guardRef.FilePath, Line: 11, Evidence: "$this->checkAuth($request);"},
	}

	budget := 1100 // tight budget
	packet := packRecoveryEvidence(hugeFresh, retained, true, nil, budget, dependent...)

	// Ensure packet is within budget
	raw, _ := json.Marshal(packet)
	if EstimateTextTokens(string(raw)) > budget {
		t.Fatalf("packet exceeded budget: %d > %d", EstimateTextTokens(string(raw)), budget)
	}

	// Special Attention 1: Compaction/truncation must mark packet.Complete = false and record budget gap
	if packet.Complete {
		t.Fatalf("expected packet.Complete to be false when oversized fresh reference was truncated")
	}
	if !containsChainString(packet.Gaps, "repository_evidence_prompt_budget") {
		t.Fatalf("expected packet.Gaps to contain repository_evidence_prompt_budget, got %v", packet.Gaps)
	}

	// Ensure entryRef and conclusion-depended guardRef are both pinned and preserved!
	hasEntry, hasGuard := false, false
	for _, ref := range packet.References {
		if ref.FilePath == entryRef.FilePath && ref.Line == entryRef.Line {
			hasEntry = true
		}
		if ref.FilePath == guardRef.FilePath && ref.Line == guardRef.Line {
			hasGuard = true
		}
	}
	if !hasEntry {
		t.Fatalf("entryRef was evicted from packet.References by hugeFresh!")
	}
	if !hasGuard {
		t.Fatalf("conclusion-depended guardRef was evicted from packet.References!")
	}
}

func TestEvidenceNodeCoordinateHintWhenIDAbsentUsesLineOrQuote(t *testing.T) {
	refs := []RepositorySourceReference{
		{
			Kind:     "source",
			FilePath: "app/controller/OrderController.php",
			Line:     40,
			EndLine:  42,
			Code:     "public function detail($id) {\n    return $this->service->getOrder($id);\n}",
		},
	}
	node := FindingChainNode{
		EvidenceID:   "src_stale_window",
		EvidenceLine: 41,
	}
	hint := evidenceNodeCoordinateHint(node, refs)
	if !strings.Contains(hint, "host_source_coordinates") || !strings.Contains(hint, sourceEvidenceID(refs[0])) {
		t.Fatalf("expected host_source_coordinates with current evidence_id in hint, got %s", hint)
	}
}

func TestGatewayNoAvailableChannelErrorIsRetryableGatewayError(t *testing.T) {
	err := errors.New("LLM error 503: 当前分组 default 下模型 deepseek-v3 无可用渠道 (request id: 20261107)")
	if !IsRetryableGatewayError(err) {
		t.Fatalf("expected 503 no available channel to be retryable gateway error")
	}
	if !isTransientLLMError(err) {
		t.Fatalf("expected 503 no available channel to be transient LLM error")
	}
	if IsFatalLLMProviderError(err) {
		t.Fatalf("expected 503 no available channel not to be fatal provider error")
	}
}

func TestAnalyzerGatewayTailDefaultsEnabled(t *testing.T) {
	if !analyzerGatewayExperimentEnabled() {
		t.Fatalf("analyzerGatewayExperimentEnabled should default to true")
	}
	if !analyzerGatewaySplitEnabled() {
		t.Fatalf("analyzerGatewaySplitEnabled should default to true")
	}
}

func TestRecoveryDistinguishesNoUnattemptedTargetsFromRoundLimit(t *testing.T) {
	var replies []string
	for i := 0; i < evidenceRecoveryRounds; i++ {
		replies = append(replies, `{"verification_status":"needs_review","verification_reason":"still reviewing SameFile.java","evidence_requests":[{"kind":"source","file_path":"SameFile.java","line":1,"end_line":10}]}`)
	}
	llm := &recoveryLLM{replies: replies}
	callCount := 0
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, r []EvidenceRequest) EvidenceLookupResult {
		callCount++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "SameFile.java", Line: 1, EndLine: 10, Code: "class SameFile {}" + strings.Repeat(" ", callCount)}}}
	}}
	f, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, recoveryCandidate(), findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{{Kind: "source", FilePath: "SameFile.java", Line: 1, EndLine: 10}}}, AgentAnalyzer)
	if err != nil || f.EvidenceRecovery == nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.EvidenceRecovery.StopReason != "no_unattempted_targets" || !f.EvidenceRecovery.Blocked || d.VerificationStatus != "needs_review" {
		t.Fatalf("expected StopReason=no_unattempted_targets when base rounds finish with no unattempted targets, got %+v", f.EvidenceRecovery)
	}
}
