package scan

import (
	"context"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"strings"
	"testing"
)

func TestDirectorySecurityFilterChainRequestUsesSelectedFactorySource(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"demo/src/main/java/WebSecurityConfig.java": "class WebSecurityConfig {\n @Bean\n SecurityFilterChain configuredChain(HttpSecurity http) { return http.build(); }\n}",
		"other/src/main/java/OtherSecurity.java":    "class OtherSecurity { SecurityFilterChain ignored(HttpSecurity http) { return http.build(); } }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	got := r.resolve(context.Background(), ai.FindingInput{FilePath: "demo/src/main/resources/result.html", LineNumber: 14}, []ai.EvidenceRequest{{Kind: "policy", FilePath: "demo/src/main/java", Symbol: "SecurityFilterChain", Line: 1}})
	if !got.Complete || len(got.References) != 1 || !strings.Contains(got.References[0].Code, "configuredChain") || !strings.HasPrefix(got.References[0].FilePath, "demo/") {
		t.Fatalf("directory mistaken for absent file or crossed module: %#v", got)
	}
	missing := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: "demo/src/main/java", Symbol: "MissingClass"}})
	if missing.Complete {
		t.Fatalf("missing symbol fabricated: %#v", missing)
	}
	for _, ref := range missing.References {
		if ref.Kind == "requested_symbol" {
			t.Fatal("inventory context masqueraded as missing declaration")
		}
	}
}

func TestRecoveryWarningDistinguishesQueueFromProvider(t *testing.T) {
	for kind, want := range map[string]string{"queue_stalled": "请求尚未发送", "provider_timeout": "请求已发送", "gateway_or_transport": "网关或网络"} {
		trace := &ai.EvidenceRecoveryTrace{Blocked: true, StopReason: "request_failed", Steps: []ai.EvidenceRecoveryStep{{Outcome: "request_failed", RequestFailure: kind}}}
		f := models.Finding{FindingMetadata: recoveryTraceMetadata("{}", trace)}
		if got := automatedEvidenceGapLabel(f); !strings.Contains(got, want) {
			t.Fatalf("lost diagnostic kind: %s", got)
		}
	}
}

func TestExhaustedRecoveryQueueRemainsAutomaticRetryWork(t *testing.T) {
	trace := &ai.EvidenceRecoveryTrace{Blocked: true, StopReason: "queue_retry_exhausted", QueueRetries: 2}
	f := models.Finding{
		Scanner: "ai_llm", CWE: "CWE-89", Title: "SQL 注入", FilePath: "Service.java", LineNumber: 5,
		VerificationStatus: "needs_review", FindingMetadata: recoveryTraceMetadata("{}", trace),
		MissingEvidence: `["evidence_closure_incomplete:queue_retry_exhausted"]`,
	}
	if label := automatedEvidenceGapLabel(f); !strings.Contains(label, "排队重试已达上限") {
		t.Fatalf("queue exhaustion diagnostic was lost: %s", label)
	}
	if c := ClassifyManualReviewCandidate(f); c.Eligible || c.Category != "rerun_required" {
		t.Fatalf("queue execution failure was shifted into manual review: %+v", c)
	}
	if FindingIsFormal(f) {
		t.Fatal("queue failure became a confirmed vulnerability")
	}
}
