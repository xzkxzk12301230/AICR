package scan

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestNoNewEvidenceWarningUsesOnlyTerminalLookup(t *testing.T) {
	supplied := ai.EvidenceRequestStatus{Status: "already_supplied"}
	inventory := ai.EvidenceRequestStatus{Status: "inventoried"}
	previous := ai.EvidenceRecoveryStep{Missing: []string{"selected_extension_absent:previous"}}
	for _, tc := range []struct {
		name string
		last ai.EvidenceRecoveryStep
		want string
	}{
		{"repeated miss", ai.EvidenceRecoveryStep{Missing: []string{"repeated_failed_lookup"}}, "重复请求已确认未命中"},
		{"ambiguous", ai.EvidenceRecoveryStep{Missing: []string{"reference_dispatch_ambiguous:target"}}, "调用目标存在歧义"},
		{"request detail", ai.EvidenceRecoveryStep{RequestStatuses: []ai.EvidenceRequestStatus{{Status: "not_found", Missing: []string{"local_lookup_unresolved:method"}}}}, "精确声明或配置项未定位"},
		{"existing evidence", ai.EvidenceRecoveryStep{RequestStatuses: []ai.EvidenceRequestStatus{supplied, inventory}}, "本轮仅涉及已提供源码或清单"},
		{"some skipped", ai.EvidenceRecoveryStep{RepeatedFailedRequests: []ai.EvidenceRequest{{Kind: "source"}}, RequestStatuses: []ai.EvidenceRequestStatus{supplied}}, "其余请求仅涉及已提供源码或清单"},
		{"unexplained miss", ai.EvidenceRecoveryStep{RequestStatuses: []ai.EvidenceRequestStatus{supplied, {Status: "partial"}}}, "本轮未新增证据"},
		{"legacy empty", ai.EvidenceRecoveryStep{}, "本轮未新增证据"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trace := &ai.EvidenceRecoveryTrace{Blocked: true, StopReason: "no_new_evidence", Steps: []ai.EvidenceRecoveryStep{previous, tc.last}}
			f := models.Finding{VerificationStatus: "needs_review", FindingMetadata: recoveryTraceMetadata("{}", trace)}
			label := automatedEvidenceGapLabel(f)
			if !automatedEvidenceUnfinished(f) || !strings.Contains(label, tc.want) || strings.Contains(label, "扩展名") {
				t.Fatalf("unexpected unfinished classification: %q", label)
			}
		})
	}
}

func TestArchitectureInventoryCannotInferAbsenceFromUnreadableFile(t *testing.T) {
	root := t.TempDir()
	resolver := newRepositoryEvidenceResolver(root, []string{filepath.Join(root, "Unavailable.java"), filepath.Join(root, "Unavailable.php")}, &repositorySemanticIndex{})
	if facts := resolver.repositoryArchitectureFacts(context.Background()); len(facts) != 0 {
		t.Fatalf("unreadable files produced architecture claims: %v", facts)
	}
	if fact := resolver.tenantScopeFact(context.Background()); fact != "" {
		t.Fatalf("unreadable files produced a tenant scope claim: %s", fact)
	}
}
