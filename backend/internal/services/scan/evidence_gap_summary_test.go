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

func TestNoNewEvidenceLabelDistinguishesNoActionableRequestCoverageNoiseAndLookupFailure(t *testing.T) {
	const wantNoActionable = "本轮未提出新的可执行本地检索目标（仍待明确缺失源码或外部事实）"

	for _, tc := range []struct {
		name      string
		last      ai.EvidenceRecoveryStep
		want      string
		forbid    string
	}{
		{
			name:   "new no_actionable_request terminal step",
			last:   ai.EvidenceRecoveryStep{Round: 2, RepairKind: "no_actionable_request", Outcome: "no_new_evidence"},
			want:   wantNoActionable,
			forbid: "其他源码或导航缺口",
		},
		{
			name: "jshERP legacy TenantConfig nested_scope noise with no requests",
			last: ai.EvidenceRecoveryStep{
				Round:      2,
				RepairKind: "source_retrieval",
				Outcome:    "no_new_evidence",
				Missing: []string{
					"jshERP-master/jshERP-boot/src/main/java/com/jsh/erp/config/TenantConfig.java:nested_execution_scope_not_resolved:31",
					"jshERP-master/jshERP-boot/src/main/java/com/jsh/erp/datasource/entities/RoleExample.java:nested_type_not_indexed:66",
					"jshERP-master/jshERP-boot/src/main/java/com/jsh/erp/service/AccountService.java:377 findAccountInOutList declaration_only",
					"repository_reference_window",
				},
			},
			want:   wantNoActionable,
			forbid: "其他源码或导航缺口",
		},
		{
			name: "Monica legacy Eloquent receiver_type_unresolved noise with no requests",
			last: ai.EvidenceRecoveryStep{
				Round:      2,
				RepairKind: "source_retrieval",
				Outcome:    "no_new_evidence",
				Missing: []string{
					"monica-main/app/Domains/Contact/ManageGroups/Services/AddContactToGroup.php:73 groupTypes receiver_type_unresolved",
					"monica-main/app/Models/User.php:222 hasMany method_signature_unresolved:App\\Models\\User#hasMany",
					"monica-main/app/Services/BaseService.php:100 collect global_function_unresolved:collect",
					"repository_call_window",
				},
			},
			want:   wantNoActionable,
			forbid: "其他源码或导航缺口",
		},
		{
			name: "IDURAR legacy recovered_intervals_not_whole_repository_coverage with no requests",
			last: ai.EvidenceRecoveryStep{
				Round:      2,
				RepairKind: "source_retrieval",
				Outcome:    "no_new_evidence",
				Missing:    []string{"recovered_intervals_not_whole_repository_coverage"},
			},
			want:   wantNoActionable,
			forbid: "其他源码或导航缺口",
		},
		{
			name: "lookup issued with only historical coverage note distinguishes from real lookup failure",
			last: ai.EvidenceRecoveryStep{
				Round:    2,
				Requests: []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/app.js", Line: 10}},
				Missing:  []string{"recovered_intervals_not_whole_repository_coverage"},
				Outcome:  "no_new_evidence",
			},
			want:   "历史源码覆盖范围说明",
			forbid: "其他源码或导航缺口",
		},
		{
			name: "true lookup failure reports concrete lookup gap even alongside historical coverage note",
			last: ai.EvidenceRecoveryStep{
				Round:    2,
				Requests: []ai.EvidenceRequest{{Kind: "callers", Symbol: "com.jsh.erp.service.OrgaUserRelService#updateOrgaUserRel"}},
				RequestStatuses: []ai.EvidenceRequestStatus{{
					Status:  "not_found",
					Missing: []string{"reference_not_found:com.jsh.erp.service.OrgaUserRelService#updateOrgaUserRel"},
				}},
				Missing: []string{
					"recovered_intervals_not_whole_repository_coverage",
					"reference_not_found:com.jsh.erp.service.OrgaUserRelService#updateOrgaUserRel",
				},
				Outcome: "no_new_evidence",
			},
			want:   "符号引用或调用点未定位",
			forbid: "其他源码或导航缺口",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trace := &ai.EvidenceRecoveryTrace{
				Blocked:    true,
				StopReason: "no_new_evidence",
				Steps:      []ai.EvidenceRecoveryStep{tc.last},
			}
			f := models.Finding{
				VerificationStatus: "needs_review",
				FindingMetadata:    recoveryTraceMetadata("{}", trace),
			}
			label := automatedEvidenceGapLabel(f)
			if !automatedEvidenceUnfinished(f) {
				t.Fatalf("expected finding to remain automatedEvidenceUnfinished")
			}
			if !strings.Contains(label, tc.want) {
				t.Fatalf("label = %q, want substring %q", label, tc.want)
			}
			if tc.forbid != "" && strings.Contains(label, tc.forbid) {
				t.Fatalf("label = %q must not contain %q", label, tc.forbid)
			}
		})
	}
}
