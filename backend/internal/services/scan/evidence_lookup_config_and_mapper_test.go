package scan

// Regression cases recorded on 2026-09-22 (formerly evidence_closure_0922_test.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"strings"
	"testing"
)

func TestNestedYAMLConfigurationAndPropertyGetterRequests(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"src/SecurityProperties.java": `@ConfigurationProperties(prefix = "security") class SecurityProperties {}`,
		"application.yml":             "security:\n  auth:\n    url-permission:\n      enable: true\n      ignore-urls: ['/public']\nother: false\n",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"security.auth.urlPermission.enable", "securityProperties.auth.urlPermission.enable", "securityProperties.getAuth().getUrlPermission().getEnable"} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "application.yml", Symbol: symbol}})
		if !out.Complete || len(out.References) != 1 || out.References[0].Line != 4 {
			t.Fatalf("actual key not found for %s: %+v", symbol, out)
		}
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "application.yml", Symbol: "inventedProperties.auth.urlPermission.enable"}})
	if out.Complete {
		t.Fatal("invented bean mapped by suffix")
	}
}

func TestGlobalLookupDoesNotSweepOtherControllerAnnotations(t *testing.T) {
	sources := map[string]string{"src/Target.java": "class Target { void run() {} }"}
	for i := 0; i < 45; i++ {
		sources[fmt.Sprintf("src/C%d.java", i)] = fmt.Sprintf("class C%d { @PreAuthorize(\"hasRole('ADMIN')\") public void run() {} }", i)
	}
	root, files, index := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "src/Target.java", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "global_auth_config"}})
	for _, ref := range out.References {
		if strings.Contains(ref.FilePath, "/C") {
			t.Fatalf("unrelated permission consumed lookup window: %s", ref.FilePath)
		}
	}
	for _, gap := range out.Missing {
		if gap == "lookup_reference_window" {
			t.Fatal("unrelated annotations exhausted window")
		}
	}
}

func TestGateMiddlewareRetrievesItsActualPolicyCallback(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Controller.php":          "<?php class Controller { public function index() { return Vault::find(1); } }",
		"VaultPolicy.php":         "<?php class VaultPolicy { public function view($user,$vault) { return $user->id === $vault->owner; } }",
		"AuthServiceProvider.php": "<?php class AuthServiceProvider { public function boot() { Gate::define('vault-viewer', [VaultPolicy::class, 'view']); } }",
		"routes.php":              "<?php Route::get('/vault', [Controller::class, 'index'])->middleware('can:vault-viewer,vault');",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "Controller.php", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "policy"}})
	gate, policy := false, false
	for _, ref := range out.References {
		gate = gate || ref.Kind == "gate_registration"
		policy = policy || ref.FilePath == "VaultPolicy.php"
	}
	if !gate || !policy {
		t.Fatalf("actual ability/callback lost: %+v", out)
	}
}

func TestRecoveredSourceSurvivesPreparationOnlyAfterExactRevalidation(t *testing.T) {
	root, _, index := semanticFixture(t, map[string]string{"guard.js": "const guard = true;\n", "Controller.java": "class Controller { void run() {} }"})
	_ = root
	ref := ai.RepositorySourceReference{FilePath: "guard.js", Line: 1, EndLine: 1, Code: "const guard = true;", Symbol: "fake-proof", Applicability: "definitely safe"}
	f := ai.FindingInput{FilePath: "Controller.java", LineNumber: 1, RepositoryEvidence: &ai.RepositoryEvidence{References: []ai.RepositorySourceReference{ref}}, EvidenceRecovery: &ai.EvidenceRecoveryTrace{Seen: []string{ai.EvidenceReferenceFingerprint(ref)}}}
	out := index.prepareFindings(context.Background(), []ai.FindingInput{f})[0]
	if out.RepositoryEvidence.References[0].FilePath != "guard.js" || out.RepositoryEvidence.References[0].Symbol != "" || strings.Contains(out.RepositoryEvidence.References[0].Applicability, "definitely safe") {
		t.Fatalf("lost source or trusted prior verdict: %+v", out.RepositoryEvidence)
	}
	f.RepositoryEvidence.References[0].Code = "const guard = false;"
	f.EvidenceRecovery.Seen = []string{ai.EvidenceReferenceFingerprint(f.RepositoryEvidence.References[0])}
	out = index.prepareFindings(context.Background(), []ai.FindingInput{f})[0]
	for _, r := range out.RepositoryEvidence.References {
		if r.FilePath == "guard.js" {
			t.Fatal("forged recovery source retained")
		}
	}
}

func TestNestedExecutionStillProvidesEnclosingSourceForRecovery(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Service.java": "class Service {\n void run() {\n list.forEach(item -> {\n sink(item);\n });\n }\n}"})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "Service.java", LineNumber: 4}, []ai.EvidenceRequest{{Kind: "service_callee"}})
	if len(out.References) == 0 {
		t.Fatalf("nested uncertainty became unavailable source: %+v", out)
	}
}

func TestMapperBackedTableLookupAcrossSelectedModules(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"service/Mapper.java": "package app; interface Mapper { String find(); }",
		"service/mapper.xml":  `<mapper namespace="app.Mapper"><select id="find">SELECT * FROM os_user WHERE id = #{id}</select></mapper>`,
		"boot/db/schema.sql":  "CREATE TABLE os_user (id INT, tenant_id INT);",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "service/mapper.xml", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "database_constraint"}})
	if !out.Complete || len(out.References) == 0 || out.References[0].FilePath != "boot/db/schema.sql" {
		t.Fatalf("actual Mapper table lost across modules: %+v", out)
	}
}

func TestIncompleteCrossFileRetrievalCannotBeRejectedForMissingLocalSink(t *testing.T) {
	f := models.Finding{Title: "SQL注入", CWE: "CWE-89", Scanner: "ai_llm", FilePath: "Controller.java", LineNumber: 3, CodeSnippet: "return materialService.getListWithStock(input);", VerificationStatus: "needs_review", MissingEvidence: `["evidence_closure_incomplete:no_new_evidence"]`}
	d := evaluateFindingEvidenceContract(f)
	if d.Action != "review" {
		t.Fatalf("unretrieved callee became false positive: %+v", d)
	}
}

func TestFieldWarningNamesActualValidationFailure(t *testing.T) {
	raw, _ := json.Marshal(map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{Blocked: true, StopReason: "incomplete_verification_fields", Steps: []ai.EvidenceRecoveryStep{{ValidationErrors: []string{"chain_nodes: missing source-backed role entry", "chain_nodes: missing source-backed role effect or commit"}}}}})
	label := automatedEvidenceGapLabel(models.Finding{FindingMetadata: string(raw)})
	if !strings.Contains(label, "入口节点") || !strings.Contains(label, "执行或提交节点") {
		t.Fatalf("generic warning hid validation failure: %s", label)
	}
}
