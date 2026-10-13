package scan

// Regression cases recorded on 2026-09-18 (formerly strategy_0918_test.go).

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestStrategyDoesNotTreatDataLiteralsAsExecutableSinks(t *testing.T) {
	root := t.TempDir()
	fixtures := map[string]string{
		"seed.sql":  `INSERT INTO templates VALUES ('document.write(input); element.innerHTML = value;');`,
		"data.json": `{"sample":"document.write(input);"}`,
		"app.js":    "const example = 'document.write(input)';\n// document.write(untrusted);\nelement.innerHTML = location.hash;\nelement['innerHTML'] = location.hash;\nconst executed = `${document.write(userInput)}`;",
	}
	var files []string
	for name, code := range fixtures {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	findings, _ := discoverSinkCandidatesWithReport(context.Background(), &models.ScanTask{}, root, files)
	xss := 0
	for _, f := range findings {
		if f.CWE != "CWE-79" {
			continue
		}
		xss++
		if f.FilePath != "app.js" || f.LineNumber < 3 || f.LineNumber > 5 {
			t.Fatalf("data/comment became sink: %s:%d", f.FilePath, f.LineNumber)
		}
	}
	if xss != 3 {
		t.Fatalf("real DOM sink lost: %d", xss)
	}
}

func TestStrategyKeepsApplicationHandlersOutOfBrowserLibraryExclusion(t *testing.T) {
	for _, p := range []string{"base/public/UEditor/third-party/video-js/video.js", "static/job/plugins/codemirror/lib/codemirror.js", "doc/javadoc/index.html"} {
		if !isGeneratedOrBundledSourcePath(p) {
			t.Fatal("artifact not classified: " + p)
		}
	}
	for _, p := range []string{"public/UEditor/php/controller.php", "src/components/CodeMirrorEditor.js", "public/custom-upload.js"} {
		if isGeneratedOrBundledSourcePath(p) {
			t.Fatal("application source excluded: " + p)
		}
	}
	if aiAgentSourceFilePriority("doc/db/seed.sql", map[string]int{"doc/db/seed.sql": 0}) >= aiAgentSourceFilePriority("src/PaymentController.java", nil) {
		t.Fatal("seed dump displaces business code")
	}
}

func TestStrategyResponseSuccessIsNotBusinessStateTransition(t *testing.T) {
	for _, line := range []string{"result.setStatus(STATUS_SUCCESS);", "response.setState(DONE);"} {
		if firstLogicBodyLine([]logicLine{{text: line}}, logicStatusEffect) != nil {
			t.Fatal("response treated as business state: " + line)
		}
	}
	for _, line := range []string{`order.setStatus(APPROVED);`, `result.setStatus(STATUS_SUCCESS); order.setStatus(APPROVED);`, `result.setStatus(approvedState);`} {
		if firstLogicBodyLine([]logicLine{{text: line}}, logicStatusEffect) == nil {
			t.Fatal("real state transition lost: " + line)
		}
	}
}

func TestUnresolvedLogicInvariantIsNotAnAutomaticFalsePositive(t *testing.T) {
	f := models.Finding{Title: "对象级授权缺失", Category: "对象级授权缺失", CWE: "CWE-639", Scanner: "logic_semantic", FilePath: "Order.java", LineNumber: 3, CodeSnippet: "orders.delete(id);", Status: "open", VerificationStatus: "needs_review", MissingEvidence: `["local_security_invariant_unresolved"]`}
	got := applyFindingEvidenceContractWithPolicy([]models.Finding{f}, findingEvidencePolicy{AutoRejectUnproven: true, SourceScopeComplete: true})[0]
	if got.VerificationStatus != "needs_review" || got.Status == "false_positive" || got.Status == "confirmed" {
		t.Fatalf("unresolved invariant got an unsupported verdict: %+v", got)
	}
}

func TestModelLookupDoesNotInventDeclarationsFromCommentsOrOtherApps(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/models/notes/Invoice.js":   "// mongoose.model('Invoice', schema);\nconst sample = \"mongoose.model('Invoice', schema)\";",
		"other/src/models/appModels/Invoice.js": `module.exports = mongoose.model('Invoice', schema);`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "model_scope", FilePath: "backend/src/models/Invoice.js", Symbol: "Invoice"}
	if got, ok := r.correctModelDeclaration(context.Background(), q); ok || got.FilePath != q.FilePath {
		t.Fatalf("unrelated/comment model accepted: %+v", got)
	}
}

func TestSourceScopeExclusionsAreVisibleAndDoNotExcludeServerHandlers(t *testing.T) {
	root, files, _ := semanticFixture(t, map[string]string{
		"public/cdn/codemirror/lib/codemirror.js": "function editor() { return 1; }",
		"public/UEditor/php/upload.php":           "<?php function upload($path) { return file_get_contents($path); }",
	})
	inputs, built := buildAgentFileInputsWithReport(root, files, 2048)
	report := aiAgentAuditableInputCoverageReport(root, files, inputs, inputs, built)
	if len(report.PolicyExcludedFiles) != 1 || report.TotalFiles != 1 || report.SelectedFiles != 1 || !report.Complete {
		t.Fatalf("incorrect source scope reporting: %+v", report)
	}
}

func TestLaravelAPIResourceExplainsActualDestructiveAction(t *testing.T) {
	_, _, index := semanticFixture(t, map[string]string{
		"routes/web.php":          "<?php\nRoute::apiResource('vaults', VaultController::class);",
		"app/VaultController.php": "<?php\nclass VaultController { public function create() {} public function store() {} public function update() {} public function destroy() {} }",
	})
	found := false
	for _, b := range index.bindings {
		if b.kind != "laravel_route" {
			continue
		}
		found = strings.Contains(b.applicability, "DELETE -> destroy")
		for _, target := range b.targets {
			if m := index.methods[target]; m != nil && m.name == "create" {
				t.Fatal("API resource invents create route")
			}
		}
	}
	if !found {
		t.Fatal("resource action mapping missing")
	}
}

func TestTypedLookupFollowsDeclaredServiceReceiver(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Controller.java": "class Controller { Service service;\nString run(String name) { return service.search(name); }\n}",
		"Service.java":    "class Service {\nString search(String name) { return name; }\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	got := r.resolve(context.Background(), ai.FindingInput{FilePath: "Controller.java", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "Controller.java", Symbol: "service.search"}})
	if !got.Complete || len(got.References) != 1 || got.References[0].FilePath != "Service.java" {
		t.Fatalf("bound receiver missed: %+v", got)
	}
}

func TestTypedLookupFindsRegisteredModelAndDottedJSImport(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/models/appModels/Invoice.js": `const mongoose = require('mongoose'); module.exports = mongoose.model('Invoice', InvoiceSchema);`,
		"backend/src/app.js":                      `const adminAuth = require('./auth'); app.use('/api', adminAuth.isValidAuthToken);`,
		"backend/src/auth.js":                     `exports.isValidAuthToken = function(req,res,next){next();};`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "backend/src/app.js", LineNumber: 1}
	got := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "database_constraint", FilePath: "backend/src/models/Invoice.js", Symbol: "Invoice"}})
	if !got.Complete || len(got.Feedback) == 0 || len(got.References) != 1 || !strings.Contains(got.References[0].FilePath, "appModels/Invoice.js") {
		t.Fatalf("real model registry missed: %+v", got)
	}
	got = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: f.FilePath, Symbol: "adminAuth.isValidAuthToken"}})
	if !got.Complete || len(got.References) != 2 || got.References[0].FilePath != "backend/src/app.js" || got.References[1].FilePath != "backend/src/auth.js" {
		t.Fatalf("dotted import missed: %+v", got)
	}
}

func TestTypedLookupGateAbilityAndPlaceholder(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/Providers/AuthServiceProvider.php": "<?php\nclass AuthServiceProvider { public function boot() { Gate::define('contact-owner', function ($user, $contact) { return $contact->user_id === $user->id; }); } }",
		"routes/web.php":                        "<?php\nRoute::middleware('can:contact-owner,vault,contact')->group(function () {});",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	got := r.resolve(context.Background(), ai.FindingInput{FilePath: "routes/web.php", LineNumber: 2}, []ai.EvidenceRequest{{Kind: "route_middleware", FilePath: "routes/web.php", Symbol: "can:contact-owner,vault,contact"}})
	found := false
	for _, ref := range got.References {
		found = found || ref.Kind == "gate_registration"
	}
	if !found {
		t.Fatalf("Gate registration missed: %+v", got)
	}
	q := r.canonicalEvidenceRequest(ai.EvidenceRequest{Kind: "source", FilePath: "unknown", Symbol: "rules()"})
	if q.FilePath != "" || q.Symbol != "rules" {
		t.Fatalf("placeholder normalization: %+v", q)
	}
}
