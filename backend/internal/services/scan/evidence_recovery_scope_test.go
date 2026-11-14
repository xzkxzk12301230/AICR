package scan

// Regression cases recorded on 2026-09-21 (formerly evidence_scope_0921_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestRecoveryLineRequestDoesNotReadFileHead(t *testing.T) {
	code := strings.Repeat("// unrelated\n", 5500)
	root, files, index := semanticFixture(t, map[string]string{"translate.js": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: "translate.js", Line: 5484}})
	if !out.Complete || len(out.Continuations) > 0 || len(out.References) == 0 {
		t.Fatalf("bounded lookup not complete: %+v", out)
	}
	for _, ref := range out.References {
		if ref.Line < 5400 {
			t.Fatalf("restarted at file header: %+v", ref)
		}
	}
}

func TestRecoveryContinuationPreservesIntervalAndDoesNotCrawlImports(t *testing.T) {
	code := "require('./unrelated');\n" + strings.Repeat("// selected\n", 1200)
	root, files, index := semanticFixture(t, map[string]string{"app.js": code, "unrelated.js": "const unrelated = true;"})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	// Longer than one lookup's eight 60-line pages (201-680).
	q := []ai.EvidenceRequest{{Kind: "source", FilePath: "app.js", Line: 201, EndLine: 1000}}
	out := r.resolve(context.Background(), f, q)
	if out.Complete || len(out.Continuations) != 6 || out.Continuations[0].Line != 681 || out.Continuations[5].EndLine != 1000 {
		t.Fatalf("scope lost: %+v", out)
	}
	for _, ref := range out.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	out = r.resolve(context.Background(), f, out.Continuations)
	if !out.Complete || len(out.References) == 0 {
		t.Fatalf("tail incomplete: %+v", out)
	}
	for _, ref := range out.References {
		if ref.FilePath != "app.js" || ref.Line < 681 || ref.EndLine > 1000 {
			t.Fatalf("scope expanded/replayed: %+v", ref)
		}
	}
}

func TestMissingSecurityPathDoesNotReadUnrelatedControllers(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/main/java/app/AController.java": "class AController {\n" + strings.Repeat("// unrelated\n", 800) + "}",
		"erp/src/main/java/app/Target.java":      "class Target { void run() {} }",
		"erp/src/main/resources/application.yml": "security:\n  enabled: true\n" + strings.Repeat("# unrelated\n", 800),
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "erp/src/main/java/app/Target.java"}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "erp/src/main/java/app/SecurityConfig.java"}})
	if out.Complete {
		t.Fatal("missing path treated as resolved")
	}
	if len(out.Continuations) != 0 {
		t.Fatalf("inventory expanded into whole files: %+v", out.Continuations)
	}
	for _, ref := range out.References {
		if strings.Contains(ref.FilePath, "AController") || ref.EndLine > 101 {
			t.Fatalf("unrelated source amplification: %+v", ref)
		}
	}
}

func TestMongooseExistingPathAndCaseCorrection(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/models/appModels/Invoice.js": `module.exports=mongoose.model('Invoice',new Schema({owner:String}));`,
		"backend/src/auth/index.js":               `module.exports = function auth() {};`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, q := range []ai.EvidenceRequest{
		{Kind: "database_constraint", FilePath: "backend/src/models/appModels/Invoice.js", Symbol: "Invoice", Line: 1},
		{Kind: "database_constraint", FilePath: "backend/src/models/invoice.js", Symbol: "invoice"},
		{Kind: "global_auth_config", FilePath: "backend/src/auth"},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
		if !out.Complete || len(out.References) == 0 {
			t.Fatalf("real declaration unresolved: %+v => %+v", q, out)
		}
	}
	// A wrong named registration must remain unresolved even when a file exists.
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "database_constraint", FilePath: "backend/src/models/appModels/Invoice.js", Symbol: "Payment"}})
	if out.Complete {
		t.Fatal("unrelated existing schema silently substituted")
	}
}

func TestGateAbilityRequestIsNotAMethod(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/Providers/AuthServiceProvider.php": `<?php class AuthServiceProvider { function boot() { Gate::define('vault-editor', [VaultPolicy::class, 'edit']); } }`})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"can:vault-editor,vault", `Gate::define('vault-editor')`, `App\Policies\VaultPolicy#vault-editor`} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "policy", Symbol: symbol}})
		if !out.Complete || len(out.References) == 0 {
			t.Fatalf("Gate lookup %s: %+v", symbol, out)
		}
	}
}

func TestJavascriptNamedEvidenceAfterFileHeader(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"guard.js": strings.Repeat("// prefix\n", 550) + "function isAllowed(user) {\n return user.id === 1;\n}\n"})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "guard.js", Symbol: "isAllowed"}})
	if !out.Complete || len(out.References) != 1 || out.References[0].Line != 551 || !strings.Contains(out.References[0].Code, "user.id") {
		t.Fatalf("actual JS declaration lost: %+v", out)
	}
}

func TestMissingMiddlewareShowsActualVendorRegistrationWithoutClosingGap(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/Http/Kernel.php": `<?php namespace App\Http; use Laravel\Sanctum\Http\Middleware\CheckAbilities; class Kernel { protected $aliases = ['abilities' => CheckAbilities::class]; }`})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "app/Http/Middleware/CheckAbilities.php", Symbol: "CheckAbilities"}})
	if out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Symbol, `Laravel\Sanctum`) {
		t.Fatalf("registration missing or treated as implementation: %+v", out)
	}
}
