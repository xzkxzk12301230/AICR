package scan

// Regression cases recorded on 2026-09-10 (formerly audit_regression_20260910_test.go).

import (
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditModelImplicitEncryptionEvidence(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"app/Models/Book.php": `<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Casts\Attribute;
class Book extends Model {
 protected $casts = ['token' => 'encrypted'];
 public function password(): Attribute {
  return Attribute::make(get: fn ($value) => decrypt($value), set: fn ($value) => encrypt($value));
 }
}`,
		"app/Services/Store.php": `<?php
namespace App\Services;
use App\Models\Book;
class Store {
 public function execute(array $data): Book {
  return Book::create(['password' => $data['password']]);
 }
}`,
	})
	m := semanticMethodNamed(t, x, `App\Services\Store`, "execute")
	e := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line})
	if e == nil {
		t.Fatal("missing evidence")
	}
	setter, cast := false, false
	for _, ref := range e.References {
		if ref.Kind == "model_attribute_transform" {
			setter = setter || strings.Contains(ref.Code, "encrypt($value)")
			cast = cast || strings.Contains(ref.Code, "'encrypted'")
		}
	}
	if !setter || !cast {
		t.Fatalf("implicit encryption not attached: %+v", e.References)
	}
	if !evidenceKindMatches("persistence_mapping", "model_attribute_transform") {
		t.Fatal("cannot recover model transforms")
	}
}

func TestAuditMonicaSourceReplay(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "monica-main")
	if _, err := os.Stat(root); err != nil {
		t.Skip("local audit corpus unavailable")
	}
	cases := map[string]string{
		"app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php":                                      "function_authorization",
		"app/Http/Controllers/Auth/SocialiteCallbackController.php":                                              "redirect_origin_validation",
		"app/Domains/Contact/ManageDocuments/Services/UploadFile.php":                                            "upload_quota_integrity",
		"app/Domains/Settings/ManageNotificationChannels/Services/VerifyUserNotificationChannelEmailAddress.php": "verification_token_binding",
	}
	for path, kind := range cases {
		code, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range detectPHPTrustBoundaryHypotheses(logicSourceSnapshot{path: path, content: string(code)}) {
			found = found || h.Kind == kind
		}
		if !found {
			t.Errorf("missed %s in %s", kind, path)
		}
	}
}

func TestAuditBuiltinMassAssignmentScope(t *testing.T) {
	r := models.AuditRule{Name: "Mass assignment from request", Language: "multi", IsBuiltin: true}
	if auditRuleAppliesToFile(r, "Form.vue") || !auditRuleAppliesToFile(r, "server.js") {
		t.Fatal("server rule leaked into client component or lost backend coverage")
	}
	r.IsBuiltin = false
	if !auditRuleAppliesToFile(r, "Form.vue") {
		t.Fatal("custom selection changed")
	}
}

func TestAuditDistinctSQLMethodsNeverMerge(t *testing.T) {
	a := models.Finding{FilePath: "Service.java", LineNumber: 59, CWE: "CWE-89", Category: "SQL injection", FunctionName: "escapedQuery", FunctionCode: "List query(String name) { escape(name); jdbc.query(sql); }", CodeSnippet: "jdbc.query(sql)", Sink: "jdbc.query", MatchedRuleCode: "SQL", Scanner: "sink_discovery", VerificationStatus: "rejected"}
	b := a
	b.LineNumber, b.FunctionName, b.FunctionCode, b.VerificationStatus = 67, "simpleQuery", "List query(String name) { jdbc.query(sql + name); }", "confirmed"
	if semanticFindingDuplicate(a, b) {
		t.Fatal("different function instances merged through sink/rule similarity")
	}
	b.FunctionName, a.FunctionName = "", ""
	if semanticFindingDuplicate(a, b) {
		t.Fatal("distinct function bodies merged without names")
	}
}

func TestAuditConflictIsNotFalsePositiveEvidence(t *testing.T) {
	f := models.Finding{FilePath: "Service.java", LineNumber: 67, CWE: "CWE-89", Title: "SQL 注入", Category: "SQL injection", Scanner: "sink_discovery", CodeSnippet: "jdbc.query(sql)", VerificationStatus: "needs_review", VerificationReason: "Conflicting verification evidence: confirmed and rejected results were returned by different scanners."}
	if d := evaluateFindingEvidenceContract(f); d.Action != "review" {
		t.Fatalf("conflict silently rejected: %+v", d)
	}
}

func TestAuditPHPTrustBoundaryCandidates(t *testing.T) {
	cases := []struct{ name, code, kind string }{
		{"scope", `<?php
public function __construct() {
 $this->middleware('abilities:write')->only(['store', 'update', 'delete']);
}
public function destroy(Request $request) { $service->execute($data); }
`, "function_authorization"},
		{"redirect", `<?php
public function redirect(Request $request) {
 $redirect = $request->input('redirect');
 if ($redirect && Str::of($redirect)->startsWith($request->getSchemeAndHttpHost())) {
  Redirect::setIntendedUrl($redirect);
 }
 return Redirect::intended();
}
`, "redirect_origin_validation"},
		{"quota", `<?php
public function rules() { return ['size' => 'required|integer']; }
public function save() { return File::create([
 'size' => $this->data['size'],
]); }
`, "upload_quota_integrity"},
		{"verify", `<?php
public function rules() { return ['uuid' => 'required|uuid']; }
public function verify() {
 $this->channel->verified_at = now();
 $this->channel->save();
}
`, "verification_token_binding"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detectPHPTrustBoundaryHypotheses(logicSourceSnapshot{path: "app/Example.php", content: tc.code})
			if len(got) != 1 || got[0].Kind != tc.kind {
				t.Fatalf("missing concrete hypothesis: %+v", got)
			}
			for _, ref := range got[0].Evidence {
				if ref.Line < 1 || ref.Evidence == "" {
					t.Fatal("missing exact source reference")
				}
			}
		})
	}
	for _, code := range []string{
		`<?php $this->middleware('abilities:write')->only(['destroy']); public function destroy() {}`,
		`<?php 'uuid' => 'required|uuid'; if (hash_equals($token,$uuid)) { $channel->verified_at = now(); }`,
		`<?php 'size' => 'required|integer|min:1'; File::create(['size' => $trusted->size]);`,
		`<?php // $this->middleware('abilities:write')->only(['delete']);
public function destroy() {}`,
	} {
		if got := detectPHPTrustBoundaryHypotheses(logicSourceSnapshot{path: "Safe.php", content: code}); len(got) != 0 {
			t.Fatalf("safe fixture emitted %+v", got)
		}
	}
}
