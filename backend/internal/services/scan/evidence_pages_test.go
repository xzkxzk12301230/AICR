package scan

// Regression cases recorded on 2026-09-18 (formerly evidence_progress_0918_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestEvidencePagesAdvancePastHeadersAndTrackRemainingScope(t *testing.T) {
	code := strings.Repeat("// configuration\n", 500) + "const finalGuard = true;"
	root, files, index := semanticFixture(t, map[string]string{"app.js": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "app.js", EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	q := []ai.EvidenceRequest{{Kind: "source", FilePath: "app.js"}}
	last, complete := 0, false
	for round := 0; round < 3; round++ {
		out := r.resolve(context.Background(), f, q)
		if round == 0 && out.Complete {
			t.Fatal("file header pretended to cover complete source")
		}
		for _, ref := range out.References {
			if ref.Line <= last || ref.Truncated {
				t.Fatalf("page replay/truncation: %+v", ref)
			}
			last = ref.EndLine
			f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
		}
		complete = out.Complete
	}
	if !complete || last != 501 {
		t.Fatalf("tail lost: last=%d complete=%v", last, complete)
	}
}

func TestInheritedEvidenceAndMismatchedExistingDeclarationPath(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Service.php":    `<?php namespace App; class Service { public function validatePermission() { return $this->user->id; } }`,
		"UploadFile.php": `<?php namespace App; class UploadFile extends Service { public function execute() { return $this->validatePermission(); } }`,
		"routes.php":     `<?php Route::get('/upload', 'UploadFile');`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "UploadFile.php", Symbol: `App\UploadFile#validatePermission`}})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "Service.php" {
		t.Fatalf("inherited guard lost: %+v", out)
	}
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "routes.php", Symbol: `App\Service`}})
	if !out.Complete || len(out.References) == 0 || out.References[0].FilePath != "Service.php" {
		t.Fatalf("class interpreted as route-local function: %+v", out)
	}
}

func TestDatabaseLookupFindsRealDDLNotEveryMigration(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/db/schema.sql":    "CREATE TABLE other(id INT);\nCREATE TABLE `jsh_supplier` (id INT, tenant_id INT, UNIQUE(id, tenant_id));\nINSERT INTO other VALUES(1);\n-- CREATE TABLE jsh_supplier (fake INT);",
		"erp/src/Service.java": "class Service { void update() {} }",
		"other/db/schema.sql":  "CREATE TABLE jsh_supplier (id INT);",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "erp/src/Service.java"}, []ai.EvidenceRequest{{Kind: "database_constraint", FilePath: "erp/src/db/migration", Symbol: "jsh_supplier.tenant_id"}})
	if !out.Complete || len(out.References) != 1 || out.References[0].Line != 2 || !strings.Contains(out.References[0].Code, "UNIQUE") {
		t.Fatalf("DDL lookup not scoped: %+v", out)
	}
}

func TestMapperRequestFollowsNamespaceAcrossInterfaceAndXML(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Mapper.java": "package app; interface Mapper { String find(String id); }",
		"mapper.xml":  `<mapper namespace="app.Mapper"><select id="find">SELECT * FROM orders WHERE id = #{id}</select></mapper>`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "mapper_query", FilePath: "Mapper.java", Symbol: "app.Mapper#find"}})
	found := false
	for _, ref := range out.References {
		found = found || ref.Kind == "mybatis_statement"
	}
	if !out.Complete || !found {
		t.Fatalf("Mapper Java path hid its XML statement: %+v", out)
	}
}

func TestJSFactoryExportsRegistryAndActualEntryPoint(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/package.json":                    `{}`,
		"backend/src/app.js":                      `const adminAuth=require('./auth'); app.use('/api', adminAuth.isValidAuthToken);`,
		"backend/src/auth/index.js":               `const factory=require('./factory'); module.exports=factory('Admin');`,
		"backend/src/auth/factory.js":             `const isValidAuthToken=require('./isValidAuthToken'); module.exports=(model)=>({isValidAuthToken});`,
		"backend/src/auth/isValidAuthToken.js":    `const isValidAuthToken=(req,res,next)=>{next();}; module.exports=isValidAuthToken;`,
		"backend/src/controllers/create.js":       `const mongoose=require('mongoose'); const Invoice=mongoose.model('Invoice'); module.exports=(req)=>Invoice.create(req.body);`,
		"backend/src/models/appModels/Invoice.js": `module.exports=mongoose.model('Invoice',new Schema({owner:String}));`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "backend/src/controllers/create.js"}
	for _, q := range []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "backend/src/auth/index.js", Symbol: "adminAuth.isValidAuthToken"}, {Kind: "global_auth_config"}, {Kind: "database_constraint"}} {
		out := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
		want := "isValidAuthToken.js"
		if q.Symbol == "" {
			want = "src/app.js"
			if q.Kind == "database_constraint" {
				want = "models/appModels/Invoice.js"
			}
		}
		found := false
		for _, ref := range out.References {
			found = found || strings.HasSuffix(ref.FilePath, want)
		}
		if !found || !out.Complete {
			t.Fatalf("missing %s: %+v", want, out)
		}
	}
}
