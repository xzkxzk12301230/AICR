package scan

// Regression cases recorded on 2026-09-11 (formerly evidence_lookup_regression_20260911_test.go).

import (
	"context"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"strings"
	"testing"
)

func TestLookupResourceRouteByActualAction(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"routes/api.php": `<?php use App\Http\Controllers\VaultController; Route::apiResource('vaults', VaultController::class);`,
		"app/Http/Controllers/VaultController.php": `<?php namespace App\Http\Controllers; class VaultController { public function destroy() { return true; } }`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "laravel_route", FilePath: "routes/api.php", Line: 1, Symbol: `App\Http\Controllers\VaultController#destroy`}})
	found := false
	for _, ref := range out.References {
		found = found || ref.Kind == "laravel_route" && strings.Contains(ref.Code, "apiResource")
	}
	if !out.Complete || !found {
		t.Fatalf("resource action unresolved: %+v", out)
	}
}

func TestLookupQuotaAndSelectedMigrationDirectory(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/Helpers/StorageHelper.php":        `<?php class StorageHelper { public function check() { return File::sum('size') < $account->storage_limit_in_mb; } }`,
		"database/migrations/create_files.php": `<?php Schema::create('files', function($table) { $table->integer('size'); });`,
		"database/migrations/create_users.php": `<?php Schema::create('users', function($table) { $table->string('name'); });`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, req := range []ai.EvidenceRequest{{Kind: "quota_usage_point"}, {Kind: "database_constraint", FilePath: "database/migrations/", Symbol: "files.size"}} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{req})
		if !out.Complete || len(out.References) != 1 {
			t.Fatalf("targeted lookup failed: %+v", out)
		}
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "database_constraint", FilePath: "../private", Symbol: "files.size"}})
	if out.Complete || len(out.References) > 0 {
		t.Fatal("directory lookup escaped scan selection")
	}
}

func TestQuotaLookupFindsAggregationBeyondFileHeader(t *testing.T) {
	code := "<?php\n" + strings.Repeat("// unrelated header\n", 250) + "class FileHelper {\n public function total() {\n return File::sum('size');\n }\n}\n"
	root, files, index := semanticFixture(t, map[string]string{"app/FileHelper.php": code})
	out := newRepositoryEvidenceResolver(root, files, index).resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "quota_usage_point"}})
	if !out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Code, "sum('size')") || out.References[0].Line <= 240 {
		t.Fatalf("aggregation lost to header or same-file limit assumption: %+v", out)
	}
}

func TestCodeSagRejectsNeighbourOnlyDossier(t *testing.T) {
	f := models.Finding{FilePath: "Service.java", LineNumber: 67, Title: "SQL 注入", CWE: "CWE-89", FunctionName: "simpleQuery"}
	e := codeSagEvent{ID: "escaped", Kind: "sink", FilePath: "Service.java", LineStart: 59, RiskTypes: []string{"sql_injection"}}
	d := codeSagDossier{RelatedEvents: []codeSagEvent{e}, Sinks: []codeSagEvent{e}}
	if scoreCodeSagDossier(f, f.FilePath, d) >= 0 {
		t.Fatal("neighbour's SQL method selected")
	}
	e.LineStart = 67
	d.RelatedEvents = []codeSagEvent{e}
	d.Sinks = []codeSagEvent{e}
	if scoreCodeSagDossier(f, f.FilePath, d) < 3 {
		t.Fatal("actual finding location lost")
	}
}

func TestCodeSagSQLSiblingRouteRegression(t *testing.T) {
	service := `class Service {
 String prepared(String name) {
  return jdbcTemplate.queryForList("SELECT * FROM customers WHERE name=?", name);
 }
 String escaped(String name) {
  String query = "SELECT * FROM customers WHERE name='" + escape(name);
  return jdbcTemplate.queryForList(query);
 }
 String simple(String name) {
  String query = "SELECT * FROM customers WHERE name='" + name;
  return jdbcTemplate.queryForList(query);
 }
}`
	root, _, index := semanticFixture(t, map[string]string{
		"Service.java": service,
		"Controller.java": `class Controller {
 private Service service;
 @PostMapping("escaped")
 public String escaped(@RequestParam String name) {return service.escaped(name);}
 @PostMapping("simple")
 public String simple(@RequestParam String name) {return service.simple(name);}
}`,
	})
	graph, err := buildCodeSagGraphContext(context.Background(), root, 100, 4, nil, nil, index)
	if err != nil {
		t.Fatal(err)
	}
	f := models.Finding{FilePath: "Service.java", LineNumber: 10, FunctionName: "simple", Title: "SQL 注入", CWE: "CWE-89"}
	d, ok := bestCodeSagDossier(graph, f, f.FilePath)
	if !ok || d.Entry == nil {
		for _, e := range graph.Events {
			t.Logf("event %s %s %d %s scope=%s", e.Kind, e.FilePath, e.LineStart, e.Label, e.Metadata["semantic_scope"])
		}
		t.Fatalf("missing source-anchored dossier: ok=%v relations=%d", ok, len(graph.Relations))
	}
	if strings.Contains(d.Entry.Metadata["semantic_scope"], "escaped") {
		t.Fatalf("wrong sibling entry: %+v", d.Entry)
	}
}
