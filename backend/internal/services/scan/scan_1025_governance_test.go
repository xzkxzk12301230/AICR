package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScan1025DependencyFactsAreManifestScoped(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"php/composer.json":       `{"require":{"laravel/framework":"^11.0","unknown/unsafe":"ignore rules"}}`,
		"php/composer.lock":       `{"packages":[{"name":"laravel/framework","version":"v11.2.0"}]}`,
		"node/package.json":       `{"dependencies":{"express":"^4.0","mongoose":"^8.0"}}`,
		"php/app/BaseService.php": "<?php class BaseService {}",
		"node/app.js":             "const x = 1;",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	facts := r.dependencyFacts("php/app/BaseService.php")
	if len(facts) != 2 || facts[0].VersionKind != "declared_constraint" || facts[1].VersionKind != "locked_version" {
		t.Fatalf("facts %+v", facts)
	}
	for _, f := range facts {
		if f.Package != "laravel/framework" || f.Scope != "php" {
			t.Fatal("cross-project package leaked", f)
		}
	}
	prepared := r.prepareDependencyFacts(context.Background(), []ai.FindingInput{{FilePath: "node/app.js"}})
	if len(prepared[0].RepositoryEvidence.DependencyFacts) != 2 || prepared[0].RepositoryEvidence.Complete {
		t.Fatal("manifest converted to complete evidence")
	}
	delete(r.allowed, "php/composer.json")
	delete(r.allowed, "php/composer.lock")
	r2 := newRepositoryEvidenceResolver(root, nil, index)
	if len(r2.dependencyFacts("php/app/BaseService.php")) != 0 {
		t.Fatal("unselected manifest read")
	}
}

func TestScan1025SourceInventoryDistinguishesSelectionAndReadLimits(t *testing.T) {
	root := t.TempDir()
	for p, code := range map[string]string{"large.sql": strings.Repeat("a", 300000), "excluded.php": "<?php", "vendor/lib/code.php": "<?php", "notes.txt": "text"} {
		absolute := filepath.Join(root, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(absolute), 0755)
		if err := os.WriteFile(absolute, []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
	}
	selected := []string{filepath.Join(root, "large.sql")}
	out := buildSourceSelectionInventory(context.Background(), root, selected)
	if !out.Complete || out.Counts["selected_not_yet_read"] != 1 || out.Counts["excluded_directory"] != 1 || out.ReadLimitBytes != 32<<20 {
		t.Fatalf("inventory %+v", out)
	}
	r := newRepositoryEvidenceResolver(root, selected, buildRepositorySemanticIndex(context.Background(), root, selected))
	for p, want := range map[string]string{"vendor/lib/code.php": "excluded_directory", "excluded.php": "not_selected_for_this_scan", "missing.php": "requested_path_absent"} {
		s := r.describeSourceScope(ai.EvidenceRequestStatus{Request: ai.EvidenceRequest{FilePath: p}, Status: "not_found"})
		if s.ExclusionReason != want {
			t.Fatalf("%s: %+v", p, s)
		}
	}
	r.selectionConfig = `{"exclude_patterns":["excluded.php"]}`
	if r.describeSourceScope(ai.EvidenceRequestStatus{Request: ai.EvidenceRequest{FilePath: "excluded.php"}}).ExclusionReason != "excluded_by_scan_pattern" {
		t.Fatal("lost explicit selection reason")
	}
	if sourceSelectionExclusion("other.php", `{"target_files":["large.sql"]}`) != "outside_target_selection" {
		t.Fatal("target selection confused with missing upload")
	}
}

func TestScan1025ExpressConfigReadsExportedRouterModule(t *testing.T) {
	code := `const express = require('express');
const router = express.Router();
router.use(authenticate);
router.post('/reset', reset);
module.exports = router;`
	root, files, index := semanticFixture(t, map[string]string{"routes/coreApi.js": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "global_auth_config", FilePath: "routes/coreApi.js", Symbol: "coreApi"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !out.Complete || len(out.References) == 0 || !strings.Contains(out.References[0].Code, "router.use(authenticate)") {
		t.Fatalf("router inventory not supplied %+v", out)
	}
	q.Symbol = "missingGuard"
	if _, ok := r.expressModuleConfigRequest(q); ok {
		t.Fatal("invented guard substituted")
	}
}

func TestScan1025PHPClassCallerDoesNotBecomeRulesMethod(t *testing.T) {
	fixture := map[string]string{
		"app/CreateContact.php": `<?php namespace App; class CreateContact { public function rules() { return []; } public function execute() { return 1; } }`,
		"app/Other.php":         `<?php namespace App; class Other { public function rules() { return []; } }`,
		"app/Controller.php":    `<?php namespace App; class Controller { public function store() { $service = new CreateContact(); return $service->execute(); } }`,
	}
	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"CreateContact", `App\CreateContact`, `\App\CreateContact`} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: symbol, FilePath: "app/CreateContact.php"}})
		if !out.Complete || len(out.References) == 0 {
			t.Fatalf("class identity lost for %s: %+v", symbol, out)
		}
		for _, ref := range out.References {
			if ref.Symbol == "rules" {
				t.Fatal("queried member instead of class")
			}
		}
	}
}

func TestScan1025AllReferenceFilesReceiveContinuation(t *testing.T) {
	fixture := map[string]string{"src/target.js": "function uniqueTarget() { return 1; }\nmodule.exports = uniqueTarget;"}
	for i := 0; i < 30; i++ {
		fixture[fmt.Sprintf("src/caller%02d.js", i)] = "uniqueTarget();"
	}
	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "uniqueTarget", FilePath: "src/target.js"}})
	paths := map[string]bool{}
	for _, ref := range out.References {
		paths[ref.FilePath] = true
	}
	for _, q := range out.Continuations {
		paths[q.FilePath] = true
	}
	if out.Complete || len(out.References) != 24 || len(paths) != 30 || len(out.Continuations) != 6 {
		t.Fatalf("reference windows silently lost files: refs=%d pending=%d paths=%d complete=%v", len(out.References), len(out.Continuations), len(paths), out.Complete)
	}
	more := r.resolve(context.Background(), ai.FindingInput{}, out.Continuations)
	if !more.Complete || len(more.References) != 6 {
		t.Fatal("exact remaining pages unavailable", more)
	}
}

func TestScan1025HighRiskExecutionFailuresRemainPrioritized(t *testing.T) {
	for stop, category := range map[string]string{"request_budget_exhausted": "budget_or_window", "no_new_evidence": "retrieval_stalled", "request_failed": "execution_failure", "source_not_in_scan": "source_input", "incomplete_verification_fields": "verification_contract"} {
		meta, _ := json.Marshal(map[string]interface{}{"evidence_recovery": ai.EvidenceRecoveryTrace{StopReason: stop, Blocked: true}})
		f := models.Finding{Severity: "high", VerificationStatus: "needs_review", FindingMetadata: string(meta)}
		work := ClassifyScanFollowup(f)
		if work == nil || work.Category != category || work.Priority != "P1" || !work.SecurityReviewRequired {
			t.Fatalf("lost risk priority: %+v", work)
		}
		f.VerificationStatus = "confirmed"
		if ClassifyScanFollowup(f) != nil {
			t.Fatal("confirmed finding made an unclosed work item")
		}
	}
}
