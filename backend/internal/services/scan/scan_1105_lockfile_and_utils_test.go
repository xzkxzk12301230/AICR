package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1105LockFileFirewallBlocksPagingAndExtractsJSONTree(t *testing.T) {
	composerLockContent := `{
  "_readme": ["This file locks the dependencies of your project to a known state"],
  "content-hash": "1234567890abcdef",
  "packages": [
    {
      "name": "league/commonmark",
      "version": "2.4.0",
      "require": {
        "php": "^7.4 || ^8.0"
      },
      "description": "Markdown parser for PHP"
    },
    {
      "name": "monolog/monolog",
      "version": "2.9.2",
      "require": {
        "php": ">=7.2"
      },
      "description": "Logging for PHP"
    }
  ],
  "packages-dev": [
    {
      "name": "phpunit/phpunit",
      "version": "9.6.10",
      "description": "Testing framework"
    }
  ]
}`
	root, files, index := semanticFixture(t, map[string]string{
		"composer.lock": composerLockContent,
		"app/User.php":  "<?php class User {}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)

	// Test 1: Full lockfile request -> Host extracts JSON tree, forbids raw paging, returns complete = true
	q := ai.EvidenceRequest{Kind: "source", FilePath: "composer.lock"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !out.Complete || len(out.Continuations) != 0 {
		t.Fatalf("expected lockfile firewall to complete in single round without continuations: %+v", out)
	}
	if len(out.References) == 0 || out.References[0].Kind != "dependency_lock_facts" {
		t.Fatalf("expected dependency_lock_facts reference: %+v", out.References)
	}
	code := out.References[0].Code
	if !strings.Contains(code, "league/commonmark") || !strings.Contains(code, "2.4.0") || !strings.Contains(code, "monolog/monolog") {
		t.Fatalf("JSON tree missing expected packages: %s", code)
	}

	// Test 2: Targeted symbol request on lockfile -> Host extracts specific package JSON
	qTargeted := ai.EvidenceRequest{Kind: "source", FilePath: "composer.lock", Symbol: "league/commonmark"}
	outTargeted := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{qTargeted})
	if !outTargeted.Complete || len(outTargeted.Continuations) != 0 {
		t.Fatalf("targeted package lookup failed: %+v", outTargeted)
	}
	if len(outTargeted.References) == 0 || !strings.Contains(outTargeted.References[0].Code, "Markdown parser for PHP") {
		t.Fatalf("targeted package definition missing details: %+v", outTargeted.References)
	}
}

func TestScan1105UtilityCallerAffinityConvergence(t *testing.T) {
	sources := map[string]string{
		"app/util/FileUtil.java":   "package app.util; public class FileUtil { public static void read(String path) {} }",
		"app/OrderController.java": "package app; import app.util.FileUtil; public class OrderController { public void handleOrder(String f) { FileUtil.read(f); } }",
	}
	for i := 0; i < 15; i++ {
		sources[fmt.Sprintf("app/OtherController%d.java", i)] = fmt.Sprintf("package app; import app.util.FileUtil; public class OtherController%d { public void process(String f) { FileUtil.read(f); } }", i)
	}
	root, files, index := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, index)

	q := ai.EvidenceRequest{Kind: "callers", FilePath: "app/util/FileUtil.java", Symbol: "app.util.FileUtil#read"}

	// Case 1: Finding has affinity with OrderController -> strictly binds to OrderController only!
	findingWithAffinity := ai.FindingInput{
		FilePath: "app/OrderController.java",
		DataFlow: "OrderController.java:2 -> FileUtil.read",
	}
	outAffinity := r.resolve(context.Background(), findingWithAffinity, []ai.EvidenceRequest{q})
	if len(outAffinity.References) != 1 || outAffinity.References[0].FilePath != "app/OrderController.java" {
		t.Fatalf("expected affinity to converge strictly to OrderController, got: %+v", outAffinity.References)
	}

	// Case 2: Finding has no prior affinity (isolated utility finding) -> capped at max 3 callers!
	isolatedFinding := ai.FindingInput{
		FilePath: "app/util/FileUtil.java",
	}
	outIsolated := r.resolve(context.Background(), isolatedFinding, []ai.EvidenceRequest{q})
	if len(outIsolated.References) > 3 {
		t.Fatalf("expected utility callers to be capped at <= 3, got: %d", len(outIsolated.References))
	}
}
