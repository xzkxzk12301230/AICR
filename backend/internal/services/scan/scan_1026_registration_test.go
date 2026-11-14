package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1026DiscoversActualNamedGateRegistration(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		// The registration body is the actual 1026 monica checkpoint source.
		"monica/app/Providers/AuthServiceProvider.php": `<?php
class AuthServiceProvider {
    public function boot() {
        Gate::define('vault-viewer', function (User $user, $vault): bool {
            return $user->vaults()
                ->wherePivotIn('vault_id', [static::id($vault)])
                ->exists();
        });
        Gate::before(function ($user) { return null; });
        Gate::define($dynamicAbility, function () { return true; });
    }
}`,
		"other/app/Providers/AuthServiceProvider.php": `<?php Gate::define('vault-viewer', function () { return true; });`,
		"monica/app/Controller.php": `<?php // Gate::define('comment-owner', function () {});
class Controller { function run() { Gate::authorize('vault-viewer'); } }`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"vault-viewer", "can:vault-viewer", "Gate::define"} {
		targets, gaps := r.discoverEvidenceTargets(context.Background(), ai.EvidenceRequest{Kind: "search_declarations", FilePath: "monica/app", Symbol: symbol})
		if len(gaps) != 0 || len(targets) != 1 || targets[0].FilePath != "monica/app/Providers/AuthServiceProvider.php" {
			t.Fatalf("real registration rejected or scope escaped: %s %+v %v", symbol, targets, gaps)
		}
		out := r.resolve(context.Background(), ai.FindingInput{}, targets)
		if !out.Complete || len(out.References) == 0 || !strings.Contains(out.References[0].Code, "wherePivotIn") {
			t.Fatalf("inventory did not lead to exact registration source: %+v", out)
		}
	}
	for _, q := range []ai.EvidenceRequest{
		{Kind: "search_declarations", FilePath: "monica/app/Controller.php", Symbol: "vault-viewer"},
		{Kind: "search_declarations", FilePath: "monica/app", Symbol: "comment-owner"},
		{Kind: "search_declarations", FilePath: "monica/app", Symbol: "dynamicAbility"},
		{Kind: "search_declarations", FilePath: "monica/app", Symbol: "[a-z]+"},
	} {
		targets, gaps := r.discoverEvidenceTargets(context.Background(), q)
		if len(targets) != 0 || len(gaps) == 0 {
			t.Fatalf("call/comment/dynamic name/regex became a declaration: %+v %+v", q, targets)
		}
	}
}

func TestScan1026DeclarationLabelsKeepExactScopeAndWindow(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/Models/QuickFact.php": "<?php class QuickFact {}",
		"other/QuickFact.php":      "<?php class QuickFact {}",
		"app/bootstrap/app.php":    "<?php $middleware->alias(['two-factor' => TwoFactorMiddleware::class]);",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"class QuickFact", "two-factor"} {
		targets, gaps := r.discoverEvidenceTargets(context.Background(), ai.EvidenceRequest{Kind: "search_declarations", FilePath: "app", Symbol: symbol})
		if len(targets) != 1 || len(gaps) != 0 || !strings.HasPrefix(targets[0].FilePath, "app/") {
			t.Fatalf("literal declaration label was rejected or escaped its scope: %s %+v %v", symbol, targets, gaps)
		}
	}
}
