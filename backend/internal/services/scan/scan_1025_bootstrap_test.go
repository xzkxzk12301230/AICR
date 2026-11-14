package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

const scan1025Bootstrap = `<?php
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;
return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->validateCsrfTokens(except: ['/dav']);
    })->create();`

func TestScan1025GenericMiddlewareRequestReadsActualBootstrap(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"monica/bootstrap/app.php": scan1025Bootstrap})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "global_auth_config", FilePath: "monica/app/Http/Kernel.php", Symbol: "middleware"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !out.Complete || len(out.References) == 0 || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Request != q || out.RequestStatuses[0].Status != "supplied" {
		t.Fatalf("generic config query retained an invented filename gap: %+v", out)
	}
	var code string
	for _, ref := range out.References {
		if ref.FilePath != "monica/bootstrap/app.php" {
			t.Fatalf("scope escaped: %+v", ref)
		}
		code += ref.Code
	}
	if !strings.Contains(code, "validateCsrfTokens") || len(out.Feedback) == 0 {
		t.Fatal("actual configuration/qualification lost")
	}
}

func TestScan1025BootstrapCorrectionDoesNotReplaceExplicitOrExcludedSource(t *testing.T) {
	for _, mode := range []string{"explicit_class", "exact_source", "other_app", "excluded_kernel", "unregistered", "comment_only", "shadowed_application"} {
		t.Run(mode, func(t *testing.T) {
			fixture := map[string]string{"monica/bootstrap/app.php": scan1025Bootstrap}
			q := ai.EvidenceRequest{Kind: "global_auth_config", FilePath: "monica/app/Http/Kernel.php", Symbol: "middleware"}
			switch mode {
			case "explicit_class":
				q.Symbol = "Kernel"
			case "exact_source":
				q.Kind = "source"
			case "other_app":
				q.FilePath = "other/app/Http/Kernel.php"
			case "excluded_kernel":
				fixture[q.FilePath] = "<?php class Kernel {}"
			case "unregistered":
				fixture["monica/bootstrap/app.php"] = "<?php return new OtherApp();"
			case "comment_only":
				fixture["monica/bootstrap/app.php"] = "<?php /* " + scan1025Bootstrap + " */"
			case "shadowed_application":
				fixture["monica/bootstrap/app.php"] = strings.ReplaceAll(scan1025Bootstrap, `Illuminate\Foundation\Application`, `App\Application`)
			}
			root, files, index := semanticFixture(t, fixture)
			r := newRepositoryEvidenceResolver(root, files, index)
			if mode == "excluded_kernel" {
				delete(r.allowed, q.FilePath)
			}
			if _, ok := r.laravelBootstrapRequest(q); ok {
				t.Fatal("unproven configuration replaced requested identity")
			}
		})
	}
}
