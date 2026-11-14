package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestThinkPHPGlobalConfigurationStaysInCandidateApp(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"shop/app/adminapi/controller/Login.php": `<?php namespace app\adminapi\controller; use think\Request; class Login { public function login(Request $request) { return $request->post(); } }`,
		"shop/app/middleware.php":                `<?php use app\middleware\GlobalGuard; return [GlobalGuard::class];`,
		"shop/app/middleware/GlobalGuard.php":    `<?php namespace app\middleware; class GlobalGuard { public function handle($request, $next) { return $next($request); } }`,
		"shop/app/adminapi/middleware.php":       `<?php return [\app\middleware\AdminGuard::class];`,
		"shop/app/middleware/AdminGuard.php":     `<?php namespace app\middleware; class AdminGuard { public function handle($request, $next) { if (!$request->admin) { throw new \Exception(); } return $next($request); } }`,
		"shop/config/route.php":                  `<?php return ['controller_layer' => 'controller'];`,
		"shop/app/adminapi/config/route.php":     `<?php return ['url_route_must' => true, 'url_convert' => false];`,
		"shop/app/kefuapi/middleware.php":        `<?php return ['SIBLING_APP'];`,
		"other/app/middleware.php":               `<?php return ['OTHER_PROJECT'];`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "shop/app/adminapi/controller/Login.php", LineNumber: 1}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "global_auth_config"}})
	got := map[string]bool{}
	for _, ref := range out.References {
		got[ref.FilePath] = true
		if strings.Contains(ref.Code, "SIBLING_APP") || strings.Contains(ref.Code, "OTHER_PROJECT") {
			t.Fatalf("unrelated app configuration leaked into candidate protection: %+v", ref)
		}
	}
	for _, p := range []string{"shop/app/middleware.php", "shop/app/adminapi/middleware.php", "shop/app/middleware/GlobalGuard.php", "shop/app/middleware/AdminGuard.php", "shop/config/route.php", "shop/app/adminapi/config/route.php"} {
		if !got[p] {
			t.Errorf("missing actual registration/config/implementation %s: %+v", p, out)
		}
	}
	if !out.Complete {
		t.Fatalf("fully supplied configuration unexpectedly partial: %+v", out)
	}
}

func TestThinkPHPMissingMiddlewareRemainsUnresolved(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/adminapi/controller/Login.php": `<?php namespace app\adminapi\controller; use think\Request; class Login { public function login() {} }`,
		"app/adminapi/middleware.php":       `<?php use app\middleware\MissingGuard; return [MissingGuard::class]; // FakeGuard::class`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app/adminapi/controller/Login.php", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "global_auth_config"}})
	if out.Complete || !strings.Contains(strings.Join(out.Missing, " "), "MissingGuard") || strings.Contains(strings.Join(out.Missing, " "), "FakeGuard") {
		t.Fatalf("missing middleware was treated as effective or comment as declaration: %+v", out)
	}
}

func TestThinkPHPConfigurationRequiresActualFrameworkSource(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/controller/Login.php": `<?php namespace app\controller; class Login { public function login() {} } // use think\Request;`,
		"app/middleware.php":       `<?php return [];`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	if paths := r.thinkPHPConfigurationPaths(ai.FindingInput{FilePath: "app/controller/Login.php", LineNumber: 1}); len(paths) != 0 {
		t.Fatalf("framework inferred from a comment: %v", paths)
	}
}
