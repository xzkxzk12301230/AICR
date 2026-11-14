package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func thinkPHPRouteFixture() map[string]string {
	return map[string]string{
		"crm/app/adminapi/route/route.php": `<?php
use think\facade\Route;
use app\adminapi\middleware\AdminAuthTokenMiddleware;
use app\adminapi\middleware\AdminCheckRoleMiddleware;
Route::post('login', 'Login/login');
Route::group(function () {
    Route::group('order', function () {
        Route::get('invoice/:id', 'v1.order.StoreOrderInvoice/index')->middleware(AdminCheckRoleMiddleware::class);
    })->option(['mark' => 'order']);
})->middleware([AdminAuthTokenMiddleware::class]);
Route::get('upgrade', 'UpgradeController/index');
`,
		"crm/app/adminapi/controller/Login.php": `<?php namespace app\adminapi\controller;
class Login { public function login() { return input('password'); } }`,
		"crm/app/adminapi/controller/UpgradeController.php": `<?php namespace app\adminapi\controller;
class UpgradeController { public function index() { return input('version'); } }`,
		"crm/app/adminapi/controller/v1/order/StoreOrderInvoice.php": `<?php namespace app\adminapi\controller\v1\order;
class StoreOrderInvoice { public function index() { return input('id'); } }`,
		"crm/app/adminapi/middleware/AdminAuthTokenMiddleware.php": `<?php namespace app\adminapi\middleware;
class AdminAuthTokenMiddleware { public function handle($request, $next) { if (!$request->adminId) { throw new \Exception('denied'); } return $next($request); } }`,
		"crm/app/adminapi/middleware/AdminCheckRoleMiddleware.php": `<?php namespace app\adminapi\middleware;
class AdminCheckRoleMiddleware { public function handle($request, $next) { if (!$request->role) { throw new \Exception('denied'); } return $next($request); } }`,
		"crm/app/api/controller/Login.php": `<?php namespace app\api\controller;
class Login { public function login() { return input('user'); } }`,
	}
}

func TestThinkPHPRouteResolverUsesOnlyCandidateRouteBindings(t *testing.T) {
	root, files, x := semanticFixture(t, thinkPHPRouteFixture())
	r := newRepositoryEvidenceResolver(root, files, x)
	m := semanticMethodNamed(t, x, "app\\adminapi\\controller\\v1\\order\\StoreOrderInvoice", "index")
	f := ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line}
	for _, q := range []ai.EvidenceRequest{
		{Kind: "thinkphp_route"},
		{Kind: "thinkphp_route", FilePath: m.class.source.path, Symbol: m.class.qualified + "#index"},
	} {
		out := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
		route, middleware := false, false
		for _, ref := range out.References {
			if strings.Contains(ref.Code, "Login/login") || strings.Contains(ref.Code, "UpgradeController/index") || strings.Contains(ref.FilePath, "app/api/") {
				t.Fatalf("unrelated route escaped resolver scope for %+v: %+v", q, ref)
			}
			route = route || ref.Kind == "thinkphp_route" && strings.Contains(ref.Code, "v1.order.StoreOrderInvoice/index")
			middleware = middleware || ref.Kind == "thinkphp_middleware" && strings.Contains(ref.FilePath, "AdminAuthTokenMiddleware.php")
		}
		if !out.Complete || !route || !middleware {
			t.Fatalf("typed route request lost candidate registration/implementation for %+v: %+v", q, out)
		}
	}
}

func TestThinkPHPRouteDefaultConfigurationIsPreservedAsSource(t *testing.T) {
	sources := thinkPHPRouteFixture()
	sources["crm/config/route.php"] = "<?php\nreturn ['controller_layer' => 'controller', 'controller_suffix' => false];"
	sources["crm/app/adminapi/config/app.php"] = "<?php\nreturn ['app_namespace' => 'app'];"
	_, _, x := semanticFixture(t, sources)
	m := semanticMethodNamed(t, x, "app\\adminapi\\controller\\Login", "login")
	evidence := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line})
	found := map[string]bool{}
	for _, ref := range evidence.References {
		if ref.Symbol == "route_resolution_configuration" {
			found[ref.FilePath] = ref.Code == sources[ref.FilePath]
		}
	}
	if !found["crm/config/route.php"] || !found["crm/app/adminapi/config/app.php"] {
		t.Fatalf("default configuration assumptions lost original source: %+v", evidence)
	}
}

// CRMEB 1022 uses Login/login and dotted v1.order.Controller/action strings,
// plus middleware attached after the enclosing Route::group closure.
func TestThinkPHPRouteBindsExactApplicationAndDottedAction(t *testing.T) {
	_, _, x := semanticFixture(t, thinkPHPRouteFixture())
	for _, tc := range []struct{ class, method, action string }{
		{"app\\adminapi\\controller\\Login", "login", "Login/login"},
		{"app\\adminapi\\controller\\UpgradeController", "index", "UpgradeController/index"},
		{"app\\adminapi\\controller\\v1\\order\\StoreOrderInvoice", "index", "v1.order.StoreOrderInvoice/index"},
	} {
		m := semanticMethodNamed(t, x, tc.class, tc.method)
		evidence := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line})
		found := false
		for _, ref := range evidence.References {
			if ref.Kind == "thinkphp_route" && strings.Contains(ref.Code, tc.action) {
				found = true
				if !strings.Contains(ref.Applicability, "declared route only") {
					t.Fatalf("route existence claimed activation: %+v", ref)
				}
			}
		}
		if !found {
			t.Fatalf("missing exact route for %s: %+v gaps=%v", tc.class, evidence, x.parseGaps)
		}
	}
	other := semanticMethodNamed(t, x, "app\\api\\controller\\Login", "login")
	for _, ref := range x.evidenceFor(ai.FindingInput{FilePath: other.class.source.path, LineNumber: other.line}).References {
		if strings.HasPrefix(ref.Kind, "thinkphp_") {
			t.Fatalf("admin route leaked to same-named sibling app class: %+v", ref)
		}
	}
	for _, gap := range x.parseGaps {
		if strings.Contains(gap, "route_target_unresolved") {
			t.Fatalf("recognized ThinkPHP route was also parsed as Laravel: %v", x.parseGaps)
		}
	}
}

func TestThinkPHPRouteGroupMiddlewareUsesOriginalScopedIntervals(t *testing.T) {
	sources := thinkPHPRouteFixture()
	_, _, x := semanticFixture(t, sources)
	m := semanticMethodNamed(t, x, "app\\adminapi\\controller\\v1\\order\\StoreOrderInvoice", "index")
	evidence := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line})
	groupPrefix, groupSuffix, auth, role := false, false, false, false
	for _, ref := range evidence.References {
		if !strings.HasPrefix(ref.Kind, "thinkphp_") {
			continue
		}
		if !strings.Contains(sources[ref.FilePath], ref.Code) {
			t.Fatalf("reference was stitched rather than original source: %+v", ref)
		}
		if ref.Kind == "thinkphp_route_group" {
			groupPrefix = groupPrefix || strings.Contains(ref.Code, "Route::group")
			groupSuffix = groupSuffix || strings.Contains(ref.Code, "->middleware([AdminAuthTokenMiddleware::class])")
			if strings.Contains(ref.Code, "Login/login") || strings.Contains(ref.Code, "UpgradeController/index") {
				t.Fatalf("unrelated sibling routes copied into group scope: %+v", ref)
			}
		}
		if ref.Kind == "thinkphp_middleware" {
			auth = auth || strings.Contains(ref.FilePath, "AdminAuthTokenMiddleware.php")
			role = role || strings.Contains(ref.FilePath, "AdminCheckRoleMiddleware.php")
		}
	}
	if !groupPrefix || !groupSuffix || !auth || !role {
		t.Fatalf("lost group options or middleware implementation: prefix=%v suffix=%v auth=%v role=%v evidence=%+v gaps=%v", groupPrefix, groupSuffix, auth, role, evidence, x.parseGaps)
	}
	unguarded := semanticMethodNamed(t, x, "app\\adminapi\\controller\\UpgradeController", "index")
	for _, ref := range x.evidenceFor(ai.FindingInput{FilePath: unguarded.class.source.path, LineNumber: unguarded.line}).References {
		if ref.Kind == "thinkphp_middleware" || ref.Kind == "thinkphp_route_group" {
			t.Fatalf("group middleware escaped its lexical route scope: %+v", ref)
		}
	}
}

func TestThinkPHPRouteAcceptsFacadeAliasAndFullyQualifiedName(t *testing.T) {
	for _, route := range []string{
		`use think\facade\Route as Router; Router::get('login', 'Login/login');`,
		`\think\facade\Route::get('login', 'Login/login');`,
	} {
		sources := thinkPHPRouteFixture()
		sources["crm/app/adminapi/route/route.php"] = "<?php\n" + route
		_, _, x := semanticFixture(t, sources)
		found := false
		for _, binding := range x.bindings {
			found = found || binding.kind == "thinkphp_route" && strings.Contains(binding.symbol, "adminapi\\controller\\Login#login")
		}
		if !found {
			t.Fatalf("explicit ThinkPHP facade not resolved: %s gaps=%v", route, x.parseGaps)
		}
	}
}

func TestThinkPHPRouteRefusesGuessingMissingAndDynamicTargets(t *testing.T) {
	for _, route := range []string{
		`Route::get('login', 'Missing/login');`,
		`Route::get('login', $controller . '/login');`,
		`Route::get('login', 'api/Login/login');`,
	} {
		sources := thinkPHPRouteFixture()
		sources["crm/app/adminapi/route/route.php"] = "<?php\nuse think\\facade\\Route;\n" + route
		_, _, x := semanticFixture(t, sources)
		for _, binding := range x.bindings {
			if binding.kind == "thinkphp_route" {
				t.Fatalf("unresolved route guessed a controller: %+v", binding)
			}
		}
		if !strings.Contains(strings.Join(x.parseGaps, " "), "thinkphp_route_target_unresolved") {
			t.Fatalf("unresolved route gap hidden: %s", route)
		}
	}
}

func TestThinkPHPRouteRespectsActualNamespaceAndDuplicateDeclarations(t *testing.T) {
	for _, mismatch := range []bool{true, false} {
		sources := thinkPHPRouteFixture()
		sources["crm/app/adminapi/route/route.php"] = "<?php\nuse think\\facade\\Route;\nRoute::get('login', 'Login/login');"
		if mismatch {
			sources["crm/app/adminapi/controller/Login.php"] = "<?php namespace app\\api\\controller; class Login { function login() {} }"
		} else {
			sources["other/app/adminapi/controller/Login.php"] = sources["crm/app/adminapi/controller/Login.php"]
		}
		_, _, x := semanticFixture(t, sources)
		for _, binding := range x.bindings {
			if binding.kind == "thinkphp_route" {
				t.Fatalf("ambiguous/wrong namespace route was bound: %+v", binding)
			}
		}
	}
}

func TestThinkPHPRouteConfigurationChangesRemainUnresolved(t *testing.T) {
	for _, config := range []string{
		`return ['controller_layer' => 'http'];`,
		`return ['controller_suffix' => true];`,
		`return ['controller_suffix' => 'false'];`,
		`return ['app_namespace' => 'custom'];`,
		`return ['controller_layer' => env('CONTROLLER_LAYER', 'controller')];`,
	} {
		sources := thinkPHPRouteFixture()
		sources["crm/config/route.php"] = "<?php\n" + config
		_, _, x := semanticFixture(t, sources)
		for _, binding := range x.bindings {
			if binding.kind == "thinkphp_route" {
				t.Fatalf("custom/dynamic route configuration ignored: %s binding=%+v", config, binding)
			}
		}
		if !strings.Contains(strings.Join(x.parseGaps, " "), "thinkphp_route_configuration_unresolved") {
			t.Fatalf("configuration gap lost: %s", config)
		}
	}
}

func TestThinkPHPRouteUnresolvedMiddlewareStaysUnknown(t *testing.T) {
	sources := thinkPHPRouteFixture()
	sources["crm/app/adminapi/route/route.php"] = "<?php\nuse think\\facade\\Route;\nRoute::get('login', 'Login/login')->middleware('auth');"
	_, _, x := semanticFixture(t, sources)
	m := semanticMethodNamed(t, x, "app\\adminapi\\controller\\Login", "login")
	evidence := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line})
	if evidence.Complete || !strings.Contains(strings.Join(evidence.Gaps, " "), "thinkphp_middleware_target_unresolved") {
		t.Fatalf("unknown alias became complete protection evidence: %+v", evidence)
	}
	for _, ref := range evidence.References {
		if ref.Kind == "thinkphp_middleware" && ref.FilePath != "crm/app/adminapi/route/route.php" {
			t.Fatalf("alias guessed a middleware implementation: %+v", ref)
		}
	}
}

func TestThinkPHPRouteResolverPreservesUnresolvedMiddleware(t *testing.T) {
	sources := thinkPHPRouteFixture()
	sources["crm/app/adminapi/route/route.php"] = "<?php\nuse think\\facade\\Route;\nRoute::get('login', 'Login/login')->middleware('auth');\nRoute::get('upgrade', 'UpgradeController/index');"
	root, files, x := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, x)
	m := semanticMethodNamed(t, x, "app\\adminapi\\controller\\Login", "login")
	f := ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line}
	for _, q := range []ai.EvidenceRequest{
		{Kind: "thinkphp_route"},
		{Kind: "thinkphp_route", FilePath: m.class.source.path, Symbol: m.class.qualified + "#login"},
	} {
		out := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
		if out.Complete || !strings.Contains(strings.Join(out.Missing, " "), "thinkphp_middleware_target_unresolved") {
			t.Fatalf("route lookup hid an unresolved middleware for %+v: %+v", q, out)
		}
	}
	sibling := semanticMethodNamed(t, x, "app\\adminapi\\controller\\UpgradeController", "index")
	evidence := x.evidenceFor(ai.FindingInput{FilePath: sibling.class.source.path, LineNumber: sibling.line})
	if strings.Contains(strings.Join(evidence.Gaps, " "), "thinkphp_middleware_target_unresolved") {
		t.Fatalf("sibling route middleware gap contaminated a different route: %+v", evidence)
	}
}

func TestThinkPHPRouteIgnoresExamplesAndOtherRouteFacades(t *testing.T) {
	for _, route := range []string{
		`use think\facade\Route; // Route::get('login', 'Login/login');`,
		`use think\facade\Route; $example = "Route::get('login', 'Login/login');";`,
		`use Example\Route; Route::get('login', 'Login/login');`,
	} {
		sources := thinkPHPRouteFixture()
		sources["crm/app/adminapi/route/route.php"] = "<?php\n" + route
		_, _, x := semanticFixture(t, sources)
		for _, binding := range x.bindings {
			if strings.HasPrefix(binding.kind, "thinkphp_") {
				t.Fatalf("non-executable/non-ThinkPHP code bound a route: %s %+v", route, binding)
			}
		}
	}
}
