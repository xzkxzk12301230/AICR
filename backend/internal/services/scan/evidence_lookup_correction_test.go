package scan

// Regression cases recorded on 2026-09-23 (formerly evidence_closure_0923_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestSourceContinuationKeepsExplicitIntervalDespiteClassLabel(t *testing.T) {
	code := "class SupplierService {\n" + strings.Repeat("// body\n", 726) + "}"
	root, files, index := semanticFixture(t, map[string]string{"src/SupplierService.java": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: "src/SupplierService.java", Symbol: "SupplierService", Line: 1, EndLine: 728}
	canonical := r.qualifiedDeclarationRequest(r.canonicalEvidenceRequest(q))
	if canonical.Line != 1 || canonical.EndLine != 728 || canonical.Symbol != "" {
		t.Fatalf("source interval was reset to line zero: %+v", canonical)
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if len(out.References) == 0 || strings.Contains(strings.Join(out.Missing, " "), "line_out_of_range") {
		t.Fatalf("valid continuation became out of range: %+v", out)
	}
	q.Kind = "global_auth_config"
	declaration := r.qualifiedDeclarationRequest(q)
	if declaration.Line != q.Line || declaration.EndLine != q.EndLine {
		t.Fatalf("explicit configuration source interval was discarded: %+v", declaration)
	}
}

func TestUniqueMethodCanCorrectWrongExistingFileButNotOtherModule(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/UserService.java": "class UserService { void run() {} }",
		"erp/src/RoleService.java": "class RoleService { int getRoleTypeByUserId(int id) { return 1; } }",
		"other/src/Guard.java":     "class Guard { void externalOnly() {} }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "erp/src/UserService.java", Symbol: "getRoleTypeByUserId", Line: 300}})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "erp/src/RoleService.java" || len(out.Feedback) == 0 {
		t.Fatalf("unique same-module definition not corrected: %+v", out)
	}
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "erp/src/UserService.java", Symbol: "externalOnly"}})
	if out.Complete || len(out.References) != 0 {
		t.Fatalf("unrelated module used to answer local lookup: %+v", out)
	}
}

func TestAuthDirectoryAndMissingClassUseRequestedModuleInventory(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/web/src/api.js":                              "export function call() { return fetch('/api'); }",
		"erp/boot/src/main/java/config/TenantConfig.java": "@Configuration class TenantConfig { @Bean public FilterRegistrationBean registration() { return new FilterRegistrationBean(new LogCostFilter()); } }",
		"other/src/SecurityConfig.java":                   "@Configuration class SecurityConfig { @Bean SecurityFilterChain filterChain(HttpSecurity http) { return http.build(); } }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "erp/web/src/api.js"}
	for _, q := range []ai.EvidenceRequest{
		{Kind: "global_auth_config", FilePath: "erp/boot/src/main/java/config"},
		{Kind: "global_auth_config", FilePath: "erp/boot/src/main/java/config/ShiroConfig.java", Symbol: "ShiroConfig"},
	} {
		out := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
		found := false
		for _, ref := range out.References {
			found = found || strings.HasSuffix(ref.FilePath, "TenantConfig.java")
			if strings.HasPrefix(ref.FilePath, "other/") {
				t.Fatal("unrelated module provided security evidence")
			}
		}
		if !found || q.Symbol == "" && !out.Complete || q.Symbol != "" && out.Complete {
			t.Fatalf("directory retrieval or absent-class uncertainty lost: %+v", out)
		}
	}
}

func TestDescriptionInConfigSymbolIsReadAsSelectedSourceScope(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"app/config/fortify.php": "<?php return ['middleware' => ['web']];"})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "app/config/fortify.php", Symbol: "Fortify 路由中间件配置"}})
	if !out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Code, "middleware") {
		t.Fatalf("configuration prose searched as a declaration: %+v", out)
	}
}

func TestJSRouterBindingAtWrongExistingFileFindsRealMountAndDefinition(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/src/controllers/appControllers/index.js":  "const create = require('./create'); module.exports = {create};",
		"backend/src/controllers/appControllers/create.js": "module.exports = (req,res) => res.json(req.body);",
		"backend/src/app.js":                               "const erpApiRouter = require('./routes/erp'); app.use('/api', authenticate, erpApiRouter);",
		"backend/src/routes/erp.js":                        "router.post('/create', create); module.exports = router;",
		"other/src/app.js":                                 "const erpApiRouter = require('./different');",
		"other/src/different.js":                           "module.exports = 'other';",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "backend/src/controllers/appControllers/index.js", Symbol: "erpApiRouter"}})
	mount, router := false, false
	for _, ref := range out.References {
		mount = mount || ref.FilePath == "backend/src/app.js"
		router = router || ref.FilePath == "backend/src/routes/erp.js"
		if strings.HasPrefix(ref.FilePath, "other/") {
			t.Fatal("cross-application router binding mixed in")
		}
	}
	if !out.Complete || !mount || !router {
		t.Fatalf("actual mount/definition missing: %+v", out)
	}
}

func TestJSNamedImportAndAliasRetrieveActualDefinition(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"web/src/router/index.js": "import { generateIndexRouter as buildRoutes } from '../utils/util'; buildRoutes(menus);",
		"web/src/utils/util.js":   "export function generateIndexRouter(menus) { return menus.map(makeRoute); }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "web/src/router/index.js", Symbol: "buildRoutes"}})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "web/src/utils/util.js" {
		t.Fatalf("named import was treated as an unresolved function: %+v", out)
	}
}
