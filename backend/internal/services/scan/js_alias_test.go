package scan

import (
	"context"
	"testing"
)

// 2026-10-14 idurar: every frontend import used "@/" (declared in the Vite
// config and jsconfig), so the import graph had no frontend edges.
func TestDeclaredFrontendAliasesResolveImports(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/frontend/package.json":                       `{"name":"frontend","dependencies":{"vite":"5"}}`,
		"app/frontend/vite.config.js":                     "import path from 'path';\nexport default { resolve: { alias: { '@': path.resolve(__dirname, 'src') } } };\n",
		"app/frontend/src/request/index.js":               "const request = { create: (entity, data) => api.post(entity + '/create', data) };\nexport default request;\n",
		"app/frontend/src/redux/adavancedCrud/actions.js": "import request from '@/request';\nimport { PlusOutlined } from '@ant-design/icons';\nexport const create = (entity, data) => request.create(entity, data);\n",
		"app/admin/package.json":                          `{"name":"admin"}`,
		"app/admin/jsconfig.json":                         "{\n  // editor aliases\n  \"compilerOptions\": { \"baseUrl\": \"src\", \"paths\": { \"@/*\": [\"./*\"] } }\n}\n",
		"app/admin/src/request.js":                        "export default {};\n",
		"app/admin/src/pages/Home.jsx":                    "import request from '@/request';\n",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	actions := "app/frontend/src/redux/adavancedCrud/actions.js"
	if got := r.jsModuleTarget(actions, "@/request"); got != "app/frontend/src/request/index.js" {
		t.Fatalf("vite alias not resolved: %q", got)
	}
	if got := r.jsModuleTarget(actions, "@ant-design/icons"); got != "" {
		t.Fatalf("a scoped npm package was resolved through the '@' alias: %q", got)
	}
	if got := r.jsModuleTarget("app/admin/src/pages/Home.jsx", "@/request"); got != "app/admin/src/request.js" {
		t.Fatalf("jsconfig paths alias not resolved: %q", got)
	}
	found := false
	for _, edge := range r.jsEvidenceGraph(context.Background())[actions] {
		found = found || edge.target == "app/frontend/src/request/index.js"
	}
	if !found {
		t.Fatal("the import graph still lacks the aliased frontend edge")
	}
}
