package scan

// Regression cases recorded on 2026-10-10 (formerly scan_1010_regression_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestDestructuredRequireResolvesActualDirectoryModule(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"backend/package.json":              `{ "_moduleAliases": { "@": "src" } }`,
		"backend/src/controllers/remove.js": `module.exports = remove;`,
		"backend/src/routes/appApi.js":      `const { routesList, modelsFiles: registeredModels } = require('@/models/utils'); routesList.forEach(register);`,
		"backend/src/models/utils/index.js": "const routesList = buildRoutes();\nconst modelsFiles = discoverModels();\nmodule.exports = { routesList, modelsFiles };",
		"backend/src/notes.js":              `// const { routesList } = require('./fake');` + "\n" + `const example = "const { routesList } = require('./fake')";`,
		"backend/src/fake.js":               `module.exports = secret;`,
		"other/src/models/utils/index.js":   `const routesList = unrelated();`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	for _, symbol := range []string{"routesList", "registeredModels"} {
		out := r.resolve(context.Background(), ai.FindingInput{FilePath: "backend/src/controllers/remove.js"}, []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/models/utils.js", Symbol: symbol, Line: 1}})
		if !out.Complete || len(out.Missing) != 0 {
			t.Fatalf("literal destructured binding unresolved: %+v", out)
		}
		found := false
		declaration := "modelsFiles"
		if symbol == "routesList" {
			declaration = "routesList"
		}
		for _, ref := range out.References {
			found = found || ref.FilePath == "backend/src/models/utils/index.js" && strings.Contains(ref.Code, declaration)
			if strings.Contains(ref.FilePath, "fake") || strings.HasPrefix(ref.FilePath, "other/") {
				t.Fatalf("decoy import became evidence: %+v", ref)
			}
		}
		if !found {
			t.Fatalf("actual registered module omitted: %+v", out)
		}
	}
}

func TestJSDeclarationLookupIncludesRealFactoryArguments(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"backend/src/upload.js":         "const singleStorageUpload = (options) => {\nreturn buildStorage(options.entity);\n};\nmodule.exports = singleStorageUpload;",
		"backend/src/routes/coreApi.js": `const singleStorageUpload = require('../upload'); router.patch('/profile', singleStorageUpload({entity:'admin'}));`,
		"backend/src/notes.js":          `// const singleStorageUpload = require('./upload');` + "\n" + `const sample = "require('./upload')";`,
		"other/src/routes/coreApi.js":   `const singleStorageUpload = privateImplementation;`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	for _, line := range []int{0, 2} {
		out := r.resolve(context.Background(), ai.FindingInput{FilePath: "backend/src/upload.js"}, []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/upload.js", Symbol: "singleStorageUpload", Line: line}})
		found := false
		for _, ref := range out.References {
			found = found || ref.FilePath == "backend/src/routes/coreApi.js" && strings.Contains(ref.Code, "entity:'admin'")
			if strings.Contains(ref.FilePath, "notes") || strings.HasPrefix(ref.FilePath, "other/") {
				t.Fatalf("source proximity treated as caller: %+v", ref)
			}
		}
		if !out.Complete || !found {
			t.Fatalf("caller arguments missing: %+v", out)
		}
	}
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "backend/src/upload.js"}, []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/upload.js", Symbol: "singleStorageUpload", Line: 2, EndLine: 2}})
	if len(out.References) != 1 || out.References[0].Line != 2 || out.References[0].EndLine != 2 {
		t.Fatalf("exact continuation expanded into caller crawl: %+v", out)
	}
}

func TestMissingIndexPathDoesNotRedirectToUnrelatedBasename(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"backend/src/controller.js":         `module.exports = controller;`,
		"backend/src/models/utils/index.js": `const routes = discoverModels(); module.exports = routes;`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "backend/src/controller.js"}, []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/src/routes/index.js", Symbol: "routes"}})
	if out.Complete || !strings.Contains(strings.Join(out.Missing, " "), "outside_scan_selection:backend/src/routes/index.js") {
		t.Fatalf("guessed route path redirected: %+v", out)
	}
	for _, ref := range out.References {
		if ref.FilePath == "backend/src/models/utils/index.js" {
			t.Fatalf("unrelated same basename substituted: %+v", out)
		}
	}
}

func TestGenericModelDirectoryRetrievesSelectedSchemas(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"backend/package.json":                    `{}`,
		"backend/src/controllers/list.js":         `const Model = mongoose.model(model);`,
		"backend/src/models/appModels/Payment.js": `const schema = new mongoose.Schema({amount:Number}); module.exports=mongoose.model('Payment',schema);`,
		"backend/src/models/appModels/Invoice.js": `const schema = new mongoose.Schema({owner:String}); module.exports=mongoose.model('Invoice',schema);`,
		"other/src/models/Payment.js":             `const schema = unrelated();`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "backend/src/controllers/list.js"}, []ai.EvidenceRequest{{Kind: "model_scope", FilePath: "src/models", Symbol: "Model"}})
	if !out.Complete || len(out.References) != 2 {
		t.Fatalf("dynamic receiver guessed as one registered model: %+v", out)
	}
	for _, ref := range out.References {
		if !strings.HasPrefix(ref.FilePath, "backend/src/models/") {
			t.Fatalf("model scope escaped requested directory: %+v", out)
		}
	}
}

func TestDirectorySymbolInCommentsOrStringsRemainsUnresolved(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"backend/src/routes/comment.js": `// const router = privateRouter;`,
		"backend/src/routes/example.js": `const example = "const router = privateRouter;";`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "backend/src/routes", Symbol: "router"}})
	if out.Complete || !strings.Contains(strings.Join(out.Missing, " "), "local_lookup_unresolved:global_auth_config:router:") {
		t.Fatalf("non-executable text resolved an actual declaration query: %+v", out)
	}
}
