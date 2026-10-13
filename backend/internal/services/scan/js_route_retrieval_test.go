package scan

// Regression cases recorded on 2026-10-09 (formerly scan_1009_regression_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestMissingJSRouteRetrievalReturnsActualMountNotGuessedAlias(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"project/backend/package.json":              `{"_moduleAliases":{"@":"src"}}`,
		"project/backend/src/app.js":                `const routes = require('@/routes/appRoutes'); const auth = require('@/auth'); app.use('/api', auth, routes);`,
		"project/backend/src/routes/appRoutes.js":   `const controllers = require('../controllers'); const router = express.Router(); models.forEach(name => router.delete('/'+name, controllers[name].remove));`,
		"project/backend/src/controllers/index.js":  `module.exports = buildControllerRegistry();`,
		"project/backend/src/controllers/remove.js": `module.exports = (req, res) => model.remove(req.params.id);`,
		"project/backend/src/auth.js":               `module.exports = verifySession;`,
		"other/src/app.js":                          `app.use(otherAuth);`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	f := ai.FindingInput{FilePath: "project/backend/src/controllers/remove.js"}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "project/backend/src/middleware/auth.js"}})
	if out.Complete || len(out.Missing) == 0 {
		t.Fatal("guessed path silently resolved")
	}
	paths := map[string]bool{}
	for _, ref := range out.References {
		paths[ref.FilePath] = true
		if strings.HasPrefix(ref.FilePath, "other/") {
			t.Fatal("cross-project evidence")
		}
	}
	for _, file := range []string{"project/backend/src/app.js", "project/backend/src/routes/appRoutes.js", "project/backend/src/auth.js"} {
		if !paths[file] || !strings.Contains(strings.Join(out.Feedback, " "), file) {
			t.Fatalf("missing real mount guidance %s: %+v", file, out)
		}
	}
	out = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", FilePath: "src/routes/appRoutes.js"}})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "project/backend/src/routes/appRoutes.js" {
		t.Fatalf("actual package-relative query failed: %+v", out)
	}
}

func TestJSDirectoryQueryStaysInsideRequestedSelection(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"backend/package.json":              `{}`,
		"backend/src/controllers/remove.js": `module.exports = remove;`,
		"backend/src/routes/a.js":           `const router = express.Router(); router.delete('/:id', remove);`,
		"backend/src/routes/nested/b.js":    `const router = express.Router(); router.get('/', list);`,
		"backend/src/routes/comment.js":     `// const router = privateRouter;`,
		"other/routes/c.js":                 `const router = express.Router();`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	f := ai.FindingInput{FilePath: "backend/src/controllers/remove.js"}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "src/routes", Symbol: "router"}})
	if !out.Complete || len(out.References) != 2 {
		t.Fatalf("directory declarations unresolved: %+v", out)
	}
	for _, ref := range out.References {
		if !strings.HasPrefix(ref.FilePath, "backend/src/routes/") || strings.Contains(ref.FilePath, "comment") {
			t.Fatal("invalid directory match")
		}
	}
	for _, file := range []string{"../other/routes", "C:/private", "/other/routes"} {
		out = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: file}})
		if out.Complete {
			t.Fatalf("outside scope accepted: %+v", out)
		}
	}
}

func TestEvidenceIntervalBeyondEOFRetrievesExistingSourceWithRealBounds(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{"backend/check.js": "const check = value => value;\nmodule.exports = check;"})
	r := newRepositoryEvidenceResolver(root, files, idx)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "backend/check.js"}, []ai.EvidenceRequest{{Kind: "source", FilePath: "backend/check.js", Line: 1, EndLine: 500}})
	if !out.Complete || len(out.References) != 1 || out.References[0].Line != 1 || out.References[0].EndLine != 2 || !strings.Contains(strings.Join(out.Feedback, " "), "1-2") {
		t.Fatalf("existing source lost or actual bounds fabricated: %+v", out)
	}
}
