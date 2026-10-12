package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestJavaScriptRecoveryResolvesLiteralRouterAndDeclaredAlias(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"backend/package.json":            `{"_moduleAliases":{"@":"src"}}`,
		"backend/src/app.js":              `const download = require('@/routes/download'); app.use('/download', download);`,
		"backend/src/routes/download.js":  `const send = require('../controllers/send'); router.get('/:id', send); module.exports = router;`,
		"backend/src/controllers/send.js": `module.exports = (req, res) => res.download(req.params.id);`,
		"other/auth.js":                   `app.use(authenticate);`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	f := ai.FindingInput{FilePath: "backend/src/app.js"}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "service_callee", Symbol: "download"}})
	if !out.Complete || len(out.References) != 2 || out.References[0].FilePath != "backend/src/app.js" || out.References[1].FilePath != "backend/src/routes/download.js" {
		t.Fatalf("literal router binding not resolved: %+v", out)
	}
	out = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "service_callee"}})
	if !out.Complete || len(out.References) != 2 {
		t.Fatalf("two-hop controller lookup: %+v", out)
	}
	for _, ref := range out.References {
		if strings.Contains(ref.FilePath, "other/") {
			t.Fatal("unrelated authentication evidence")
		}
	}
	f.FilePath = "backend/src/controllers/send.js"
	out = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "global_auth_config"}})
	seenMount := false
	for _, ref := range out.References {
		seenMount = seenMount || ref.FilePath == "backend/src/app.js"
	}
	if !seenMount {
		t.Fatalf("parent mount missing: %+v", out)
	}
}

func TestJavaScriptRecoveryDoesNotGuessSymbolsOrImportExamples(t *testing.T) {
	root, files, idx := semanticFixture(t, map[string]string{
		"app.js":    "// const fake = require('./secret');\nconst example = \"require('./secret')\";\nconst dynamic = require(input);",
		"secret.js": `module.exports = 'not referenced';`,
	})
	r := newRepositoryEvidenceResolver(root, files, idx)
	for _, q := range []ai.EvidenceRequest{{Kind: "service_callee"}, {Kind: "source", Symbol: "secret"}, {Kind: "source", FilePath: "../secret.js"}} {
		out := r.resolve(context.Background(), ai.FindingInput{FilePath: "app.js"}, []ai.EvidenceRequest{q})
		if out.Complete || len(out.References) != 0 {
			t.Fatalf("invented import/symbol: %+v", out)
		}
	}
}

func TestRedirectCandidateProvenanceDoesNotRequireLogicContract(t *testing.T) {
	f := models.Finding{CWE: "CWE-601", Scanner: "logic_semantic", Tags: `["logic:redirect_origin_validation"]`}
	if findingRequiresLogicEvidence("class:open_redirect", f) {
		t.Fatal("redirect incorrectly requires business object chain")
	}
	f.CWE = "CWE-863"
	if !findingRequiresLogicEvidence("class:function_authorization", f) {
		t.Fatal("authorization contract disabled")
	}
}
