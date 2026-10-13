package scan

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestRecoveryShortIDSeedNeedsActualImportAndTokenAssignment(t *testing.T) {
	code := "const shortid = require('shortid');\nconst resetToken = shortid.generate();\n"
	h := detectSnapshotBusinessLogicHypotheses(logicSourceSnapshot{path: "auth/forgot.js", content: code})
	found := false
	for _, candidate := range h {
		if candidate.Kind == "weak_recovery_token" {
			found = true
			if candidate.Line != 2 || candidate.CWE != "CWE-338" || candidate.Counterexample == "" {
				t.Fatalf("missing exact evidence: %+v", candidate)
			}
		}
	}
	if !found {
		t.Fatal("reset token seed missed")
	}
	for _, code := range []string{
		"const shortid = require('shortid');\nconst fileId = shortid.generate();",
		"const shortid = require('shortid');\nconst resetToken = crypto.randomBytes(32);",
		"// const shortid = require('shortid');\nconst resetToken = shortid.generate();",
		"const shortid = require('shortid');\n// const resetToken = shortid.generate();",
	} {
		if len(detectRecoveryTokenHypotheses(logicSourceSnapshot{path: "auth/forgot.js", content: code})) != 0 {
			t.Fatalf("unsupported token hypothesis: %s", code)
		}
	}
	f := models.Finding{CWE: "CWE-338", Scanner: "logic_semantic"}
	if findingRequiresLogicEvidence("class:cryptography", f) {
		t.Fatal("intrinsic token primitive forced into business chain")
	}
}

func TestFrameworkAwarenessDoesNotIdentifyGinFromLogin(t *testing.T) {
	f := models.Finding{FilePath: "app/Login.php", CodeSnippet: "$original_url = $request->input('original_url');"}
	frameworks := frameworkAwarenessEvidence(f)["frameworks"].([]string)
	for _, fw := range frameworks {
		if fw == "gin" {
			t.Fatal("PHP login inferred Go Gin framework")
		}
	}
}
