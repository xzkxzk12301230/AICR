package scan

// Regression cases recorded on 2026-10-12 (formerly missing_path_feedback_1012_test.go).

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

// The 2026-10-12 idurar scan ended 31 business-chain jobs with
// no_new_chain_source: the model kept requesting invented paths such as
// backend/src/middleware/auth.js because the lookup feedback never named a
// real selected file to request instead.
func idurarLikeFixture(t *testing.T) *repositoryEvidenceResolver {
	t.Helper()
	files := map[string]string{}
	for _, p := range []string{
		"erp/backend/src/controllers/middlewaresControllers/createAuthMiddleware/isValidAuthToken.js",
		"erp/backend/src/controllers/middlewaresControllers/createAuthMiddleware/authUser.js",
		"erp/backend/src/controllers/middlewaresControllers/createCRUDController/update.js",
		"erp/backend/src/controllers/appControllers/invoiceController/update.js",
		"erp/backend/src/models/appModels/Invoice.js",
		"erp/backend/src/models/coreModels/Admin.js",
		"erp/backend/src/middlewares/settings/loadSettings.js",
		"erp/backend/src/routes/coreRoutes/coreAuth.js",
		"erp/frontend/src/auth/auth.service.js",
	} {
		files[p] = "module.exports = {};\n"
	}
	root, paths, index := semanticFixture(t, files)
	return newRepositoryEvidenceResolver(root, paths, index)
}

func TestMissingPathFeedbackNamesRealSelectedFiles(t *testing.T) {
	r := idurarLikeFixture(t)
	got := r.nearestSelectedPaths("erp/backend/src/middleware/auth.js", "authenticate", 8)
	want := []string{
		"erp/backend/src/controllers/middlewaresControllers/createAuthMiddleware/authUser.js",
		"erp/backend/src/controllers/middlewaresControllers/createAuthMiddleware/isValidAuthToken.js",
		"erp/backend/src/routes/coreRoutes/coreAuth.js",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("auth guess did not list the real backend auth files (frontend must stay out): %v", got)
	}
	if got := r.nearestSelectedPaths("erp/backend/src/models/Invoice.js", "Invoice", 8); len(got) == 0 || got[0] != "erp/backend/src/models/appModels/Invoice.js" {
		t.Fatalf("same-named model was not ranked first: %v", got)
	}
	if got := r.nearestSelectedPaths("erp/backend/src/models", "update", 2); !reflect.DeepEqual(got, []string{"erp/backend/src/models/appModels/Invoice.js", "erp/backend/src/models/coreModels/Admin.js"}) {
		t.Fatalf("real directory request did not list its own files first: %v", got)
	}
	if got := r.nearestSelectedPaths("erp/backend/src/middlewares/tenantIsolation.js", "tenantIsolation", 8); len(got) != 0 {
		t.Fatalf("a shared directory alone produced unrelated suggestions: %v", got)
	}
}

func TestMissingPathLookupStaysUnresolvedButGivesNavigation(t *testing.T) {
	r := idurarLikeFixture(t)
	anchor := ai.FindingInput{FilePath: "erp/backend/src/controllers/appControllers/invoiceController/update.js", LineNumber: 1}
	result := r.resolve(context.Background(), anchor, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "erp/backend/src/middleware/auth.js", Symbol: "authenticate"}})
	if result.Complete || !containsTestString(result.Missing, "outside_scan_selection:erp/backend/src/middleware/auth.js") {
		t.Fatalf("an invented path was treated as resolved: %+v", result)
	}
	for _, ref := range result.References {
		if ref.FilePath == "erp/backend/src/middleware/auth.js" {
			t.Fatalf("source was substituted for the missing file: %+v", ref)
		}
	}
	joined := strings.Join(result.Feedback, "\n")
	if !strings.Contains(joined, "createAuthMiddleware/isValidAuthToken.js") || !strings.Contains(joined, "不是缺失文件的替代证明") {
		t.Fatalf("feedback did not name real retargeting candidates: %s", joined)
	}
}

func containsTestString(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
