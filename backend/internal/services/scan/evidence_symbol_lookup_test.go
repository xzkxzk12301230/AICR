package scan

// Regression cases recorded on 2026-10-13 (formerly chain_lookup_1013_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// 2026-10-12 17:13 idurar scan: 25 business-chain lookups named a real file
// with a descriptive symbol ("Admin schema", "actions.js full file") and got no
// source at all, ending the jobs as no_new_chain_source.
func TestDescriptiveSymbolStillDeliversTheRequestedFile(t *testing.T) {
	model := "const mongoose = require('mongoose');\nconst adminSchema = new mongoose.Schema({ email: String, removed: Boolean });\nmodule.exports = mongoose.model('Admin', adminSchema);"
	root, files, index := semanticFixture(t, map[string]string{
		"erp/backend/src/models/coreModels/Admin.js": model,
		"erp/backend/src/app.js":                     "const app = express();\nmodule.exports = app;",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: "erp/backend/src/app.js", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "source", FilePath: "erp/backend/src/models/coreModels/Admin.js", Symbol: "Admin schema (owner/tenant fields)"}})
	if len(out.References) != 1 || out.References[0].FilePath != "erp/backend/src/models/coreModels/Admin.js" || out.References[0].Code != model || out.References[0].Kind != "unresolved_symbol_context" {
		t.Fatalf("requested selected file was not delivered: %+v", out)
	}
	if out.Complete || !containsTestString(out.Missing, "local_lookup_unresolved:source:Admin schema (owner/tenant fields):erp/backend/src/models/coreModels/Admin.js") || !strings.Contains(strings.Join(out.Feedback, "\n"), "symbol 只填写真实标识符") {
		t.Fatalf("the descriptive label was reported as a resolved declaration: %+v", out)
	}
	out = r.resolve(context.Background(), ai.FindingInput{FilePath: "erp/backend/src/app.js", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "source", FilePath: "erp/backend/src/models/coreModels/Missing.js", Symbol: "Admin schema"}})
	for _, ref := range out.References {
		if strings.HasSuffix(ref.FilePath, "Missing.js") {
			t.Fatalf("source invented for a file outside the selection: %+v", ref)
		}
	}
}

func TestEvidenceIdentifierSymbolShapes(t *testing.T) {
	for symbol, want := range map[string]bool{
		"UserService#find": true, "App\\Models\\User": true, "erp.update": true, "A::b": true, "$scope": true,
		"Admin schema": false, "read/update": false, "calculate (multiply/add/sub)": false, "": false,
	} {
		if got := evidenceIdentifierSymbol(symbol); got != want {
			t.Fatalf("evidenceIdentifierSymbol(%q) = %v, want %v", symbol, got, want)
		}
	}
}

func TestRequestFailuresAreLabelledAsExecutionFailures(t *testing.T) {
	analyzer := models.Finding{VerificationStatus: "needs_review", VerificationReason: "独立业务链扫描产生的源码候选，尚需 Analyzer/Confirmer 验证", MissingEvidence: `["automated_verification_incomplete","analyzer_request_failed"]`}
	if !findingHasAutomatedVerificationFailure(analyzer) || automatedEvidenceGapLabel(analyzer) != "分析模型请求失败（网关或网络），需重跑分析阶段" {
		t.Fatalf("analyzer outage hidden behind a generic verification gap: %q", automatedEvidenceGapLabel(analyzer))
	}
	confirmer := models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["confirmer_request_failed","automated_verification_incomplete"]`}
	if automatedEvidenceGapLabel(confirmer) != "确认模型请求失败（网关或网络），需重跑确认阶段" {
		t.Fatalf("confirmer outage mislabelled: %q", automatedEvidenceGapLabel(confirmer))
	}
	generic := models.Finding{VerificationStatus: "needs_review", MissingEvidence: `["automated_verification_incomplete"]`}
	if automatedEvidenceGapLabel(generic) != "模型验证未完成或源码覆盖不足" {
		t.Fatalf("generic gap label changed: %q", automatedEvidenceGapLabel(generic))
	}
}
