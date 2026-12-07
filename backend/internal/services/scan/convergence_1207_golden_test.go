package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

type mockConflictArbitrationAdapter struct {
	verdict string
	reason  string
	calls   int
	lastMsg string
}

func (m *mockConflictArbitrationAdapter) Name() string { return "mock-conflict-arbitrator" }

func (m *mockConflictArbitrationAdapter) ChatStream(context.Context, []ai.Message, func(string)) error {
	return nil
}

func (m *mockConflictArbitrationAdapter) Chat(_ context.Context, messages []ai.Message) (string, error) {
	m.calls++
	if len(messages) > 0 {
		m.lastMsg = messages[len(messages)-1].Content
	}
	raw, _ := json.Marshal(map[string]string{
		"verdict": m.verdict,
		"reason":  m.reason,
	})
	return string(raw), nil
}

func TestConvergence1207_SearchFilesStripsRepoWrapperPrefixAndCapsSymbolTargets(t *testing.T) {
	fixtures := map[string]string{
		"idurar-erp-crm-master/frontend/src/modules/QuoteModule/UpdateQuoteModule/index.jsx": "export default function UpdateQuoteModule() { return null; }\n",
		"idurar-erp-crm-master/frontend/src/pages/Quote/QuoteUpdate.jsx":                     "const entity = 'quote';\nexport default function QuoteUpdate() {}\n",
		"idurar-erp-crm-master/frontend/src/modules/InvoiceModule/index.jsx":                 "export default function InvoiceModule() { return null; }\n",
		"idurar-erp-crm-master/backend/src/app.js":                                           "const express = require('express');\nmodule.exports = express();\n",
	}
	for i := 0; i < 12; i++ {
		fixtures[fmt.Sprintf("idurar-erp-crm-master/frontend/src/components/Widget%02d.jsx", i)] = fmt.Sprintf("export function Widget%02d() {}\n", i)
	}
	root, files, index := semanticFixture(t, fixtures)
	resolver := newRepositoryEvidenceResolver(root, files, index)

	// 1. Scoped search_files(symbol="erp", file_path="idurar-erp-crm-master/frontend/src") must NOT match repo root prefix.
	erpScopedTargets, erpScopedGaps := resolver.discoverEvidenceTargets(context.Background(), ai.EvidenceRequest{
		Kind:     "search_files",
		FilePath: "idurar-erp-crm-master/frontend/src",
		Symbol:   "erp",
	})
	if len(erpScopedTargets) != 0 {
		t.Fatalf("expected 0 matches for symbol='erp' beneath idurar-erp-crm-master/frontend/src, got %d: %+v", len(erpScopedTargets), erpScopedTargets)
	}
	if !containsString(erpScopedGaps, "inventory_not_found") {
		t.Fatalf("expected inventory_not_found gap when symbol='erp' matches only repo root folder, got %v", erpScopedGaps)
	}

	// 2. Unscoped search_files(symbol="erp", file_path="") must ALSO strip shared top-level repo folder idurar-erp-crm-master/.
	erpUnscopedTargets, _ := resolver.discoverEvidenceTargets(context.Background(), ai.EvidenceRequest{
		Kind:   "search_files",
		Symbol: "erp",
	})
	if len(erpUnscopedTargets) != 0 {
		t.Fatalf("expected 0 matches for unscoped symbol='erp' against wrapper folder idurar-erp-crm-master/, got %+v", erpUnscopedTargets)
	}

	// 3. search_files(symbol="Quote") still matches QuoteModule and QuoteUpdate!
	quoteTargets, quoteGaps := resolver.discoverEvidenceTargets(context.Background(), ai.EvidenceRequest{
		Kind:     "search_files",
		FilePath: "idurar-erp-crm-master/frontend/src",
		Symbol:   "Quote",
	})
	if len(quoteTargets) != 2 || len(quoteGaps) != 0 {
		t.Fatalf("expected 2 Quote matches with 0 gaps, got targets=%+v gaps=%v", quoteTargets, quoteGaps)
	}

	// 4. Symbol/extension search_files auto-target limit is tightened to 8 with inventory_partial.
	widgetTargets, widgetGaps := resolver.discoverEvidenceTargets(context.Background(), ai.EvidenceRequest{
		Kind:     "search_files",
		FilePath: "idurar-erp-crm-master/frontend/src",
		Symbol:   "Widget",
	})
	if len(widgetTargets) != 8 || !containsString(widgetGaps, "inventory_partial") {
		t.Fatalf("expected symbol search_files cap=8 with inventory_partial, got len=%d gaps=%v", len(widgetTargets), widgetGaps)
	}
	extTargets, extGaps := resolver.discoverEvidenceTargets(context.Background(), ai.EvidenceRequest{
		Kind:     "search_files",
		FilePath: "idurar-erp-crm-master/frontend/src",
		Symbol:   "*.jsx",
	})
	if len(extTargets) != 8 || !containsString(extGaps, "inventory_partial") {
		t.Fatalf("expected extension search_files cap=8 with inventory_partial, got len=%d gaps=%v", len(extTargets), extGaps)
	}
}

func TestConvergence1207_BusinessChainUnbackedFrontendEntityAndUnmountedDeadCodeFacts(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"idurar-erp-crm-master/frontend/src/modules/QuoteModule/UpdateQuoteModule/index.jsx": `import { erp } from '@/redux/erp/actions';
export default function UpdateQuoteModule({ config }) {
  const onSubmit = (id, jsonData) => dispatch(erp.update({ entity: 'quote', id, jsonData }));
  return onSubmit;
}
`,
		"idurar-erp-crm-master/frontend/src/modules/InvoiceModule/UpdateInvoiceModule/index.jsx": `import { erp } from '@/redux/erp/actions';
export default function UpdateInvoiceModule({ config }) {
  const onSubmit = (id, jsonData) => dispatch(erp.update({ entity: 'invoice', id, jsonData }));
  return onSubmit;
}
`,
		"idurar-erp-crm-master/backend/package.json": `{"name":"idurar-backend","scripts":{"start":"node src/server.js"}}`,
		"idurar-erp-crm-master/backend/src/models/appModels/Invoice.js": `const mongoose = require('mongoose');
module.exports = mongoose.model('Invoice', new mongoose.Schema({ total: Number, quote_prefix: String }));
`,
		"idurar-erp-crm-master/backend/src/controllers/appControllers/invoiceController/update.js": `const update = async (req, res) => {
  const result = await Invoice.findOneAndUpdate({ _id: req.params.id }, { $set: { total: req.body.total } });
  return res.status(200).json({ success: true, result });
};
module.exports = update;
`,
		"idurar-erp-crm-master/backend/src/routes/appRoutes/appApi.js": `const express = require('express');
const router = express.Router();
const updateInvoice = require('../../controllers/appControllers/invoiceController/update');
router.patch('/invoice/update/:id', updateInvoice);
module.exports = router;
`,
		"idurar-erp-crm-master/backend/src/middlewares/serverData.js": `const mongoose = require('mongoose');
exports.getOne = ({ model, id }) => {
  const Model = mongoose.model(model);
  return Model.findOne({ _id: id, removed: false });
};
`,
		"idurar-erp-crm-master/backend/src/controllers/coreControllers/setup.js": `const setup = async (req, res) => {
  const Admin = mongoose.model('Admin');
  await new Admin({ email: req.body.email }).save();
  return res.status(200).json({ success: true });
};
module.exports = setup;
`,
	})

	chains := buildBusinessChainIndex(context.Background(), root, files, index)
	findJob := func(suffix string) *ai.BusinessChainJob {
		for i := range chains.jobs {
			if strings.HasSuffix(chains.jobs[i].Entry.FilePath, suffix) {
				return &chains.jobs[i]
			}
		}
		return nil
	}

	quoteJob := findJob("QuoteModule/UpdateQuoteModule/index.jsx")
	if quoteJob == nil {
		t.Fatalf("expected UpdateQuoteModule business chain job, got %+v", chains.jobs)
	}
	quotePacket := chains.prepare(context.Background(), *quoteJob, 16000)
	wantAbsentFact := "backend_route_absent_in_repo:quote (host static index confirmed 0 matching backend controllers/models/routes in repository)"
	if !containsString(quotePacket.RepositoryFacts, wantAbsentFact) {
		t.Fatalf("expected UpdateQuoteModule RepositoryFacts to contain %q, got %v", wantAbsentFact, quotePacket.RepositoryFacts)
	}

	invoiceJob := findJob("InvoiceModule/UpdateInvoiceModule/index.jsx")
	if invoiceJob == nil {
		t.Fatalf("expected UpdateInvoiceModule business chain job")
	}
	invoicePacket := chains.prepare(context.Background(), *invoiceJob, 16000)
	for _, fact := range invoicePacket.RepositoryFacts {
		if strings.Contains(fact, "backend_route_absent_in_repo:") {
			t.Fatalf("backed entity 'invoice' must NOT receive backend_route_absent_in_repo fact: %v", invoicePacket.RepositoryFacts)
		}
	}

	for _, deadSuffix := range []string{"middlewares/serverData.js", "controllers/coreControllers/setup.js"} {
		job := findJob(deadSuffix)
		if job == nil {
			t.Fatalf("expected business chain job for %s", deadSuffix)
		}
		pkt := chains.prepare(context.Background(), *job, 16000)
		if !containsString(pkt.RepositoryFacts, unmountedDeadCodeRepoFact) {
			t.Fatalf("expected %s RepositoryFacts to include %q, got %v", deadSuffix, unmountedDeadCodeRepoFact, pkt.RepositoryFacts)
		}
	}
}

func TestConvergence1207_PaginatedListAndDownloadPdfDeterministicSinkDiscovery(t *testing.T) {
	dir := t.TempDir()
	writeFile := func(rel, code string) string {
		abs := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(abs, []byte(code), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
		return abs
	}

	// Exact idurar createCRUDController/paginatedList.js structure:
	// - Line 3: unbounded `const limit = parseInt(req.query.items) || 10;` -> `.limit(limit)` (CWE-770)
	// - Line 6: destructuring with default values `const { sortBy = 'enabled', sortValue = -1, filter, equal } = req.query;`
	// - Line 13: 1-hop container `fields.$or.push({ [field]: { $regex: new RegExp(req.query.q, 'i') } });`
	// - Line 17: `Model.find({ removed: false, [filter]: equal, ...fields })` (CWE-943)
	paginatedRel := "backend/src/controllers/middlewaresControllers/createCRUDController/paginatedList.js"
	paginatedSrc := strings.Join([]string{
		"const paginatedList = async (Model, req, res) => {",
		"  const page = req.query.page || 1;",
		"  const limit = parseInt(req.query.items) || 10;",
		"  const skip = page * limit - limit;",
		"",
		"  const { sortBy = 'enabled', sortValue = -1, filter, equal } = req.query;",
		"",
		"  const fieldsArray = req.query.fields ? req.query.fields.split(',') : [];",
		"  let fields;",
		"  fields = fieldsArray.length === 0 ? {} : { $or: [] };",
		"",
		"  for (const field of fieldsArray) {",
		"    fields.$or.push({ [field]: { $regex: new RegExp(req.query.q, 'i') } });",
		"  }",
		"",
		"  // Querying database",
		"  const resultsPromise = Model.find({",
		"    removed: false,",
		"    [filter]: equal,",
		"    ...fields,",
		"  })",
		"    .skip(skip)",
		"    .limit(limit)",
		"    .sort({ [sortBy]: sortValue })",
		"    .populate()",
		"    .exec();",
		"",
		"  const [result] = await Promise.all([resultsPromise]);",
		"  return res.status(200).json({ success: true, result });",
		"};",
		"module.exports = paginatedList;",
	}, "\n") + "\n"

	// Exact idurar downloadHandler/downloadPdf.js raw error exposure structure:
	downloadRel := "backend/src/handlers/downloadHandler/downloadPdf.js"
	downloadLines := make([]string, 0, 76)
	downloadLines = append(downloadLines,
		"const custom = require('@/controllers/pdfController');",
		"const mongoose = require('mongoose');",
		"const downloadPdf = async (req, res, { directory, id }) => {",
		"  try {",
	)
	for len(downloadLines) < 66 {
		downloadLines = append(downloadLines, "    // pdf lookup logic")
	}
	downloadLines = append(downloadLines,
		"  } catch (error) {",
		"    return res.status(500).json({",
		"      success: false,",
		"      result: null,",
		"      message: error.message,",
		"      error,",
		"    });",
		"  }",
		"};",
		"module.exports = downloadPdf;",
	)
	if !strings.Contains(downloadLines[67], "return res.status(500).json({") {
		t.Fatalf("expected line 68 to be res.status(500).json, got %q", downloadLines[67])
	}

	// Negative precision control: bounded Math.min limit and safe error.message-only response.
	safeHandlerRel := "backend/src/controllers/appControllers/safeList.js"
	safeHandlerSrc := strings.Join([]string{
		"const safeList = async (Model, req, res) => {",
		"  try {",
		"    const limit = Math.min(parseInt(req.query.items, 10) || 10, 100);",
		"    const rows = await Model.find({ removed: false }).limit(limit).exec();",
		"    return res.status(200).json({ success: true, result: rows });",
		"  } catch (error) {",
		"    return res.status(500).json({ success: false, message: error.message });",
		"  }",
		"};",
		"module.exports = safeList;",
	}, "\n") + "\n"

	files := []string{
		writeFile(paginatedRel, paginatedSrc),
		writeFile(downloadRel, strings.Join(downloadLines, "\n")+"\n"),
		writeFile(safeHandlerRel, safeHandlerSrc),
	}

	task := &models.ScanTask{Base: models.Base{ID: "task-1207-sinks"}, ProjectID: "proj-idurar", Config: `{"dimensions":["security"]}`}
	findings, _ := discoverSinkCandidatesWithReport(context.Background(), task, dir, files)

	var gotPaginatedNoSQL, gotPaginatedLimit, gotDownloadRawErr *models.Finding
	for i := range findings {
		f := &findings[i]
		if f.FilePath == safeHandlerRel && (f.CWE == "CWE-943" || f.CWE == "CWE-770" || f.CWE == "CWE-209") {
			t.Fatalf("unexpected false-positive sink finding in safeList.js: %s at line %d", f.CWE, f.LineNumber)
		}
		if f.FilePath == paginatedRel && f.CWE == "CWE-943" && f.LineNumber == 17 {
			gotPaginatedNoSQL = f
		}
		if f.FilePath == paginatedRel && f.CWE == "CWE-770" && f.LineNumber == 3 {
			gotPaginatedLimit = f
		}
		if f.FilePath == downloadRel && f.CWE == "CWE-209" && f.LineNumber == 68 {
			gotDownloadRawErr = f
		}
	}

	if gotPaginatedNoSQL == nil {
		t.Fatalf("missing CWE-943 candidate on paginatedList.js:17; findings=%+v", findings)
	}
	if gotPaginatedLimit == nil {
		t.Fatalf("missing CWE-770 candidate on paginatedList.js:3; findings=%+v", findings)
	}
	if gotDownloadRawErr == nil {
		t.Fatalf("missing CWE-209 candidate on downloadPdf.js:68; findings=%+v", findings)
	}

	for name, seed := range map[string]*models.Finding{
		"paginatedList CWE-943": gotPaginatedNoSQL,
		"paginatedList CWE-770": gotPaginatedLimit,
		"downloadPdf CWE-209":   gotDownloadRawErr,
	} {
		if !findingHasFlowEvidence(*seed) {
			t.Fatalf("%s failed findingHasFlowEvidence: chain=%s", name, seed.ChainNodes)
		}
		confirmed := *seed
		confirmed.Status = "confirmed"
		confirmed.VerificationStatus = "confirmed"
		confirmed.VerificationMethod = "independent_blind_review"
		if dec := evaluateFindingEvidenceContractWithPolicy(confirmed, findingEvidencePolicy{AutoRejectUnproven: true}); dec.Action != "pass" {
			t.Fatalf("confirmed %s failed post-scan evidence contract: %+v", name, dec)
		}
	}
}

func TestConvergence1207_NoSQLRegexLineAnchorAndMassAssignmentPrecision(t *testing.T) {
	dir := t.TempDir()
	resetRel := "controllers/coreControllers/adminAuth/resetPassword.js"
	resetAbs := filepath.Join(dir, filepath.FromSlash(resetRel))
	if err := os.MkdirAll(filepath.Dir(resetAbs), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Exact line layout:
	// Line 11: const { password, userId, resetToken } = req.body;
	// Line 13: const user = await User.findOne({ user: userId, removed: false });
	resetLines := []string{
		"const Joi = require('joi');",
		"const mongoose = require('mongoose');",
		"const bcrypt = require('bcryptjs');",
		"const shortid = require('shortid');",
		"",
		"// Password reset controller",
		"const resetPassword = async (req, res, { userModel }) => {",
		"  const User = mongoose.model(userModel);",
		"  const UserPassword = mongoose.model(userModel + 'Password');",
		"",
		"  const { password, userId, resetToken } = req.body;",
		"",
		"  const user = await User.findOne({ user: userId, removed: false });",
		"  if (!user) return res.status(404).json({ success: false });",
		"  return res.status(200).json({ success: true });",
		"};",
		"module.exports = resetPassword;",
	}
	if !strings.Contains(resetLines[10], "const { password, userId, resetToken } = req.body;") ||
		!strings.Contains(resetLines[12], "User.findOne({ user: userId") {
		t.Fatalf("unexpected fixture line alignment: L11=%q L13=%q", resetLines[10], resetLines[12])
	}
	resetSrc := strings.Join(resetLines, "\n") + "\n"
	if err := os.WriteFile(resetAbs, []byte(resetSrc), 0o644); err != nil {
		t.Fatalf("write resetPassword.js: %v", err)
	}

	nosqlRule := models.AuditRule{
		Name:      "NoSQL query injection",
		Category:  "Injection",
		Severity:  "high",
		Language:  "multi",
		Pattern:   BuiltinNoSQLInjectionPattern,
		RuleType:  "regex",
		IsBuiltin: true,
		IsActive:  true,
		CWE:       "CWE-943",
	}
	nosqlMatches := scanFileWithRules(resetRel, resetAbs, resetSrc, []models.AuditRule{nosqlRule})
	if len(nosqlMatches) != 1 || nosqlMatches[0].LineNumber != 13 {
		t.Fatalf("expected NoSQL regex rule on resetPassword.js to anchor on query sink line 13 (not destructuring line 11), got %+v", nosqlMatches)
	}

	massRule := models.AuditRule{
		Name:      "Mass assignment from request",
		Category:  "Access Control",
		Severity:  "medium",
		Language:  "multi",
		Pattern:   BuiltinMassAssignmentPattern,
		RuleType:  "regex",
		IsBuiltin: true,
		IsActive:  true,
		CWE:       "CWE-915",
	}

	// False positive control: soft-delete with req.params.id filter must NOT match.
	removeSrc := `const remove = async (Model, req, res) => {
  const result = await Invoice.findOneAndUpdate(
    { _id: req.params.id, removed: false },
    { $set: { removed: true } },
    { new: true }
  ).exec();
  return res.status(200).json({ success: true, result });
};
`
	if gotFP := scanFileWithRules("controllers/invoiceController/remove.js", "", removeSrc, []models.AuditRule{massRule}); len(gotFP) != 0 {
		t.Fatalf("soft-delete findOneAndUpdate({ _id: req.params.id }, { $set: { removed: true } }) must NOT match Mass assignment rule, got %+v", gotFP)
	}

	// True positive controls: Model.create(req.body) and Object.assign(user, req.body) MUST match.
	for name, sample := range map[string]string{
		"Model.create(req.body)":        "const create = async (Model, req) => await Model.create(req.body);\n",
		"Model.create({...req.body})":   "const create = async (Model, req) => await Model.create({ ...req.body, createdBy: req.admin._id });\n",
		"Object.assign(user, req.body)": "const patch = (user, req) => { Object.assign(user, req.body); return user.save(); };\n",
	} {
		if gotTP := scanFileWithRules("controllers/create.js", "", sample, []models.AuditRule{massRule}); len(gotTP) == 0 {
			t.Fatalf("expected Mass assignment rule to match %s", name)
		}
	}
}

func TestConvergence1207_ConflictArbitrationAndBaselineRegressionSeeds(t *testing.T) {
	summaryFn := strings.Join([]string{
		"const summary = async (Model, req, res) => {",
		"  const results = await Model.find({ removed: false })",
		"    .where(req.query.filter)",
		"    .equals(req.query.equal)",
		"    .exec();",
		"  return res.status(200).json({ success: true, result: results });",
		"};",
	}, "\n")

	confirmedL10 := models.Finding{
		FilePath:           "backend/src/controllers/middlewaresControllers/createCRUDController/summary.js",
		LineNumber:         10,
		FunctionName:       "summary",
		FunctionStartLine:  3,
		FunctionEndLine:    16,
		FunctionCode:       summaryFn,
		CodeSnippet:        "const results = await Model.find({ removed: false })",
		Scanner:            "ai_llm",
		Severity:           "high",
		CWE:                "CWE-943",
		Title:              "NoSQL 注入",
		Category:           "NoSQL 注入",
		Description:        "req.query.filter/equal 传入 Mongoose .where().equals()。",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		VerificationReason: "Analyzer observed local req.query.filter/equal passed into .where().equals().",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "req.query.filter", FilePath: "backend/src/controllers/middlewaresControllers/createCRUDController/summary.js", Line: 11, Evidence: ".where(req.query.filter)"},
			{Role: "sink", Name: "Model.find", FilePath: "backend/src/controllers/middlewaresControllers/createCRUDController/summary.js", Line: 10, Evidence: "const results = await Model.find({ removed: false })"},
		}),
		Confidence: 0.88,
	}
	rejectedL11 := models.Finding{
		FilePath:           "backend/src/controllers/middlewaresControllers/createCRUDController/summary.js",
		LineNumber:         11,
		FunctionName:       "summary",
		FunctionStartLine:  3,
		FunctionEndLine:    16,
		FunctionCode:       summaryFn,
		CodeSnippet:        ".where(req.query.filter)",
		Scanner:            "rule:NoSQL query injection",
		Severity:           "high",
		CWE:                "CWE-943",
		Title:              "NoSQL 注入",
		Category:           "NoSQL 注入",
		Description:        "createCRUDController 默认 summary 被各挂载控制器重写。",
		Status:             "false_positive",
		VerificationStatus: "rejected",
		VerificationMethod: "independent_blind_review",
		VerificationReason: "Confirmer verified all mounted appControllers override methods.summary with custom aggregation pipelines; createCRUDController/summary.js has 0 active route mounts.",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "defense", Name: "methods.summary override", FilePath: "backend/src/controllers/appControllers/invoiceController/index.js", Line: 12, Evidence: "methods.summary = summary;"},
		}),
		Confidence: 0.30,
	}

	merged := mergeScanFindings([]models.Finding{confirmedL10, rejectedL11})
	if len(merged) != 1 {
		t.Fatalf("expected summary.js:10 and :11 to merge into 1 finding, got %d: %+v", len(merged), merged)
	}
	preMeta := parseFindingObject(merged[0].FindingMetadata)
	if !metadataBool(preMeta, "conflict_arbitration_required") {
		t.Fatalf("expected conflict_arbitration_required=true on merged conflict, got meta=%+v", preMeta)
	}
	if preMeta["conflict_confirmed_reason"] == "" || preMeta["conflict_rejected_reason"] == "" {
		t.Fatalf("expected both conflict_confirmed_reason and conflict_rejected_reason preserved, got meta=%+v", preMeta)
	}

	// 1. Offline deterministic tie-break resolves cleanly and deletes conflict_arbitration_required.
	offlineResolved := arbitrateConflictingMergedFindings(context.Background(), nil, nil, "", append([]models.Finding(nil), merged...), nil)
	if offlineResolved[0].VerificationStatus != "rejected" || offlineResolved[0].Status != "false_positive" {
		t.Fatalf("expected offline arbitration to resolve override proof to rejected/false_positive, got status=%q verif=%q reason=%q",
			offlineResolved[0].Status, offlineResolved[0].VerificationStatus, offlineResolved[0].VerificationReason)
	}
	if strings.Contains(offlineResolved[0].VerificationReason, "Conflicting verification evidence") {
		t.Fatalf("expected Conflicting verification evidence text cleared after arbitration, got %q", offlineResolved[0].VerificationReason)
	}
	offlineMeta := parseFindingObject(offlineResolved[0].FindingMetadata)
	if _, stillRequired := offlineMeta["conflict_arbitration_required"]; stillRequired {
		t.Fatalf("expected conflict_arbitration_required deleted after offline arbitration, got %+v", offlineMeta)
	}

	// 2. Live 1-turn LLM arbitration adapter resolves decisively and deletes conflict_arbitration_required.
	mockLLM := &mockConflictArbitrationAdapter{
		verdict: "confirmed",
		reason:  "coreApi mounts /api/taxes/summary via createCRUDController without methods.summary override.",
	}
	llmResolved := arbitrateConflictingMergedFindings(context.Background(), nil, nil, "", append([]models.Finding(nil), merged...), mockLLM)
	if mockLLM.calls != 1 {
		t.Fatalf("expected 1-turn LLM arbitration call, got %d", mockLLM.calls)
	}
	if !strings.Contains(mockLLM.lastMsg, "methods.summary = summary;") || !strings.Contains(mockLLM.lastMsg, "Analyzer observed local req.query.filter") {
		t.Fatalf("expected arbitration prompt to include both sides' reasons and chain node snippets, got %q", mockLLM.lastMsg)
	}
	if llmResolved[0].VerificationStatus != "confirmed" || llmResolved[0].Status != "confirmed" {
		t.Fatalf("expected LLM arbitration verdict=confirmed, got status=%q verif=%q", llmResolved[0].Status, llmResolved[0].VerificationStatus)
	}
	llmMeta := parseFindingObject(llmResolved[0].FindingMetadata)
	if _, stillRequired := llmMeta["conflict_arbitration_required"]; stillRequired {
		t.Fatalf("expected conflict_arbitration_required deleted after LLM arbitration, got %+v", llmMeta)
	}

	// 3. Baseline confirmed regression seed injection: injects uncovered baseline confirmed finding, skips covered within +-15 lines.
	dir := t.TempDir()
	relPath := "backend/src/handlers/downloadHandler/downloadPdf.js"
	absPath := filepath.Join(dir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	src := strings.Join([]string{
		"const downloadPdf = async (req, res) => {",
		"  const doc = await Model.findOne({ _id: req.params.id });",
		"  try {",
		"    return res.status(200).json({ ok: true, doc });",
		"  } catch (err) {",
		"    return res.status(500).json({ ok: false, err });",
		"  }",
		"};",
	}, "\n") + "\n"
	if err := os.WriteFile(absPath, []byte(src), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	task := &models.ScanTask{Base: models.Base{ID: "cur-1207"}, ProjectID: "proj-idurar"}
	existingSeeds := []models.Finding{
		{FilePath: relPath, LineNumber: 2, CWE: "CWE-639", Title: "对象级授权缺失（IDOR/BOLA）", Category: "对象级授权缺失（IDOR/BOLA）", Scanner: "logic_semantic"},
	}
	baselineConfirmed := []models.Finding{
		// Covered within +-15 lines & same CWE-639 family -> MUST NOT inject duplicate seed!
		{ScanTaskID: "base-1206", FilePath: "idurar-erp-crm-master/" + relPath, LineNumber: 3, CWE: "CWE-639", Title: "对象级授权缺失（IDOR/BOLA）", Category: "对象级授权缺失（IDOR/BOLA）", Severity: "high", Status: "confirmed", VerificationStatus: "confirmed"},
		// Different vulnerability family (CWE-209 vs CWE-639) on same file -> MUST inject unverified baseline_regression_seed!
		{ScanTaskID: "base-1206", FilePath: "idurar-erp-crm-master/" + relPath, LineNumber: 6, CWE: "CWE-209", Title: "敏感信息泄露", Category: "敏感信息泄露", Severity: "medium", Status: "confirmed", VerificationStatus: "confirmed"},
	}
	injected := buildBaselineConfirmedRegressionSeeds(task, dir, []string{absPath}, existingSeeds, baselineConfirmed)
	if len(injected) != 1 {
		t.Fatalf("expected exactly 1 baseline_regression_seed (for uncovered CWE-209, skipping covered CWE-639), got %d: %+v", len(injected), injected)
	}
	if injected[0].Scanner != "baseline_regression_seed" || injected[0].VerificationStatus != "unverified" || injected[0].CWE != "CWE-209" || injected[0].LineNumber != 6 {
		t.Fatalf("unexpected injected baseline regression seed: %+v", injected[0])
	}
	if !strings.Contains(injected[0].FunctionCode, "const downloadPdf") || strings.TrimSpace(injected[0].CodeSnippet) == "" {
		t.Fatalf("expected hydrated CodeSnippet & FunctionCode on baseline_regression_seed, got %+v", injected[0])
	}
}

func TestConvergence1207_RejectedFindingsSyncEvidenceContractActionAndNeverFlipToNeedsReview(t *testing.T) {
	// Reproduces the exact 28-row bug: a logic/IDOR candidate rejected by Confirmer
	// counterexample (single-role shared ledger / soft-delete without req.body) does NOT
	// satisfy confirmation-only "global control and counterexample inspection".
	// It must stay VerificationStatus="rejected" / Status="false_positive" AND carry
	// evidence_contract.action == "rejected_by_counterexample" with missing == [].
	rejectedLogicFinding := models.Finding{
		FilePath:           "idurar-erp-crm-master/backend/src/controllers/appControllers/invoiceController/remove.js",
		LineNumber:         8,
		EndLine:            14,
		Severity:           "high",
		Dimension:          "security",
		Category:           "对象级授权缺失（IDOR/BOLA）",
		VulnerabilityType:  "对象级授权缺失（IDOR/BOLA）",
		Title:              "对象级授权缺失（IDOR/BOLA）",
		Description:        "候选假设 remove 接口缺少租户隔离。",
		CodeSnippet:        "const result = await Model.findOneAndUpdate({ _id: req.params.id, removed: false }, { $set: { removed: true } });",
		FunctionCode:       "const remove = async (Model, req, res) => {\n  const result = await Model.findOneAndUpdate({ _id: req.params.id, removed: false }, { $set: { removed: true } });\n  return res.status(200).json({ success: true, result });\n};",
		CWE:                "CWE-639",
		Scanner:            "logic_semantic",
		Status:             "false_positive",
		VerificationStatus: "rejected",
		VerificationMethod: "independent_blind_review",
		VerificationReason: "源码核验全仓为单角色共享企业后台账本，无多租户字段，不构成越权漏洞。",
		MissingEvidence:    `["global control and counterexample inspection"]`,
		Confidence:         0.25,
	}

	processed := applyFindingEvidenceContractWithPolicy([]models.Finding{rejectedLogicFinding}, findingEvidencePolicy{AutoRejectUnproven: true})
	if len(processed) != 1 {
		t.Fatalf("expected 1 processed finding, got %d", len(processed))
	}
	got := PrepareFindingForDetail(processed[0])
	if got.VerificationStatus != "rejected" || got.Status != "false_positive" {
		t.Fatalf("rejected finding flipped to status=%q verification=%q", got.Status, got.VerificationStatus)
	}
	if got.MissingEvidence != "[]" {
		t.Fatalf("expected rejected finding MissingEvidence cleared to [], got %s", got.MissingEvidence)
	}

	var meta map[string]interface{}
	if err := json.Unmarshal([]byte(got.FindingMetadata), &meta); err != nil {
		t.Fatalf("unmarshal FindingMetadata: %v", err)
	}
	checkContract := func(label string, ec map[string]interface{}) {
		t.Helper()
		if ec == nil {
			t.Fatalf("%s is nil in metadata=%+v", label, meta)
		}
		if ec["action"] != "rejected_by_counterexample" {
			t.Fatalf("expected %s.action='rejected_by_counterexample', got %#v", label, ec["action"])
		}
		if ec["reason"] != rejectedByCounterexampleReason {
			t.Fatalf("expected %s.reason=%q, got %#v", label, rejectedByCounterexampleReason, ec["reason"])
		}
		missingSlice, ok := ec["missing"].([]interface{})
		if !ok || len(missingSlice) != 0 {
			t.Fatalf("expected %s.missing to be empty array [], got %#v", label, ec["missing"])
		}
	}

	topEC, _ := meta["evidence_contract"].(map[string]interface{})
	checkContract("evidence_contract", topEC)

	card, _ := meta["decision_card"].(map[string]interface{})
	if card == nil || card["review_only"] != false || card["verdict"] != "rejected" {
		t.Fatalf("expected decision_card review_only=false verdict=rejected, got %#v", card)
	}
	cardEC, _ := card["evidence_contract"].(map[string]interface{})
	checkContract("decision_card.evidence_contract", cardEC)
}
