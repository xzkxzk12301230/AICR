package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func openMockPostgresDB(t *testing.T) (*gorm.DB, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	return db, mock
}

func TestProjectBusinessInvariantsPersistAndInheritConfig(t *testing.T) {
	db, mock := openMockPostgresDB(t)
	projectID := "proj-1204-invariants"
	key := ProjectBusinessInvariantsSettingKey(projectID)

	// First save: no existing row -> saves normalized deduplicated list.
	mock.ExpectQuery(`SELECT \* FROM "system_settings" WHERE key = \$1`).
		WithArgs(key, 1).
		WillReturnError(gorm.ErrRecordNotFound)
	mock.ExpectExec(`UPDATE "system_settings" SET`).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`INSERT INTO "system_settings"`).
		WillReturnResult(sqlmock.NewResult(1, 1))

	saved, added, err := SaveProjectBusinessInvariants(db, projectID, []string{
		"  订单金额必须大于 0  ",
		"订单金额必须大于 0",
		"单公司管理员共享账本",
	}, false)
	if err != nil {
		t.Fatalf("SaveProjectBusinessInvariants failed: %v", err)
	}
	if added != 2 || len(saved) != 2 || saved[0] != "订单金额必须大于 0" || saved[1] != "单公司管理员共享账本" {
		t.Fatalf("unexpected saved invariants: added=%d saved=%v", added, saved)
	}

	// Second save (incremental adopt): merges onto existing row without losing rule 1.
	storedJSON := `["订单金额必须大于 0","单公司管理员共享账本"]`
	mock.ExpectQuery(`SELECT \* FROM "system_settings" WHERE key = \$1`).
		WithArgs(key, 1).
		WillReturnRows(sqlmock.NewRows([]string{"key", "value", "category"}).AddRow(key, storedJSON, projectBusinessInvariantsCategory))
	mock.ExpectExec(`UPDATE "system_settings" SET`).
		WillReturnResult(sqlmock.NewResult(0, 1))

	saved2, added2, err := SaveProjectBusinessInvariants(db, projectID, []string{
		"单公司管理员共享账本",
		"退款只能从已支付状态发起",
	}, false)
	if err != nil {
		t.Fatalf("incremental SaveProjectBusinessInvariants failed: %v", err)
	}
	if added2 != 1 || len(saved2) != 3 {
		t.Fatalf("expected 1 new rule merged into 3 total, got added=%d saved=%v", added2, saved2)
	}

	// MergeProjectBusinessInvariantsConfig: inherits saved rules when task.Config omits business_invariants.
	fullJSON := `["订单金额必须大于 0","单公司管理员共享账本","退款只能从已支付状态发起"]`
	mock.ExpectQuery(`SELECT \* FROM "system_settings" WHERE key = \$1`).
		WithArgs(key, 1).
		WillReturnRows(sqlmock.NewRows([]string{"key", "value", "category"}).AddRow(key, fullJSON, projectBusinessInvariantsCategory))

	merged := MergeProjectBusinessInvariantsConfig(db, projectID, `{"dimensions":["security"],"logic_scan_mode":"deep"}`)
	parsed := parseScanSelection(merged)
	if parsed.LogicScanMode != "deep" || len(parsed.BusinessInvariants) != 3 || parsed.BusinessInvariants[2] != "退款只能从已支付状态发起" {
		t.Fatalf("expected inherited invariants in merged config, got %s", merged)
	}

	// Explicit override in task.Config is preserved without querying or overwriting.
	override := `{"business_invariants":["仅本次扫描生效的自定义约束"]}`
	gotOverride := MergeProjectBusinessInvariantsConfig(db, projectID, override)
	if gotOverride != override {
		t.Fatalf("expected explicit business_invariants override to remain untouched, got %s", gotOverride)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet sqlmock expectations: %v", err)
	}
}

func TestRepositoryArchitectureFactSingleRoleSharedLedger(t *testing.T) {
	t.Run("emits single_role_shared_ledger for single-role owner schema with zero tenant fields", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"backend/src/models/coreModels/Admin.js": `const mongoose = require('mongoose');
const adminSchema = new mongoose.Schema({
  email: { type: String, required: true },
  role: {
    type: String,
    default: 'owner',
    enum: ['owner'],
  },
});
module.exports = mongoose.model('Admin', adminSchema);
`,
			"backend/src/models/appModels/Invoice.js": `const mongoose = require('mongoose');
const invoiceSchema = new mongoose.Schema({
  number: Number,
  createdBy: { type: mongoose.Schema.ObjectId, ref: 'Admin' },
});
module.exports = mongoose.model('Invoice', invoiceSchema);
`,
			"backend/src/app.js": `const express = require('express');
const app = express();
app.use(express.json());
`,
		})
		facts := newRepositoryEvidenceResolver(root, files, index).repositoryArchitectureFacts(context.Background())
		joined := strings.Join(facts, "\n")
		want := "single_role_shared_ledger: repository user model defines a single privileged role (owner) with no tenant/organization isolation fields; same-role record sharing across authenticated controllers is the intended model unless an explicit per-user route/controller exists."
		if !strings.Contains(joined, want) {
			t.Fatalf("missing single_role_shared_ledger fact:\ngot:\n%s\nwant:\n%s", joined, want)
		}
	})

	t.Run("does not emit single_role_shared_ledger when multiple roles exist", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"backend/src/models/User.js": `const mongoose = require('mongoose');
const userSchema = new mongoose.Schema({
  role: { type: String, enum: ['owner', 'staff'] },
});
module.exports = mongoose.model('User', userSchema);
`,
		})
		joined := strings.Join(newRepositoryEvidenceResolver(root, files, index).repositoryArchitectureFacts(context.Background()), "\n")
		if strings.Contains(joined, "single_role_shared_ledger") {
			t.Fatalf("multi-role schema must not emit single_role_shared_ledger: %s", joined)
		}
	})

	t.Run("does not emit single_role_shared_ledger when tenantId exists", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"backend/src/models/Admin.js": `const mongoose = require('mongoose');
const adminSchema = new mongoose.Schema({
  role: { type: String, enum: ['admin'] },
});
module.exports = mongoose.model('Admin', adminSchema);
`,
			"backend/src/models/Invoice.js": `const mongoose = require('mongoose');
const invoiceSchema = new mongoose.Schema({ tenantId: String });
module.exports = mongoose.model('Invoice', invoiceSchema);
`,
		})
		joined := strings.Join(newRepositoryEvidenceResolver(root, files, index).repositoryArchitectureFacts(context.Background()), "\n")
		if strings.Contains(joined, "single_role_shared_ledger") {
			t.Fatalf("schema with tenantId must not emit single_role_shared_ledger: %s", joined)
		}
	})
}

func TestBusinessChainSkipsPureFrontendUtilityAndAnnotatesUnmountedController(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"frontend/package.json": `{"name":"erp-frontend"}`,
		"frontend/src/utils/helpers.js": `export function validateEmptyString(req, value) {
  const draft = { value };
  if (!value || String(value).trim() === '') {
    delete draft.value;
    return Promise.reject('empty');
  }
  return Promise.resolve(draft);
}
`,
		"frontend/src/forms/LoginForm.jsx": `export async function submitLogin(req) {
  await sessionStore.save(req.body);
  return fetch('/api/login', { method: 'POST', body: JSON.stringify(req.body) });
}
`,
		"backend/package.json": `{"name":"erp-backend","scripts":{"start":"node src/server.js"}}`,
		"backend/src/controllers/coreControllers/setup.js": `const setup = async (req, res) => {
  await Admin.save({ email: req.body.email });
  return res.status(200).json({ success: true });
};
module.exports = setup;
`,
		"backend/src/controllers/coreControllers/adminController.js": `const createAdmin = async (req, res) => {
  await Admin.save({ email: req.body.email });
  return res.status(200).json({ success: true });
};
module.exports = { createAdmin };
`,
		"backend/src/controllers/coreControllers/index.js": `const setup = require('./setup');
const adminController = require('./adminController');
module.exports = { setup, adminController };
`,
		"backend/src/routes/coreRoutes/coreApi.js": `const express = require('express');
const router = express.Router();
const { adminController } = require('../../controllers/coreControllers');
router.post('/admin/create', adminController.createAdmin);
module.exports = router;
`,
	})

	chains := buildBusinessChainIndex(context.Background(), root, files, index)

	var (
		hasPureValidatorJob bool
		hasLoginFormJob     bool
		setupJob            *ai.BusinessChainJob
		adminCtrlJob        *ai.BusinessChainJob
	)
	for i := range chains.jobs {
		j := &chains.jobs[i]
		switch j.Entry.FilePath {
		case "frontend/src/utils/helpers.js":
			hasPureValidatorJob = true
		case "frontend/src/forms/LoginForm.jsx":
			hasLoginFormJob = true
		case "backend/src/controllers/coreControllers/setup.js":
			setupJob = j
		case "backend/src/controllers/coreControllers/adminController.js":
			adminCtrlJob = j
		}
	}
	if hasPureValidatorJob {
		t.Fatalf("pure frontend validator without API/storage/DOM sink should not spawn standalone business chain job")
	}
	if !hasLoginFormJob {
		t.Fatalf("frontend component making fetch API call should still spawn business chain job")
	}
	if setupJob == nil {
		t.Fatalf("expected setup.js controller job in business chain index, got jobs=%+v", chains.jobs)
	}
	if !summaryHasUnmountedEntrypointHint(setupJob.Entry) {
		t.Fatalf("expected setup.js summary to carry unmounted_entrypoint_in_repo hint, got facts=%+v", setupJob.Entry.Facts)
	}
	packet := chains.prepare(context.Background(), *setupJob, 16000)
	if !strings.Contains(strings.Join(packet.RepositoryFacts, "\n"), unmountedEntrypointHint) {
		t.Fatalf("expected setup.js packet RepositoryFacts to include %s, got %v", unmountedEntrypointHint, packet.RepositoryFacts)
	}
	if len(packet.References) == 0 || !strings.Contains(packet.References[0].Applicability, unmountedEntrypointHint) {
		t.Fatalf("expected setup.js entry reference applicability to include %s, got %+v", unmountedEntrypointHint, packet.References)
	}
	if adminCtrlJob == nil {
		t.Fatalf("expected mounted adminController.js job")
	}
	if summaryHasUnmountedEntrypointHint(adminCtrlJob.Entry) {
		t.Fatalf("mounted adminController.js must NOT be marked unmounted: %+v", adminCtrlJob.Entry.Facts)
	}
}

func TestFrontendStaticViewRuleNoiseSuppression(t *testing.T) {
	root := t.TempDir()
	writeFile := func(rel, content string) string {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return full
	}

	jsxFile := writeFile("frontend/src/pages/Invoice/index.jsx", `import React from 'react';
export default function InvoiceView({ request, items, query, url, html }) {
  const found = items.find((item) => item.id === request.id);
  const load = () => fetch(url);
  const preview = () => window.open(request.path);
  return <div dangerouslySetInnerHTML={{ __html: html }}>{String(found)}{String(load)}{String(preview)}</div>;
}
`)
	tsxClientFile := writeFile("client/src/components/ReportView.tsx", `export function ReportView(request: any) {
  const sqlText = "SELECT * FROM invoices WHERE id = " + request.id;
  return <span>{sqlText}</span>;
}
`)
	nodeSSRFile := writeFile("frontend/src/ssr/loader.tsx", `import fs from 'node:fs';
export function loadTemplate(request: any) {
  return fs.readFileSync(request.filepath, 'utf8');
}
`)
	backendFile := writeFile("backend/src/controllers/proxy.js", `async function proxy(req, res) {
  const out = await fetch(req.query.url);
  return res.send(out);
}
`)

	rules := []models.AuditRule{
		{Name: "路径遍历", Category: "路径遍历", Severity: "high", Language: "multi", RuleType: "regex", IsBuiltin: true, IsActive: true, CWE: "CWE-22", Pattern: `(?i)(open\(|readFile|readFileSync|path\.join)[\s\S]{0,120}(request|req\.|filepath|path)`},
		{Name: "SSRF", Category: "SSRF", Severity: "high", Language: "multi", RuleType: "regex", IsBuiltin: true, IsActive: true, CWE: "CWE-918", Pattern: `(?i)(\bfetch\s*\(|axios\.(get|post)\b)[\s\S]{0,120}(request|req\.|query|url)`},
		{Name: "NoSQL query injection", Category: "Injection", Severity: "high", Language: "multi", RuleType: "regex", IsBuiltin: true, IsActive: true, CWE: "CWE-943", Pattern: `(?i)(findOne|find|updateOne)\s*\([\s\S]{0,160}(req\.|request\.|params|query)`},
		{Name: "SQL 注入 - 字符串拼接", Category: "SQL注入", Severity: "critical", Language: "multi", RuleType: "regex", IsBuiltin: true, IsActive: true, CWE: "CWE-89", Pattern: `(?i)\b(select\s+[\s\S]{0,180}\s+from)\b[\s\S]{0,240}(\+\s*[A-Za-z_$])`},
		{Name: "XSS - 反射型", Category: "XSS", Severity: "high", Language: "multi", RuleType: "regex", IsBuiltin: true, IsActive: true, CWE: "CWE-79", Pattern: `(?i)\bdangerouslySetInnerHTML\b`},
	}

	got := scanFilesWithRules(root, []string{jsxFile, tsxClientFile, nodeSSRFile, backendFile}, rules)
	byFileAndCWE := map[string]bool{}
	for _, f := range got {
		byFileAndCWE[normalizeRelativePath(f.FilePath)+"|"+f.CWE] = true
	}

	// Pure browser JSX/TSX under frontend/src and client/src suppress CWE-22/918/943/89, but keep CWE-79 XSS!
	for _, suppressed := range []string{
		"frontend/src/pages/Invoice/index.jsx|CWE-22",
		"frontend/src/pages/Invoice/index.jsx|CWE-918",
		"frontend/src/pages/Invoice/index.jsx|CWE-943",
		"client/src/components/ReportView.tsx|CWE-89",
	} {
		if byFileAndCWE[suppressed] {
			t.Fatalf("expected server-only builtin rule %s to be suppressed on pure browser component, got findings=%+v", suppressed, got)
		}
	}
	if !byFileAndCWE["frontend/src/pages/Invoice/index.jsx|CWE-79"] {
		t.Fatalf("expected client-side XSS rule (CWE-79) to remain active on JSX component")
	}
	if !byFileAndCWE["frontend/src/ssr/loader.tsx|CWE-22"] {
		t.Fatalf("expected frontend file importing node:fs to retain CWE-22 server rule")
	}
	if !byFileAndCWE["backend/src/controllers/proxy.js|CWE-918"] {
		t.Fatalf("expected backend controller to retain CWE-918 SSRF rule")
	}
}

func TestPersistenceToastTruncationAndFingerprintDeduplication(t *testing.T) {
	var lockLines []string
	for i := 1; i <= 900; i++ {
		lockLines = append(lockLines, fmt.Sprintf(`    "dep-pkg-%04d": { "version": "1.0.%d", "resolved": "https://registry.npmjs.org/dep-pkg-%04d/-/dep-pkg-%04d-1.0.%d.tgz" },`, i, i, i, i, i))
	}
	hugeLockfile := "{\n" + strings.Join(lockLines, "\n") + "\n}"
	if len(hugeLockfile) <= 64*1024 {
		t.Fatalf("fixture lockfile too small: %d bytes", len(hugeLockfile))
	}

	var hugeChainFnLines []string
	for i := 1; i <= 300; i++ {
		hugeChainFnLines = append(hugeChainFnLines, fmt.Sprintf("  const step_%03d = computeStep(%d, payload);", i, i))
	}
	hugeChainFn := "function processOrder(payload) {\n" + strings.Join(hugeChainFnLines, "\n") + "\n}"
	if len(hugeChainFn) <= 10*1024 {
		t.Fatalf("fixture chain function too small: %d bytes", len(hugeChainFn))
	}

	chainJSON, _ := json.Marshal([]map[string]interface{}{
		{
			"role":                "sink",
			"file_path":           "backend/order.js",
			"line":                150,
			"function_start_line": 1,
			"function_end_line":   302,
			"function_code":       hugeChainFn,
		},
	})
	metaJSON, _ := json.Marshal(map[string]interface{}{
		"remediation_source": map[string]interface{}{
			"file_path": "package-lock.json",
			"line":      1,
			"end_line":  len(lockLines) + 2,
			"code":      hugeLockfile,
			"complete":  true,
		},
		"function_sources": map[string]interface{}{
			"main": map[string]interface{}{
				"code":       hugeLockfile,
				"start_line": 1,
				"end_line":   len(lockLines) + 2,
				"status":     "complete",
			},
			"nodes": []map[string]interface{}{
				{
					"file_path":              "backend/order.js",
					"line_number":            150,
					"function_start_line":    1,
					"function_end_line":      302,
					"function_code":          hugeChainFn,
					"function_source_status": "complete",
				},
			},
		},
	})

	compacted := compactFindingPersistencePayloads(models.Finding{
		FilePath:          "package-lock.json",
		LineNumber:        450,
		FunctionStartLine: 1,
		FunctionEndLine:   len(lockLines) + 2,
		FunctionName:      "完整配置文件",
		CodeContext:       hugeLockfile,
		FunctionCode:      hugeLockfile,
		ChainNodes:        string(chainJSON),
		DataFlowPath:      string(chainJSON),
		FindingMetadata:   string(metaJSON),
	})

	if len(compacted.CodeContext) > maxFindingCodeContextBytes {
		t.Fatalf("CodeContext exceeded 16KB cap: %d bytes", len(compacted.CodeContext))
	}
	if ctxLines := strings.Count(compacted.CodeContext, "\n") + 1; ctxLines > 2*findingCodeContextWindowRadius+1 {
		t.Fatalf("CodeContext exceeded +-30 line window (%d lines)", ctxLines)
	}
	if !strings.Contains(compacted.CodeContext, "dep-pkg-0449") {
		t.Fatalf("windowed CodeContext lost target line 450 neighborhood:\n%s", compacted.CodeContext)
	}

	var outMeta map[string]interface{}
	if err := json.Unmarshal([]byte(compacted.FindingMetadata), &outMeta); err != nil {
		t.Fatalf("unmarshal compacted FindingMetadata: %v", err)
	}
	rs := outMeta["remediation_source"].(map[string]interface{})
	rsCode := rs["code"].(string)
	if len(rsCode) > maxRemediationSourceCodeBytes || !strings.Contains(rsCode, "dep-pkg-0449") {
		t.Fatalf("remediation_source.code not properly windowed around target line: len=%d", len(rsCode))
	}
	if rs["complete"] != false {
		t.Fatalf("truncated remediation_source must mark complete=false, got %v", rs["complete"])
	}

	var outNodes []map[string]interface{}
	if err := json.Unmarshal([]byte(compacted.ChainNodes), &outNodes); err != nil || len(outNodes) != 1 {
		t.Fatalf("unmarshal compacted ChainNodes: %v", err)
	}
	nodeCode := outNodes[0]["function_code"].(string)
	if len(nodeCode) > maxChainNodeFunctionCodeBytes || !strings.Contains(nodeCode, "step_149") {
		t.Fatalf("chain_nodes[0].function_code not capped to 8KB around line 150: len=%d", len(nodeCode))
	}

	// Verify (ScanTaskID, Fingerprint) deduplication keeps stronger finding and merges missing fields.
	weaker := models.Finding{
		ScanTaskID:         "task-1204",
		Fingerprint:        "fp-same-001",
		FilePath:           "package-lock.json",
		LineNumber:         16,
		Severity:           "medium",
		Status:             "open",
		VerificationStatus: "needs_review",
		ConfidenceTier:     "needs_review",
		Confidence:         0.60,
		CVE:                "CVE-2026-9999",
		Suggestion:         "Upgrade pkg to 4.0.4",
	}
	stronger := models.Finding{
		ScanTaskID:         "task-1204",
		Fingerprint:        "fp-same-001",
		FilePath:           "package-lock.json",
		LineNumber:         16,
		Severity:           "high",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		ConfidenceTier:     "confirmed",
		IsVerified:         true,
		Confidence:         0.92,
		VerificationReason: "Confirmed reachable call chain",
	}
	otherTaskSameFP := weaker
	otherTaskSameFP.ScanTaskID = "task-other"

	deduped := deduplicatePreparedFindings([]models.Finding{weaker, stronger, otherTaskSameFP})
	if len(deduped) != 2 {
		t.Fatalf("expected 2 findings after (ScanTaskID, Fingerprint) deduplication, got %d", len(deduped))
	}
	if deduped[0].VerificationStatus != "confirmed" || deduped[0].CVE != "CVE-2026-9999" || deduped[0].Suggestion != "Upgrade pkg to 4.0.4" {
		t.Fatalf("expected stronger finding with merged CVE/Suggestion, got %+v", deduped[0])
	}
}
