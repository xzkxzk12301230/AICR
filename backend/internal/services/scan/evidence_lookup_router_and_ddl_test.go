package scan

// Regression cases recorded on 2026-09-26 (formerly evidence_closure_0926_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestRequestedDeliveredEvidenceIsRetainedWithoutFakeProgress(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Guard.java": "class Guard { boolean allowed() { return true; } }"})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "Guard.java", Symbol: "allowed"}}
	first := r.resolve(context.Background(), ai.FindingInput{}, q)
	if len(first.References) != 1 {
		t.Fatalf("first lookup: %+v", first)
	}
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{Seen: []string{ai.EvidenceReferenceFingerprint(first.References[0])}}}
	next := r.resolve(context.Background(), f, q)
	if !next.Complete || len(next.References) != 0 || len(next.RequestedReferences) != 1 {
		t.Fatalf("duplicate dropped or counted as new: %+v", next)
	}
}

func TestRouterEvidenceIncludesActualMountAndFactoryGuard(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"backend/package.json": `{"_moduleAliases":{"@":"src"}}`,
		"backend/src/app.js": `const erpApiRouter = require('@/routes/appApi');
const adminAuth = require('@/auth');
const unrelated = require('@/unrelated');
app.use('/api', adminAuth.isValidAuthToken, erpApiRouter);
app.use('/other', unrelated.onlyOther, otherRouter);`,
		"backend/src/routes/appApi.js":                          `router.post('/invoice/create', create); module.exports = router;`,
		"backend/src/auth/index.js":                             `const createAuth = require('../middleware/createAuth'); module.exports = createAuth('Admin');`,
		"backend/src/middleware/createAuth/index.js":            `const isValidAuthToken = require('./isValidAuthToken'); module.exports = name => ({isValidAuthToken: (req,res,next) => isValidAuthToken(req,res,next,name)});`,
		"backend/src/middleware/createAuth/isValidAuthToken.js": `const isValidAuthToken = (req,res,next,name) => { jwt.verify(req.headers.authorization, secret); req.admin = loadAdmin(); next(); }; module.exports = isValidAuthToken;`,
		"backend/src/unrelated.js":                              `module.exports = {onlyOther: deny};`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, p := range []string{"backend/src/app.js", "backend/src/routes/erpApiRouter.js"} {
		out := r.resolve(context.Background(), ai.FindingInput{FilePath: "backend/src/app.js"}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: p, Symbol: "erpApiRouter"}})
		seen := map[string]bool{}
		for _, ref := range out.References {
			seen[ref.FilePath] = true
			if ref.FilePath == "backend/src/app.js" && !strings.Contains(ref.Code, "app.use('/api'") {
				t.Fatal("mount reduced to import declaration")
			}
		}
		if !out.Complete || !seen["backend/src/app.js"] || !seen["backend/src/auth/index.js"] || !seen["backend/src/middleware/createAuth/index.js"] || !seen["backend/src/middleware/createAuth/isValidAuthToken.js"] || seen["backend/src/unrelated.js"] {
			t.Fatalf("mount/guard lost or unrelated guard included: %+v", out)
		}
	}
	if len(jsMountedMembers(`// app.use('/api', fake.check, erpApiRouter);
const example = "app.use('/api', fake.check, erpApiRouter)";`, "erpApiRouter")) != 0 {
		t.Fatal("comment/string invented guard")
	}
}

func TestDDLRequestsRespectFileSchemaAndAlterConstraints(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/schema.sql": `CREATE TABLE [dbo].[os_user] ([id] INT, [tenant_id] INT);
ALTER TABLE [dbo].[os_user] ADD CONSTRAINT uq_user UNIQUE ([id], [tenant_id]);
CREATE UNIQUE INDEX [ix_user] ON [dbo].[os_user] ([id]);
CREATE TABLE [other].[os_user] ([wrong] INT);
INSERT INTO other VALUES ('CREATE TABLE dbo.os_user (fake INT)');`,
		"erp/old.sql": `CREATE TABLE dbo.os_user (old INT);`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "database_constraint", FilePath: "erp/schema.sql", Symbol: "dbo.os_user"}
	refs := r.tableConstraintEvidence(context.Background(), ai.FindingInput{FilePath: "erp/Service.java"}, q)
	if len(refs) != 3 {
		t.Fatalf("constraints lost: %+v", refs)
	}
	for _, ref := range refs {
		if ref.FilePath != "erp/schema.sql" || strings.Contains(ref.Code, "wrong") || strings.Contains(ref.Code, "INSERT") || strings.Contains(ref.Code, "fake") {
			t.Fatalf("wrong schema/version: %+v", ref)
		}
	}
	q.FilePath = "erp/old.sql"
	refs = r.tableConstraintEvidence(context.Background(), ai.FindingInput{FilePath: "erp/Service.java"}, q)
	if len(refs) != 1 || !strings.Contains(refs[0].Code, "old") {
		t.Fatal("cache ignored explicitly selected DDL file")
	}
}

func TestPropertyGetterLookupIncludesDefaultsAndActualProfileValues(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/SecurityProperties.java": `@ConfigurationProperties(prefix="security")
class SecurityProperties { Auth auth = new Auth(); static class Auth { UrlPermission urlPermission = new UrlPermission(); } static class UrlPermission { Boolean enable = true; } }`,
		"erp/application.yml":             "security:\n  auth:\n    url-permission:\n      enable: false\n",
		"erp/application-prod.properties": "security.auth.urlPermission.enable=true\n",
		"erp/unrelated.properties":        "something.else.enable=false\n",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "erp/SecurityProperties.java", Symbol: "securityProperties.getAuth().getUrlPermission().getEnable()"}})
	if !out.Complete || len(out.References) != 3 {
		t.Fatalf("getter default/config values unresolved: %+v", out)
	}
	for _, ref := range out.References {
		if strings.Contains(ref.FilePath, "unrelated") || strings.Contains(ref.Applicability, "proven active") {
			t.Fatal("invented configuration applicability")
		}
	}
}

func TestJobCallbackIsNotPaymentButRealPaymentStillDetected(t *testing.T) {
	for _, payment := range []bool{false, true} {
		code := `@RestController
class JobController {
 private SchedulerService schedulerService;
 @PostMapping("/callback")
 public int callback(@RequestParam Long jobId) {
   return schedulerService.callback(jobId);
 }
}`
		service := `class SchedulerService {
 public int callback(Long jobId) {
   Job job = jobMapper.selectByPrimaryKey(jobId);
   job.setStatus(1);
   return jobMapper.updateByPrimaryKey(job);
 }
}`
		if payment {
			code = strings.ReplaceAll(code, "callback", "paySuccess")
			service = strings.ReplaceAll(service, "callback", "paySuccess")
		}
		root, files, index := semanticFixture(t, map[string]string{"app/JobController.java": code, "app/SchedulerService.java": service})
		graph, functions := buildBusinessSemanticGraph(root, files, scanSelectionConfig{LogicScanMode: "deep"}, index)
		found := false
		for _, h := range graph.Hypotheses {
			found = found || h.Kind == "payment_workflow"
		}
		if found != payment {
			t.Fatalf("callback classification wrong payment=%v hypotheses=%+v functions=%+v", payment, graph.Hypotheses, functions)
		}
	}
}

func TestUncappedReviewSelectionKeepsAllOrdinaryCandidates(t *testing.T) {
	findings := make([]models.Finding, 400)
	for i := range findings {
		findings[i] = models.Finding{FilePath: "Controller.java", LineNumber: i + 1, Scanner: "sink_discovery", Title: "SQL 注入"}
	}
	selected, deferred := selectAIAgentFindings(findings, 0)
	if len(selected) != len(findings) || len(deferred) != 0 {
		t.Fatalf("candidates silently deferred: %d/%d", len(selected), len(deferred))
	}
}

func TestAggregateSourceBudgetIsIndependentAndBounded(t *testing.T) {
	previous := config.Config
	defer func() { config.Config = previous }()
	config.Config = nil
	if maxAIAgentSourceBytes() <= maxAuditableSourceBytes {
		t.Fatal("single-file limit reused as whole-repository limit")
	}
	config.Config = &config.AppConfig{AIAgentMaxSourceMB: 4096}
	if maxAIAgentSourceBytes() != 1024<<20 {
		t.Fatal("aggregate memory safety cap lost")
	}
}

func TestAggregateOverflowRemainsAnExplicitCoverageGap(t *testing.T) {
	previous := config.Config
	defer func() { config.Config = previous }()
	config.Config = &config.AppConfig{AIAgentMaxSourceMB: 1}
	code := strings.Repeat("// configuration line\n", 26000)
	root, files, index := semanticFixture(t, map[string]string{"A.java": code, "B.java": code, "C.java": code})
	inputs, report := buildAgentFileInputsWithReport(root, files, 4000, index)
	if len(inputs) == 0 || len(report.SkipReasons) != 2 {
		t.Fatalf("overflow was hidden or no source scanned: inputs=%d report=%+v", len(inputs), report)
	}
	for _, reason := range report.SkipReasons {
		if reason != "aggregate_byte_budget" {
			t.Fatalf("misclassified overflow: %s", reason)
		}
	}
}

func TestConfigurationLookupPreservesMultiDocumentProfileSelectors(t *testing.T) {
	code := "security:\n  enabled: false\n---\nspring:\n  config:\n    activate:\n      on-profile: prod\nsecurity:\n  enabled: true\n"
	root, files, index := semanticFixture(t, map[string]string{"app/application.yml": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	refs := r.configurationKeyEvidence(context.Background(), ai.EvidenceRequest{Kind: "global_auth_config", FilePath: "app/application.yml", Symbol: "security.enabled"})
	seen := map[int]string{}
	for _, ref := range refs {
		seen[ref.Line] = ref.Code
	}
	if len(refs) != 3 || !strings.Contains(seen[2], "false") || !strings.Contains(seen[7], "prod") || !strings.Contains(seen[9], "true") {
		t.Fatalf("profile or line location lost: %+v", refs)
	}
}
