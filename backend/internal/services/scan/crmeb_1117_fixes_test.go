package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestCRMEB1117PageCapFeedbackIncludesIndexedMethodDirectory(t *testing.T) {
	var b strings.Builder
	b.WriteString("<?php\nnamespace app\\adminapi\\controller;\nclass UpgradeController {\n")
	for i := 1; i <= 15; i++ {
		fmt.Fprintf(&b, "    public function step%d($req) {\n", i)
		for j := 0; j < 180; j++ {
			fmt.Fprintf(&b, "        $line%d = %d;\n", j, i)
		}
		b.WriteString("        return true;\n    }\n")
	}
	b.WriteString("}\n")
	file := "app/adminapi/controller/UpgradeController.php"
	root, files, index := semanticFixture(t, map[string]string{file: b.String()})
	r := newRepositoryEvidenceResolver(root, files, index)

	feedback := r.pageCapFeedbackWithIndex(file)
	if !strings.Contains(feedback, "UpgradeController#step1(") || !strings.Contains(feedback, "UpgradeController#step15(") {
		t.Fatalf("page cap feedback missing indexed method directory: %s", feedback)
	}
}

func TestCRMEB1117DeclarationMissReportsUnindexedFrameworkSuperclass(t *testing.T) {
	javaCode := strings.Join([]string{
		"package com.zbkj.service.impl;",
		"import com.baomidou.mybatisplus.extension.service.impl.ServiceImpl;",
		"public class StoreOrderServiceImpl extends ServiceImpl<StoreOrderDao, StoreOrder> {",
		"    public void closeOrder(Integer id) {",
		"        this.updateById(null);",
		"    }",
		"}",
	}, "\n")
	file := "crmeb-service/src/main/java/com/zbkj/service/impl/StoreOrderServiceImpl.java"
	root, files, index := semanticFixture(t, map[string]string{
		"crmeb-service/pom.xml": "<project><dependencies><dependency><groupId>com.baomidou</groupId><artifactId>mybatis-plus-boot-starter</artifactId><version>3.5.3</version></dependency></dependencies></project>",
		file:                    javaCode,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "source", FilePath: file, Symbol: "StoreOrderServiceImpl#updateById"}
	_, nav := r.declarationMissNavigation(context.Background(), q, file)
	if !strings.Contains(nav, `"unindexed_superclasses":["com.baomidou.mybatisplus.extension.service.impl.ServiceImpl"]`) {
		t.Fatalf("expected unindexed_superclasses to report MyBatis-Plus ServiceImpl, got: %s", nav)
	}
	if !strings.Contains(nav, "retain unknown") || !strings.Contains(nav, "requested_declaration_unresolved") {
		t.Fatalf("declarationMissNavigation lost existing contract wording: %s", nav)
	}
}

func TestCRMEB1117BusinessChainNavigationWindowEnvOverride(t *testing.T) {
	x := &businessChainIndex{fingerprint: "nav-window-test", summaries: map[string]ai.FunctionSecuritySummary{}}
	all := make([]string, 100)
	for i := range all {
		all[i] = fmt.Sprintf("fn-%03d", i+1)
		x.summaries[all[i]] = ai.FunctionSecuritySummary{ID: all[i]}
	}
	x.summaries["entry"] = ai.FunctionSecuritySummary{
		ID:    "entry",
		Calls: []ai.FunctionSecurityCall{{Targets: all}},
	}

	t.Setenv("AICR_BUSINESS_CHAIN_NAVIGATION_WINDOW", "")
	defaultJob := x.job("entry")
	if len(defaultJob.FunctionIDs) != 64 || !containsString(defaultJob.Gaps, "chain_navigation_window") {
		t.Fatalf("expected default 64-function window, got %d gaps=%v", len(defaultJob.FunctionIDs), defaultJob.Gaps)
	}

	t.Setenv("AICR_BUSINESS_CHAIN_NAVIGATION_WINDOW", "128")
	expandedJob := x.job("entry")
	if len(expandedJob.FunctionIDs) != 101 || containsString(expandedJob.Gaps, "chain_navigation_window") {
		t.Fatalf("expected 128-function window to fit all 101 functions without gap, got %d gaps=%v", len(expandedJob.FunctionIDs), expandedJob.Gaps)
	}
}

func TestCRMEB1117EagerRemediationDefaultsToHighAndCriticalOnly(t *testing.T) {
	t.Setenv("AICR_EAGER_REMEDIATION_SCOPE", "")
	scope := eagerRemediationScope()
	if scope != "high_critical" {
		t.Fatalf("expected default eager scope high_critical, got %q", scope)
	}
	high := models.Finding{Severity: "high", Status: "confirmed", VerificationStatus: "confirmed", FilePath: "app/OrderService.java"}
	critical := models.Finding{Severity: "critical", Status: "confirmed", VerificationStatus: "confirmed", FilePath: "app/PayService.java"}
	medium := models.Finding{Severity: "medium", Status: "confirmed", VerificationStatus: "confirmed", FilePath: "app/LogService.java"}
	unconfirmed := models.Finding{Severity: "critical", Status: "open", VerificationStatus: "needs_review", FilePath: "app/PayService.java"}

	if !shouldEagerGenerateLLMRemediation(high, scope) || !shouldEagerGenerateLLMRemediation(critical, scope) {
		t.Fatal("expected high and critical formal findings to be eligible for eager LLM remediation")
	}
	if shouldEagerGenerateLLMRemediation(medium, scope) {
		t.Fatal("medium finding should be deferred to on-demand under high_critical scope")
	}
	if shouldEagerGenerateLLMRemediation(unconfirmed, scope) {
		t.Fatal("needs_review finding should never trigger eager LLM remediation")
	}

	task := &models.ScanTask{Base: models.Base{ID: "task-remediation-scope"}}
	out, err := generateScanFindingRepairs(nil, task, []models.Finding{medium})
	if err != nil || len(out) != 1 || !strings.Contains(out[0].FindingMetadata, "deferred_on_demand") {
		t.Fatalf("expected medium finding to record deferred_on_demand without LLM call, got %+v err=%v", out, err)
	}
}

func TestCRMEB1117BatchChainGraphSkipsRejectedAndPrelinksEdges(t *testing.T) {
	rejected := models.Finding{
		Base:               models.Base{ID: "f-rejected"},
		Status:             "false_positive",
		VerificationStatus: "rejected",
		FilePath:           "app/SafeController.java",
		LineNumber:         12,
	}
	if shouldPersistFindingChainGraph(rejected) {
		t.Fatal("rejected false-positive finding should be skipped during chain-graph persistence")
	}
	confirmed := models.Finding{
		Base:               models.Base{ID: "f-confirmed"},
		ScanTaskID:         "task-1",
		ProjectID:          "proj-1",
		Status:             "confirmed",
		VerificationStatus: "confirmed",
		FilePath:           "app/OrderController.java",
		LineNumber:         30,
		ChainNodes:         `[{"role":"source","name":"req","file_path":"app/OrderController.java","line":28,"evidence":"req.getId()"},{"role":"sink","name":"dao","file_path":"app/OrderController.java","line":30,"evidence":"dao.deleteById(id)"}]`,
	}
	if !shouldPersistFindingChainGraph(confirmed) {
		t.Fatal("confirmed finding must persist chain graph")
	}
	nodes, edges, neoNodes := buildFindingChainGraphRecords(confirmed)
	if len(nodes) != 2 || len(edges) != 1 || len(neoNodes) != 2 {
		t.Fatalf("unexpected graph record counts: nodes=%d edges=%d neo=%d", len(nodes), len(edges), len(neoNodes))
	}
	if nodes[0].ID == "" || nodes[1].ID == "" || edges[0].SourceNodeID != nodes[0].ID || edges[0].TargetNodeID != nodes[1].ID {
		t.Fatalf("batch chain graph failed to pre-assign and link node UUIDs: nodes=%+v edges=%+v", nodes, edges)
	}
}
