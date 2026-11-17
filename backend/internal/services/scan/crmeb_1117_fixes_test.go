package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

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
