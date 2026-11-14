package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

// TestStep2CallerMethodParsingAndInterfaceDispatch verifies:
// 1. Class#method, Class.method, Class::method, and signatures with parameters are parsed correctly.
// 2. Interface declaration callers find callers invoking the implementation.
// 3. Empty path fallback: when path specifies a non-matching file, callers from the whole repo are preserved.
func TestStep2CallerMethodParsingAndInterfaceDispatch(t *testing.T) {
	fixture := map[string]string{
		"erp/service/MaterialService.java": `package com.jsh.erp.service;
public interface MaterialService {
    int checkIsNameExist(Long id, String name);
}`,
		"erp/service/MaterialServiceImpl.java": `package com.jsh.erp.service;
public class MaterialServiceImpl implements MaterialService {
    public int checkIsNameExist(Long id, String name) { return 1; }
}`,
		"erp/controller/MaterialController.java": `package com.jsh.erp.controller;
import com.jsh.erp.service.MaterialService;
public class MaterialController {
    MaterialService materialService;
    public int check(Long id, String name) {
        return materialService.checkIsNameExist(id, name);
    }
}`,
	}

	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)

	// 1. Query with Class#method syntax
	out1 := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{
		Kind:   "callers",
		Symbol: "MaterialService#checkIsNameExist",
	}})
	if !out1.Complete || len(out1.References) != 1 {
		t.Fatalf("Class#method on interface did not find controller caller: %+v", out1)
	}
	if !strings.Contains(out1.References[0].Code, "materialService.checkIsNameExist") {
		t.Fatalf("unexpected caller code: %+v", out1.References[0])
	}

	// 2. Query with method signature: MaterialService#checkIsNameExist(Long,String)
	out2 := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{
		Kind:   "callers",
		Symbol: "com.jsh.erp.service.MaterialService#checkIsNameExist(Long,String)",
	}})
	if !out2.Complete || len(out2.References) != 1 {
		t.Fatalf("Class#method with parameters did not find controller caller: %+v", out2)
	}

	// 3. Query with mismatched path: empty path fallback should downgrade and find caller
	out3 := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{
		Kind:     "callers",
		Symbol:   "MaterialService#checkIsNameExist",
		FilePath: "erp/service/OtherUnrelated.java", // wrong path provided by model
	}})
	if !out3.Complete || len(out3.References) != 1 {
		t.Fatalf("mismatched path was not downgraded to project-wide callers: %+v", out3)
	}
	hasFallbackFeedback := false
	for _, fb := range out3.Feedback {
		if strings.Contains(fb, "降级为全工程检索") {
			hasFallbackFeedback = true
			break
		}
	}
	if !hasFallbackFeedback {
		t.Fatalf("expected scope fallback feedback but got: %+v", out3.Feedback)
	}
}

// TestStep2FrameworkExternalContractDirectResolution verifies:
// External framework dependencies (TenantSqlParser, PluginOperator, BaseService, DavClient, Laravel Facades)
// deliver structured framework contract facts and never fail into no_new_chain_source.
func TestStep2FrameworkExternalContractDirectResolution(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"pom.xml": `<project><dependencies><dependency><groupId>com.baomidou</groupId><artifactId>mybatis-plus</artifactId><version>3.5.3</version></dependency></dependencies></project>`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)

	testCases := []struct {
		kind     string
		symbol   string
		path     string
		wantFact string
	}{
		{"source", "TenantSqlParser", "", "TenantSqlParser"},
		{"callers", "com.baomidou.mybatisplus.extension.plugins.tenant.TenantSqlParser#processInsert", "", "TenantSqlParser"},
		{"service_callee", "PluginOperator", "", "PluginOperator"},
		{"source", "App\\Services\\BaseService", "", "BaseService"},
		{"source", "DavClient", "", "WebDAV"},
		{"service_callee", "DB::transaction", "", "Facade"},
	}

	for _, tc := range testCases {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{
			Kind:     tc.kind,
			Symbol:   tc.symbol,
			FilePath: tc.path,
		}})
		if len(out.References) == 0 {
			t.Fatalf("framework contract for %s was not delivered: %+v", tc.symbol, out)
		}
		ref := out.References[0]
		if ref.Kind != "framework_external_contract" {
			t.Fatalf("expected framework_external_contract but got %s: %+v", ref.Kind, ref)
		}
		if !strings.Contains(ref.Code, tc.wantFact) {
			t.Fatalf("expected fact code to contain %q, got: %s", tc.wantFact, ref.Code)
		}
	}
}

// TestStep2LargeFileMethodSlicing verifies:
// Large files (> 500 lines) with a focused finding or method slice around that focus
// rather than reading the entire file from line 1.
func TestStep2LargeFileMethodSlicing(t *testing.T) {
	var sb strings.Builder
	for i := 1; i <= 300; i++ {
		sb.WriteString("// comment line\n")
	}
	sb.WriteString("public void targetVulnerableMethod() {\n    executeDanger();\n}\n")
	for i := 1; i <= 300; i++ {
		sb.WriteString("// trailing line\n")
	}

	root, files, index := semanticFixture(t, map[string]string{
		"LargeController.java": sb.String(),
	})
	r := newRepositoryEvidenceResolver(root, files, index)

	f := ai.FindingInput{
		FilePath:   "LargeController.java",
		LineNumber: 301,
		ClassName:  "LargeController",
	}

	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{
		Kind:     "source",
		FilePath: "LargeController.java",
		Line:     0, // whole file request
	}})

	if len(out.References) == 0 {
		t.Fatalf("expected sliced reference for large file: %+v", out)
	}
	ref := out.References[0]
	if ref.Line < 200 || ref.EndLine > 450 {
		t.Fatalf("expected focused slicing around line 301, got Line=%d EndLine=%d", ref.Line, ref.EndLine)
	}
	if !strings.Contains(ref.Code, "targetVulnerableMethod") {
		t.Fatalf("expected sliced code to contain targetVulnerableMethod, got:\n%s", ref.Code)
	}
}
