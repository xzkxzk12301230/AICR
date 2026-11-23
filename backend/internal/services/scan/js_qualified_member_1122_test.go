package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestJSQualifiedDeclarationSpanCoversObjectAndDirectAssignments(t *testing.T) {
	objectFixture := strings.Join([]string{
		"var translate = {",
		"  storage: {",
		"    set: function(k, v) {",
		"      return k + v;",
		"    }",
		"  },",
		"  // nodeAnalyse.set = function() { return 'comment'; };",
		"  note: \"nodeAnalyse.set = function() { return 'string'; };\",",
		"  nodeAnalyse: {",
		"    get: function(node) {",
		"      var inner = { set: function() { return null; } };",
		"      return inner ? node : null;",
		"    },",
		"    set: function(node, text) {",
		"      return node;",
		"    }",
		"  }",
		"};",
	}, "\n")

	for _, sym := range []string{"nodeAnalyse.set", "translate.nodeAnalyse.set", "nodeAnalyse.set()"} {
		first, last := jsQualifiedDeclarationSpan(objectFixture, sym)
		if first != 14 || last != 16 {
			t.Fatalf("jsQualifiedDeclarationSpan(%q) = (%d, %d), want (14, 16)", sym, first, last)
		}
	}

	directCases := []struct {
		name      string
		code      string
		symbol    string
		wantFirst int
		wantLast  int
	}{
		{
			name:      "direct property function",
			code:      "storage = { set: function() {} };\nnodeAnalyse.set = function(node, text) {\n  return node;\n};",
			symbol:    "nodeAnalyse.set",
			wantFirst: 2,
			wantLast:  4,
		},
		{
			name:      "nested direct async function",
			code:      "translate.nodeAnalyse.set = async function(node, text) {\n  return await node;\n};",
			symbol:    "translate.nodeAnalyse.set",
			wantFirst: 1,
			wantLast:  3,
		},
		{
			name:      "direct arrow block",
			code:      "nodeAnalyse.set = (node, text) => {\n  return text;\n};",
			symbol:    "nodeAnalyse.set",
			wantFirst: 1,
			wantLast:  3,
		},
		{
			name:      "direct concise arrow",
			code:      "nodeAnalyse.set = node => node.trim()\nnodeAnalyse.get = node => node",
			symbol:    "nodeAnalyse.set",
			wantFirst: 1,
			wantLast:  1,
		},
		{
			name:      "object method shorthand",
			code:      "const nodeAnalyse = {\n  get(node) { return node; },\n  set(node, text) {\n    return text;\n  }\n};",
			symbol:    "nodeAnalyse.set",
			wantFirst: 3,
			wantLast:  5,
		},
		{
			name:      "object arrow property",
			code:      "const nodeAnalyse = {\n  set: (node, text) => {\n    return node;\n  }\n};",
			symbol:    "nodeAnalyse.set",
			wantFirst: 2,
			wantLast:  4,
		},
		{
			name:      "duplicate inside same container stays ambiguous",
			code:      "const nodeAnalyse = {\n  set: function() {},\n  set: function() {}\n};",
			symbol:    "nodeAnalyse.set",
			wantFirst: 0,
			wantLast:  0,
		},
		{
			name:      "duplicate across containers stays ambiguous",
			code:      "const a = { nodeAnalyse: { set: function() {} } };\nconst b = { nodeAnalyse: { set: function() {} } };",
			symbol:    "nodeAnalyse.set",
			wantFirst: 0,
			wantLast:  0,
		},
		{
			name:      "missing owner returns zero",
			code:      "const storage = { set: function() {} };",
			symbol:    "nodeAnalyse.set",
			wantFirst: 0,
			wantLast:  0,
		},
	}

	for _, tc := range directCases {
		first, last := jsQualifiedDeclarationSpan(tc.code, tc.symbol)
		if first != tc.wantFirst || last != tc.wantLast {
			t.Errorf("%s: got (%d, %d), want (%d, %d)", tc.name, first, last, tc.wantFirst, tc.wantLast)
		}
	}
}

func buildLargeTranslateJSFixture() (string, int, int) {
	var b strings.Builder
	b.WriteString("// translate.js fixture\nvar translate = {\n  storage: {\n    set: function(k, v) {\n      return k + v;\n    }\n  },\n")
	storageLine := 4
	for i := 1; i <= 295; i++ {
		fmt.Fprintf(&b, "  pad_%03d: function(x) { return x; },\n", i)
	}
	nodeSetLine := 7 + 295 + 5 // after 7 header lines + 295 pad lines + nodeAnalyse: { + 3-line get + set
	b.WriteString("  nodeAnalyse: {\n    get: function(node) {\n      return node;\n    },\n")
	b.WriteString("    set: function(node, text) {\n      node.innerHTML = text;\n      return node;\n    }\n  }\n};\n")
	return b.String(), storageLine, nodeSetLine
}

func TestJSQualifiedResolverAvoidsUnrelatedSetAndHandlesAmbiguity(t *testing.T) {
	code, _, nodeSetLine := buildLargeTranslateJSFixture()
	const path = "public/static/translate.js"
	root, files, index := semanticFixture(t, map[string]string{path: code})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: path, LineNumber: nodeSetLine}

	for _, req := range []ai.EvidenceRequest{
		{Kind: "source", FilePath: path, Symbol: "nodeAnalyse.set"},
		{Kind: "source", FilePath: path, Symbol: "translate.nodeAnalyse.set", Line: 1},
	} {
		out := r.resolve(context.Background(), f, []ai.EvidenceRequest{req})
		if !out.Complete || len(out.References) != 1 {
			t.Fatalf("req %+v not resolved cleanly: %+v", req, out)
		}
		ref := out.References[0]
		if ref.Line != nodeSetLine || !strings.Contains(ref.Code, "node.innerHTML = text;") || strings.Contains(ref.Code, "storage") {
			t.Fatalf("req %+v returned wrong span: %+v", req, ref)
		}
		if v := r.lookupViolations(f, []ai.EvidenceRequest{req}, out); len(v) != 0 {
			t.Fatalf("req %+v triggered lookup violations: %+v", req, v)
		}
	}

	// Ambiguous/missing owner must retain whole-file paging with structured disambiguation note,
	// never substituting the earlier unrelated storage.set declaration.
	ambigReq := ai.EvidenceRequest{Kind: "source", FilePath: path, Symbol: "unknownObj.set"}
	ambigOut := r.resolve(context.Background(), f, []ai.EvidenceRequest{ambigReq})
	if len(ambigOut.References) == 0 {
		t.Fatalf("expected paged source references for ambiguous qualified lookup: %+v", ambigOut)
	}
	if ambigOut.References[0].Line != 1 || !strings.Contains(ambigOut.References[0].Applicability, "disambiguation_pending") {
		t.Fatalf("expected whole-file page 1 with disambiguation_pending note, got: %+v", ambigOut.References[0])
	}
	for _, ref := range ambigOut.References {
		if ref.Line == 4 && ref.EndLine == 6 {
			t.Fatalf("unrelated storage.set was wrongly delivered as exact span: %+v", ref)
		}
	}

	// File containing ONLY unrelated storage.set must never return storage.set as nodeAnalyse.set.
	onlyStorage := strings.Repeat("// header\n", 233) + "var storage = {\n  set: function(k, v) { return k; }\n};\n"
	root2, files2, index2 := semanticFixture(t, map[string]string{path: onlyStorage})
	r2 := newRepositoryEvidenceResolver(root2, files2, index2)
	missOut := r2.resolve(context.Background(), ai.FindingInput{FilePath: path, LineNumber: 1}, []ai.EvidenceRequest{{Kind: "source", FilePath: path, Symbol: "nodeAnalyse.set"}})
	if len(missOut.References) != 1 || missOut.References[0].Line != 1 || missOut.References[0].EndLine != 237 || !strings.Contains(missOut.References[0].Applicability, "disambiguation_pending") {
		t.Fatalf("unrelated line 234 storage.set substituted for missing nodeAnalyse.set: %+v", missOut.References)
	}
}

func TestLookupInvariantsJSQualifiedMemberBehavior(t *testing.T) {
	code, storageLine, nodeSetLine := buildLargeTranslateJSFixture()
	const path = "public/static/translate.js"
	root, files, index := semanticFixture(t, map[string]string{path: code})
	r := newRepositoryEvidenceResolver(root, files, index)
	lines := strings.Split(code, "\n")

	f := ai.FindingInput{FilePath: path, LineNumber: nodeSetLine}
	req := ai.EvidenceRequest{Kind: "source", FilePath: path, Symbol: "nodeAnalyse.set"}

	// Stale/buggy page 1 without continuation must trigger LookupDeclarationNotDeliver for nodeAnalyse.set line, NOT storage.set line.
	badResult := ai.EvidenceLookupResult{
		References: []ai.RepositorySourceReference{{
			Kind:     "requested_source_page",
			FilePath: path,
			Line:     1,
			EndLine:  160,
			Code:     strings.Join(lines[:160], "\n"),
		}},
	}
	vBad := r.lookupViolations(f, []ai.EvidenceRequest{req}, badResult)
	if len(vBad) != 1 || vBad[0].Kind != LookupDeclarationNotDeliver || !strings.Contains(vBad[0].Detail, "nodeAnalyse.set") || !strings.Contains(vBad[0].Detail, fmt.Sprintf(":%d", nodeSetLine)) {
		t.Fatalf("expected LookupDeclarationNotDeliver for nodeAnalyse.set:%d, got: %+v", nodeSetLine, vBad)
	}
	if strings.Contains(vBad[0].Detail, fmt.Sprintf(":%d", storageLine)) {
		t.Fatalf("violation pointed to unrelated storage.set line %d: %+v", storageLine, vBad[0])
	}

	// Exact delivery of nodeAnalyse.set passes with 0 violations.
	goodResult := ai.EvidenceLookupResult{
		References: []ai.RepositorySourceReference{{
			Kind:     "javascript_module_source",
			FilePath: path,
			Line:     nodeSetLine,
			EndLine:  nodeSetLine + 3,
			Code:     strings.Join(lines[nodeSetLine-1:nodeSetLine+3], "\n"),
		}},
	}
	if vGood := r.lookupViolations(f, []ai.EvidenceRequest{req}, goodResult); len(vGood) != 0 {
		t.Fatalf("expected 0 violations for exact nodeAnalyse.set delivery, got: %+v", vGood)
	}

	// When qFirst == 0 (no unique static declaration for dynamicObj.set), never emit LookupDeclarationNotDeliver for line 234 storage.set.
	onlyStorageCode := strings.Repeat("// pad\n", 233) + "var storage = {\n  set: function(k, v) {\n    return k;\n  }\n};\n"
	root2, files2, index2 := semanticFixture(t, map[string]string{path: onlyStorageCode})
	r2 := newRepositoryEvidenceResolver(root2, files2, index2)
	sLines := strings.Split(onlyStorageCode, "\n")
	dynReq := ai.EvidenceRequest{Kind: "source", FilePath: path, Symbol: "dynamicObj.set"}
	partialNoSet := ai.EvidenceLookupResult{
		References: []ai.RepositorySourceReference{{
			Kind:     "requested_source_page",
			FilePath: path,
			Line:     1,
			EndLine:  160,
			Code:     strings.Join(sLines[:160], "\n"),
		}},
	}
	vDyn := r2.lookupViolations(f, []ai.EvidenceRequest{dynReq}, partialNoSet)
	for _, v := range vDyn {
		if v.Kind == LookupDeclarationNotDeliver {
			t.Fatalf("qFirst==0 must never fall back to bare declarationLine and report LookupDeclarationNotDeliver: %+v", v)
		}
	}
}

func TestVendorStaticTriageBrowserOnlyServerSinks(t *testing.T) {
	root := t.TempDir()
	browserTranslate := "window.translate = { version: '3.0' };\ndocument.createElement('div');\nlocalStorage.setItem('lang', 'en');\n"
	browserDOM := "document.getElementById('app').innerHTML = '';\n"
	files := writeTree(t, root, map[string]string{
		"public/static/translate.js":     browserTranslate,
		"static/js/plugin.js":            browserDOM,
		"assets/vendor/helper.js":        "window.helper = {};\n",
		"public/vendor/sdk.js":           "navigator.userAgent;\n",
		"dist/vendor/bundle.js":          "localStorage.getItem('k');\n",
		"public/static/node_exec.js":     "window.x = 1;\nconst cp = require('child_process');\n",
		"public/static/node_fs.js":       "document.title = 'a';\nconst fs = require('fs');\n",
		"public/static/node_http.js":     "window.x = 1;\nhttp.createServer((req, res) => res.end());\n",
		"public/static/node_mysql.js":    "window.x = 1;\nconst mysql = require('mysql');\n",
		"public/static/node_express.js":  "window.x = 1;\nconst app = express();\n",
		"backend/src/controllers/api.js": "window.x = 1;\n",
	})

	secretEv, _ := json.Marshal(toolFindingEvidence{Tool: "gitleaks", FindingType: "secret", RuleID: "generic-api-key"})
	findings := []models.Finding{
		// 0..6: 7 pure server-side sink categories on public/static/translate.js -> must be rejected
		{FilePath: "public/static/translate.js", LineNumber: 10, CWE: "CWE-89", Category: "sql_injection", Title: "SQL 注入", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 20, CWE: "CWE-78", Category: "command_injection", Title: "命令注入", VerificationStatus: "needs_review", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 30, CWE: "CWE-918", Category: "ssrf", Title: "SSRF", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 40, CWE: "CWE-22", Category: "path_traversal", Title: "路径穿越", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 50, Category: "arbitrary_file", Title: "任意文件读取", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 60, CWE: "CWE-611", Category: "xxe", Title: "XXE", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 70, CWE: "CWE-502", Category: "deserialization", Title: "反序列化风险", VerificationStatus: "unverified", Status: "open"},
		// 7..10: XSS / DOM-XSS / Secrets / Code Injection on translate.js -> MUST NOT be exempted
		{FilePath: "public/static/translate.js", LineNumber: 80, CWE: "CWE-79", Category: "xss", Title: "DOM-XSS", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 85, CWE: "CWE-798", Category: "secret_exposure", Title: "硬编码凭据", Scanner: "gitleaks", EvidenceJSON: string(secretEv), VerificationStatus: "needs_review", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 90, CWE: "CWE-94", Category: "code_injection", Title: "代码注入", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/translate.js", LineNumber: 95, CWE: "CWE-89", Category: "sql_injection", Title: "SQL 注入", VerificationStatus: "confirmed", Status: "confirmed"},
		// 11..14: Other static vendor paths -> must be rejected
		{FilePath: "static/js/plugin.js", LineNumber: 1, CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "assets/vendor/helper.js", LineNumber: 1, CWE: "CWE-918", Title: "SSRF", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/vendor/sdk.js", LineNumber: 1, CWE: "CWE-78", Title: "命令注入", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "dist/vendor/bundle.js", LineNumber: 1, CWE: "CWE-22", Title: "路径穿越", VerificationStatus: "unverified", Status: "open"},
		// 15..19: Node.js server capabilities present -> MUST NOT be rejected
		{FilePath: "public/static/node_exec.js", LineNumber: 2, CWE: "CWE-78", Title: "命令注入", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/node_fs.js", LineNumber: 2, CWE: "CWE-22", Title: "路径穿越", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/node_http.js", LineNumber: 2, CWE: "CWE-918", Title: "SSRF", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/node_mysql.js", LineNumber: 2, CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "unverified", Status: "open"},
		{FilePath: "public/static/node_express.js", LineNumber: 2, CWE: "CWE-78", Title: "命令注入", VerificationStatus: "unverified", Status: "open"},
		// 20: Non-vendor app JS -> MUST NOT be rejected
		{FilePath: "backend/src/controllers/api.js", LineNumber: 1, CWE: "CWE-89", Title: "SQL 注入", VerificationStatus: "unverified", Status: "open"},
	}

	result, counts := applyDefenseProfileTriage(root, files, findings, builtinSecurityModelLibrary())
	if counts["browser_vendor_server_sink_rejected"] != 11 {
		t.Fatalf("expected 11 rejected findings, got counts=%v", counts)
	}
	for i := 0; i <= 6; i++ {
		if result[i].VerificationStatus != "rejected" || result[i].Status != "false_positive" || result[i].VerificationMethod != "defense_profile" || result[i].VerificationReason == "" {
			t.Fatalf("server sink %d (%s) was not rejected properly: %+v", i, result[i].Category, result[i])
		}
	}
	for _, idx := range []int{7, 8, 9, 15, 16, 17, 18, 19, 20} {
		if result[idx].VerificationStatus == "rejected" {
			t.Fatalf("finding %d (%s / %s) must NOT be exempted: %+v", idx, result[idx].FilePath, result[idx].Title, result[idx])
		}
	}
	if result[10].VerificationStatus != "confirmed" {
		t.Fatalf("already confirmed finding %+v was mutated", result[10])
	}
	for i := 11; i <= 14; i++ {
		if result[i].VerificationStatus != "rejected" || result[i].Status != "false_positive" || result[i].VerificationMethod != "defense_profile" {
			t.Fatalf("vendor path finding %d (%s) was not rejected: %+v", i, result[i].FilePath, result[i])
		}
	}
}
