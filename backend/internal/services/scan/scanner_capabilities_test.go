package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/sandbox"
)

func TestExtractExecutablePOC(t *testing.T) {
	method := "验证方式：使用恶意输入调用接口，再使用正常输入作为对照，比较危险函数是否执行。"
	if got := sanitizePOC(method); got != method {
		t.Fatalf("reviewer-facing verification method was removed: %q", got)
	}
	code, language, ok := extractExecutablePOC("```python\nprint('[VULN]')\n```", "app.py")
	if !ok || language != "python" || code == "" {
		t.Fatalf("executable POC was not extracted: ok=%v language=%q code=%q", ok, language, code)
	}
	command, commandLanguage, commandOK := extractExecutablePOC("python3 -c 'print(1)'", "app.py")
	if !commandOK || commandLanguage != "bash" || command == "" {
		t.Fatalf("command POC was not extracted: ok=%v language=%q code=%q", commandOK, commandLanguage, command)
	}
}

func TestApplySandboxPOCVerdictPreservesConclusiveReview(t *testing.T) {
	tests := []struct {
		name             string
		finding          models.Finding
		result           sandbox.CodeExecutionResult
		wantStatus       string
		wantVerification string
	}{
		{
			name:             "failed sandbox preserves rejection",
			finding:          models.Finding{Status: "false_positive", VerificationStatus: "rejected", VerificationReason: "analyzer rejected it"},
			result:           sandbox.CodeExecutionResult{Success: false, Error: "temporary runtime failure"},
			wantStatus:       "false_positive",
			wantVerification: "rejected",
		},
		{
			name:             "inconclusive sandbox preserves confirmation",
			finding:          models.Finding{Status: "confirmed", VerificationStatus: "confirmed", VerificationReason: "confirmed by source flow"},
			result:           sandbox.CodeExecutionResult{Success: true},
			wantStatus:       "confirmed",
			wantVerification: "confirmed",
		},
		{
			name:             "unverified result enters review",
			finding:          models.Finding{Status: "open", VerificationStatus: "unverified"},
			result:           sandbox.CodeExecutionResult{Success: false},
			wantStatus:       "open",
			wantVerification: "needs_review",
		},
		{
			name:             "untrusted printed proof cannot confirm",
			finding:          models.Finding{Status: "open", VerificationStatus: "needs_review"},
			result:           sandbox.CodeExecutionResult{Success: true, Vulnerable: true},
			wantStatus:       "open",
			wantVerification: "needs_review",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := applySandboxPOCVerdict(test.finding, test.result)
			if got.Status != test.wantStatus || got.VerificationStatus != test.wantVerification {
				t.Fatalf("verdict = %s/%s, want %s/%s", got.Status, got.VerificationStatus, test.wantStatus, test.wantVerification)
			}
		})
	}
}

func TestSanitizePOCRejectsInternalTruncationAndPlaceholderCommands(t *testing.T) {
	for _, poc := range []string{
		"验证思路：定位代码路径并构造最小请求输入。\n[truncated to token budget]",
		"curl https://example.com/data/raw | HTTPRequest()",
	} {
		if got := sanitizePOC(poc); got != "" {
			t.Fatalf("invalid POC leaked into reviewer output: %q", got)
		}
	}
}

func TestValidateSourceFindingContextRunsWithoutPerFindingSandbox(t *testing.T) {
	rootPath := t.TempDir()
	sourcePath := filepath.Join(rootPath, "src", "client.js")
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0o755); err != nil {
		t.Fatal(err)
	}
	source := "function load(request) {\n  const url = request.query.url\n  return fetch(url)\n}\n"
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	payload, ok := validateSourceFindingContext(rootPath, models.Finding{
		FilePath: "src/client.js", LineNumber: 3, Title: "SSRF Enabled", Category: "SSRF", CWE: "CWE-918",
	})
	if !ok || !payload.LinePresent || !payload.ContextSupported {
		t.Fatalf("read-only SSRF context was not validated: ok=%v payload=%#v", ok, payload)
	}
	if !strings.Contains(strings.Join(payload.Features, ","), "外部请求发送点") {
		t.Fatalf("expected concrete SSRF feature evidence: %#v", payload)
	}
	if note := sandboxValidationNote(payload); !strings.Contains(note, "源码位置校验") || strings.Contains(note, "隔离环境") {
		t.Fatalf("static validation was mislabeled as sandbox execution: %q", note)
	}

	outside := filepath.Join(filepath.Dir(rootPath), "outside.js")
	if _, ok := validateSourceFindingContext(rootPath, models.Finding{FilePath: outside, LineNumber: 1, Category: "SSRF"}); ok {
		t.Fatal("source validation escaped the project root")
	}
}

func TestValidateSourceFindingContextClampsStaleLineNumber(t *testing.T) {
	rootPath := t.TempDir()
	sourcePath := filepath.Join(rootPath, "short.php")
	if err := os.WriteFile(sourcePath, []byte("<?php\nreturn $client->get($url);\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	payload, ok := validateSourceFindingContext(rootPath, models.Finding{
		FilePath: "short.php", LineNumber: 145, Title: "SSRF", Category: "SSRF", CWE: "CWE-918",
	})
	if !ok {
		t.Fatal("stale line number should not make the source file unreadable")
	}
	if payload.LinePresent {
		t.Fatalf("out-of-range finding line was incorrectly reported as present: %#v", payload)
	}
}

func TestValidateSourceFindingContextRecognizesJavaServletXSSAcrossMethod(t *testing.T) {
	rootPath := t.TempDir()
	sourcePath := filepath.Join(rootPath, "src", "InputValidatedServlet.java")
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0o755); err != nil {
		t.Fatal(err)
	}
	source := `public void doGet(HttpServletRequest request, HttpServletResponse response) {
    String input = request.getParameter("input");
    if (input == null) {
        input = "";
    }
    PrintWriter out = response.getWriter();
    out.println("<div>" + input + "</div>");
}`
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	payload, ok := validateSourceFindingContext(rootPath, models.Finding{
		FilePath: "src/InputValidatedServlet.java", LineNumber: 7, Title: "反射型 XSS", Category: "XSS", CWE: "CWE-79",
		FunctionCode: source, DataFlow: "request input reaches unescaped HTML output",
	})
	if !ok || !payload.LinePresent || !payload.Applicable || !payload.ContextSupported {
		t.Fatalf("complete Java servlet XSS path was downgraded: ok=%v payload=%#v", ok, payload)
	}
}

func TestValidateSourceFindingContextKeepsSQLDefenseFunctionScoped(t *testing.T) {
	rootPath := t.TempDir()
	sourcePath := filepath.Join(rootPath, "src", "CustomerService.java")
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0o755); err != nil {
		t.Fatal(err)
	}
	vulnerable := `List<Customer> simpleQuery(String name) {
    String query = "SELECT * FROM customers WHERE name = '" + name + "' ORDER BY id";
    return jdbcTemplate.queryForList(query);
}`
	source := `List<Customer> encodedQuery(String name) {
    String safeName = ESAPI.encoder().encodeForSQL(new OracleCodec(), name);
    return jdbcTemplate.queryForList("SELECT * FROM customers WHERE name = '" + safeName + "'");
}

` + vulnerable
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	finding := models.Finding{
		FilePath: "src/CustomerService.java", LineNumber: 7, Title: "SQL 注入", Category: "SQL 注入", CWE: "CWE-89",
		FunctionCode: vulnerable, CodeSnippet: `String query = "SELECT * FROM customers WHERE name = '" + name + "' ORDER BY id";`,
		Status: "confirmed", VerificationStatus: "confirmed",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "name", Line: 1, Evidence: `List<Customer> simpleQuery(String name) {`, FunctionCode: vulnerable, FunctionStartLine: 1},
			{Role: "propagation", Name: "query", Line: 2, Evidence: `String query = "SELECT * FROM customers WHERE name = '" + name + "' ORDER BY id";`, FunctionCode: vulnerable, FunctionStartLine: 1},
			{Role: "sink", Name: "jdbcTemplate.queryForList", Line: 3, Evidence: `return jdbcTemplate.queryForList(query);`, FunctionCode: vulnerable, FunctionStartLine: 1},
		}),
	}
	payload, ok := validateSourceFindingContext(rootPath, finding)
	if !ok || !payload.LinePresent || !payload.ContextSupported {
		t.Fatalf("safe sibling method suppressed confirmed SQL injection: ok=%v payload=%#v", ok, payload)
	}
	if strings.Contains(strings.ToLower(payload.Reason), "safe") || strings.Contains(payload.Reason, "安全 API") {
		t.Fatalf("sibling SQL defense leaked into vulnerable function validation: %#v", payload)
	}
}

func TestValidateSourceFindingContextDoesNotDowngradeUnsupportedIntrinsicType(t *testing.T) {
	rootPath := t.TempDir()
	sourcePath := filepath.Join(rootPath, "PBKDF2.java")
	if err := os.WriteFile(sourcePath, []byte(`PBEKeySpec spec = new PBEKeySpec(password, salt, 10000, 512);`), 0o600); err != nil {
		t.Fatal(err)
	}
	payload, ok := validateSourceFindingContext(rootPath, models.Finding{
		FilePath: "PBKDF2.java", LineNumber: 1, Title: "PBKDF2 迭代次数过低", Category: "Cryptography", CWE: "CWE-916",
	})
	if !ok || !payload.LinePresent || payload.Applicable {
		t.Fatalf("intrinsic crypto finding should keep its existing evidence verdict: ok=%v payload=%#v", ok, payload)
	}
	note := sandboxValidationNote(payload)
	if strings.Contains(note, "上下文特征不足") || strings.Contains(note, "建议人工复核") || strings.Contains(note, "未识别具体漏洞类型") {
		t.Fatalf("neutral source-location validation still poisoned the final verdict: %q", note)
	}
}

func TestValidateSourceFindingContextRecognizesShortSpringCredential(t *testing.T) {
	rootPath := t.TempDir()
	sourcePath := filepath.Join(rootPath, "WebSecurityConfig.java")
	source := `// Spring Security sample project
auth.inMemoryAuthentication()
    .withUser("userA")
    .password(passwordEncoder.encode("userA"));`
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	payload, ok := validateSourceFindingContext(rootPath, models.Finding{
		FilePath: "WebSecurityConfig.java", LineNumber: 4, Title: "源代码中硬编码明文用户密码", Category: "敏感信息泄露", CWE: "CWE-798",
		FunctionCode: source,
	})
	if !ok || !payload.Applicable || !payload.ContextSupported {
		t.Fatalf("short but real Spring credential was treated as an example placeholder: ok=%v payload=%#v", ok, payload)
	}
}

func TestAgentSourceContextIsDeterministicAcrossConcurrentTasks(t *testing.T) {
	rootPath := t.TempDir()
	sourcePath := filepath.Join(rootPath, "src", "app.go")
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0o755); err != nil {
		t.Fatal(err)
	}
	var source strings.Builder
	source.WriteString("package app\n")
	for line := 2; line <= 70; line++ {
		source.WriteString("var value = input\n")
	}
	if err := os.WriteFile(sourcePath, []byte(source.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	files := []string{sourcePath}
	seeds := []models.Finding{{FilePath: "src/app.go", LineNumber: 40}}
	runtime := ai.RuntimeConfig{ContextWindow: 32000}
	first := buildAgentEvidenceContext(
		rootPath,
		files,
		seeds,
		runtime,
	)
	second := buildAgentEvidenceContext(
		rootPath,
		files,
		seeds,
		runtime,
	)

	if first != second {
		t.Fatalf("identical source snapshots produced different agent context:\nfirst=%q\nsecond=%q", first, second)
	}
	if !strings.Contains(first, "src/app.go lines 20-70") || !strings.Contains(first, "Line 40 |") {
		t.Fatalf("agent context did not include the requested source location: %q", first)
	}
	if strings.Contains(first, rootPath) || strings.Contains(first, "score=") {
		t.Fatalf("agent context leaked unstable path or vector score data: %q", first)
	}
}
