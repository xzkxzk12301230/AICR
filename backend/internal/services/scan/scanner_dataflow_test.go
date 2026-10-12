package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestDefaultDataFlowDetailedUsesDistinctSourceStatements(t *testing.T) {
	source := strings.Join([]string{
		"class UserController {",
		`    String id = request.getParameter("id");`,
		`    String query = "select * from users where id=" + id;`,
		`    return jdbcTemplate.query(query);`,
		"}",
	}, "\n")

	flow := defaultDataFlowDetailed("sql_injection", "dynamic query", "UserController.java", 4, source)
	for _, expected := range []string{
		"Source(污点参数)",
		"request.getParameter(\"id\")",
		"Propagation(传播函数)",
		"String query",
		"Sink(执行函数)",
		"jdbcTemplate.query(query)",
		"UserController.java:2",
		"UserController.java:3",
		"UserController.java:4",
	} {
		if !strings.Contains(flow, expected) {
			t.Fatalf("data flow does not contain %q: %s", expected, flow)
		}
	}
	if strings.Count(flow, "UserController.java:4") != 1 {
		t.Fatalf("sink location was duplicated across flow steps: %s", flow)
	}
}

func TestDefaultDataFlowDetailedDoesNotInventMissingSource(t *testing.T) {
	source := `protected void configure(HttpSecurity http) throws Exception {
    http.csrf().disable();
}`

	flow := defaultDataFlowDetailed("auth_bypass", "Authorization Bypass", "WebSecurityConfig.java", 53, source)
	if strings.Contains(flow, "Source(污点参数)") || strings.Contains(flow, "Propagation(传播函数)") {
		t.Fatalf("missing source was invented: %s", flow)
	}
	if !strings.Contains(flow, "http.csrf().disable()") {
		t.Fatalf("actual sink code was not shown: %s", flow)
	}
}

func TestDefaultFixCodeDoesNotRepeatVulnerableSource(t *testing.T) {
	rule := models.AuditRule{Category: "auth_bypass", Name: "Authorization Bypass"}
	source := `protected void configure(HttpSecurity http) throws Exception {
    http.csrf().disable();
}`

	fix := defaultFixCode(rule, source, "http.csrf().disable();")
	if fix != "" {
		t.Fatalf("unchanged vulnerable source was presented as a fix: %s", fix)
	}
	if fixCodeHasSourceEvidence("// AICR 修复参考\n"+source, source, "") {
		t.Fatal("comment-wrapped original source was accepted as a material fix")
	}
}

func TestDefaultFixCodeParameterizesJavaJdbcTemplateFunction(t *testing.T) {
	rule := models.AuditRule{Category: "SQL injection", Name: "concatenated query", CWE: "CWE-89"}
	source := `List<Customer> findByName(String name) {
    return jdbcTemplate.query("SELECT * FROM customers WHERE first_name = '" + name + "'", (rs, rowNum) -> createCustomer(rs));
}`
	fix := defaultFixCode(rule, source, "")
	if !strings.Contains(fix, `"SELECT * FROM customers WHERE first_name = ?"`) || !strings.Contains(fix, `createCustomer(rs), name);`) {
		t.Fatalf("JdbcTemplate query was not converted to a complete parameterized function: %s", fix)
	}
	if !strings.Contains(fix, "findByName(String name)") {
		t.Fatalf("fixed function signature was not preserved: %s", fix)
	}
}

func TestDefaultFixCodeDoesNotModifyConstantSQL(t *testing.T) {
	rule := models.AuditRule{Category: "SQL injection", CWE: "CWE-89"}
	source := `List<Contact> getContacts() {
    return jdbcTemplate.query("SELECT * FROM contacts", (rs, rowNum) -> createContact(rs));
}`
	if fix := defaultFixCode(rule, source, ""); fix != "" {
		t.Fatalf("constant SQL was incorrectly presented as a vulnerability fix: %s", fix)
	}
}

func TestJavaServletReflectedXSSProducesFindingAndCopyableFix(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "InputValidatedServlet.java")
	source := `public class InputValidatedServlet extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("inputValidatedName");
        response.setContentType("text/html");
        try (PrintWriter out = response.getWriter()) {
            out.println("<p>Hello " + name + "</p>");
        }
    }
}`
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	findings := discoverJavaReflectedXSSCandidates(&models.ScanTask{}, root, []string{path})
	if len(findings) != 1 {
		t.Fatalf("expected one reflected XSS finding, got %#v", findings)
	}
	finding := findings[0]
	if finding.CWE != "CWE-79" || finding.Category != "XSS" || !strings.Contains(finding.CodeSnippet, "out.println") {
		t.Fatalf("reflected XSS evidence is incomplete: %#v", finding)
	}
	if !strings.Contains(finding.FixCode, "org.owasp.encoder.Encode.forHtml(name)") || !strings.Contains(finding.FixCode, "doPost(HttpServletRequest request") {
		t.Fatalf("source-derived XSS fix is not copyable: %s", finding.FixCode)
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "pass" {
		t.Fatalf("source-backed XSS flow failed the evidence contract: %#v", decision)
	}
}

func TestJavaServletOutputEncodingSuppressesXSSFinding(t *testing.T) {
	source := `protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String name = request.getParameter("outputEscapedName");
    try (PrintWriter out = response.getWriter()) {
        out.println("<p>Hello</p>");
        Encode.forHtml(out, name);
    }
}`
	if flows := javaReflectedXSSFlows(source); len(flows) != 0 {
		t.Fatalf("encoded servlet output was reported as XSS: %#v", flows)
	}
}

func TestRuleScanSkipsSQLLikeWordsInComments(t *testing.T) {
	rule := models.AuditRule{
		Name: "SQL injection", Category: "SQL injection", RuleType: "regex",
		Pattern: `(?i)(select|insert|update|delete|where|from)\s+[\s\S]{0,120}(input)`,
	}
	source := "/** Servlet receives data from the frontend input. */\nclass SafeServlet {}"
	if findings := scanFileWithRules("SafeServlet.java", "", source, []models.AuditRule{rule}); len(findings) != 0 {
		t.Fatalf("comment text was reported as executable SQL: %#v", findings)
	}
}

func TestHighNoiseBuiltinPatternsRequireExecutableSecurityUsage(t *testing.T) {
	weakCrypto := models.AuditRule{
		Name: "Weak cryptographic primitive", Category: "Cryptography", RuleType: "regex", CWE: "CWE-327",
		Pattern: `(?i)(MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-?1)["']|hashlib\.(?:md5|sha1)\s*\(|crypto\.createHash\(\s*["'](?:md5|sha1)["']|(?:md5|sha1)\s*\.\s*New\s*\(|(?:md5|sha1)\s*\(|(?:DES|RC4)\s*\.\s*new\s*\(|Cipher\.getInstance\(\s*["'][^"']*(?:DES|RC4|ECB)|createCipher\(\s*["'][^"']*(?:DES|RC4|ECB))`,
	}
	if findings := scanFileWithRules("order.scss", "", `.order .des { color: #999; }`, []models.AuditRule{weakCrypto}); len(findings) != 0 {
		t.Fatalf("CSS .des class was reported as DES cryptography: %#v", findings)
	}
	if findings := scanFileWithRules("Hash.java", "", `MessageDigest.getInstance("MD5");`, []models.AuditRule{weakCrypto}); len(findings) != 1 {
		t.Fatalf("real weak digest use was not discovered: %#v", findings)
	}

	ssti := models.AuditRule{
		Name: "Server-side template injection", Category: "Injection", RuleType: "regex", CWE: "CWE-1336",
		Pattern: `(?i)(render_template_string|jinja2\.Template|new\s+Template\s*\(|Velocity\.evaluate|Handlebars\.compile|template\.Parse)[^\r\n;]{0,240}(request|req\.|param|input)`,
	}
	if findings := scanFileWithRules("EditView.php", "", `$xtpl = new XTemplate('modules/Roles/EditView.html');`, []models.AuditRule{ssti}); len(findings) != 0 {
		t.Fatalf("fixed XTemplate file was reported as SSTI: %#v", findings)
	}

	redirect := models.AuditRule{
		Name: "Open redirect from user input", Category: "Open Redirect", RuleType: "regex", CWE: "CWE-601",
		Pattern: `(?i)(?:(?:sendRedirect|RedirectToAction|http\.Redirect|res\.redirect|redirect)\s*\([^\r\n;)]{0,240}(?:request|req\.|query|param|url|next|returnUrl|redirect_uri)|header\s*\(\s*["']Location:[^\r\n;)]{0,240}(?:\$_(?:GET|REQUEST)|request|param))`,
	}
	if findings := scanFileWithRules("SavedSearchTest.php", "", `public function testhandleRedirect(): void {}`, []models.AuditRule{redirect}); len(findings) != 0 {
		t.Fatalf("redirect-like method name was reported as an open redirect: %#v", findings)
	}
}

func TestInferFunctionChainNodesProvidesSourcePropagationAndFinalSink(t *testing.T) {
	functionCode := `List<Customer> escapedQuery(String name) {
    String safeName = ESAPI.encoder().encodeForSQL(new OracleCodec(), name);
    String query = "SELECT * FROM customers WHERE name = '" + safeName + "' ORDER BY id";
    List<Map<String, Object>> rows = jdbcTemplate.queryForList(query);
    return mapRows(rows);
}`
	nodes := inferFunctionChainNodes(functionCode, 59, "CustomerService.java", 62)
	roles := map[string]bool{}
	values := strings.Builder{}
	for _, node := range nodes {
		roles[node.Role] = true
		values.WriteString(node.Name + "\n" + node.Evidence + "\n")
	}
	for _, role := range []string{"source", "propagation", "sink"} {
		if !roles[role] {
			t.Fatalf("missing %s node: %#v", role, nodes)
		}
	}
	text := values.String()
	for _, expected := range []string{"name", "encodeForSQL", "jdbcTemplate.queryForList"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("chain does not contain %q: %s", expected, text)
		}
	}
}

func TestInferFunctionChainNodesDoesNotPromoteCommentOrAnnotationToSink(t *testing.T) {
	functionCode := `* Servlet expecting validated input from the frontend.
*
* @author Dominik Schadow
*/
@WebServlet(name = "InputValidatedServlet", urlPatterns = {"/validated"})`
	if nodes := inferFunctionChainNodes(functionCode, 29, "InputValidatedServlet.java", 29); len(nodes) != 0 {
		t.Fatalf("comment or annotation was promoted to a flow node: %#v", nodes)
	}

	dependabot := `# To get started with Dependabot version updates
version: 2
updates:
  - package-ecosystem: "maven"`
	if nodes := inferFunctionChainNodes(dependabot, 1, ".github/dependabot.yml", 1); len(nodes) != 0 {
		t.Fatalf("configuration comment was promoted to a flow node: %#v", nodes)
	}
}

func TestInferFunctionChainNodesUsesReadObjectAsDeserializationSink(t *testing.T) {
	functionCode := `public static void main(String[] args) {
    try (ObjectInputStream is = new ObjectInputStream(new BufferedInputStream(new FileInputStream("serialize-me.bin")))) {
        SerializeMe me = (SerializeMe) is.readObject();
    }
}`
	nodes := inferFunctionChainNodes(functionCode, 25, "Deserializer.java", 26)
	if len(nodes) == 0 {
		t.Fatal("expected a deserialization sink")
	}
	sink := nodes[len(nodes)-1]
	if sink.Role != "sink" || sink.Name != "is.readObject" || !strings.Contains(sink.Evidence, "readObject()") {
		t.Fatalf("wrong deserialization sink: %#v", sink)
	}
}

func TestAgentInputToModelFindingRejectsLineOutsideFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "dependabot.yml")
	if err := os.WriteFile(path, []byte("version: 2\nupdates:\n  - package-ecosystem: maven\n"), 0600); err != nil {
		t.Fatal(err)
	}
	task := &models.ScanTask{}
	_, ok := agentInputToModelFinding(task, root, aiFindingInputForTest("dependabot.yml", 32))
	if ok {
		t.Fatal("out-of-range source line was accepted")
	}
}

func aiFindingInputForTest(filePath string, line int) ai.FindingInput {
	return ai.FindingInput{
		FilePath: filePath, LineNumber: line, Category: "安全漏洞", Title: "安全漏洞",
		Description: "potential issue", Confidence: 0.7,
	}
}

func TestFunctionCodeFallbackDoesNotContainNumberPrefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dependabot.yml")
	if err := os.WriteFile(path, []byte("version: 2\nupdates:\n  - package-ecosystem: maven\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, start := functionCodeForFindingWithStart(path, 2)
	if start != 1 || strings.Contains(code, "1 |") || code != "version: 2\nupdates:\n  - package-ecosystem: maven\n" {
		t.Fatalf("unexpected plain source block (start=%d): %q", start, code)
	}
}

func TestEvidenceContractRejectsTaintFindingWithoutRealSink(t *testing.T) {
	finding := models.Finding{
		FilePath: "InputValidatedServlet.java", LineNumber: 29, Category: "SQL 注入", CWE: "CWE-89",
		Title: "SQL 注入 - 字符串拼接", Scanner: "rule:SQL 注入 - 字符串拼接", Confidence: 0.7,
		FunctionCode: `* Servlet expecting validated input from the frontend.
@WebServlet(name = "InputValidatedServlet", urlPatterns = {"/validated"})`,
		CodeSnippet: `29 | * Servlet expecting validated input from the frontend.`,
		ChainNodes:  `[{"role":"source","name":"SQL","evidence":"* Servlet expecting validated input from the frontend."},{"role":"sink","name":"最终执行语句","evidence":"* Servlet expecting validated input from the frontend."}]`,
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("unsupported SQL finding was not rejected: %#v", decision)
	}
}

func TestEvidenceContractAcceptsSourceBackedSQLFlow(t *testing.T) {
	functionCode := `List<Map<String, Object>> find(String name) {
    String sql = "SELECT * FROM users WHERE name='" + name + "'";
    return jdbcTemplate.queryForList(sql);
}`
	finding := models.Finding{
		FilePath: "UserRepository.java", LineNumber: 3, Category: "SQL 注入", CWE: "CWE-89",
		Title: "SQL 注入 - 字符串拼接", Scanner: "ai_llm", Confidence: 0.8,
		FunctionCode: functionCode, CodeSnippet: `3 |     return jdbcTemplate.queryForList(sql);`,
		ChainNodes: `[{"role":"source","name":"name","line":1,"evidence":"List<Map<String, Object>> find(String name) {"},{"role":"propagation","name":"sql","line":2,"evidence":"String sql = \"SELECT * FROM users WHERE name='\" + name + \"'\";"},{"role":"sink","name":"jdbcTemplate.queryForList","line":3,"evidence":"return jdbcTemplate.queryForList(sql);"}]`,
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "pass" {
		t.Fatalf("source-backed SQL flow was rejected: %#v", decision)
	}
}

func TestJavaSecurityTruncatedSQLSinkIsRepairedFromFunctionSource(t *testing.T) {
	functionCode := `List<Customer> simpleQuery(String name) {
    String query = "SELECT * FROM customers WHERE name = '" + name + "' ORDER BY id";

    List<Map<String, Object>> rows = jdbcTemplate.queryForList(query);
    return mapRows(rows);
}`
	finding := models.Finding{
		FilePath: "sql-injection/src/main/java/CustomerService.java", LineNumber: 69,
		Category: "SQL 注入", Title: "SQL 注入", CWE: "CWE-89", Scanner: "ai_llm",
		FunctionCode: functionCode,
		CodeSnippet:  `69 |     List<Map<String, Object>> rows = jdbcTemplate.queryForList(query);`,
		ChainNodes: `[{"role":"source","name":"name","line":66,"evidence":"List<Customer> simpleQuery(String name) {"},
            {"role":"propagation","name":"query","line":67,"evidence":"String query = \"SELECT * FROM customers WHERE name = '\" + name + \"' ORDER BY id\";"},
            {"role":"sink","name":"jdbcTemplate.queryForList","line":69,"evidence":"List<Map<String, Object>> rows = jdbcTemplate.queryForList"}]`,
	}
	finding.ChainNodes = ensureFindingChainNodes(finding)
	state := findingTaintEvidenceStateFor(finding, "class:sql_injection")
	if !state.HasSource || !state.HasSink || !state.Connected {
		t.Fatalf("source-backed SQL sink was not repaired: state=%#v nodes=%s", state, finding.ChainNodes)
	}
	if !strings.Contains(finding.ChainNodes, "queryForList(query)") {
		t.Fatalf("repaired chain does not contain the exact sink statement: %s", finding.ChainNodes)
	}
}

func TestJavaSecurityWrongXSSLogSinkIsReplacedByResponseOutput(t *testing.T) {
	functionCode := `protected void doGet(HttpServletRequest request, HttpServletResponse response) {
    String name = request.getParameter("name");
    LOG.log(System.Logger.Level.INFO, "Received {0} as name", name);
    try (PrintWriter out = response.getWriter()) {
        out.println("<p>[" + name + "]</p>");
    }
}`
	finding := models.Finding{
		FilePath: "xss/src/main/java/UnprotectedServlet.java", LineNumber: 5,
		Category: "XSS", Title: "反射型 XSS", CWE: "CWE-79", Scanner: "semgrep",
		FunctionCode: functionCode, CodeSnippet: `5 |         out.println("<p>[" + name + "]</p>");`,
		ChainNodes: `[{"role":"source","name":"name","line":2,"evidence":"String name = request.getParameter(\"name\");"},
            {"role":"sink","name":"LOG.log","line":3,"evidence":"LOG.log(System.Logger.Level.INFO, \"Received {0} as name\", name);"}]`,
	}
	finding.ChainNodes = ensureFindingChainNodes(finding)
	state := findingTaintEvidenceStateFor(finding, "class:xss")
	if !state.HasSource || !state.HasSink || !state.Connected {
		t.Fatalf("exact response sink did not replace the unrelated log call: state=%#v nodes=%s", state, finding.ChainNodes)
	}
	if strings.Contains(finding.ChainNodes, `"role":"sink","name":"LOG.log"`) || !strings.Contains(finding.ChainNodes, "out.println") {
		t.Fatalf("wrong XSS sink survived repair: %s", finding.ChainNodes)
	}
}

func TestJavaSecurityControllerToServiceParameterMappingConnectsSQLFlow(t *testing.T) {
	controller := `public String simpleQuery(@ModelAttribute Customer customer, Model model) {
    model.addAttribute("customers", customerService.simpleQuery(customer.getName()));
    return "result";
}`
	service := `List<Customer> simpleQuery(String name) {
    String query = "SELECT * FROM customers WHERE name = '" + name + "' ORDER BY id";
    List<Map<String, Object>> rows = jdbcTemplate.queryForList(query);
    return mapRows(rows);
}`
	finding := models.Finding{
		FilePath: "sql-injection/src/main/java/CustomerController.java", LineNumber: 55,
		Category: "SQL 注入", Title: "SQL 注入", CWE: "CWE-89", Scanner: "ai_llm",
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "customer", FilePath: "CustomerController.java", Line: 54, Evidence: `public String simpleQuery(@ModelAttribute Customer customer, Model model) {`, FunctionCode: controller, FunctionStartLine: 54},
			{Role: "propagation", Name: "customerService.simpleQuery", FilePath: "CustomerController.java", Line: 55, Evidence: `model.addAttribute("customers", customerService.simpleQuery(customer.getName()));`, FunctionCode: controller, FunctionStartLine: 54},
			{Role: "propagation", Name: "simpleQuery", FilePath: "CustomerService.java", Line: 66, Evidence: `List<Customer> simpleQuery(String name) {`, FunctionCode: service, FunctionStartLine: 66},
			{Role: "propagation", Name: "query", FilePath: "CustomerService.java", Line: 67, Evidence: `String query = "SELECT * FROM customers WHERE name = '" + name + "' ORDER BY id";`, FunctionCode: service, FunctionStartLine: 66},
			{Role: "sink", Name: "jdbcTemplate.queryForList", FilePath: "CustomerService.java", Line: 68, Evidence: `List<Map<String, Object>> rows = jdbcTemplate.queryForList(query);`, FunctionCode: service, FunctionStartLine: 66},
		}),
	}
	state := findingTaintEvidenceStateFor(finding, "class:sql_injection")
	if !state.HasSource || !state.HasSink || !state.Connected {
		t.Fatalf("controller argument was not mapped to the service parameter: %#v", state)
	}
}

func TestFinalEvidenceGateRepairsExportedCrossMethodSQLSink(t *testing.T) {
	controller := `public String simpleQuery(@ModelAttribute Customer customer, Model model) {
    customerService.simpleQuery(customer.getName());
    return "result";
}`
	service := `List<Customer> simpleQuery(String name) {
    String query = "SELECT * FROM customers WHERE name = '" + name + "'";
    List<Map<String, Object>> rows = jdbcTemplate.queryForList(query);
    return mapRows(rows);
}`
	finding := models.Finding{
		FilePath: "sql-injection/src/main/java/CustomerController.java", LineNumber: 55,
		Category: "SQL 注入", Title: "SQL 注入", CWE: "CWE-89", Scanner: "ai_llm",
		FunctionCode: controller, CodeSnippet: `55 |     customerService.simpleQuery(customer.getName());`,
		Status: "confirmed", VerificationStatus: "confirmed", Confidence: 0.95,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "customer", FilePath: "CustomerController.java", Line: 54, Evidence: `public String simpleQuery(@ModelAttribute Customer customer, Model model) {`, FunctionCode: controller, FunctionStartLine: 54},
			{Role: "propagation", Name: "customer.getName", FilePath: "CustomerController.java", Line: 55, Evidence: `customerService.simpleQuery(customer.getName())`, FunctionCode: controller, FunctionStartLine: 54},
			{Role: "propagation", Name: "name", FilePath: "CustomerService.java", Line: 66, Evidence: `List<Customer> simpleQuery(String name) {`, FunctionCode: service, FunctionStartLine: 66},
			{Role: "propagation", Name: "query", FilePath: "CustomerService.java", Line: 67, Evidence: `String query = "SELECT * FROM customers WHERE name`, FunctionCode: service, FunctionStartLine: 66},
			{Role: "sink", Name: "jdbcTemplate.queryForList", FilePath: "CustomerService.java", Line: 68, Evidence: `List<Map<String, Object>> rows = jdbcTemplate.queryForList`, FunctionCode: service, FunctionStartLine: 66},
		}),
	}
	result := applyFindingEvidenceContractWithPolicy([]models.Finding{finding}, findingEvidencePolicy{AutoRejectUnproven: true})[0]
	if result.VerificationStatus != "confirmed" || result.Status == "false_positive" {
		t.Fatalf("final gate overturned a source-backed SQL confirmation: %#v", result)
	}
	if !strings.Contains(result.ChainNodes, "queryForList(query)") {
		t.Fatalf("final gate did not restore the exact cross-method sink: %s", result.ChainNodes)
	}
}

func TestFinalEvidenceGateRepairsExportedServletXSSSink(t *testing.T) {
	full := `protected void doPost(HttpServletRequest request, HttpServletResponse response) {
    String name = request.getParameter("unprotectedName");
    response.setContentType("text/html");
    try (PrintWriter out = response.getWriter()) {
        out.println("<p>[" + name + "]</p>");
    }
}`
	sinkContext := `response.setContentType("text/html");
try (PrintWriter out = response.getWriter()) {
    out.println("<p>[" + name + "]</p>");
}`
	finding := models.Finding{
		FilePath: "xss/src/main/java/UnprotectedServlet.java", LineNumber: 54,
		Category: "XSS", Title: "反射型 XSS - Servlet 输出未编码", CWE: "CWE-79", Scanner: "rule:xss_reflected_dataflow",
		FunctionCode: sinkContext, CodeSnippet: `54 |     out.println("<p>[" + name + "]</p>");`,
		Status: "confirmed", VerificationStatus: "confirmed", Confidence: 0.95,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "name", Line: 41, Evidence: `String name = request.getParameter("unprotectedName");`, FunctionCode: full, FunctionStartLine: 40},
			{Role: "sink", Name: "out.println", Line: 54, Evidence: `out.println("<p>[" + name + "]</p>`, FunctionCode: sinkContext, FunctionStartLine: 52},
		}),
	}
	result := applyFindingEvidenceContractWithPolicy([]models.Finding{finding}, findingEvidencePolicy{AutoRejectUnproven: true})[0]
	if result.VerificationStatus != "confirmed" || result.Status == "false_positive" {
		t.Fatalf("final gate overturned a confirmed reflected XSS flow: %#v", result)
	}
	repaired := false
	for _, node := range modelChainNodesToAgent(result.ChainNodes) {
		if node.Role == "sink" && node.Evidence == `out.println("<p>[" + name + "]</p>");` {
			repaired = true
		}
	}
	if !repaired {
		t.Fatalf("final gate did not restore the exact XSS output statement: %s", result.ChainNodes)
	}
}

func TestExactCWETaxonomyWinsOverConflictingModelNarrative(t *testing.T) {
	tests := []struct {
		finding models.Finding
		want    string
	}{
		{models.Finding{CWE: "CWE-1004", Title: "跨站脚本 XSS", Description: "XSS 可窃取 Cookie"}, "class:cookie_security"},
		{models.Finding{CWE: "CWE-798", Title: "访问控制缺陷", Description: "H2 默认凭据"}, "class:secret_exposure"},
		{models.Finding{CWE: "CWE-327", Title: "敏感信息泄露", Description: "MD5 密码哈希"}, "class:cryptography"},
		{models.Finding{CWE: "CWE-284", Title: "H2 数据库控制台未授权访问", Category: "跨站脚本 XSS"}, "class:authorization"},
	}
	for _, test := range tests {
		if key, _ := findingTaxonomy(test.finding); key != test.want {
			t.Errorf("taxonomy=%q, want %q for %#v", key, test.want, test.finding)
		}
	}
}

func TestConcreteHardcodedCredentialsRecognizeDeploymentSyntaxes(t *testing.T) {
	for _, code := range []string{
		"password: sa",
		"<keystorePass>secureheaders</keystorePass>",
		`.withUser("userA").password(passwordEncoder.encode("userA"))`,
		`database_password = "p@ss"`,
		`private static final byte[] PRIVATE_SALT_BYTES = {3, 1, 4, 1, 5, 9};`,
	} {
		if !findingSecretHasConcreteExposureEvidence(models.Finding{FunctionCode: code}) {
			t.Errorf("hard-coded credential syntax was not recognized: %s", code)
		}
	}
	for _, code := range []string{"password: ${DB_PASSWORD}", `password = System.getenv("DB_PASSWORD")`} {
		if findingSecretHasConcreteExposureEvidence(models.Finding{FunctionCode: code}) {
			t.Errorf("runtime credential lookup was treated as a hard-coded value: %s", code)
		}
	}
}

func TestConfirmedConnectedXSSIgnoresStaleContextHeuristic(t *testing.T) {
	code := `String name = request.getParameter("name");
try (PrintWriter out = response.getWriter()) {
    out.println("<p>" + name + "</p>");
}`
	finding := models.Finding{
		FilePath: "src/UnsafeServlet.java", LineNumber: 3, Scanner: "ai_llm", CWE: "CWE-79",
		Title: "反射型 XSS", Category: "跨站脚本 XSS", FunctionCode: code, CodeSnippet: `3 | out.println("<p>" + name + "</p>");`,
		Description: "上下文特征不足，建议人工复核", Status: "confirmed", VerificationStatus: "confirmed", Confidence: 0.95,
		ChainNodes: agentChainNodesJSON([]ai.FindingChainNode{
			{Role: "source", Name: "name", Line: 1, Evidence: `String name = request.getParameter("name");`},
			{Role: "sink", Name: "out.println", Line: 3, Evidence: `out.println("<p>" + name + "</p>");`},
		}),
	}
	result := applyFindingEvidenceContractWithPolicy([]models.Finding{finding}, findingEvidencePolicy{AutoRejectUnproven: true})[0]
	if result.VerificationStatus != "confirmed" || result.Status != "confirmed" {
		t.Fatalf("stale context heuristic downgraded a confirmed connected XSS flow: %#v", result)
	}
}

func TestH2PermitAllIsDirectConfigurationEvidenceNotLogicHypothesis(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/main/java/WebSecurityConfig.java", LineNumber: 58, Scanner: "ai_llm",
		CWE: "CWE-284", Title: "H2 数据库控制台未授权访问", Category: "跨站脚本 XSS",
		CodeSnippet:  `.antMatchers("/*", "/h2-console/**").permitAll()`,
		FunctionCode: `.antMatchers("/*", "/h2-console/**").permitAll()`,
		Status:       "confirmed", VerificationStatus: "confirmed", Confidence: 0.95,
	}
	key, _ := findingTaxonomy(finding)
	if key != "class:authorization" || findingRequiresLogicEvidence(key, finding) {
		t.Fatalf("direct H2 security configuration was forced through a business-logic contract: key=%q", key)
	}
	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "pass" {
		t.Fatalf("direct H2 permitAll evidence did not pass the final evidence gate: %#v", decision)
	}
}

func TestStatusWithVerificationReopensReviewOnlyFinding(t *testing.T) {
	if got := statusWithVerification("confirmed", "needs_review"); got != "open" {
		t.Fatalf("review-only finding retained formal status: %q", got)
	}
}

func TestTestOnlySourceCandidateIsNotReportable(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/test/java/AESTest.java", LineNumber: 22, Scanner: "rule:硬编码密钥", CWE: "CWE-798",
		Title: "硬编码密钥", Category: "硬编码密钥", FunctionCode: `char[] password = "sample-password".toCharArray();`,
		CodeSnippet: `22 | char[] password = "sample-password".toCharArray();`, VerificationStatus: "confirmed", Status: "confirmed",
	}
	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "false_positive" || !strings.Contains(decision.Reason, "测试") {
		t.Fatalf("test fixture remained reportable: %#v", decision)
	}
}

func TestJSPRawRequestExpressionCreatesConnectedFlow(t *testing.T) {
	code := `<div>Name <%= request.getParameter("name") %></div>`
	finding := models.Finding{
		FilePath: "src/main/webapp/csp/unprotected.jsp", LineNumber: 10, Scanner: "rule:JSP 反射型 XSS",
		Title: "JSP 反射型 XSS", Category: "XSS", CWE: "CWE-79", FunctionCode: code, CodeSnippet: "10 | " + code,
	}
	finding.ChainNodes = ensureFindingChainNodes(finding)
	state := findingTaintEvidenceStateFor(finding, "class:xss")
	if !state.HasSource || !state.HasSink || !state.Connected {
		t.Fatalf("direct JSP request expression did not form a connected flow: state=%#v nodes=%s", state, finding.ChainNodes)
	}
}

func TestManifestLocationDoesNotTurnConfigurationSecretIntoDependencyIssue(t *testing.T) {
	finding := models.Finding{
		FilePath: "security-header/pom.xml", LineNumber: 40, Scanner: "ai_llm",
		Title: "TLS 密钥库密码硬编码", Category: "硬编码凭据", CWE: "CWE-798",
		Description: `<keystorePassword>samples</keystorePassword> 将 TLS 密钥库密码写入项目配置。`,
	}
	if findingLooksDependencyIssue(finding, findingEvidenceText(finding)) {
		t.Fatalf("pom.xml configuration secret was misclassified as a dependency advisory: %#v", finding)
	}
	if key, _ := findingTaxonomy(finding); key != "class:secret_exposure" {
		t.Fatalf("hard-coded keystore password taxonomy = %q, want secret exposure", key)
	}
}

func TestCryptographicCWEWinsOverPasswordAndKeyWords(t *testing.T) {
	for _, finding := range []models.Finding{
		{Title: "SHA1withDSA 签名算法不安全", Description: "使用密钥对密码摘要签名", CWE: "CWE-327"},
		{Title: "AES-CBC 缺少完整性保护", Description: "加密密钥使用 CBC", CWE: "CWE-325"},
		{Title: "RSA 未使用 OAEP", Description: "密钥加密未指定安全填充", CWE: "CWE-780"},
	} {
		if key, _ := findingTaxonomy(finding); key != "class:cryptography" {
			t.Errorf("%s taxonomy = %q, want cryptography", finding.Title, key)
		}
	}
}

func TestVerifiedTaintFlowRequiresIdentifierConnectivity(t *testing.T) {
	functionCode := `List<Map<String, Object>> find(HttpServletRequest request) {
    String name = request.getParameter("name");
    String sql = "SELECT * FROM users";
    return jdbcTemplate.queryForList(sql);
}`
	finding := models.Finding{
		FilePath: "UserRepository.java", LineNumber: 4, Category: "SQL 注入", CWE: "CWE-89",
		Title: "SQL 注入", Scanner: "ai_llm", FunctionCode: functionCode,
		CodeSnippet: `4 |     return jdbcTemplate.queryForList(sql);`,
		ChainNodes: `[{
            "role":"source","name":"name","line":2,"evidence":"String name = request.getParameter(\"name\");"
        },{
            "role":"sink","name":"jdbcTemplate.queryForList","line":4,"evidence":"return jdbcTemplate.queryForList(sql);"
        }]`,
	}
	state := findingTaintEvidenceStateFor(finding, "class:sql_injection")
	if !state.HasSource || !state.HasSink || state.Connected {
		t.Fatalf("unrelated source and sink were treated as a verified flow: %#v", state)
	}
	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("completed review did not reject the disconnected candidate: %#v", decision)
	}
}

func TestVerifiedTaintFlowIsIndependentOfModelNodeOrder(t *testing.T) {
	functionCode := `void render(HttpServletRequest request, PrintWriter out) {
    String input = request.getParameter("input");
    out.println(input);
}`
	finding := models.Finding{
		FilePath: "UnprotectedServlet.java", LineNumber: 3, Category: "跨站脚本攻击", CWE: "CWE-79",
		Title: "跨站脚本攻击", Scanner: "ai_llm", FunctionCode: functionCode,
		CodeSnippet: `3 |     out.println(input);`,
		// Sink deliberately appears first to ensure serialized model order does
		// not alter a deterministic evidence verdict.
		ChainNodes: `[{
            "role":"sink","name":"out.println","line":3,"evidence":"out.println(input);"
        },{
            "role":"source","name":"input","line":2,"evidence":"String input = request.getParameter(\"input\");"
        }]`,
	}
	if state := findingTaintEvidenceStateFor(finding, "class:xss"); !state.HasSource || !state.HasSink || !state.Connected {
		t.Fatalf("valid direct XSS flow depended on model node ordering: %#v", state)
	}
}

func TestStrongCSPAloneDoesNotRejectConnectedXSSFlow(t *testing.T) {
	functionCode := `void render(HttpServletRequest request, HttpServletResponse response, PrintWriter out) {
    String input = request.getParameter("input");
    response.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'");
    out.println(input);
}`
	finding := models.Finding{
		FilePath: "CSPServlet.java", LineNumber: 4, Category: "跨站脚本攻击", CWE: "CWE-79",
		Title: "跨站脚本攻击", Scanner: "ai_llm", FunctionCode: functionCode,
		CodeSnippet: `4 |     out.println(input);`,
		ChainNodes: `[{
            "role":"source","name":"input","file_path":"CSPServlet.java","line":2,"evidence":"String input = request.getParameter(\"input\");"
        },{
            "role":"defense","name":"response.setHeader","file_path":"CSPServlet.java","line":3,"evidence":"response.setHeader(\"Content-Security-Policy\", \"default-src 'self'; script-src 'self'\");"
        },{
            "role":"sink","name":"out.println","file_path":"CSPServlet.java","line":4,"evidence":"out.println(input);"
        }]`,
	}
	state := findingTaintEvidenceStateFor(finding, "class:xss")
	if !state.Connected || state.Defended {
		t.Fatalf("defense-in-depth header incorrectly removed the injection path: %#v", state)
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action == "false_positive" {
		t.Fatalf("CSP alone disproved HTML injection: %#v", decision)
	}
}

func TestWeakCSPKeywordDoesNotSuppressXSS(t *testing.T) {
	functionCode := `void render(HttpServletRequest request, HttpServletResponse response, PrintWriter out) {
    String input = request.getParameter("input");
    response.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'");
    out.println(input);
}`
	finding := models.Finding{
		FilePath: "WeakCSPServlet.java", LineNumber: 4, Category: "跨站脚本攻击", CWE: "CWE-79",
		Title: "跨站脚本攻击", Scanner: "ai_llm", FunctionCode: functionCode,
		CodeSnippet: `4 |     out.println(input);`,
		ChainNodes: `[{
            "role":"source","name":"input","file_path":"WeakCSPServlet.java","line":2,"evidence":"String input = request.getParameter(\"input\");"
        },{
            "role":"defense","name":"response.setHeader","file_path":"WeakCSPServlet.java","line":3,"evidence":"response.setHeader(\"Content-Security-Policy\", \"default-src 'self'; script-src 'self' 'unsafe-inline'\");"
        },{
            "role":"sink","name":"out.println","file_path":"WeakCSPServlet.java","line":4,"evidence":"out.println(input);"
        }]`,
	}
	state := findingTaintEvidenceStateFor(finding, "class:xss")
	if !state.Connected || state.Defended {
		t.Fatalf("weak CSP keyword incorrectly suppressed XSS: %#v", state)
	}
	if decision := evaluateFindingEvidenceContract(finding); decision.Action != "pass" {
		t.Fatalf("weak CSP changed a verified vulnerable flow: %#v", decision)
	}
}

func TestFrameworkAutoescapeRequiresSafeOutputPrimitive(t *testing.T) {
	check := func(evidence string) bool {
		f := models.Finding{FilePath: "view.html", FunctionCode: "<div>\n" + evidence + "\n</div>"}
		n := ai.FindingChainNode{Evidence: evidence, FilePath: f.FilePath}
		_, ok := findingDefenseAppliesToSink("class:xss", n, n, f, map[string]bool{"input": true})
		return ok
	}
	for _, evidence := range []string{
		`<c:out value="${input}" escapeXml="true" />`,
		`<span th:text="${input}"></span>`,
	} {
		if !check(evidence) {
			t.Errorf("safe framework output was not recognized: %s", evidence)
		}
	}
	for _, evidence := range []string{
		`Environment(loader=loader, autoescape=select_autoescape())`,
		`<c:out value="${input}" escapeXml="false" />`,
		`<span th:utext="${input}"></span>`,
		`Environment(loader=loader, autoescape=false)`,
	} {
		if check(evidence) {
			t.Errorf("unsafe raw framework output was treated as autoescaped: %s", evidence)
		}
	}
}

func TestCanonicalPathDefenseRequiresDirectoryBoundary(t *testing.T) {
	functionCode := `byte[] read(HttpServletRequest request) throws Exception {
    String raw = request.getParameter("path");
    Path root = Paths.get("/srv/data").toRealPath();
    Path candidate = root.resolve(raw).toRealPath();
    if (!candidate.startsWith(root)) { throw new SecurityException("outside root"); }
    return Files.readAllBytes(candidate);
}`
	finding := models.Finding{
		FilePath: "Download.java", LineNumber: 6, Category: "路径遍历", CWE: "CWE-22",
		Title: "路径遍历", Scanner: "ai_llm", FunctionCode: functionCode,
		CodeSnippet: `6 |     return Files.readAllBytes(candidate);`,
		ChainNodes: `[{
            "role":"source","name":"raw","file_path":"Download.java","line":2,"evidence":"String raw = request.getParameter(\"path\");"
        },{
            "role":"propagation","name":"candidate","file_path":"Download.java","line":4,"evidence":"Path candidate = root.resolve(raw).toRealPath();"
        },{
            "role":"defense","name":"candidate.startsWith","file_path":"Download.java","line":5,"evidence":"if (!candidate.startsWith(root)) { throw new SecurityException(\"outside root\"); }"
        },{
            "role":"sink","name":"Files.readAllBytes","file_path":"Download.java","line":6,"evidence":"return Files.readAllBytes(candidate);"
        }]`,
	}
	state := findingTaintEvidenceStateFor(finding, "class:path_traversal")
	if !state.Connected || !state.Defended {
		t.Fatalf("canonical path plus boundary rejection was not recognized: %#v", state)
	}

	unsafe := finding
	unsafe.FunctionCode = strings.Replace(functionCode, `if (!candidate.startsWith(root)) { throw new SecurityException("outside root"); }`, `// candidate normalized`, 1)
	unsafe.ChainNodes = `[{
        "role":"source","name":"raw","file_path":"Download.java","line":2,"evidence":"String raw = request.getParameter(\"path\");"
    },{
        "role":"propagation","name":"candidate","file_path":"Download.java","line":4,"evidence":"Path candidate = root.resolve(raw).toRealPath();"
    },{
        "role":"sink","name":"Files.readAllBytes","file_path":"Download.java","line":6,"evidence":"return Files.readAllBytes(candidate);"
    }]`
	unsafeState := findingTaintEvidenceStateFor(unsafe, "class:path_traversal")
	if !unsafeState.Connected || unsafeState.Defended {
		t.Fatalf("normalization without a directory boundary check was treated as safe: %#v", unsafeState)
	}
}

func TestParameterizedSQLDefenseRequiresBindingAndNoConcatenation(t *testing.T) {
	safe := `PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
statement.setString(1, name);
return statement.executeQuery();`
	if !exactPreparedSQLDefense(safe, "return statement.executeQuery();") {
		t.Fatal("placeholder plus independent binding was not recognized")
	}
	unsafe := `PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE name = '" + name + "'");
statement.setString(1, name);
return statement.executeQuery();`
	if exactPreparedSQLDefense(unsafe, "return statement.executeQuery();") {
		t.Fatal("concatenated prepareStatement call was treated as parameterized")
	}
}

func TestDeserializationRequiresExternallyControlledBytes(t *testing.T) {
	fixedCode := `Object read() throws Exception {
    FileInputStream file = new FileInputStream("serialize-me.bin");
    ObjectInputStream input = new ObjectInputStream(file);
    return input.readObject();
}`
	fixed := models.Finding{
		FilePath: "Deserializer.java", LineNumber: 4, Category: "不安全反序列化", CWE: "CWE-502",
		Title: "不安全反序列化", Scanner: "ai_llm", FunctionCode: fixedCode,
		CodeSnippet: `4 |     return input.readObject();`,
		ChainNodes: `[{
            "role":"source","name":"file","line":2,"evidence":"FileInputStream file = new FileInputStream(\"serialize-me.bin\");"
        },{
            "role":"propagation","name":"input","line":3,"evidence":"ObjectInputStream input = new ObjectInputStream(file);"
        },{
            "role":"sink","name":"input.readObject","line":4,"evidence":"return input.readObject();"
        }]`,
	}
	if findingHasVerifiedTaintFlow(fixed, "class:deserialization") {
		t.Fatal("fixed local serialized file was treated as attacker-controlled input")
	}

	externalCode := `Object read(HttpServletRequest request) throws Exception {
    String path = request.getParameter("path");
    InputStream file = new FileInputStream(path);
    ObjectInputStream input = new ObjectInputStream(file);
    return input.readObject();
}`
	external := fixed
	external.FunctionCode = externalCode
	external.LineNumber = 5
	external.CodeSnippet = `5 |     return input.readObject();`
	external.ChainNodes = `[{
        "role":"source","name":"path","line":2,"evidence":"String path = request.getParameter(\"path\");"
    },{
        "role":"propagation","name":"file","line":3,"evidence":"InputStream file = new FileInputStream(path);"
    },{
        "role":"propagation","name":"input","line":4,"evidence":"ObjectInputStream input = new ObjectInputStream(file);"
    },{
        "role":"sink","name":"input.readObject","line":5,"evidence":"return input.readObject();"
    }]`
	if !findingHasVerifiedTaintFlow(external, "class:deserialization") {
		t.Fatal("request-controlled serialized bytes were not recognized")
	}
}

func TestSensitiveLoggingRecognizesCommonJavaLoggerNames(t *testing.T) {
	finding := models.Finding{
		FunctionCode: `void login(String password) { log.info("password={}", password); }`,
		CodeSnippet:  `1 | void login(String password) { log.info("password={}", password); }`,
	}
	if !findingSecretHasConcreteExposureEvidence(finding) {
		t.Fatal("log.info sensitive-value exposure was not recognized")
	}
	if !taintSinkEvidenceMatches("class:log_injection", `log.info("user={}", userInput);`) {
		t.Fatal("log.info was not recognized as a logging sink")
	}
}

func TestCompletedReviewKeepsExternalEvidenceGapsManual(t *testing.T) {
	finding := models.Finding{
		FilePath: "Client.java", LineNumber: 12, Category: "SSRF", Title: "SSRF", CWE: "CWE-918",
		Scanner: "ai_llm", FunctionCode: `RestTemplate client = new RestTemplate(); client.getForObject(target, String.class);`, CodeSnippet: `12 | client.getForObject(target, String.class);`,
		MissingEvidence:    `["external service runtime evidence"]`,
		VerificationReason: "The destination is supplied by an external service and runtime evidence is unavailable.",
	}
	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "review" {
		t.Fatalf("external evidence gap should remain reviewable: %#v", decision)
	}
}

func TestCompletedReviewRejectsGenericLocalNeedsReview(t *testing.T) {
	finding := models.Finding{
		FilePath: "Service.java", LineNumber: 12, Category: "不安全的随机数", Title: "不安全的随机数", CWE: "CWE-338",
		Scanner: "ai_llm", FunctionCode: `int value = random.nextInt();`, CodeSnippet: `12 | int value = random.nextInt();`,
		VerificationStatus: "needs_review", VerificationReason: "Analyzer 未返回可落库的确定结论。",
	}
	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("completed review retained a generic local candidate: %#v", decision)
	}
}

func TestCandidateScopedCoverageRejectsCoveredFindingOnly(t *testing.T) {
	base := models.Finding{
		FilePath: "src/Service.java", LineNumber: 12, Category: "不安全的随机数", Title: "不安全的随机数", CWE: "CWE-338",
		Scanner: "ai_llm", FunctionCode: `int value = random.nextInt();`, CodeSnippet: `12 | int value = random.nextInt();`,
		VerificationStatus: "needs_review", VerificationReason: "Analyzer 未返回可落库的确定结论。",
	}
	policy := findingEvidencePolicy{
		AutoRejectUnproven: true, CandidateScopedCoverage: true, SourceScopeComplete: false,
		UncoveredSourceFiles: map[string]bool{"src/unrelated.java": true},
	}
	if decision := evaluateFindingEvidenceContractWithPolicy(base, findingEvidencePolicy{
		AutoRejectUnproven: policy.autoRejectUnprovenForFinding(base),
	}); decision.Action != "false_positive" {
		t.Fatalf("unrelated uncovered source blocked a covered candidate verdict: %#v", decision)
	}

	policy.UncoveredSourceFiles = map[string]bool{"src/service.java": true}
	result := applyFindingEvidenceContractWithPolicy([]models.Finding{base}, policy)[0]
	if result.VerificationStatus != "needs_review" || result.Status == "false_positive" || !strings.Contains(result.VerificationReason, "候选证据涉及未覆盖源码范围") {
		t.Fatalf("finding in uncovered source was not conservatively protected: %#v", result)
	}
}

func TestCompletedReviewRejectsDependencyCandidateMissingAdvisory(t *testing.T) {
	finding := models.Finding{
		FilePath: "package-lock.json", LineNumber: 3, Category: "trivy", Title: "第三方依赖已知漏洞",
		Scanner: "trivy", FunctionCode: `"version": "1.0.0"`, CodeSnippet: `3 | "version": "1.0.0"`,
		VerificationStatus: "needs_review",
		EvidenceJSON:       `{"tool":"trivy","finding_type":"dependency","rule_id":"dependency-without-advisory"}`,
	}
	decision := evaluateFindingEvidenceContractWithPolicy(finding, findingEvidencePolicy{AutoRejectUnproven: true})
	if decision.Action != "false_positive" || !containsAnyString(decision.Missing, "advisory ID") {
		t.Fatalf("unproven dependency candidate remained manual review: %#v", decision)
	}
}

func TestEvidenceContractRejectsDependencyFindingWithoutAdvisoryOrScanner(t *testing.T) {
	finding := models.Finding{
		FilePath: ".github/dependabot.yml", LineNumber: 1, Category: "安全漏洞", Title: "依赖漏洞",
		Scanner: "ai_llm", FunctionCode: "version: 2", CodeSnippet: "1 | version: 2", FixCode: "version: 3", Confidence: 0.7,
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("unsupported dependency finding was not rejected: %#v", decision)
	}
	result := applyFindingEvidenceContract([]models.Finding{finding})[0]
	if result.Status != "false_positive" || result.VerificationStatus != "rejected" || result.Confidence != 0.35 {
		t.Fatalf("false-positive state was not applied consistently: %#v", result)
	}
	if result.FixCode != "" {
		t.Fatalf("rejected finding retained misleading fix code: %q", result.FixCode)
	}
}

func TestNormalizeCandidateFindingsRemovesNoneAndCompactsCWE(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "src/App.java", LineNumber: 10, Title: "none", Category: "none", Scanner: "ai_llm",
		Description: "不可信数据进入了 Java 反序列化入口。",
		CWE:         "CWE-20: Vulnerable Application, CWE-417: Command Injection, CWE-502: Insufficient File Validation",
	}})
	if len(findings) != 1 {
		t.Fatalf("finding was lost: %#v", findings)
	}
	finding := findings[0]
	if strings.EqualFold(finding.Title, "none") || !containsHan(finding.Title) || !containsHan(finding.Description) {
		t.Fatalf("placeholder/localization normalization failed: %#v", finding)
	}
	if finding.CWE != "CWE-20, CWE-417, CWE-502" {
		t.Fatalf("CWE was not compacted: %q", finding.CWE)
	}
}

func TestNormalizeCandidateFindingsDropsUntypedAICandidate(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath:   "mall4cloud-product/src/main/java/com/mall4j/cloud/product/service/AttrService.java",
		LineNumber: 64, Title: "安全漏洞", Category: "安全漏洞", Scanner: "ai_llm",
		Description:  "在 AttrService.java:64 检测到安全风险，请结合源码证据、数据流和验证方式确认影响。",
		FunctionCode: "public interface AttrService { PageVO<AttrVO> page(PageDTO pageDTO, AttrDTO attrDTO); }",
		CodeSnippet:  "64 | AttrVO getById(Long attrId);",
		Confidence:   0.70,
	}})
	if len(findings) != 0 {
		t.Fatalf("untyped AI candidate should not reach persistence: %#v", findings)
	}
}

func TestNormalizeCandidateFindingsDropsGenericUnknownCWE(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "src/App.java", LineNumber: 10,
		Title: "Security", Category: "Security", CWE: "CWE-99999", Scanner: "ai_llm",
		Description:  "仅提供了通用安全标签和无法解释的 CWE 编号。",
		FunctionCode: "void run() {}", CodeSnippet: "10 | void run() {}", Confidence: 0.7,
	}})
	if len(findings) != 0 {
		t.Fatalf("generic unknown-CWE candidate should not reach persistence: %#v", findings)
	}
}

func TestNormalizeCandidateFindingsDropsExplicitNoVulnerabilityVerdict(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "packageFx/pages/myusers/index.js", LineNumber: 23, EndLine: 25,
		Title: "无漏洞", Category: "敏感信息泄露", Scanner: "ai_llm",
		Description:  "代码没有输出或硬编码敏感信息。",
		FunctionCode: `this.setData({ number1: res.data.totleFansLevel1 })`, Confidence: 0.95,
	}})
	if len(findings) != 0 {
		t.Fatalf("explicit no-vulnerability verdict should not reach persistence: %#v", findings)
	}
}

func TestNormalizeCandidateFindingsDropsGeneralPlaceholder(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "miniprogram_npm/@vant/weapp/skeleton/index.json", LineNumber: 3, EndLine: 5,
		Title: "general", Category: "general", CWE: "N/A", Scanner: "ai_llm",
		Description: "unsupported or generic issue type", CodeSnippet: "3 | {}", Confidence: 0.60,
	}})
	if len(findings) != 0 {
		t.Fatalf("general placeholder should not reach persistence: %#v", findings)
	}
}

func TestNormalizeCandidateFindingsDropsTemplateContextPlaceholder(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "pages/huodong/index.json", LineNumber: 1, EndLine: 3,
		Title: "template", Category: "template", VulnerabilityType: "template", Scanner: "ai_llm",
		Description: "文件占位信息不可见。", CodeSnippet: `1 | {`, Confidence: 0.60,
	}})
	if len(findings) != 0 {
		t.Fatalf("template context placeholder should not reach persistence: %#v", findings)
	}
}

func TestNormalizeCandidateFindingsRepairsTemplatePlaceholderFromCWE(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "views/profile.html", LineNumber: 8, EndLine: 8,
		Title: "template", Category: "template", VulnerabilityType: "template", CWE: "CWE-79", Scanner: "ai_llm",
		Description: "未经编码的用户输入写入 HTML 响应。", CodeSnippet: `8 | element.innerHTML = userInput`, Confidence: 0.80,
	}})
	if len(findings) != 1 || findings[0].Title != "跨站脚本 XSS" || findings[0].Category != findings[0].Title || findings[0].VulnerabilityType != findings[0].Title {
		t.Fatalf("mapped CWE did not repair a context-only label: %#v", findings)
	}
}

func TestConcreteDisplayIdentityRejectsContextAndAcceptsLocalizedCWE(t *testing.T) {
	if findingHasConcreteDisplayIdentity(models.Finding{Title: "template", Category: "JSON", VulnerabilityType: "low"}) {
		t.Fatal("context/tool/severity labels were accepted as a display identity")
	}
	if !findingHasConcreteDisplayIdentity(models.Finding{Title: "template", CWE: "CWE-79"}) {
		t.Fatal("a mapped CWE could not provide a concrete display identity")
	}
	if !findingHasConcreteDisplayIdentity(models.Finding{Title: "服务端模板注入"}) {
		t.Fatal("a concrete vulnerability name was rejected")
	}
}

func TestNormalizeCandidateFindingsCanonicalizesAIActionTitle(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "src/UserService.java", LineNumber: 42,
		Title: "修复授权", Category: "修复授权", Scanner: "AICR_Scan",
		Description:  "资源查询前缺少权限校验，普通用户可能读取其他用户的数据。",
		FunctionCode: "Object find(Long id) { return repository.findById(id); }",
		CodeSnippet:  "42 | return repository.findById(id);", Confidence: 0.8,
	}})
	if len(findings) != 1 {
		t.Fatalf("canonicalizable AI finding was discarded: %#v", findings)
	}
	if findings[0].Title != "访问控制缺陷" || findings[0].Category != findings[0].Title || findings[0].VulnerabilityType != findings[0].Title {
		t.Fatalf("AI remediation action was retained as the vulnerability name: %#v", findings[0])
	}
}

func TestNormalizeAgentScannerAttributionRejectsInventedScanner(t *testing.T) {
	for _, scanner := range []string{"AICR_Scan", "AICR Security Scanner", "AICR-SW-1.0", "AICR-Scanner", "AICR-Scan-Audit", "custom security model", ""} {
		if got := normalizeAgentScannerAttribution(scanner, "", nil); got != "ai_llm" {
			t.Errorf("invented scanner %q escaped AI attribution as %q", scanner, got)
		}
	}
	for _, scanner := range []string{"semgrep", "bandit", "gosec", "trivy"} {
		if got := normalizeAgentScannerAttribution(scanner, "rule-id", nil); got != scanner {
			t.Errorf("trusted scanner %q changed to %q", scanner, got)
		}
	}
	if got := normalizeAgentScannerAttribution("rule:SQL 注入 - 字符串拼接", "", nil); got != "rule:SQL 注入 - 字符串拼接" {
		t.Fatalf("deterministic rule attribution changed to %q", got)
	}
	if got := normalizeAgentScannerAttribution("semgrep", "", nil); got != "ai_llm" {
		t.Fatalf("tool label without immutable provenance escaped AI attribution as %q", got)
	}
}

func TestCanonicalizeAIFindingIdentityRejectsNarrativeAndRepairsActionName(t *testing.T) {
	narrative := models.Finding{
		Scanner:     "ai_llm",
		Title:       "在本地配置文件中静态注入恶意主机 IP 地址",
		Category:    "在本地配置文件中静态注入恶意主机 IP 地址",
		Description: "场景描述",
	}
	if _, ok := canonicalizeAIFindingIdentity(narrative); ok {
		t.Fatal("expected an unmapped scenario sentence to be rejected")
	}

	action := models.Finding{
		Scanner:           "AICR Security Scanner",
		Title:             "修复授权",
		Category:          "修复授权",
		VulnerabilityType: "CWE-862",
		CWE:               "CWE-862",
	}
	got, ok := canonicalizeAIFindingIdentity(action)
	if !ok {
		t.Fatal("expected a supported CWE to produce a canonical identity")
	}
	if got.Title != "访问控制缺陷" || got.Category != "访问控制缺陷" || got.VulnerabilityType != "访问控制缺陷" {
		t.Fatalf("unexpected canonical identity: %#v", got)
	}
	if got.Scanner != "ai_llm" {
		t.Fatalf("expected invented scanner attribution to be repaired, got %q", got.Scanner)
	}
}

func TestCanonicalizeAIFindingIdentityAlwaysPersistsChineseName(t *testing.T) {
	for _, finding := range []models.Finding{
		{Scanner: "ai_llm", Title: "SQL injection", Category: "SQL injection", CWE: "CWE-89"},
		{Scanner: "ai_agent", Title: "Broken access control", Category: "Broken access control", CWE: "CWE-862"},
		{Scanner: "ai_llm", Title: "Use of a broken or risky cryptographic algorithm", CWE: "CWE-327"},
		{Scanner: "ai_llm", Title: "Race condition", Category: "Race condition"},
		{Scanner: "ai_llm", Title: "Insecure cookie missing HttpOnly", Category: "Insecure cookie"},
		{Scanner: "ai_llm", Title: "Security misconfiguration", Category: "Security misconfiguration"},
	} {
		got, ok := canonicalizeAIFindingIdentity(finding)
		if !ok {
			t.Fatalf("expected English AI identity to be localized: %#v", finding)
		}
		for field, value := range map[string]string{
			"title": got.Title, "category": got.Category, "vulnerability_type": got.VulnerabilityType,
		} {
			if !containsHan(value) {
				t.Errorf("%s remained non-Chinese after canonicalization: %q", field, value)
			}
		}
	}
	if _, ok := canonicalizeAIFindingIdentity(models.Finding{
		Scanner: "ai_llm", Title: "Unmapped business logic weakness", Category: "Unmapped business logic weakness",
	}); ok {
		t.Fatal("unmapped English AI name must not cross the persistence contract")
	}
}

func TestCanonicalizeAIFindingIdentityKeepsSpecificChineseWeaknessName(t *testing.T) {
	finding := models.Finding{
		Scanner: "ai_llm", CWE: "CWE-326", Category: "Cryptography",
		Title: "PBKDF2 迭代次数过低", VulnerabilityType: "PBKDF2 迭代次数过低",
	}
	got, ok := canonicalizeAIFindingIdentity(finding)
	if !ok {
		t.Fatal("specific Chinese cryptographic identity was rejected")
	}
	if got.Title != "PBKDF2 迭代次数过低" || got.VulnerabilityType != got.Title || got.Category != "弱加密/密码学风险" {
		t.Fatalf("specific title was collapsed to the broad taxonomy: %#v", got)
	}
}

func TestNormalizeCandidateFindingsUsesChineseAINameEvenForEnglishTask(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"en-US"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "src/query.go", LineNumber: 12, Scanner: "ai_llm",
		Title: "SQL injection", Category: "SQL injection", CWE: "CWE-89",
		Description: "Untrusted input is concatenated into a SQL query.",
		CodeSnippet: `db.Query("SELECT * FROM users WHERE id=" + id)`,
	}})
	if len(findings) != 1 {
		t.Fatalf("expected canonicalizable AI finding: %#v", findings)
	}
	if findings[0].Title != "SQL 注入" || findings[0].Category != "SQL 注入" || findings[0].VulnerabilityType != "SQL 注入" {
		t.Fatalf("English task allowed an English AI name to escape: %#v", findings[0])
	}
}

func TestCanonicalizeAIFindingIdentityMatchesWholeCWENumber(t *testing.T) {
	got, ok := canonicalizeAIFindingIdentity(models.Finding{
		Scanner: "ai_llm", Title: "Security", Category: "Security", CWE: "CWE-787",
	})
	if !ok {
		t.Fatal("expected supported CWE-787 to be localized")
	}
	if got.Title != "越界写入" {
		t.Fatalf("CWE-787 was confused with CWE-78 command injection: %#v", got)
	}
}

func TestGeneratedOrBundledSourceGate(t *testing.T) {
	for _, path := range []string{
		"public/static/js/tinymce/plugins/code/plugin.min.js",
		"base/packages/ac-bpm-designer/public/cdn/monaco-editor/0.20.0/min/vs/basic-languages/apex/apex.js",
		"jpaas-front/release/html/ac-signature/js/chunk-2d0a43df.edc4989f.js",
		"front-end/miniprogram_npm/@vant/weapp/index.js",
		"web/dist/app.bundle.js",
		"src/generated/client.ts",
	} {
		if !isGeneratedOrBundledSourcePath(path) {
			t.Errorf("generated path was treated as first-party source: %s", path)
		}
	}
	if isGeneratedOrBundledSourcePath("src/components/Editor.js") {
		t.Fatal("ordinary first-party source was excluded")
	}

	dir := t.TempDir()
	minified := filepath.Join(dir, "compiled.js")
	if err := os.WriteFile(minified, []byte(strings.Repeat("a", generatedSourceMinBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(minified)
	if err != nil {
		t.Fatal(err)
	}
	if !isGeneratedOrBundledSourceFile(minified, info) {
		t.Fatal("long-line bundled JavaScript was treated as first-party source")
	}

	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "public/static/js/tinymce/plugins/code/plugin.min.js", LineNumber: 9,
		Title: "命令注入", Category: "命令注入", Scanner: "ai_llm",
		Description: "压缩后的第三方编辑器文件被模型误判。", CodeSnippet: "9 | minified", Confidence: 0.8,
	}})
	if len(findings) != 0 {
		t.Fatalf("generated source finding reached the result set: %#v", findings)
	}
}

func TestNormalizeCandidateFindingsUsesCWENameForToolFinding(t *testing.T) {
	task := &models.ScanTask{Config: `{"output_language":"zh-CN"}`}
	findings := normalizeCandidateFindings(task, []models.Finding{{
		FilePath: "src/ImgUploadUtil.java", LineNumber: 48, EndLine: 50,
		Title: "CWE-434", Category: "CWE-434", VulnerabilityType: "CWE-434", CWE: "CWE-434",
		Scanner: "semgrep", Description: "上传文件缺少类型和内容校验。", CodeSnippet: "48 | File upload", Confidence: 0.65,
	}})
	if len(findings) != 1 || findings[0].Title != "危险文件上传限制不当" || findings[0].Category != "危险文件上传限制不当" {
		t.Fatalf("tool finding retained a bare CWE title: %#v", findings)
	}
}

func TestEvidenceContractRejectsRuntimeTokenLookupWithoutExposure(t *testing.T) {
	finding := models.Finding{
		FilePath: "packageFx/pages/myusers/index.js", LineNumber: 23, EndLine: 25,
		Title: "敏感信息泄露", Category: "敏感信息泄露", Scanner: "ai_llm",
		Description: "读取 token 后调用接口，并将统计数字写入页面状态。",
		FunctionCode: `async fxMembersStatistics() {
	const res = await WXAPI.fxMembersStatistics(wx.getStorageSync('token'))
	if (res.code == 0) {
		this.setData({ number1: res.data.totleFansLevel1, number2: res.data.totleFansLevel2 })
	}
}`,
		CodeSnippet: "23 | this.setData({\n24 | number1: res.data.totleFansLevel1,\n25 | number2: res.data.totleFansLevel2",
		Confidence:  0.95,
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("runtime token lookup was accepted as secret exposure: %#v", decision)
	}
}

func TestEvidenceContractAcceptsConcreteHardcodedCredential(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/config.js", LineNumber: 1,
		Title: "硬编码凭据", Category: "敏感信息泄露", Scanner: "ai_llm",
		Description:  "源码中直接写入了可用的 API 令牌。",
		FunctionCode: `const apiToken = "live_abcdef1234567890"`,
		CodeSnippet:  `1 | const apiToken = "live_abcdef1234567890"`,
		Confidence:   0.9,
	}
	if decision := evaluateFindingEvidenceContract(finding); decision.Action != "pass" {
		t.Fatalf("concrete hard-coded credential was rejected: %#v", decision)
	}
}

func TestEvidenceContractRejectsNarrativeAIIdentityWithoutKnownTaxonomy(t *testing.T) {
	finding := models.Finding{
		FilePath: "packageFx/pages/myusers/myusers-detail.js", LineNumber: 22,
		Title: "在本地配置文件中静态注入恶意主机 IP 地址", Category: "自定义风险", Scanner: "ai_llm",
		Description:  "代码包含一个固定的内网主机地址，但没有外部输入、凭据或危险执行点。",
		FunctionCode: `const host = "192.168.1.20"`, CodeSnippet: `22 | const host = "192.168.1.20"`,
		Confidence: 0.8,
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("narrative AI label escaped the canonical taxonomy gate: %#v", decision)
	}
}

func TestEvidenceContractRejectsUntypedLocationOnlyAIFinding(t *testing.T) {
	finding := models.Finding{
		FilePath: "src/AttrService.java", LineNumber: 64,
		Title: "安全漏洞", Category: "安全漏洞", Scanner: "ai_llm",
		Description: "在 src/AttrService.java:64 检测到安全风险。",
		CodeSnippet: "64 | AttrVO getById(Long attrId);", Confidence: 0.70,
	}
	decision := evaluateFindingEvidenceContract(finding)
	if decision.Action != "false_positive" || decision.ConfidenceCap != 0.35 {
		t.Fatalf("generic AI finding passed the evidence contract: %#v", decision)
	}
}

func TestEvidenceGradeDoesNotPromoteLocationOnlyAIFindingToB(t *testing.T) {
	generic := models.Finding{
		FilePath: "src/AttrService.java", LineNumber: 64,
		Title: "安全漏洞", Category: "安全漏洞", Scanner: "ai_llm",
		CodeSnippet: "64 | AttrVO getById(Long attrId);", Confidence: 0.70,
	}
	if grade := evidenceGradeForFinding(generic); grade != "D" {
		t.Fatalf("generic location-only finding received grade %s", grade)
	}
	specific := generic
	specific.Title = "访问控制缺陷"
	specific.Category = "访问控制缺陷"
	specific.CWE = "CWE-862"
	if grade := evidenceGradeForFinding(specific); grade != "C" {
		t.Fatalf("specific location-only finding should remain grade C, got %s", grade)
	}
}
