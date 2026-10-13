package scan

// Regression cases recorded on 2026-10-13 (formerly chain_proof_1013_test.go).

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

const chainProofServlet = `package app;

public class Search extends HttpServlet {
  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String q = request.getParameter("q");
    String sql = "select * from users where name = '" + q + "'";
    Statement stmt = connection.createStatement();
    stmt.executeQuery(sql);
  }

  protected void byId(HttpServletRequest request) throws Exception {
    String raw = request.getParameter("id");
    int id = Integer.parseInt(raw);
    Statement stmt = connection.createStatement();
    stmt.executeQuery("select * from users where id = " + id);
  }

  protected void constant(HttpServletRequest request) throws Exception {
    String q = request.getParameter("q");
    log(q);
    Statement stmt = connection.createStatement();
    stmt.executeQuery("select count(*) from users");
  }
}
`

const chainProofController = `package app;

public class UserController {
  @GetMapping("/find")
  public List<Map<String, Object>> find(@RequestParam String q) {
    return userService.lookup(q);
  }
}
`

const chainProofService = `package app;

public class UserService {
  public List<Map<String, Object>> lookup(String name) {
    String query = "select * from users where name = '" + name + "'";
    return jdbcTemplate.queryForList(query);
  }
}
`

func chainFinding(file string, line int, nodes []ai.FindingChainNode) models.Finding {
	raw, _ := json.Marshal(nodes)
	return models.Finding{FilePath: file, LineNumber: line, CWE: "CWE-89", Title: "SQL 注入", Scanner: "ai_llm", VerificationStatus: "confirmed", Status: "confirmed", ChainNodes: string(raw)}
}

func chainNode(role, name, file string, line int, evidence string) ai.FindingChainNode {
	return ai.FindingChainNode{Role: role, Name: name, FilePath: file, Line: line, Evidence: evidence}
}

func chainProofFixture(t *testing.T) (string, *chainProofChecker) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"src/Search.java": chainProofServlet, "src/UserController.java": chainProofController, "src/UserService.java": chainProofService})
	return root, newChainProofChecker(root, builtinSecurityModelLibrary())
}

func TestChainProofVerifiesRealFlowAndToleratesLineDrift(t *testing.T) {
	_, checker := chainProofFixture(t)
	finding := chainFinding("src/Search.java", 8, []ai.FindingChainNode{
		chainNode("source", "q", "src/Search.java", 5, `String q = request.getParameter("q");`),
		chainNode("propagation", "sql", "src/Search.java", 4, `String sql = "select * from users where name = '" + q + "'";`), // off by two
		chainNode("sink", "executeQuery", "src/Search.java", 8, `stmt.executeQuery(sql);`),
	})
	result := checker.verify(finding)
	if result.Status != proofStatusVerified || result.CheckedEdges != 2 {
		t.Fatalf("real flow must be verified: %+v", result)
	}
}

func TestChainProofDetectsSanitizerFabricationAndMissingFlow(t *testing.T) {
	_, checker := chainProofFixture(t)
	sanitized := checker.verify(chainFinding("src/Search.java", 15, []ai.FindingChainNode{
		chainNode("source", "raw", "src/Search.java", 12, `String raw = request.getParameter("id");`),
		chainNode("sink", "executeQuery", "src/Search.java", 15, `stmt.executeQuery("select * from users where id = " + id);`),
	}))
	if sanitized.Status != proofStatusBroken || sanitized.Break.Kind != "sanitized" || len(sanitized.Sanitizers) == 0 {
		t.Fatalf("Integer.parseInt must neutralize SQL taint: %+v", sanitized)
	}
	fabricated := checker.verify(chainFinding("src/Search.java", 8, []ai.FindingChainNode{
		chainNode("source", "q", "src/Search.java", 5, `String q = request.getParameter("q");`),
		chainNode("sink", "executeQuery", "src/Search.java", 8, `stmt.executeQuery("select * from t where x=" + q + " and deleted = 0");`),
	}))
	if fabricated.Status != proofStatusBroken || fabricated.Break.Kind != "node_not_in_source" {
		t.Fatalf("a quoted statement absent from the source is fabricated evidence: %+v", fabricated)
	}
	noFlow := checker.verify(chainFinding("src/Search.java", 22, []ai.FindingChainNode{
		chainNode("source", "q", "src/Search.java", 19, `String q = request.getParameter("q");`),
		chainNode("sink", "executeQuery", "src/Search.java", 22, `stmt.executeQuery("select count(*) from users");`),
	}))
	if noFlow.Status != proofStatusBroken || noFlow.Break.Kind != "no_dataflow" {
		t.Fatalf("constant SQL has no dataflow from the source: %+v", noFlow)
	}
}

func TestChainProofMapsCrossFunctionArguments(t *testing.T) {
	_, checker := chainProofFixture(t)
	result := checker.verify(chainFinding("src/UserService.java", 6, []ai.FindingChainNode{
		chainNode("source", "q", "src/UserController.java", 5, `public List<Map<String, Object>> find(@RequestParam String q) {`),
		chainNode("propagation", "lookup", "src/UserController.java", 6, `return userService.lookup(q);`),
		chainNode("sink", "queryForList", "src/UserService.java", 6, `return jdbcTemplate.queryForList(query);`),
	}))
	if result.Status != proofStatusVerified {
		t.Fatalf("argument q must map to parameter name and flow to the sink: %+v", result)
	}
}

func TestApplyChainProofsDowngradesOnlyDefiniteBreaks(t *testing.T) {
	root, _ := chainProofFixture(t)
	verified := chainFinding("src/Search.java", 8, []ai.FindingChainNode{
		chainNode("source", "q", "src/Search.java", 5, `String q = request.getParameter("q");`),
		chainNode("sink", "executeQuery", "src/Search.java", 8, `stmt.executeQuery(sql);`),
	})
	// Missing the sql propagation node: the statement walk still finds it.
	broken := chainFinding("src/Search.java", 15, []ai.FindingChainNode{
		chainNode("source", "raw", "src/Search.java", 12, `String raw = request.getParameter("id");`),
		chainNode("sink", "executeQuery", "src/Search.java", 15, `stmt.executeQuery("select * from users where id = " + id);`),
	})
	human := broken
	human.VerificationMethod = HumanReviewVerificationMethod
	findings, counts := applyChainProofs(root, []models.Finding{verified, broken, human}, builtinSecurityModelLibrary(), nil)
	if counts["downgraded"] != 1 {
		t.Fatalf("counts=%v", counts)
	}
	if findings[0].VerificationStatus != "confirmed" || computeFindingConfidenceTier(findings[0]) != ConfidenceTierConfirmed {
		t.Fatalf("re-derived flow earns the confirmed tier: %s %s", findings[0].VerificationStatus, computeFindingConfidenceTier(findings[0]))
	}
	if findings[1].VerificationStatus != "needs_review" || !strings.Contains(findings[1].MissingEvidence, "chain_proof_break:sanitized") {
		t.Fatalf("broken chain must be downgraded with an exact request: %+v", findings[1])
	}
	if findings[2].VerificationStatus != "confirmed" {
		t.Fatal("analyst verdicts are never overridden")
	}
}

func TestChainProofIntrinsicAndNonTaintCategories(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"src/Hash.java": "class Hash {\n  byte[] h(byte[] v) throws Exception {\n    return MessageDigest.getInstance(\"MD5\").digest(v);\n  }\n}\n"})
	checker := newChainProofChecker(root, builtinSecurityModelLibrary())
	crypto := checker.verify(models.Finding{FilePath: "src/Hash.java", LineNumber: 3, CWE: "CWE-327", Title: "使用弱哈希算法", CodeSnippet: `return MessageDigest.getInstance("MD5").digest(v);`})
	if crypto.Status != proofStatusVerified {
		t.Fatalf("weak primitive at the cited line is deterministic evidence: %+v", crypto)
	}
	logic := checker.verify(models.Finding{FilePath: "src/Hash.java", LineNumber: 3, CWE: "CWE-639", Title: "对象级授权缺失（IDOR/BOLA）"})
	if logic.Status != proofStatusNotApplicable {
		t.Fatalf("business logic is not a dataflow proof: %+v", logic)
	}
}

func TestChainUsesTaintSeesInterpolationButNotLiterals(t *testing.T) {
	tainted := map[string]bool{"q": true}
	cases := map[string]bool{
		"db.query(`select * from t where n = '${q}'`)":       true,
		`cursor.execute(f"select * from t where n = '{q}'")`: true,
		`$db->query("select * from t where n = '$q'")`:       true,
		`run(request.getParameter("q"))`:                     false,
		`run(q)`:                                             true,
	}
	for statement, want := range cases {
		if got := chainUsesTaint(statement, tainted); got != want {
			t.Fatalf("%s: got %v want %v", statement, got, want)
		}
	}
}
