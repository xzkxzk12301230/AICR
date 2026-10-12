package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestPreparedDefenseMustBindExecutedReceiverAndScope(t *testing.T) {
	base := `Object query(String input) {
PreparedStatement stmt = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
stmt.setString(1, input);
return stmt.executeQuery();
}`
	for _, tc := range []struct {
		name, code, sink string
		safe             bool
	}{
		{"bound", base, `return stmt.executeQuery();`, true},
		{"other receiver", strings.Replace(base, "stmt.setString", "other.setString", 1), `return stmt.executeQuery();`, false},
		{"unsafe SQL variable", strings.Replace(base, `"SELECT * FROM users WHERE name = ?"`, `sql`, 1), `return stmt.executeQuery();`, false},
		{"dynamic SQL", strings.Replace(base, `name = ?"`, `name = ?" + input`, 1), `return stmt.executeQuery();`, false},
		{"receiver replaced", strings.Replace(base, "return stmt", "stmt = connection.prepareStatement(input);\nreturn stmt", 1), `return stmt.executeQuery();`, false},
		{"clear parameters", strings.Replace(base, "return stmt", "stmt.clearParameters();\nreturn stmt", 1), `return stmt.executeQuery();`, false},
		{"helper escape", strings.Replace(base, "return stmt", "mutate(stmt, input);\nreturn stmt", 1), `return stmt.executeQuery();`, false},
		{"sibling method", strings.Replace(base, "return stmt", "}\nObject other(String input) {\nreturn stmt", 1), `return stmt.executeQuery();`, false},
		{"conditional bind", strings.Replace(base, "stmt.setString(1, input);", "if (ok) { stmt.setString(1, input); }", 1), `return stmt.executeQuery();`, false},
		{"unbraced bind", strings.Replace(base, "stmt.setString(1, input);", "if (ok) stmt.setString(1, input);", 1), `return stmt.executeQuery();`, false},
		{"string label", strings.Replace(base, "stmt.setString(1, input);", `String example = "stmt.setString(1, input);";`, 1), `return stmt.executeQuery();`, false},
		{"commented bind", strings.Replace(base, "stmt.setString(1, input);", "// stmt.setString(1, input);", 1), `return stmt.executeQuery();`, false},
		{"alternate statement", strings.Replace(base, "stmt.executeQuery()", "stmt.executeQuery(input)", 1), `return stmt.executeQuery(input);`, false},
		{"two calls same line", strings.Replace(base, "return stmt.executeQuery();", "stmt.executeQuery(); other.executeQuery(input);", 1), `stmt.executeQuery(); other.executeQuery(input);`, false},
		{"nested unsafe query", strings.Replace(base, "return stmt.executeQuery();", "return combine(stmt.executeQuery(), other.executeQuery(input));", 1), `return combine(stmt.executeQuery(), other.executeQuery(input));`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := exactPreparedSQLDefense(tc.code, tc.sink); got != tc.safe {
				t.Fatalf("safe=%v want=%v", got, tc.safe)
			}
		})
	}
}

func TestOutputEncodingRequiresUsedValueAndMatchingContext(t *testing.T) {
	def := `String safe = Encode.forHtml(input);`
	sink := `out.println("<p>" + safe + "</p>");`
	for _, tc := range []struct {
		name, defense, sink, middle string
		safe                        bool
	}{
		{"HTML text", def, sink, "", true},
		{"ignored return", `Encode.forHtml(input);`, `out.println("<p>" + input + "</p>");`, "", false},
		{"other variable", `String safe = Encode.forHtml(other);`, sink, "", false},
		{"overwritten result", def, sink, "safe = input;", false},
		{"decoded result", def, sink, "safe = decode(safe);", false},
		{"JavaScript context", def, `out.println("<script>" + safe + "</script>");`, "", false},
		{"URL context", def, `out.println("<a href='" + safe + "'>link</a>");`, "", false},
		{"CSS encoder in text", `String safe = Encode.forCssString(input);`, sink, "", false},
		{"unknown writer context", def, `out.println(safe);`, "", false},
		{"unsafe appended value", `String safe = Encode.forHtml(input) + input;`, sink, "", false},
		{"sibling method", def, sink, "}\nvoid unsafe() {", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := "void render() {\n" + tc.defense + "\n" + tc.middle + "\n" + tc.sink + "\n}"
			f := models.Finding{FilePath: "Test.java", FunctionCode: code}
			d := ai.FindingChainNode{FilePath: f.FilePath, Evidence: tc.defense}
			s := ai.FindingChainNode{FilePath: f.FilePath, Evidence: tc.sink}
			if _, got := findingDefenseAppliesToSink("class:xss", d, s, f, map[string]bool{"input": true}); got != tc.safe {
				t.Fatalf("safe=%v want=%v", got, tc.safe)
			}
		})
	}
}

func TestJdbcTemplateProofDoesNotDependOnModelDefenseNode(t *testing.T) {
	source := `String input = request.getParameter("input");`
	safe := `return jdbcTemplate.queryForList(sql, input);`
	unsafe := `statement.executeQuery(input);`
	code := "void query() {\n" + source + "\n" + `String sql = "SELECT * FROM users WHERE name = ?";` + "\n" + unsafe + "\n" + safe + "\n}"
	nodes := []ai.FindingChainNode{{Role: "source", Name: "input", Evidence: source}, {Role: "sink", Name: "jdbcTemplate.queryForList", Evidence: safe}}
	f := models.Finding{FilePath: "Query.java", CWE: "CWE-89", FunctionCode: code}
	setNodes := func() { raw, _ := json.Marshal(nodes); f.ChainNodes = string(raw) }
	setNodes()
	if state := findingTaintEvidenceStateFor(f, "class:sql_injection"); !state.Connected || !state.Defended {
		t.Fatalf("source binding ignored without model defense: %#v", state)
	}
	nodes = append(nodes, ai.FindingChainNode{Role: "sink", Name: "statement.executeQuery", Evidence: unsafe})
	setNodes()
	if state := findingTaintEvidenceStateFor(f, "class:sql_injection"); !state.Connected || state.Defended {
		t.Fatalf("one defended sink concealed another: %#v", state)
	}
}

func TestDefenseDoesNotUseOtherPathOrMethod(t *testing.T) {
	code := "void safe() {\nString sql = \"SELECT * FROM t WHERE id = ?\";\n}\nvoid unsafe() {\nreturn jdbcTemplate.queryForList(sql, input);\n}"
	f := models.Finding{FilePath: "src/Query.java", FunctionCode: code}
	d := ai.FindingChainNode{FilePath: f.FilePath, Evidence: `String sql = "SELECT * FROM t WHERE id = ?";`}
	s := ai.FindingChainNode{FilePath: f.FilePath, Evidence: `return jdbcTemplate.queryForList(sql, input);`}
	if _, ok := findingDefenseAppliesToSink("class:sql_injection", d, s, f, map[string]bool{"input": true}); ok {
		t.Fatal("mixed sibling scopes")
	}
	d.FilePath = "other/src/Query.java"
	if _, ok := findingDefenseAppliesToSink("class:sql_injection", d, s, f, map[string]bool{"input": true}); ok {
		t.Fatal("matched a path suffix as proof")
	}
}

func TestLocalImplementationCannotBorrowFrameworkDefense(t *testing.T) {
	assignment := `String sql = "SELECT * FROM t WHERE id = ?";`
	sink := `return jdbcTemplate.queryForList(sql, input);`
	code := "void query() {\n" + assignment + "\n" + sink + "\n}"
	f := models.Finding{FilePath: "Query.java", FunctionCode: code}
	d := ai.FindingChainNode{Evidence: assignment}
	s := ai.FindingChainNode{Evidence: sink}
	if _, ok := findingDefenseAppliesToSink("class:sql_injection", d, s, f, map[string]bool{"input": true}); !ok {
		t.Fatal("base fixture not recognized")
	}
	f.FindingMetadata = repositoryEvidenceMetadata("", &ai.RepositoryEvidence{References: []ai.RepositorySourceReference{{Symbol: "Custom.queryForList", FilePath: "Custom.java", Code: `Object queryForList(String sql, String input) { return unsafe(sql.replace("?", input)); }`}}, Calls: []ai.RepositoryCallBinding{{FilePath: f.FilePath, Call: "jdbcTemplate.queryForList(sql, input)", Callee: "Custom.queryForList"}}})
	if _, ok := findingDefenseAppliesToSink("class:sql_injection", d, s, f, map[string]bool{"input": true}); ok {
		t.Fatal("resolved custom implementation treated as Spring")
	}
	f.FindingMetadata = ""
	f.FunctionCode = "class JdbcTemplate {}\n" + code
	if _, ok := findingDefenseAppliesToSink("class:sql_injection", d, s, f, map[string]bool{"input": true}); ok {
		t.Fatal("shadowing class treated as framework")
	}
}

func TestPathGuardRequiresRealSamePathAndRejectingPolarity(t *testing.T) {
	def := `if (!candidate.startsWith(root)) { throw new SecurityException("outside"); }`
	sink := `return Files.readAllBytes(candidate);`
	base := "byte[] read() {\n" + `Path root = Paths.get("/data").toRealPath();` + "\n" + `Path candidate = root.resolve(raw).toRealPath();` + "\n" + def + "\n" + sink + "\n}"
	for _, tc := range []struct {
		name, code, def string
		safe            bool
	}{
		{"real path", base, def, true},
		{"normalize only", strings.Replace(base, "resolve(raw).toRealPath()", "resolve(raw).normalize()", 1), def, false},
		{"wrong polarity", strings.Replace(base, "!candidate", "candidate", 1), strings.Replace(def, "!candidate", "candidate", 1), false},
		{"different value", strings.Replace(base, "Files.readAllBytes(candidate)", "Files.readAllBytes(other)", 1), def, false},
		{"reassigned", strings.Replace(base, sink, "candidate = Paths.get(raw);\n"+sink, 1), def, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := models.Finding{FilePath: "Read.java", FunctionCode: tc.code}
			d := ai.FindingChainNode{Evidence: tc.def}
			s := ai.FindingChainNode{Evidence: sink}
			if tc.name == "different value" {
				s.Evidence = strings.Replace(sink, "candidate", "other", 1)
			}
			if _, got := findingDefenseAppliesToSink("class:path_traversal", d, s, f, map[string]bool{"raw": true, "candidate": true}); got != tc.safe {
				t.Fatalf("safe=%v want=%v", got, tc.safe)
			}
		})
	}
}
