package scan

// Regression cases recorded on 2026-09-15 (formerly audit_regression_20260915_test.go).

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// Optional integration replay uses unmodified exported evidence. The portable
// fixture below remains mandatory when private scan exports are not available.
func TestExport20260915ActualSQLFlowReplay(t *testing.T) {
	p := filepath.Join("..", "..", "..", "..", "scan-tasks-all-20260915", "java-0914-13h47", "findings.json")
	raw, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		t.Skip("local scan export not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for _, row := range rows {
		var f models.Finding
		fields := map[string]json.RawMessage{}
		for _, key := range []string{"file_path", "line_number", "title", "cwe", "function_code", "code_snippet"} {
			fields[key] = row[key]
		}
		// JSONB fields are objects in database exports and strings in the model.
		for _, key := range []string{"chain_nodes", "finding_metadata"} {
			fields[key], err = json.Marshal(string(row[key]))
			if err != nil {
				t.Fatal(err)
			}
		}
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(f.FilePath, "/customers/CustomerService.java") || (f.LineNumber != 67 && f.LineNumber != 51) {
			continue
		}
		seen[f.LineNumber] = true
		state := findingTaintEvidenceStateFor(f, "class:sql_injection")
		if f.LineNumber == 67 {
			if !state.HasSource || !state.HasSink || !state.Connected || state.Defended {
				t.Fatalf("real simpleQuery source-to-sink flow lost: %+v", state)
			}
			withoutIndex := f
			withoutIndex.FindingMetadata = ""
			if findingTaintEvidenceStateFor(withoutIndex, "class:sql_injection").Connected {
				t.Fatal("replay must depend on exact repository call evidence")
			}
		} else if state.Connected && !state.Defended {
			t.Fatalf("parameterized query became an undefended SQL flow: %+v", state)
		}
		t.Logf("export line %d: %+v", f.LineNumber, state)
	}
	if !seen[67] || !seen[51] {
		t.Fatal("positive or negative exported SQL fixture missing")
	}
}

func TestExport20260915SQLAssignmentWithoutDeclarationNode(t *testing.T) {
	caller := `public String simpleQuery(@ModelAttribute Customer customer, Model model) {
 model.addAttribute("customers", customerService.simpleQuery(customer.getName()));
 return "result";
}`
	callee := `List<Customer> simpleQuery(String name) {
 String query = "SELECT * FROM customers WHERE name = '" + name + "'";
 return jdbcTemplate.queryForList(query);
}`
	e := &ai.RepositoryEvidence{References: []ai.RepositorySourceReference{{Kind: "method_source", Symbol: "Service#simpleQuery(String)", FilePath: "Service.java", Line: 66, EndLine: 69, Code: callee}}, Calls: []ai.RepositoryCallBinding{{Caller: "Controller#simpleQuery", Callee: "Service#simpleQuery(String)", FilePath: "Controller.java", Line: 55, Call: "customerService.simpleQuery(customer.getName())", Resolution: "resolved_receiver_and_signature"}}}
	nodes := []ai.FindingChainNode{
		{Role: "source", Name: "customer.getName", FilePath: "Controller.java", Line: 55, Evidence: strings.Split(caller, "\n")[1], FunctionCode: caller},
		{Role: "propagation", Name: "query", FilePath: "Service.java", Line: 67, Evidence: strings.Split(callee, "\n")[1], FunctionCode: callee},
		{Role: "sink", Name: "jdbcTemplate.queryForList", FilePath: "Service.java", Line: 68, Evidence: strings.Split(callee, "\n")[2], FunctionCode: callee},
	}
	raw, _ := json.Marshal(nodes)
	f := models.Finding{FilePath: "Service.java", LineNumber: 67, CWE: "CWE-89", Title: "SQL 注入", ChainNodes: string(raw), FindingMetadata: repositoryEvidenceMetadata("", e)}
	state := findingTaintEvidenceStateFor(f, "class:sql_injection")
	if !state.HasSource || !state.HasSink || !state.Connected {
		t.Fatalf("source-backed confirmed SQL flow lost at assignment: %+v", state)
	}
	for _, mutation := range []func(){func() { e.Calls[0].Resolution = "receiver_type_unresolved" }, func() { e.Calls[0].Callee = "Other#simpleQuery(String)" }, func() { e.Calls[0].FilePath = "OtherController.java" }, func() { e.Calls[0].Call = "customerService.simpleQuery(\"constant\")" }} {
		original := e.Calls[0]
		mutation()
		f.FindingMetadata = repositoryEvidenceMetadata("", e)
		if findingTaintEvidenceStateFor(f, "class:sql_injection").Connected {
			t.Fatal("unresolved/unrelated/constant call became taint")
		}
		e.Calls[0] = original
	}
}

func TestProviderDeniedDoesNotRestartWholeScan(t *testing.T) {
	for _, msg := range []string{"LLM provider request denied：模型服务拒绝请求", "LLM error 401: denied", "fetch source code failed: uploaded source not found: stat uploads/file.zip"} {
		if retryableScanFailure(msg) {
			t.Fatalf("permanent failure restarts scan: %s", msg)
		}
	}
	for _, msg := range []string{"LLM error 403: forbidden", "LLM error 500: authorization failed", "LLM error 429: rate limit", "LLM error 503: unavailable", "connection reset by peer"} {
		if !retryableScanFailure(msg) {
			t.Fatalf("transient retry removed: %s", msg)
		}
	}
}

func TestJdbcBindingDefenseIsBoundToConstantSQLAndExactSink(t *testing.T) {
	for _, tc := range []struct {
		name, assignment, between, sink string
		want                            bool
	}{
		{"bound_value", `String query = "SELECT * FROM customers WHERE name = ?";`, "", `return jdbcTemplate.queryForList(query, name);`, true},
		{"concatenated_identifier", `String query = "SELECT " + column + " FROM customers WHERE name = ?";`, "", `return jdbcTemplate.queryForList(query, name);`, false},
		{"changed_sql", `String query = "SELECT * FROM customers WHERE name = ?";`, `query += userInput;`, `return jdbcTemplate.queryForList(query, name);`, false},
		{"other_query", `String safe = "SELECT * FROM customers WHERE name = ?";`, "", `return jdbcTemplate.queryForList(query, name);`, false},
		{"no_binding", `String query = "SELECT * FROM customers WHERE name = ?";`, "", `return jdbcTemplate.queryForList(query);`, false},
		{"nested_unsafe_query", `String query = "SELECT * FROM customers WHERE name = ?";`, "", `return jdbcTemplate.queryForList(query, statement.executeQuery(name));`, false},
		{"another_call_same_line", `String query = "SELECT * FROM customers WHERE name = ?";`, "", `jdbcTemplate.queryForList(query, name); statement.executeQuery(name);`, false},
		{"wrapped_calls", `String query = "SELECT * FROM customers WHERE name = ?";`, "", `return combine(jdbcTemplate.queryForList(query, name), statement.executeQuery(name));`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := "List<?> find(String name) {\n" + tc.assignment + "\n" + tc.between + "\n" + tc.sink + "\n}"
			d := ai.FindingChainNode{Evidence: tc.assignment, FunctionCode: code}
			s := ai.FindingChainNode{Evidence: tc.sink, FunctionCode: code}
			if got := jdbcTemplateBoundSQLDefense(d, s); got != tc.want {
				t.Fatalf("defended = %v, want %v", got, tc.want)
			}
			d.FunctionCode = "void unrelated() {\n" + tc.assignment + "\n}"
			if jdbcTemplateBoundSQLDefense(d, s) {
				t.Fatal("defense from another method accepted")
			}
		})
	}
}

func TestLaravelFluentAndPluralResourceEvidence(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"Controller.php": `<?php
namespace App;
class VaultController {
 public function destroy($id) { Vault::destroy($id); }
}
class NoteController {
 public function destroy($id) { Note::destroy($id); }
}`,
		"routes/api.php": `<?php use App\VaultController; use App\NoteController;
Route::middleware(['auth:sanctum'])->apiResource('vaults', VaultController::class);
Route::apiResources(['vaults' => VaultController::class, 'notes' => NoteController::class]);`,
	})
	for _, class := range []string{"App\\VaultController", "App\\NoteController"} {
		m := semanticMethodNamed(t, x, class, "destroy")
		e := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line})
		if e == nil {
			t.Fatalf("missing method evidence: %s", class)
		}
		found := false
		for _, ref := range e.References {
			if ref.Kind == "laravel_route" && strings.Contains(ref.Code, "apiResource") {
				found = true
			}
		}
		if !found {
			t.Fatalf("resource destroy route missing for %s", class)
		}
	}
}

func TestJavaFilterAndTenantConfigurationAvailableForRecovery(t *testing.T) {
	root, paths, x := semanticFixture(t, map[string]string{
		"RoleController.java": `class RoleController { @PostMapping("/role/update") public void update(String id) { service.update(id); } }`,
		"LogCostFilter.java":  `class LogCostFilter implements Filter { public void doFilter(Request request, Response response, FilterChain chain) { String userId = redis.get(request.getHeader("X-Access-Token")); if (userId != null) { chain.doFilter(request,response); } } }`,
		"TenantConfig.java":   `class TenantConfig { @Bean public PaginationInterceptor paginationInterceptor() { return new PaginationInterceptor(); } }`,
	})
	f := ai.FindingInput{FilePath: "RoleController.java", LineNumber: 1}
	r := newRepositoryEvidenceResolver(root, paths, x).resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "global_auth_config"}})
	for _, path := range []string{"LogCostFilter.java", "TenantConfig.java"} {
		found := false
		for _, ref := range r.References {
			if ref.FilePath == path {
				found = true
			}
		}
		if !found {
			t.Fatalf("actual global control unavailable: %s %+v", path, r.Missing)
		}
	}
}

func TestJSRequestedLocalSymbolIsNotMistakenForMissingImport(t *testing.T) {
	root, paths, x := semanticFixture(t, map[string]string{"auth.js": `const isValidAuthToken = async (req,res,next) => { next(); }; module.exports = isValidAuthToken;`})
	r := newRepositoryEvidenceResolver(root, paths, x)
	for _, symbol := range []string{"isValidAuthToken", "inventedGuard"} {
		got := r.resolve(context.Background(), ai.FindingInput{FilePath: "auth.js", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "global_auth_config", FilePath: "auth.js", Symbol: symbol, Line: 1}})
		if symbol == "isValidAuthToken" && !got.Complete {
			t.Fatalf("real local declaration unresolved: %v", got.Missing)
		}
		if symbol == "inventedGuard" && got.Complete {
			t.Fatal("file existence mistaken for symbol resolution")
		}
	}
	if jsDeclaresEvidenceSymbol(`const example = "function fake() {}"; // function fake() {}`, "fake") {
		t.Fatal("quoted/commented symbol accepted")
	}
}

func TestVerificationTokenArrayUpdateIsAHypothesis(t *testing.T) {
	code := `<?php
class VerifyChannel {
 public function rules() { return ['uuid' => 'required|uuid']; }
 public function execute($data) {
  $token = $channel->verification_token;
  $channel->update(['verified_at' => now()]);
 }
}`
	got := detectPHPTrustBoundaryHypotheses(logicSourceSnapshot{path: "Verify.php", content: code})
	if !hasLogicHypothesis(got, "verification_token_binding") {
		t.Fatal("reading token without comparing it suppressed hypothesis")
	}
	safe := strings.Replace(code, "$channel->update", `if (!hash_equals($token, $data['uuid'])) { throw new Exception(); } $channel->update`, 1)
	if hasLogicHypothesis(detectPHPTrustBoundaryHypotheses(logicSourceSnapshot{path: "Verify.php", content: safe}), "verification_token_binding") {
		t.Fatal("explicit comparison ignored")
	}
}

func TestVueURLSinkDoesNotAcceptTextEscapingAsSchemeDefense(t *testing.T) {
	if !taintSinkEvidenceMatches("class:xss", `<a :href="file.cdn_url">`) || !taintSinkEvidenceMatches("class:xss", `<div v-html="html">`) {
		t.Fatal("Vue render sink rejected")
	}
	code := `url = escapeHtml(input);` + "\n" + `<a :href="url">`
	f := models.Finding{FilePath: "View.vue", FunctionCode: code}
	defense := ai.FindingChainNode{FilePath: "View.vue", Line: 1, Evidence: `url = escapeHtml(input);`, FunctionCode: code}
	sink := ai.FindingChainNode{FilePath: "View.vue", Line: 2, Evidence: `<a :href="url">`, FunctionCode: code}
	if _, ok := findingDefenseAppliesToSink("class:xss", defense, sink, f, map[string]bool{"input": true}); ok {
		t.Fatal("text escaping treated as protocol validation")
	}
}
