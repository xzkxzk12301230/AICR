package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func semanticFixture(t *testing.T, files map[string]string) (string, []string, *repositorySemanticIndex) {
	t.Helper()
	root := t.TempDir()
	var paths []string
	for path, code := range files {
		absolute := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(absolute, []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, absolute)
	}
	sort.Strings(paths)
	return root, paths, buildRepositorySemanticIndex(context.Background(), root, paths)
}

func semanticMethodNamed(t *testing.T, x *repositorySemanticIndex, class, name string) *semanticMethod {
	t.Helper()
	for _, m := range x.sortedMethods() {
		if m.class.qualified == class && m.name == name {
			return m
		}
	}
	t.Fatalf("missing %s#%s; stats=%v", class, name, x.stats())
	return nil
}

func TestRepositorySemanticJavaInterfaceAndArgumentPositions(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"web/CustomerController.java": `package web;
import domain.CustomerService;
class CustomerController {
 private final CustomerService service;
 @GetMapping("/customers")
 public String find(@RequestParam String name) {
   return service.search("safe", name);
 }
}`,
		"domain/CustomerService.java": `package domain; public interface CustomerService { String search(String fixed, String name); }`,
		"domain/CustomerServiceImpl.java": `package domain;
class CustomerServiceImpl implements CustomerService {
 private CustomerDao dao;
 public String search(String fixed, String name) { return dao.query(name, fixed); }
}`,
		"domain/CustomerDao.java": `package domain;
class CustomerDao {
 public String query(String value, String fixed) { return jdbcTemplate.queryForList("SELECT * FROM customers WHERE name='" + value + "'").toString(); }
 public String escapedQuery(String value) { return jdbcTemplate.queryForList("SELECT * FROM customers WHERE name=?", value).toString(); }
}`,
		"unrelated/CustomerService.java": `package unrelated; class CustomerService { String search(String a,String b) { return "not this implementation"; } }`,
	})
	controller := semanticMethodNamed(t, x, "web.CustomerController", "find")
	if len(controller.calls) != 1 || len(controller.calls[0].targets) != 1 || controller.calls[0].targets[0].class.qualified != "domain.CustomerServiceImpl" {
		t.Fatalf("interface resolution wrong: %#v stats=%v", controller.calls, x.stats())
	}
	impl := controller.calls[0].targets[0]
	if len(impl.calls) != 1 || len(impl.calls[0].targets) != 1 {
		t.Fatalf("DAO call unresolved: %#v", impl.calls)
	}
	if binding := semanticCallBinding(impl.calls[0], impl.calls[0].targets[0]); !strings.Contains(binding, "arg[0] name -> param[0] value") || !strings.Contains(binding, "arg[1] fixed -> param[1] fixed") {
		t.Fatal(binding)
	}
	dao := semanticMethodNamed(t, x, "domain.CustomerDao", "query")
	evidence := x.evidenceFor(ai.FindingInput{FilePath: "domain/CustomerDao.java", LineNumber: dao.line, CWE: "CWE-89"})
	raw, _ := json.Marshal(evidence)
	for _, needle := range []string{"CustomerController", "CustomerServiceImpl", "spring_route", `arg[1] name -\u003e param[1] name`} {
		if !strings.Contains(string(raw), needle) {
			t.Errorf("missing %s in %s", needle, raw)
		}
	}
	for _, ref := range evidence.References {
		if strings.Contains(ref.Code, "escapedQuery") || strings.Contains(ref.Code, "not this implementation") {
			t.Fatalf("sibling defense/unrelated class crossed method scope: %#v", ref)
		}
	}
}

func TestRepositorySemanticOverloadsAndAmbiguity(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"Service.java": `interface Service { String run(String x); }
class One implements Service { public String run(String x) { return x; } }
class Two implements Service { public String run(String x) { return x; } }
class Overloaded { String find(String x) { return x; } String find(int x) { return "number"; } }
class Caller { Service service; Overloaded over; void check(String input) { service.run(input); over.find("text"); unknown.run(input); } }`,
	})
	m := semanticMethodNamed(t, x, "Caller", "check")
	if len(m.calls) != 3 {
		t.Fatalf("calls=%#v", m.calls)
	}
	if len(m.calls[0].targets) != 2 || m.calls[0].resolution != "ambiguous_implementation_or_overload" {
		t.Fatalf("implementation was guessed: %#v", m.calls[0])
	}
	if len(m.calls[1].targets) != 1 || m.calls[1].targets[0].params[0].Type != "String" {
		t.Fatalf("literal overload not resolved: %#v", m.calls[1])
	}
	if len(m.calls[2].targets) != 0 || m.calls[2].resolution != "receiver_type_unresolved" {
		t.Fatalf("unknown receiver was guessed: %#v", m.calls[2])
	}
	evidence := x.evidenceFor(ai.FindingInput{FilePath: "Service.java", LineNumber: m.line})
	if evidence.Complete || len(evidence.Gaps) == 0 {
		t.Fatal("ambiguity was hidden")
	}
}

func TestRepositorySemanticJavaReturnAndInheritedMethod(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flows.java": `class Parent { String execute(String value) { return value; } }
class Child extends Parent { }
class Factory { Child make() { return new Child(); } }
class Caller { Factory factory; String run(String input) { Child worker = factory.make(); return worker.execute(input); } }`})
	m := semanticMethodNamed(t, x, "Caller", "run")
	if len(m.calls) != 2 || len(m.calls[1].targets) != 1 || m.calls[1].targets[0].class.name != "Parent" {
		t.Fatalf("inherited/return call failed: %#v", m.calls)
	}
	if b := semanticCallBinding(m.calls[0], m.calls[0].targets[0]); !strings.Contains(b, "return(make) -> worker") {
		t.Fatal(b)
	}
}

func TestRepositorySemanticAssignmentsAreMethodScopedFacts(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flow.java": `class Flow {
 String unsafe(String input) {
  String alias = input;
  this.sql = "select " + alias;
  if (input != null && input.length() >= 1) { alias += input; }
  return this.sql;
 }
 String safe(String input) { return "fixed"; }
}`})
	m := semanticMethodNamed(t, x, "Flow", "unsafe")
	transfers := semanticValueTransfers(m)
	if len(transfers) != 4 {
		t.Fatalf("comparisons or siblings became assignments: %#v", transfers)
	}
	if transfers[0].Target != "alias" || transfers[0].Expression != "input" || transfers[1].Target != "this.sql" || transfers[3].Target != "return" {
		t.Fatalf("wrong local transfers: %#v", transfers)
	}
	evidence := x.evidenceFor(ai.FindingInput{FilePath: "Flow.java", LineNumber: 4})
	if evidence == nil || len(evidence.Transfers) != 4 {
		t.Fatal("transfers did not reach evidence bundle")
	}
}

func TestRepositorySemanticLaterAssignmentCannotChangeEarlierReceiver(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flow.php": `<?php
class One { function run($input) { return $input; } }
class Two { function run($input) { return 'safe'; } }
class Flow { function run($input) {
 $worker = new One();
 $worker->run($input);
 $worker = new Two();
 $worker->run($input);
} }`})
	m := semanticMethodNamed(t, x, "Flow", "run")
	var classes []string
	for _, call := range m.calls {
		if call.name == "run" && len(call.targets) == 1 {
			classes = append(classes, call.targets[0].class.name)
		}
	}
	if strings.Join(classes, ",") != "One,Two" {
		t.Fatalf("receiver used future assignment: %v", classes)
	}
}

func TestRepositorySemanticHeredocAndClosureDoNotInventExecution(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Flow.php": `<?php
class Flow {
 function check($input) {
  $text = <<<'CODE'
class Fake { function run() { unsafe(); } }
CODE;
  $fn = function() use ($input) {
    dangerous($input);
  };
  return $text;
 }
}`})
	if len(x.classes) != 1 {
		t.Fatal("literal created fake class")
	}
	m := semanticMethodNamed(t, x, "Flow", "check")
	for _, call := range m.calls {
		if call.name == "dangerous" || call.name == "unsafe" {
			t.Fatalf("closure/literal became direct execution: %#v", call)
		}
	}
	if x.methodAt("Flow.php", 8) != nil {
		t.Fatal("unresolved closure was given outer execution scope")
	}
	evidence := x.evidenceFor(ai.FindingInput{FilePath: "Flow.php", LineNumber: 10})
	if evidence == nil || evidence.Complete || !strings.Contains(strings.Join(evidence.Gaps, " "), "nested_execution_scope") {
		t.Fatal("unresolved nested scope not reported")
	}
}

func TestRepositorySemanticLaravelRoutePolicyScopeAndJob(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"routes/web.php": `<?php
use App\Http\Controllers\ContactController;
Route::middleware(['auth', 'tenant'])->group(function () {
 Route::delete('/contacts/{contact}', [ContactController::class, 'destroy'])->withoutMiddleware('tenant');
});`,
		"app/Http/Controllers/ContactController.php": `<?php
namespace App\Http\Controllers;
use App\Models\Contact;
use App\Jobs\DestroyContact;
class ContactController extends Controller {
 public function destroy(Contact $contact) {
  $this->authorize('delete', $contact);
  app(DestroyContact::class)->execute(['id' => $contact->id]);
  DestroyContact::dispatch($contact->id);
 }
}`,
		"app/Jobs/DestroyContact.php": `<?php
namespace App\Jobs;
class DestroyContact {
 public function __construct(public int $id) {}
 public function execute(array $data) { return $data['id']; }
 public function handle() { return $this->execute(['id' => $this->id]); }
}`,
		"app/Models/Contact.php": `<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Contact extends Model {
 protected $guarded = [];
 public function scopeTenant($query, $tenant) { return $query->where('tenant_id', $tenant); }
}`,
		"app/Policies/ContactPolicy.php": `<?php
namespace App\Policies;
class ContactPolicy { public function delete($user, $contact) { return $user->account_id === $contact->account_id; } }`,
		"app/Providers/AuthServiceProvider.php": `<?php
namespace App\Providers;
use App\Models\Contact;
use App\Policies\ContactPolicy;
class AuthServiceProvider { protected $policies = [Contact::class => ContactPolicy::class]; }`,
		"app/Http/Kernel.php": `<?php
namespace App\Http;
use App\Http\Middleware\Tenant;
class Kernel { protected $middlewareAliases = ['tenant' => Tenant::class]; }`,
		"app/Http/Middleware/Tenant.php": `<?php
namespace App\Http\Middleware;
class Tenant { public function handle($request, $next) { abort_unless($request->user()->tenant_id, 403); return $next($request); } }`,
	})
	m := semanticMethodNamed(t, x, "App\\Http\\Controllers\\ContactController", "destroy")
	var execute *semanticCall
	for _, call := range m.calls {
		if call.name == "execute" {
			execute = call
		}
	}
	if execute == nil || len(execute.targets) != 1 || execute.targets[0].class.qualified != "App\\Jobs\\DestroyContact" {
		t.Fatalf("Laravel app()->execute not resolved: %#v stats=%v", execute, x.stats())
	}
	evidence := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line, CWE: "CWE-639"})
	raw, _ := json.Marshal(evidence)
	for _, needle := range []string{"laravel_route", "laravel_route_group", "withoutMiddleware", "policy_registration", "available_policy", "model_scope", "mass_assignment_configuration", "middleware_implementation", "job_handler", "arg[0] ['id'"} {
		if !strings.Contains(string(raw), needle) {
			t.Errorf("missing %s in %s", needle, raw)
		}
	}
	for _, ref := range evidence.References {
		if ref.Kind == "available_policy" && !strings.Contains(ref.Applicability, "does not prove") {
			t.Fatal("policy existence was represented as effective defense")
		}
	}
}

func TestRepositorySemanticMyBatisNamespaceAndIncludes(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"web/Controller.java": `package web; import dao.UserMapper; class Controller { UserMapper mapper; @GetMapping("/u") public Object search(@RequestParam String name) { return mapper.find(name); } }`,
		"dao/UserMapper.java": `package dao; public interface UserMapper { Object find(String name); }`,
		"resources/UserMapper.xml": `<?xml version="1.0"?>
<mapper namespace="dao.UserMapper">
 <sql id="columns">id, name</sql>
 <select id="find">SELECT <include refid="columns"/> FROM users WHERE name = '${name}'</select>
 <select id="safe">SELECT * FROM users WHERE name = #{name}</select>
</mapper>`,
		"other/UserMapper.java": `package other; interface UserMapper { Object find(String name); }`,
	})
	m := semanticMethodNamed(t, x, "web.Controller", "search")
	evidence := x.evidenceFor(ai.FindingInput{FilePath: m.class.source.path, LineNumber: m.line, CWE: "CWE-89"})
	found := map[string]bool{}
	for _, ref := range evidence.References {
		found[ref.Kind] = true
		if ref.Kind == "mybatis_statement" && (!strings.Contains(ref.Code, "${name}") || strings.Contains(ref.Code, `id="safe"`)) {
			t.Fatalf("wrong XML statement: %#v", ref)
		}
	}
	if !found["mybatis_statement"] || !found["mybatis_sql_fragment"] {
		t.Fatalf("Mapper binding missing: %#v", evidence)
	}
}

func TestRepositorySemanticCommentsAndOriginalLineSpans(t *testing.T) {
	code := "package sample;\n/* class Fake { void f() { bad.run(input); } } */\nclass Real {\n public String run(String input) {\n  String sample = \"class Fake { bad.run(input); }\";\n  return input;\n }\n}\n"
	_, _, x := semanticFixture(t, map[string]string{"Real.java": code})
	if len(x.classes) != 1 || len(x.methods) != 1 {
		t.Fatalf("literal/comment symbols indexed: %v", x.stats())
	}
	m := semanticMethodNamed(t, x, "sample.Real", "run")
	if m.line != 4 || m.endLine != 7 || len(m.calls) != 0 {
		t.Fatalf("incorrect source span/calls: %#v", m)
	}
	if semanticMethodSource(m) != strings.Join(strings.Split(code, "\n")[3:7], "\n")[1:] {
		t.Fatal("method source is not the exact original token span")
	}
}

func TestRepositorySemanticCodeSagDoesNotLinkSiblingGuards(t *testing.T) {
	root, paths, x := semanticFixture(t, map[string]string{"Demo.java": `class Demo {
 @GetMapping("/unsafe") public void unsafe(@RequestParam String value) { executeQuery("SELECT " + value); }
 @GetMapping("/safe") @PreAuthorize("hasRole('ADMIN')") public void safe(String value) { validate(value); executeQuery("SELECT 1"); }
}`})
	graph, err := buildCodeSagGraphContext(context.Background(), root, len(paths), 4, nil, nil, x)
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]codeSagEvent{}
	for _, e := range graph.Events {
		events[e.ID] = e
	}
	for _, r := range graph.Relations {
		a, b := events[r.SourceID], events[r.TargetID]
		if a.Metadata["semantic_scope"] != "" && b.Metadata["semantic_scope"] != "" && a.Metadata["semantic_scope"] != b.Metadata["semantic_scope"] {
			t.Fatalf("sibling functions were connected: %#v -> %#v", a, b)
		}
	}
}

func TestRepositorySemanticCancellationAndStableSerialization(t *testing.T) {
	root, paths, x := semanticFixture(t, map[string]string{"A.java": `class A { int get(int value) {return value;} }`})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := buildRepositorySemanticIndex(ctx, root, paths)
	if cancelled.coverage.complete() || cancelled.coverage.SkipReasons["stage_interrupted"] != 1 {
		t.Fatal(cancelled.stats())
	}
	y := buildRepositorySemanticIndex(context.Background(), root, paths)
	f := ai.FindingInput{FilePath: "A.java", LineNumber: 1, VerificationStatus: "unverified"}
	a, _ := json.Marshal(x.evidenceFor(f))
	b, _ := json.Marshal(y.evidenceFor(f))
	if string(a) != string(b) {
		t.Fatal("same source changed evidence ordering")
	}
	prepared := x.prepareFindings(context.Background(), []ai.FindingInput{f})
	if prepared[0].VerificationStatus != "unverified" || prepared[0].Status != "" {
		t.Fatal("index mutated a verdict")
	}
	metadata := repositoryEvidenceMetadata(`{"existing":"preserved"}`, prepared[0].RepositoryEvidence)
	if !strings.Contains(metadata, "preserved") || repositoryEvidenceFromMetadata(metadata) == nil {
		t.Fatal("evidence persistence roundtrip failed")
	}
}
