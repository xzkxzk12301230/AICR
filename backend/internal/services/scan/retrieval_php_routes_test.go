package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestParsePHPRouteActionsRecognizesThinkPHPAndLaravelForms(t *testing.T) {
	cases := map[string]phpRouteAction{
		"Route::get('upgrade/x', 'UpgradeController/upData');":                   {controller: "UpgradeController", method: "upData", thinkPHP: true},
		"Route::post('upgrade/x', 'v1.system.Upgrade/upData')->option([]);":      {controller: "v1.system.Upgrade", method: "upData", thinkPHP: true},
		"Route::rule('upgrade/x', 'v1.system.Upgrade/upData', 'GET');":           {controller: "v1.system.Upgrade", method: "upData", thinkPHP: true},
		"Route::get('/x', [XController::class, 'show']);":                        {controller: "XController", method: "show"},
		"Route::get('/x', [\\App\\Http\\XController::class, 'show']);":           {controller: "App\\Http\\XController", method: "show"},
		"Route::get('/x', 'XController@show');":                                  {controller: "XController", method: "show"},
		"Route::middleware('auth')->post('/x', 'XController@store');":            {controller: "XController", method: "store"},
		"Route::match(['get', 'post'], '/x', [XController::class, 'update']);":   {controller: "XController", method: "update"},
		"Route::group('system', function () { Route::get('a', 'Sys/index'); });": {controller: "Sys", method: "index", thinkPHP: true},
	}
	for statement, want := range cases {
		got := parsePHPRouteActions(statement)
		if len(got) != 1 || got[0] != want {
			t.Fatalf("%s parsed as %+v, want %+v", statement, got, want)
		}
	}
	for _, statement := range []string{"Route::get('/ping', function () { return 'pong'; });", "Route::get('/x', $handler);"} {
		if got := parsePHPRouteActions(statement); len(got) != 0 {
			t.Fatalf("closure/dynamic action resolved to a controller: %s -> %+v", statement, got)
		}
	}
}

func phpRouteEntryFixture() map[string]string {
	return map[string]string{
		// Single-application ThinkPHP layout: strict binding needs app/<name>/route.
		"crmeb/route/admin.php":                      "<?php\nuse think\\facade\\Route;\nRoute::group('system', function () {\n    Route::get('upgrade/list', 'v1.system.Upgrade/upgradeList');\n    Route::post('upgrade/data', 'v1.system.Upgrade/upData')->option([\n        'real_name' => 'upgrade',\n    ]);\n    Route::get('ping', function () { return 'pong'; });\n    Route::get('missing', 'v1.system.Missing/run');\n});\n",
		"crmeb/app/controller/v1/system/Upgrade.php": "<?php\nnamespace app\\controller\\v1\\system;\nclass Upgrade {\n    public function upgradeList() {\n        return db()->where('id', 1)->select();\n    }\n    public function upData() {\n        return db()->where('id', input('id'))->update(['status' => 1]);\n    }\n}\n",
		// Laravel without imports (RouteServiceProvider namespace prefix).
		"shop/routes/api.php":                           "<?php\nRoute::get('/orders', 'OrderController@index');\nRoute::post('/orders', [OrderController::class, 'store']);\n",
		"shop/app/Http/Controllers/OrderController.php": "<?php\nnamespace App\\Http\\Controllers;\nclass OrderController {\n    public function index() { return request()->input('page'); }\n    public function store() { return request()->input('amount'); }\n}\n",
	}
}

func TestPHPRouteRegistrationMakesControllerMethodTheChainEntry(t *testing.T) {
	root, files, _ := semanticFixture(t, phpRouteEntryFixture())
	x := buildBusinessChainIndex(context.Background(), root, files, nil)
	anonymous := map[int]bool{}
	registrations := map[string]bool{}
	for id, s := range x.summaries {
		if s.FilePath == "crmeb/route/admin.php" || s.FilePath == "shop/routes/api.php" {
			switch s.Name {
			case "anonymous_handler":
				if s.FilePath == "crmeb/route/admin.php" {
					anonymous[s.Line] = true
				}
			case "route_registration":
				registrations[id] = true
				if s.Entry {
					t.Fatalf("resolved route statement is still an entry: %+v", s)
				}
				resolved := false
				for _, call := range s.Calls {
					resolved = resolved || len(call.Targets) > 0
				}
				if !resolved {
					t.Fatalf("route registration lost its controller navigation: %+v", s)
				}
			}
		}
	}
	// Closure and unresolvable controller remain the anonymous fallback.
	if !anonymous[8] || !anonymous[9] || len(anonymous) != 2 {
		t.Fatalf("unexpected anonymous fallback set: %v", anonymous)
	}
	if len(registrations) != 4 {
		t.Fatalf("expected 4 resolved route registrations, got %v", registrations)
	}
	want := map[string]string{
		"upgradeList": "crmeb/app/controller/v1/system/Upgrade.php",
		"upData":      "crmeb/app/controller/v1/system/Upgrade.php",
		"index":       "shop/app/Http/Controllers/OrderController.php",
		"store":       "shop/app/Http/Controllers/OrderController.php",
	}
	for _, job := range x.jobs {
		if job.Entry.Name == "anonymous_handler" && job.Entry.Line < 8 {
			t.Fatalf("resolved route kept an anonymous entry job: %+v", job.Entry)
		}
		file, ok := want[job.Entry.Name]
		if !ok || job.Entry.FilePath != file {
			continue
		}
		if job.Entry.EntryKind != "http_or_registered_entry" {
			t.Fatalf("controller entry kind = %q", job.Entry.EntryKind)
		}
		context := false
		for _, id := range job.FunctionIDs {
			context = context || registrations[id]
		}
		if !context {
			t.Fatalf("controller entry %s lost its route registration context: %+v", job.Entry.Name, job.FunctionIDs)
		}
		delete(want, job.Entry.Name)
	}
	if len(want) != 0 {
		t.Fatalf("controller methods did not become chain entries: %v", want)
	}
}

func TestPHPRouteNavigationRefusesAmbiguousControllers(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"route/app.php":                    "<?php\nRoute::get('a', 'Upgrade/run');\n",
		"app/controller/Upgrade.php":       "<?php\nnamespace app\\controller;\nclass Upgrade { public function run() { return 1; } }",
		"app/admin/controller/Upgrade.php": "<?php\nnamespace app\\admin\\controller;\nclass Upgrade { public function run() { return 2; } }",
	})
	if _, ids := x.phpRouteNavigationTargets("route/app.php", phpRouteAction{controller: "Upgrade", method: "run", thinkPHP: true}); len(ids) != 1 || !strings.Contains(ids[0], "app/controller/Upgrade.php") && !strings.Contains(ids[0], "app\\controller\\Upgrade") {
		// controller/Upgrade.php matches only the root controller directory.
		t.Fatalf("directory-scoped ThinkPHP action did not pick the exact controller path: %v", ids)
	}
	if _, ids := x.phpRouteNavigationTargets("route/app.php", phpRouteAction{controller: "Upgrade", method: "run"}); len(ids) != 0 {
		t.Fatalf("ambiguous Laravel-style short controller name was guessed: %v", ids)
	}
}

func TestLargeFilePagingCapStopsAfterTenPagesAndKeepsExactIntervals(t *testing.T) {
	code := strings.Repeat("$x = 1; // filler\n", 2799) + "return $x;"
	root, files, index := semanticFixture(t, map[string]string{"crmeb/app/controller/UpgradeController.php.txt": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	file := "crmeb/app/controller/UpgradeController.php.txt"
	f := ai.FindingInput{CandidateID: "chain-upgrade", EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	requests := []ai.EvidenceRequest{{Kind: "source", FilePath: file, Line: 1, EndLine: 2800}}
	fresh := 0
	var last ai.EvidenceLookupResult
	for round := 0; round < 12 && len(requests) > 0; round++ {
		last = r.resolve(context.Background(), f, requests)
		for _, ref := range last.References {
			fresh++
			f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
		}
		requests = last.Continuations
	}
	if fresh != largeFilePageCap {
		t.Fatalf("whole-file paging delivered %d fresh pages, want cap %d", fresh, largeFilePageCap)
	}
	capped := false
	for _, m := range last.Missing {
		capped = capped || m == "lookup_page_cap:"+file
	}
	if !capped || len(last.Continuations) != 0 {
		t.Fatalf("capped file must report lookup_page_cap and leave no continuation: %+v", last)
	}
	if len(last.RequestStatuses) == 0 || last.RequestStatuses[0].NextAction != "search_declarations_exact_interval" {
		t.Fatalf("capped status lost its next action: %+v", last.RequestStatuses)
	}
	if !strings.Contains(strings.Join(last.Feedback, " "), "search_declarations") {
		t.Fatalf("capped lookup lacks the search_declarations hint: %v", last.Feedback)
	}
	whole := []ai.EvidenceRequest{{Kind: "source", FilePath: file, Line: 1, EndLine: 2800}}
	capOut := r.resolve(context.Background(), f, whole)
	if violations := r.lookupViolations(f, whole, capOut); len(violations) != 0 {
		t.Fatalf("structured page cap reported as a lookup invariant violation: %+v", violations)
	}
	// A specific method interval is still served after the cap.
	exact := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", FilePath: file, Line: 2000, EndLine: 2040}})
	if len(exact.References) != 1 || exact.References[0].Line != 2000 || exact.References[0].EndLine != 2040 {
		t.Fatalf("exact interval after cap was refused: %+v", exact)
	}
	// Another chain has its own allowance.
	other := r.resolve(context.Background(), ai.FindingInput{CandidateID: "chain-other", EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}, []ai.EvidenceRequest{{Kind: "source", FilePath: file, Line: 1, EndLine: 2800}})
	if len(other.References) != 8 {
		t.Fatalf("page cap leaked across chains: %d pages", len(other.References))
	}
}

func TestLargeFilePagingCapHonorsPromptBudgetShare(t *testing.T) {
	code := strings.Repeat("$value = compute_something_long($input, $other, $third); // filler\n", 1200)
	root, files, index := semanticFixture(t, map[string]string{"big.php.txt": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	r.promptBudget = 4000 // 30% is ~1200 tokens: fewer than ten pages
	f := ai.FindingInput{CandidateID: "chain-budget", EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "source", FilePath: "big.php.txt", Line: 1, EndLine: 1200}})
	if len(out.References) >= 8 || len(out.Continuations) != 0 || !strings.Contains(strings.Join(out.Missing, ";"), "lookup_page_cap:big.php.txt") {
		t.Fatalf("prompt-budget share did not cap paging: refs=%d %+v", len(out.References), out.Missing)
	}
}

func phpContainerFixture() map[string]string {
	return map[string]string{
		"app/services/UserServices.php":  "<?php\nnamespace app\\services;\nclass UserServices {\n    public function getUser($id) { return $id; }\n}\n",
		"app/services/OrderServices.php": "<?php\nnamespace app\\services;\nclass OrderServices {\n    public function find($id) { return $id; }\n}\n",
		"app/controller/Container.php": "<?php\nnamespace app\\controller;\nuse app\\services\\UserServices;\nuse think\\Container;\nclass Lookup {\n" +
			"    public function viaMake() { return app()->make(UserServices::class)->getUser(1); }\n" +
			"    public function viaInstance() { return Container::getInstance()->make(UserServices::class)->getUser(2); }\n" +
			"    public function viaLocal() { $s = app()->make(UserServices::class); return $s->getUser(3); }\n" +
			"    public function viaDoc() {\n        /** @var UserServices $d */\n        $d = $this->factory();\n        return $d->getUser(4);\n    }\n" +
			"    public function factory() { return null; }\n}\n",
		"app/controller/BaseController.php": "<?php\nnamespace app\\controller;\nuse app\\services\\UserServices;\nuse app\\services\\OrderServices;\nclass BaseController {\n" +
			"    /** @var UserServices */\n    protected $users;\n    protected $orders;\n" +
			"    public function __construct(OrderServices $orders) { $this->orders = $orders; }\n}\n",
		"app/controller/admin/Child.php": "<?php\nnamespace app\\controller\\admin;\nuse app\\controller\\BaseController;\nclass Child extends BaseController {\n" +
			"    public function user() { return $this->users->getUser(5); }\n" +
			"    public function order() { return $this->orders->find(6); }\n}\n",
	}
}

func TestPHPContainerDocblockAndInheritedFieldReceiversBindCallers(t *testing.T) {
	root, files, x := semanticFixture(t, phpContainerFixture())
	getUser := semanticMethodNamed(t, x, "app\\services\\UserServices", "getUser")
	find := semanticMethodNamed(t, x, "app\\services\\OrderServices", "find")
	callers := func(target *semanticMethod) map[string]bool {
		out := map[string]bool{}
		for _, call := range x.incoming[target.id] {
			out[call.caller.class.name+"."+call.caller.name] = true
		}
		return out
	}
	got := callers(getUser)
	for _, want := range []string{"Lookup.viaMake", "Lookup.viaInstance", "Lookup.viaLocal", "Lookup.viaDoc", "Child.user"} {
		if !got[want] {
			t.Fatalf("%s did not bind to UserServices::getUser; bound callers: %v", want, got)
		}
	}
	if !callers(find)["Child.order"] {
		t.Fatalf("parent constructor-assigned field type was not visible to the subclass: %v", callers(find))
	}
	r := newRepositoryEvidenceResolver(root, files, x)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "app\\services\\UserServices::getUser"}})
	for _, m := range out.Missing {
		if strings.HasPrefix(m, "reference_not_found") {
			t.Fatalf("callers of a container-resolved service method returned reference_not_found: %+v", out)
		}
	}
	if len(out.References) < 5 {
		t.Fatalf("expected the five bound callers, got %d: %+v", len(out.References), out.References)
	}
}

func TestQualifiedPHPCallersReturnLabelledUnboundNavigation(t *testing.T) {
	root, files, x := semanticFixture(t, map[string]string{
		"app/services/PayServices.php": "<?php\nnamespace app\\services;\nclass PayServices { public function refund($id) { return $id; } }",
		"app/controller/Pay.php":       "<?php\nnamespace app\\controller;\nclass Pay { public function run($svc) { return $svc->refund(1); } }",
	})
	r := newRepositoryEvidenceResolver(root, files, x)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "app\\services\\PayServices::refund"}})
	if len(out.References) != 1 || !strings.Contains(out.References[0].Applicability, "unbound") || !strings.Contains(strings.Join(out.Missing, ";"), "reference_dispatch_ambiguous") {
		t.Fatalf("qualified callers lookup lost labelled unbound navigation: %+v", out)
	}
}

func writeUnselected(t *testing.T, root, rel, code string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
}

func crmebDump() string {
	var b strings.Builder
	b.WriteString("-- MySQL dump\n/*!40101 SET NAMES utf8mb4 */;\n")
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, "DROP TABLE IF EXISTS `eb_filler_%d`;\nCREATE TABLE IF NOT EXISTS `eb_filler_%d` (\n  `id` int(10) NOT NULL AUTO_INCREMENT,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='filler';\n", i, i)
	}
	b.WriteString("-- it's the order table\nCREATE TABLE IF NOT EXISTS `eb_store_order` (\n  `id` int(11) unsigned NOT NULL AUTO_INCREMENT COMMENT '订单ID',\n  `order_id` varchar(32) NOT NULL DEFAULT '' COMMENT '订单号',\n  `uid` int(11) unsigned NOT NULL DEFAULT '0',\n  PRIMARY KEY (`id`),\n  UNIQUE KEY `order_id_2` (`order_id`,`uid`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='订单表';\n")
	b.WriteString("INSERT INTO `eb_store_order` VALUES (1,'wx1',1);\n")
	return b.String()
}

func TestDatabaseConstraintFindsDDLOutsideScanSelection(t *testing.T) {
	root, files, x := semanticFixture(t, map[string]string{
		"crmeb/app/services/order/StoreOrderServices.php": "<?php\nnamespace app\\services\\order;\nclass StoreOrderServices { public function get($id) { return $id; } }",
	})
	writeUnselected(t, root, "crmeb/public/install/crmeb.sql", crmebDump())
	writeUnselected(t, root, "shop/database/migrations/2020_01_01_create_orders_table.php", "<?php\nuse Illuminate\\Support\\Facades\\Schema;\nclass CreateOrdersTable {\n    public function up() {\n        Schema::create('orders', function ($table) {\n            $table->id();\n            $table->unique(['user_id', 'number']);\n        });\n    }\n}\n")
	writeUnselected(t, root, "node_modules/pkg/schema.sql", "CREATE TABLE eb_store_order (id int);")
	r := newRepositoryEvidenceResolver(root, files, x)
	f := ai.FindingInput{FilePath: "crmeb/app/services/order/StoreOrderServices.php", LineNumber: 3}
	for _, symbol := range []string{"eb_store_order", "store_order"} {
		out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: symbol}})
		var ddl *ai.RepositorySourceReference
		for i := range out.References {
			if out.References[i].Kind == "database_table_definition" {
				ddl = &out.References[i]
			}
		}
		if ddl == nil || ddl.FilePath != "crmeb/public/install/crmeb.sql" || !strings.HasPrefix(ddl.Code, "CREATE TABLE IF NOT EXISTS `eb_store_order`") || !strings.HasSuffix(ddl.Code, "COMMENT='订单表';") || strings.Contains(ddl.Code, "INSERT") || strings.Contains(ddl.Code, "eb_filler") || !strings.Contains(ddl.Applicability, "outside the scan selection") {
			t.Fatalf("%s: dump DDL not returned as a bounded CREATE TABLE window: %+v", symbol, out)
		}
	}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "orders"}})
	if len(out.References) == 0 || out.References[0].FilePath != "shop/database/migrations/2020_01_01_create_orders_table.php" || !strings.Contains(out.References[0].Code, "Schema::create('orders'") || !strings.HasSuffix(out.References[0].Code, "});") {
		t.Fatalf("migration Schema::create statement not returned: %+v", out)
	}
	out = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "eb_absent_table"}})
	missing := strings.Join(out.Missing, ";")
	if !strings.Contains(missing, "external_evidence_required:database_constraint:eb_absent_table") || strings.Contains(missing, "local_lookup_unresolved") || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "external" {
		t.Fatalf("absent DDL was not reported as external evidence: %+v", out)
	}
	schema := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "search_schema", Symbol: "eb_store_order"}})
	if len(schema.References) == 0 || schema.References[0].FilePath != "crmeb/public/install/crmeb.sql" {
		t.Fatalf("search_schema did not find dump DDL: %+v", schema)
	}
	schema = r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "search_schema", Symbol: "eb_absent_table"}})
	if !strings.Contains(strings.Join(schema.Missing, ";"), "external_evidence_required:database_constraint:eb_absent_table") || strings.Contains(strings.Join(schema.Missing, ";"), "inventory_not_found") {
		t.Fatalf("absent search_schema table was not external: %+v", schema)
	}
}

func TestDDLTableNameMatchPrefixes(t *testing.T) {
	for _, c := range []struct {
		declared, requested string
		exact, ok           bool
	}{
		{"eb_store_order", "eb_store_order", true, true},
		{"eb_store_order", "store_order", false, true},
		{"store_order", "eb_store_order", false, true},
		{"__PREFIX__store_order", "eb_store_order", false, true},
		{"prefix_store_order", "store_order", false, true},
		{"eb_user", "eb_store_order", false, false},
		{"order", "eb_store_order", false, false},
	} {
		exact, ok := ddlTableNameMatch(c.declared, c.requested)
		if exact != c.exact || ok != c.ok {
			t.Fatalf("ddlTableNameMatch(%q,%q) = %v,%v", c.declared, c.requested, exact, ok)
		}
	}
}
