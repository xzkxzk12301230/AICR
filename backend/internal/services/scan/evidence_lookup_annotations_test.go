package scan

// Regression cases recorded on 2026-09-24 (formerly evidence_closure_0924_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestJavaNamedAnnotationsRetainMethodsParametersAndFieldBinding(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/RoleService.java": `package erp;
class RoleService {
 @org.springframework.transaction.annotation.Transactional(value = "transactionManager", rollbackFor = {Exception.class})
 public int insertRole(JSONObject obj, HttpServletRequest request)throws Exception { return 1; }
 @Transactional(value = "transactionManager", rollbackFor = Exception.class)
 public int updateRole(JSONObject obj, HttpServletRequest request)throws Exception { return 2; }
 private Object factory = build(value());
}`,
		"erp/src/RoleController.java": `package erp;
class RoleController {
 @javax.annotation.Resource(name = "roleService") private RoleService roleService;
 @PostMapping(value = "/insert", produces = "application/json")
 public int insert(@RequestParam(name = "body", required = true) JSONObject obj, HttpServletRequest request) {
   return roleService.insertRole(obj, request);
 }
}`,
	})
	service := semanticMethodNamed(t, index, "erp.RoleService", "insertRole")
	semanticMethodNamed(t, index, "erp.RoleService", "updateRole")
	controller := semanticMethodNamed(t, index, "erp.RoleController", "insert")
	if len(controller.params) != 2 || controller.params[0].Name != "obj" || controller.params[0].Type != "JSONObject" || controller.minArgs != 2 {
		t.Fatalf("annotation values polluted parameters: %+v", controller)
	}
	if controller.class.fields["roleService"] != "RoleService" || len(controller.calls) != 1 || len(controller.calls[0].targets) != 1 || controller.calls[0].targets[0].id != service.id {
		t.Fatalf("annotated receiver binding lost: fields=%v calls=%+v", controller.class.fields, controller.calls)
	}
	if len(index.methodsByFile["erp/src/RoleService.java"]) != 2 {
		t.Fatal("field initializer was indexed as a method")
	}
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "erp/src/RoleService.java", Symbol: "insertRole"}})
	if !out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Code, "return 1") {
		t.Fatalf("real annotated service still unresolved: %+v", out)
	}
}

func TestMapperRequestsDoNotMixSameStatementFromOtherNamespaces(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/AccountMapper.java":   `package erp; interface AccountMapper { Account selectByPrimaryKey(Long id); }`,
		"erp/src/RoleMapper.java":      `package erp; interface RoleMapper { Role selectByPrimaryKey(Long id); }`,
		"erp/mapper/AccountMapper.xml": `<mapper namespace="erp.AccountMapper"><select id="selectByPrimaryKey">SELECT * FROM account WHERE id=#{id}</select></mapper>`,
		"erp/mapper/RoleMapper.xml":    `<mapper namespace="erp.RoleMapper"><select id="selectByPrimaryKey">SELECT * FROM role WHERE id=#{id}</select></mapper>`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, p := range []string{"erp/mapper/AccountMapper.xml", "erp/src/AccountMapper.java"} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "mapper_query", FilePath: p, Symbol: "selectByPrimaryKey"}})
		found := false
		for _, ref := range out.References {
			if strings.Contains(ref.FilePath, "RoleMapper") {
				t.Fatalf("unrelated mapper contaminated evidence: %+v", out)
			}
			found = found || strings.Contains(ref.Code, "FROM account")
		}
		if !out.Complete || !found {
			t.Fatalf("exact namespace mapping was lost: %+v", out)
		}
	}
}

func TestRoleReadAndComparisonAreNotPrivilegeWrites(t *testing.T) {
	for _, code := range []string{"Role role = roleService.getRole(id);", "if (user.role == requested) {}", "boolean isAdmin = role.isAdmin();"} {
		if logicRoleAssignment.MatchString(code) {
			t.Fatalf("read/comparison classified as privilege modification: %s", code)
		}
	}
	for _, code := range []string{"user.setRole(request.getRole());", "user.Role = req.Role", "user['role'] = req.body.role", "$user->is_admin = $request->input('admin');"} {
		if !logicRoleAssignment.MatchString(code) {
			t.Fatalf("actual role modification missed: %s", code)
		}
	}
	root, files, index := semanticFixture(t, map[string]string{"erp/RoleController.java": `class RoleController {
 @GetMapping("/getList")
 public Role getList(@RequestParam Long id) {
   Role role = roleService.getRole(id);
   return role;
 }
}`})
	graph, _ := buildBusinessSemanticGraph(root, files, scanSelectionConfig{LogicScanMode: "deep"}, index)
	for _, h := range graph.Hypotheses {
		if h.Kind == "role_escalation" {
			t.Fatalf("read-only getList still yields role escalation: %+v", h)
		}
	}
}

func TestCodeSagDataFlowUsesEventLineNotContextHeader(t *testing.T) {
	event := codeSagEvent{ID: "sink1", Kind: "sink", Label: "query", FilePath: "src/A.java", LineStart: 46, LineEnd: 46,
		Code: "@Resource\nprivate Db db;\nvoid run() {\ndb.query(input);\n}", Metadata: map[string]string{"context_start": "43"}}
	d := codeSagDossier{Sinks: []codeSagEvent{event}}
	text := codeSagDataFlowText(d)
	if !strings.Contains(text, "src/A.java:46") || !strings.Contains(text, "db.query(input)") || strings.Contains(text, "@Resource") {
		t.Fatalf("incorrect source statement displayed to verifier: %s", text)
	}
}

func TestSourceAtFirstLineAcceptsModuleAndPropertyLabels(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/resources/js/Shared/Form/PrettyLink.vue":  `<script>export default { props: ['href'] }</script><template><a :href="href" /></template>`,
		"app/app/ViewHelpers/VaultIndexViewHelper.php": `<?php class VaultIndexViewHelper { public static function data() { return ['url' => ['documents' => route('files')]]; } }`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, q := range []ai.EvidenceRequest{
		{Kind: "source", FilePath: "app/resources/js/Components/PrettyLink.vue", Symbol: "PrettyLink", Line: 1},
		{Kind: "source", FilePath: "app/app/ViewHelpers/VaultIndexViewHelper.php", Symbol: "data.statistics.url.documents", Line: 1},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
		if !out.Complete || len(out.References) == 0 || out.References[0].Code == "" {
			t.Fatalf("real selected source refused because a label is not a method: %+v", out)
		}
	}
}

func TestInertiaPageLookupIncludesActualProducerAndHelperOnly(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"site/resources/js/Pages/Vault/Files/Index.vue": `<template><a :href="data.url.documents">Files</a></template>`,
		"site/app/Http/Controllers/FilesController.php": `<?php
namespace App\Http\Controllers;
use Inertia\Inertia;
use App\ViewHelpers\FilesViewHelper;
class FilesController {
 public function index() { return Inertia::render('Vault/Files/Index', ['data' => FilesViewHelper::data()]); }
 public function unrelated() { return Inertia::render('Admin/Index', ['adminSecret' => 'unrelated']); }
}`,
		"site/app/ViewHelpers/FilesViewHelper.php":       `<?php namespace App\ViewHelpers; class FilesViewHelper { public static function data() { return ['url' => ['documents' => route('files.index')]]; } }`,
		"other/app/FilesController.php":                  `<?php use Inertia\Inertia; class FilesController { public function index() { return Inertia::render('Vault/Files/Index', ['foreign' => true]); } }`,
		"other/resources/js/Pages/Vault/Files/Index.vue": `<template>other</template>`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: "site/resources/js/Pages/Vault/Files/Index.vue", Line: 1}})
	producer, helper := false, false
	for _, ref := range out.References {
		producer = producer || ref.Kind == "inertia_page_producer"
		helper = helper || strings.Contains(ref.Code, "route('files.index')")
		if strings.HasPrefix(ref.FilePath, "other/") || strings.Contains(ref.Code, "adminSecret") {
			t.Fatalf("unrelated page leaked into producer slice: %+v", ref)
		}
	}
	if !out.Complete || !producer || !helper {
		t.Fatalf("missing actual page->producer->helper chain: %+v", out)
	}
}

func TestConfigurationDirectoryLabelAndModelSourceRegistry(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/config/TenantConfig.java":                    `@Configuration class TenantConfig { @Bean public FilterRegistrationBean registration() { return new FilterRegistrationBean(new LogCostFilter()); } }`,
		"backend/src/models/appModels/Payment.js":             `const PaymentSchema = new mongoose.Schema({ amount: Number }); module.exports = mongoose.model('Payment', PaymentSchema);`,
		"backend/src/controllers/invoiceController/index.js":  `const make = require('./make'); module.exports = make('Invoice');`,
		"backend/src/controllers/invoiceController/make.js":   `module.exports = name => ({ create: require('./create') });`,
		"backend/src/controllers/invoiceController/create.js": `module.exports = (req,res) => res.json(req.body);`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, q := range []ai.EvidenceRequest{
		{Kind: "global_auth_config", FilePath: "erp/src/config", Symbol: "permission"},
		{Kind: "source", FilePath: "backend/src/models/payment.js", Symbol: "PaymentSchema"},
		{Kind: "source", FilePath: "backend/src/models", Symbol: "Payment"},
		{Kind: "service_callee", FilePath: "backend/src/controllers/invoiceController/index.js", Symbol: "invoiceController"},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
		if !out.Complete || len(out.References) == 0 {
			t.Fatalf("actual source unresolved for %+v: %+v", q, out)
		}
	}
}

func TestVueComponentCorrectionDoesNotChooseAmbiguousOrForeignFile(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"site/resources/js/A/Link.vue":  `<template>A</template>`,
		"site/resources/js/B/Link.vue":  `<template>B</template>`,
		"other/resources/js/Secret.vue": `<template>foreign</template>`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, p := range []string{"site/resources/js/Link.vue", "site/resources/js/Secret.vue"} {
		if _, ok := r.correctSelectedComponentRequest(ai.EvidenceRequest{Kind: "source", FilePath: p}); ok {
			t.Fatalf("unsafe path correction: %s", p)
		}
	}
}

func TestAnonymousMethodCanBeReadWithoutInventingCallBinding(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"erp/src/TenantConfig.java": `class TenantConfig {
 public Handler handler() {
   return new Handler() {
     @Override public boolean doTableFilter(String name) { return name.equals("public"); }
   };
 }
}`})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "service_callee", FilePath: "erp/src/TenantConfig.java", Symbol: "doTableFilter"}})
	if !out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Code, "name.equals") || !strings.Contains(out.References[0].Applicability, "remain unresolved") {
		t.Fatalf("anonymous source is unreadable or given false runtime certainty: %+v", out)
	}
	for _, m := range index.sortedMethods() {
		if m.name == "doTableFilter" {
			t.Fatal("anonymous source incorrectly became a typed call target")
		}
	}
}
