package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestReplay1119SourceCoordinates(t *testing.T) {
	const java = "package app;\nclass Example {\n  class Group {\n    class Criteria { }\n  }\n  void run() { class Local { } }\n  class Other { class Criteria { } }\n}"
	const mapper = "<?xml version=\"1.0\"?>\n<mapper\n namespace=\"app.ExampleMapper\">\n</mapper>"
	const lock = "{\n  \"name\": \"example\",\n  \"lockfileVersion\": 3,\n  \"packages\": {}\n}"
	root, files, index := semanticFixture(t, map[string]string{
		"Example.java": java, "ExampleMapper.xml": mapper, "package-lock.json": lock,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, tc := range []struct {
		request   ai.EvidenceRequest
		code      string
		line, end int
	}{
		{ai.EvidenceRequest{Kind: "source", FilePath: "Example.java", Symbol: "app.Example$Group$Criteria"}, "class Criteria", 4, 4},
		{ai.EvidenceRequest{Kind: "mapper_query", FilePath: "ExampleMapper.xml", Symbol: "app.ExampleMapper"}, "namespace=\"app.ExampleMapper\"", 2, 3},
		{ai.EvidenceRequest{Kind: "business_rule", FilePath: "Example.java", Line: 6, EndLine: 6}, "void run()", 6, 6},
		{ai.EvidenceRequest{Kind: "source", FilePath: "package-lock.json", Line: 2, EndLine: 4}, "\"lockfileVersion\": 3", 2, 4},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{tc.request})
		found := false
		for _, ref := range out.References {
			found = found || ref.FilePath == tc.request.FilePath && ref.Line <= tc.line && ref.EndLine >= tc.end && strings.Contains(ref.Code, tc.code)
		}
		if !found {
			t.Errorf("missing requested source for %+v: %+v", tc.request, out)
		}
	}
	for _, name := range []string{"Criteria", "Local"} {
		if ref, ok := r.namedFileDeclaration(ai.EvidenceRequest{Kind: "source", FilePath: "Example.java", Symbol: name}); ok {
			t.Errorf("resolved ambiguous or method-local type %s: %+v", name, ref)
		}
	}
}

func TestScopedExtensionInventory(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/forms/index.jsp": "form", "app/forms/example.java.txt": "notes",
		"app/other/Order.java": "class Order {}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "search_files", Symbol: ".java", FilePath: "app/forms"}
	targets, gaps := r.discoverEvidenceTargets(context.Background(), q)
	if len(targets) != 0 || !strings.Contains(strings.Join(gaps, "|"), "selected_extension_absent:app/forms/*.java") {
		t.Fatalf("extension miss leaked between modules or matched a filename substring: %v %v", targets, gaps)
	}
	q.FilePath, q.Symbol = "app/other", "*.java"
	targets, gaps = r.discoverEvidenceTargets(context.Background(), q)
	if len(gaps) != 0 || len(targets) != 1 || targets[0].FilePath != "app/other/Order.java" {
		t.Fatalf("extension inventory lost a selected source: %v %v", targets, gaps)
	}
}

func TestLookupDistinguishesMissingPHPMethodFromComment(t *testing.T) {
	for _, tc := range []struct {
		code           string
		wantViolations int
	}{
		{"/** Used to delete related objects. */", 0},
		{"function touch($other) { $other->delete(); }", 1},
	} {
		const path = "Contact.php"
		root, files, index := semanticFixture(t, map[string]string{path: "<?php\nclass Contact {\n" + tc.code + "\n}"})
		r := newRepositoryEvidenceResolver(root, files, index)
		q := ai.EvidenceRequest{Kind: "source", FilePath: path, Symbol: "delete"}
		out := ai.EvidenceLookupResult{
			Missing:    []string{unresolvedLookupCode(q.Kind, q.Symbol, path)},
			References: []ai.RepositorySourceReference{{FilePath: path, Line: 2, EndLine: 2, Code: "class Contact {"}},
		}
		if got := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{q}, out); len(got) != tc.wantViolations {
			t.Fatalf("source %q: got %+v", tc.code, got)
		}
	}
}

func TestMyBatisPlaceholderNotTreatedAsComment(t *testing.T) {
	if isCommentOnlySourceLineForFile("mapper_xml/UserBusinessMapper.xml", "                    #{listItem}") {
		t.Fatal("MyBatis #{listItem} binding must not be classified as a comment")
	}
	if isCommentOnlySourceLine("#{listItem}") {
		t.Fatal("generic #{...} placeholder must not be classified as a comment")
	}
	if isCommentOnlySourceLineForFile("App.java", "# not a java comment") {
		t.Fatal("non-hash-comment language .java should not treat # as comment")
	}
	if !isCommentOnlySourceLineForFile("script.py", "  # python comment") {
		t.Fatal("Python # comment should still be detected")
	}
}

func TestQualifiedPHPPropertyAndMapperQueryNestedJava(t *testing.T) {
	const php = "<?php\nnamespace App\\Services;\nabstract class BaseService {\n    public Vault $vault;\n}\n"
	const java = "package app;\nclass DepotHeadExample {\n  public static class Criteria {}\n}\n"
	root, files, index := semanticFixture(t, map[string]string{
		"app/Services/BaseService.php": php,
		"DepotHeadExample.java":        java,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	qPHP := ai.EvidenceRequest{Kind: "source", FilePath: "app/Services/BaseService.php", Symbol: `App\Services\BaseService#vault`, Line: 1}
	outPHP := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{qPHP})
	if v := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{qPHP}, outPHP); len(v) != 0 {
		t.Fatalf("qualified PHP property triggered unexpected lookup violation: %+v (out=%+v)", v, outPHP)
	}
	qJava := ai.EvidenceRequest{Kind: "mapper_query", FilePath: "DepotHeadExample.java", Symbol: "Criteria", Line: 1}
	outJava := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{qJava})
	foundCriteria := false
	for _, ref := range outJava.References {
		if ref.FilePath == "DepotHeadExample.java" && ref.Line <= 3 && ref.EndLine >= 3 && strings.Contains(ref.Code, "class Criteria") {
			foundCriteria = true
		}
	}
	if !foundCriteria {
		t.Fatalf("mapper_query did not deliver Java nested class Criteria: %+v", outJava)
	}
}

func TestGeneratedMyBatisExampleSkippedAsStandaloneChainEntry(t *testing.T) {
	const example = `package com.demo.entities;
import java.util.List;
public class DepotHeadExample {
    protected List<Criteria> oredCriteria;
    public Criteria createCriteria() {
        Criteria criteria = new Criteria();
        oredCriteria.add(criteria);
        return criteria;
    }
    protected abstract static class GeneratedCriteria {}
    public static class Criteria extends GeneratedCriteria {}
}
`
	root, files, index := semanticFixture(t, map[string]string{
		"src/DepotHeadExample.java": example,
	})
	chains := buildBusinessChainIndex(context.Background(), root, files, index)
	for _, job := range chains.jobs {
		if strings.HasSuffix(job.Entry.FilePath, "DepotHeadExample.java") {
			t.Fatalf("generated MyBatis Example.java should not be scheduled as standalone business chain job: %+v", job.Entry)
		}
	}
}

func TestRepositoryArchitectureFactsAndCrossFilePolicyGate(t *testing.T) {
	const javaFilter = "package app.filter;\npublic class LogCostFilter implements Filter {}\n"
	const pom = "<project><dependencies><dependency><artifactId>mybatis-spring-boot-starter</artifactId></dependency></dependencies></project>"
	const phpAuth = "<?php\nnamespace App\\Providers;\nclass AuthServiceProvider {\n  public function boot() {\n    Gate::define('vault-viewer', fn($u, $v) => true);\n  }\n}\n"
	const phpCtrl = "<?php\nnamespace App\\Http\\Controllers;\nclass DocController {\n  public function store() { return 'ok'; }\n}\n"
	root, files, index := semanticFixture(t, map[string]string{
		"pom.xml":                                pom,
		"src/app/filter/LogCostFilter.java":      javaFilter,
		"app/Providers/AuthServiceProvider.php":  phpAuth,
		"app/Http/Controllers/DocController.php": phpCtrl,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	facts := strings.Join(r.repositoryArchitectureFacts(context.Background()), "\n")
	for _, want := range []string{"LogCostFilter.java", "HandlerInterceptor", "PlatformTransactionManager", "TransactionMiddleware", "vault-viewer@app/Providers/AuthServiceProvider.php:5"} {
		if !strings.Contains(facts, want) {
			t.Fatalf("repositoryArchitectureFacts missing %q:\n%s", want, facts)
		}
	}
	q := ai.EvidenceRequest{Kind: "policy", Symbol: "vault-viewer", FilePath: "app/Http/Controllers/DocController.php"}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	foundGate := false
	for _, ref := range out.References {
		if ref.FilePath == "app/Providers/AuthServiceProvider.php" && strings.Contains(ref.Code, "vault-viewer") {
			foundGate = true
		}
	}
	if !foundGate {
		t.Fatalf("policy lookup from controller did not resolve global Gate::define: %+v", out)
	}
}

func TestCallersOverloadSigStaticFilterDispatchAndVueKebab(t *testing.T) {
	const fileUtils = `package com.demo.utils;
import java.io.File;
public class FileUtils {
    public static void delFileOrFolder(String path) { delFileOrFolder(new File(path)); }
    public static void delFileOrFolder(File f) { f.delete(); }
}
`
	const queryUtils = `package com.demo.utils;
import java.util.Map;
public class QueryUtils {
    public static String filter(Map<String, Object> m) { return ""; }
}
`
	const callerJava = `package com.demo.service;
import com.demo.utils.FileUtils;
import java.util.List;
public class DemoService {
    public void run(List<String> items) {
        items.stream().filter(x -> x != null);
        FileUtils.delFileOrFolder("/tmp/a");
    }
}
`
	const phpService = `<?php
namespace App\Services;
class UpdatePostMetric {
    public function execute(array $data): void {}
}
`
	const phpCtrl = `<?php
namespace App\Http\Controllers;
use App\Services\UpdatePostMetric;
class MetricController {
    public function update() {
        UpdatePostMetric::dispatchSync(['id' => 1]);
    }
}
`
	const vueComp = `<template><div>upload</div></template>`
	const vueParent = `<template><j-upload :biz-path="p" /></template>`

	root, files, index := semanticFixture(t, map[string]string{
		"src/com/demo/utils/FileUtils.java":         fileUtils,
		"src/com/demo/utils/QueryUtils.java":        queryUtils,
		"src/com/demo/service/DemoService.java":     callerJava,
		"app/Services/UpdatePostMetric.php":         phpService,
		"app/Http/Controllers/MetricController.php": phpCtrl,
		"web/src/components/JUpload.vue":            vueComp,
		"web/src/views/BillModal.vue":               vueParent,
	})
	r := newRepositoryEvidenceResolver(root, files, index)

	// 1. Java overload disambiguation via parameter signature
	qOverload := ai.EvidenceRequest{Kind: "callers", FilePath: "src/com/demo/utils/FileUtils.java", Symbol: "com.demo.utils.FileUtils#delFileOrFolder(String)"}
	outOverload := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{qOverload})
	if strings.Contains(strings.Join(outOverload.Missing, ","), "reference_search_ambiguous") {
		t.Fatalf("signature-qualified Java overload should not be ambiguous: %+v", outOverload)
	}
	foundDemoCaller := false
	for _, ref := range outOverload.References {
		if ref.FilePath == "src/com/demo/service/DemoService.java" {
			foundDemoCaller = true
		}
	}
	if !foundDemoCaller {
		t.Fatalf("expected DemoService caller for delFileOrFolder(String): %+v", outOverload)
	}

	// 2. Java static method unbound navigation ignores stream().filter(...)
	qStatic := ai.EvidenceRequest{Kind: "callers", FilePath: "src/com/demo/utils/QueryUtils.java", Symbol: "com.demo.utils.QueryUtils#filter"}
	outStatic := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{qStatic})
	if strings.Contains(strings.Join(outStatic.Missing, ","), "reference_dispatch_ambiguous") {
		t.Fatalf("stream().filter(...) should not collide with static QueryUtils#filter: %+v", outStatic)
	}

	// 3. Laravel Service::dispatchSync resolves caller for Service#execute
	qDispatch := ai.EvidenceRequest{Kind: "callers", FilePath: "app/Services/UpdatePostMetric.php", Symbol: `App\Services\UpdatePostMetric#execute`}
	outDispatch := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{qDispatch})
	foundCtrl := false
	for _, ref := range outDispatch.References {
		if ref.FilePath == "app/Http/Controllers/MetricController.php" {
			foundCtrl = true
		}
	}
	if !foundCtrl {
		t.Fatalf("expected MetricController dispatchSync caller for UpdatePostMetric#execute: %+v", outDispatch)
	}

	// 4. Vue kebab-case template tag (<j-upload>) matched by JUpload callers search
	qVue := ai.EvidenceRequest{Kind: "callers", FilePath: "web/src/components/JUpload.vue", Symbol: "JUpload"}
	outVue := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{qVue})
	foundVueParent := false
	for _, ref := range outVue.References {
		if ref.FilePath == "web/src/views/BillModal.vue" {
			foundVueParent = true
		}
	}
	if !foundVueParent {
		t.Fatalf("expected BillModal.vue <j-upload> caller for JUpload: %+v", outVue)
	}
}
