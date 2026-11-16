package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestScan1024QualifiedMapperCallersKeepDeclarationIdentity(t *testing.T) {
	fixture := map[string]string{
		"erp/mappers/AccountItemMapper.java":        "package com.jsh.erp.datasource.mappers; public interface AccountItemMapper { int updateByExample(String row, String example); }",
		"erp/service/AccountItemService.java":       "package com.jsh.erp.service;\nimport com.jsh.erp.datasource.mappers.AccountItemMapper;\nclass AccountItemService {\nAccountItemMapper accountItemMapper;\nint save(String input) { return accountItemMapper.updateByExample(input, input); }\n}",
		"erp/controller/AccountItemController.java": "package com.jsh.erp.controller;\nimport com.jsh.erp.datasource.mappers.AccountItemMapper;\nclass AccountItemController {\nAccountItemMapper accountItemMapper;\nint save(String input) { return accountItemMapper.updateByExample(input, input); }\n}",
	}
	for i := 0; i < 45; i++ {
		fixture[fmt.Sprintf("erp/other/Other%d.java", i)] = fmt.Sprintf("package other; class Other%d { int updateByExample(String a, String b) { return 0; } int run(String v) { return updateByExample(v, v); } }", i)
	}
	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, test := range []struct {
		path  string
		count int
	}{
		{"", 2},
		{"erp/mappers/AccountItemMapper.java", 2},
		{"erp/service", 1},
		{"erp/service/AccountItemService.java", 1},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "com.jsh.erp.datasource.mappers.AccountItemMapper.updateByExample", FilePath: test.path}})
		if !out.Complete || len(out.References) != test.count || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "supplied" {
			t.Fatalf("qualified request in %q did not resolve its own callers: %+v", test.path, out)
		}
		for _, ref := range out.References {
			if !strings.Contains(ref.Code, "accountItemMapper.updateByExample(input, input)") || strings.Contains(ref.FilePath, "/other/") {
				t.Fatalf("same-name methods were substituted for exact target: %+v", ref)
			}
		}
	}
}

func TestScan1024CallerMissIsNotUnsupportedOrDifferentMethod(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/Service.java": "package com.jsh.erp.service; class SerialNumberService { int deleteSerialNumber() { return 1; } }",
		"erp/Other.java":   "package other; class Other { int deleteByExample() { return 1; } int run() { return deleteByExample(); } }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "com.jsh.erp.service.SerialNumberService.deleteByExample"}})
	if out.Complete || len(out.References) != 0 || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "not_found" || strings.Contains(strings.Join(out.Missing, ";"), "unsupported_request") || len(out.Feedback) == 0 {
		t.Fatalf("missing caller identity became unsupported or another method: %+v", out)
	}
}

func TestScan1024TypedCallerMissDoesNotBecomeClassReferences(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Foo.java":        "package app; class Foo { int real() { return 1; } }",
		"UsesFoo.java":    "package app; class UsesFoo { Foo service; int run() { return service.real(); } }",
		"Service.php":     "<?php namespace App; class Service { public function real() { return 1; } }",
		"UsesService.php": "<?php namespace App; class UsesService { public function run(Service $service) { return $service->real(); } }",
		"helpers.js":      "const helpers = {}; helpers.image = () => 1;",
		"render.js":       "const result = helpers.image();",
		"fn.js":           "const upload = (value) => value; module.exports = upload;",
		"caller.js":       "const upload = require('./fn'); upload(input);",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"Foo#missing", "app.Foo.missing", `App\Service::missing`} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: symbol}})
		if out.Complete || len(out.References) != 0 || !strings.Contains(strings.Join(out.Missing, ";"), "local_lookup_unresolved") {
			t.Fatalf("missing method %q became a class reference: %+v", symbol, out)
		}
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "helpers.image", FilePath: "helpers.js"}})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "render.js" {
		t.Fatalf("JavaScript receiver expression lost text navigation: %+v", out)
	}
	out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "upload", FilePath: "fn.js"}})
	if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "caller.js" {
		t.Fatalf("JavaScript declaration path was mistaken for caller scope: %+v", out)
	}
}

func TestScan1024ScopedCallerReadFailureAndCancellation(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"scope/Caller.java": "class Caller { Object mapper; void run() { mapper.updateByExample(input); } }",
		"scope/missing.js":  "mapper.updateByExample(input);",
	})
	if err := os.Remove(filepath.Join(root, "scope/missing.js")); err != nil {
		t.Fatal(err)
	}
	r := newRepositoryEvidenceResolver(root, files, index)
	q := []ai.EvidenceRequest{{Kind: "callers", Symbol: "updateByExample", FilePath: "scope"}}
	out := r.resolve(context.Background(), ai.FindingInput{}, q)
	if out.Complete || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "failed" || !strings.Contains(strings.Join(out.Missing, ";"), "source_unavailable") {
		t.Fatalf("unreadable caller scope was reported as empty: %+v", out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out = r.resolve(ctx, ai.FindingInput{}, q)
	if out.Complete || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "failed" || !strings.Contains(strings.Join(out.Missing, ";"), "lookup_cancelled") {
		t.Fatalf("cancelled caller lookup became a completed miss: %+v", out)
	}
}

func TestScan1024RealCheckpointCallerSource(t *testing.T) {
	data, err := os.ReadFile("testdata/scan1024/caller_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		References []ai.RepositorySourceReference `json:"references"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, ref := range fixture.References {
		sources[ref.FilePath] = ref.Code
	}
	root, files, index := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, method := range []string{"insertSelective", "updateByPrimaryKeySelective"} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "com.jsh.erp.datasource.mappers.AccountItemMapper." + method}})
		if !out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Code, "accountItemMapper."+method+"(accountItem)") {
			t.Fatalf("actual checkpoint caller was not retrieved for %s: %+v", method, out)
		}
	}
	// The logged failing request has a real declaration but no bound use in
	// these source references. It remains a retrieval gap, not unsupported or
	// a fabricated call to another mapper with the same generated method name.
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "com.jsh.erp.datasource.mappers.AccountItemMapper.updateByExample"}})
	if out.Complete || len(out.References) != 0 || !strings.Contains(strings.Join(out.Missing, ";"), "reference_not_found") || strings.Contains(strings.Join(out.Missing, ";"), "unsupported_request") {
		t.Fatalf("actual no-caller request was misclassified: %+v", out)
	}
}

func TestScan1024BareCallerMemberHonorsServiceScope(t *testing.T) {
	fixture := map[string]string{
		"erp/service/AccountItemService.java": "package app; class AccountItemService { Object mapper; int save(String v) { return mapper.updateByExampleSelective(v); } }",
		"erp/service/EmptyService.java":       "package app; class EmptyService { int save() { return 0; } }",
	}
	for i := 0; i < 45; i++ {
		fixture[fmt.Sprintf("other/File%d.java", i)] = fmt.Sprintf("class File%d { Object mapper; int save(String v) { return mapper.updateByExampleSelective(v); } }", i)
	}
	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, path := range []string{"erp/service", "erp/service/AccountItemService.java"} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "updateByExampleSelective", FilePath: path}})
		if !out.Complete || len(out.References) != 1 || out.References[0].FilePath != "erp/service/AccountItemService.java" {
			t.Fatalf("caller scope expanded to unrelated common-name methods: %+v", out)
		}
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "updateByExampleSelective", FilePath: "erp/service/EmptyService.java"}})
	if out.Complete || len(out.References) != 0 || !strings.Contains(strings.Join(out.Missing, ";"), "reference_not_found") {
		t.Fatalf("empty service scope was ignored: %+v", out)
	}
}

func TestScan1024OverloadedCallerDeclarationRemainsAmbiguous(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Mapper.java":  "package app; interface Mapper { int find(String value); int find(int value); }",
		"Service.java": "package app; class Service { Mapper mapper; int find() { return mapper.find(1); } }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "app.Mapper.find"}})
	if out.Complete || len(out.References) != 0 || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "ambiguous" {
		t.Fatalf("an overload was silently selected: %+v", out)
	}
}

func TestScan1024BareDeclarationKeepsUnboundCallerNavigation(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/Security.java":   "class Security { void checkOwner() { verify(); } }",
		"erp/src/Controller.java": "class Controller { void run() { security.checkOwner(); } }",
		"other/src/Security.java": "class Security { void checkOwner() { allow(); } }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "checkOwner", FilePath: "erp/src/Security.java"}})
	if out.Complete || len(out.References) != 1 || out.References[0].FilePath != "erp/src/Controller.java" || !strings.Contains(out.References[0].Applicability, "unbound") || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "ambiguous" {
		t.Fatalf("unbound call source was lost or promoted to a resolved caller: %+v", out)
	}
	for _, symbol := range []string{"Security.checkOwner", "Security#checkOwner", "Security::checkOwner"} {
		out = r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: symbol, FilePath: "erp/src/Security.java"}})
		// Qualified identities (which the prompt asks for) get the same
		// unbound navigation, still labelled unbound and never a bound caller.
		if out.Complete || len(out.References) != 1 || out.References[0].FilePath != "erp/src/Controller.java" || !strings.Contains(out.References[0].Applicability, "unbound") || !strings.Contains(strings.Join(out.Missing, ";"), "reference_dispatch_ambiguous") || strings.Contains(strings.Join(out.Missing, ";"), "reference_not_found") {
			t.Fatalf("qualified identity %q lost unbound navigation or was promoted to a resolved caller: %+v", symbol, out)
		}
	}
}

func TestScan1024IndexedCallerWindowKeepsContinuations(t *testing.T) {
	fixture := map[string]string{"Mapper.java": "package app; interface Mapper { int updateByExample(String input); }"}
	for i := 0; i < 27; i++ {
		fixture[fmt.Sprintf("Service%02d.java", i)] = fmt.Sprintf("package app; class Service%02d { Mapper mapper; int save(String input) { return mapper.updateByExample(input); } }", i)
	}
	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "callers", Symbol: "app.Mapper.updateByExample"}})
	if out.Complete || len(out.References) != 24 || len(out.Continuations) != 3 {
		t.Fatalf("caller window silently omitted source: %+v", out)
	}
	for _, ref := range out.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	next := r.resolve(context.Background(), f, out.Continuations)
	if !next.Complete || len(next.References) != 3 {
		t.Fatalf("caller overflow could not be read via exact continuation: %+v", next)
	}
}
