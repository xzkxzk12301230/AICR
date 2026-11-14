package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestMapperXMLQualifiedStatementRequests(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"mapper.xml": `<mapper namespace="com.app.ItemMapper"><select id="find">SELECT * FROM items WHERE id = #{id}</select></mapper>`,
		"other.xml":  `<mapper namespace="com.other.OtherMapper"><select id="find">SELECT * FROM secret</select></mapper>`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"com.app.ItemMapper.find", "ItemMapper#find", "ItemMapper::find", "com.app.ItemMapper#find"} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "mapper_query", FilePath: "mapper.xml", Symbol: symbol}})
		if !out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Code, "FROM items") {
			t.Fatalf("statement %s was not resolved: %+v", symbol, out)
		}
	}
	for _, symbol := range []string{"com.other.ItemMapper.find", "OtherMapper.find", "ItemMapper.find(String)"} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "mapper_query", FilePath: "mapper.xml", Symbol: symbol}})
		if out.Complete {
			t.Fatalf("wrong namespace or unsupported signature was accepted: %s", symbol)
		}
	}
}

func TestJavaQualifiedCallerRequestAndStalledDeclaration(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"UnitMapper.java":  "package app; interface UnitMapper { int updateByExample(String value); }",
		"UnitService.java": "package app; class UnitService {\n UnitMapper mapper;\n int save(String input) { return mapper.updateByExample(input); }\n int helper(String input) { return save(input); }\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"callers of UnitMapper.updateByExample", "app.UnitMapper.updateByExample callers"} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: "UnitMapper.java", Symbol: symbol}})
		if !out.Complete || len(out.References) != 1 || !strings.Contains(out.References[0].Code, "mapper.updateByExample(input)") {
			t.Fatalf("qualified caller search failed: %s %+v", symbol, out)
		}
	}
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	q := []ai.EvidenceRequest{{Kind: "source", FilePath: "UnitService.java", Symbol: "save"}}
	first := r.resolve(context.Background(), f, q)
	for _, ref := range first.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	again := r.resolve(context.Background(), f, q)
	found := false
	for _, ref := range again.References {
		found = found || ref.Kind == "symbol_reference_source" && strings.Contains(ref.Code, "return save(input)")
	}
	if !found {
		t.Fatalf("same-file Java caller hidden by stalled declaration lookup: %+v", again)
	}
}

func TestRequestedPagesRestoreMoreThanFourPreviouslySeenPages(t *testing.T) {
	code := strings.Repeat("// source\n", 509) + "const tail = 1;"
	root, files, index := semanticFixture(t, map[string]string{"source.js": code})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	q := []ai.EvidenceRequest{{Kind: "source", FilePath: "source.js", Line: 1, EndLine: 510}}
	for i := 0; i < 2; i++ {
		out := r.resolve(context.Background(), f, q)
		for _, ref := range out.References {
			f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
		}
	}
	out := r.resolve(context.Background(), f, q)
	if !out.Complete || len(out.References) != 0 || len(out.RequestedReferences) != 9 || out.RequestedReferences[8].EndLine != 510 {
		t.Fatalf("historically seen tail omitted from current request: %+v", out)
	}
}

func TestSeenPageOverflowRetainsExactTailRequest(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"source.js": strings.Repeat("// source\n", 1499) + "const tail = 1;"})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	q := []ai.EvidenceRequest{{Kind: "source", FilePath: "source.js", Line: 1, EndLine: 1500}}
	for i := 0; i < 4; i++ {
		out := r.resolve(context.Background(), f, q)
		for _, ref := range out.References {
			f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
		}
	}
	out := r.resolve(context.Background(), f, q)
	tail := false
	for _, pending := range out.Continuations {
		tail = tail || pending.FilePath == "source.js" && pending.Line == 1441 && pending.EndLine == 1500
	}
	if out.Complete || len(out.RequestedReferences) != 24 || !tail {
		t.Fatalf("seen source beyond the window was silently dropped: %+v", out)
	}
}

func TestLookupWindowOverflowKeepsExactContinuation(t *testing.T) {
	sources := map[string]string{}
	var requests []ai.EvidenceRequest
	for i := 0; i < 25; i++ {
		path := fmt.Sprintf("file%02d.js", i)
		sources[path] = "const value = 1;"
		requests = append(requests, ai.EvidenceRequest{Kind: "source", FilePath: path, Line: 1, EndLine: 1})
	}
	root, files, index := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	for _, seen := range []bool{false, true} {
		if seen {
			for _, q := range requests {
				out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
				for _, ref := range out.References {
					f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
				}
			}
		}
		out := r.resolve(context.Background(), f, requests)
		if out.Complete || len(out.Continuations) != 1 || out.Continuations[0] != requests[24] {
			t.Fatalf("window silently dropped an exact request (seen=%v): %+v", seen, out)
		}
	}
}

func TestExplicitPropertyAndConstantEvidence(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"BaseService.php":        "<?php\nnamespace App;\nclass BaseService {\n protected array $permissionDependencies = [\n 'vault_id',\n ];\n public function execute() { $permissionDependencies = ['fake']; }\n}",
		"BusinessConstants.java": "package app;\nclass BusinessConstants {\n public static final String DEFAULT_MANAGER = \"admin\";\n void run() { String localOnly = \"x\"; }\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, q := range []ai.EvidenceRequest{
		{Kind: "source", FilePath: "BaseService.php", Symbol: "BaseService::$permissionDependencies"},
		{Kind: "source", FilePath: "BaseService.php", Symbol: "App\\BaseService#permissionDependencies"},
		{Kind: "policy", FilePath: "BusinessConstants.java", Symbol: "DEFAULT_MANAGER"},
		{Kind: "source", FilePath: "BusinessConstants.java", Symbol: "BusinessConstants.DEFAULT_MANAGER"},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
		if !out.Complete || len(out.References) != 1 || out.References[0].Kind != "requested_member" || strings.Contains(out.References[0].Code, "fake") {
			t.Fatalf("member source unresolved or local shadow selected: %+v %+v", q, out)
		}
	}
	for _, symbol := range []string{"Other.DEFAULT_MANAGER", "localOnly", "invented"} {
		q := ai.EvidenceRequest{Kind: "source", FilePath: "BusinessConstants.java", Symbol: symbol}
		if refs := r.memberDeclarationEvidence(q); len(refs) != 0 {
			t.Fatalf("non-member satisfied as field: %s %+v", symbol, refs)
		}
	}
}

func TestUnknownMethodProvidesActualDeclarationInventoryWithoutClosingGap(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"CreateJournal.php": "<?php class CreateJournal { public function execute() { return saveJournal(); } }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: "CreateJournal.php", Symbol: "__invoke"}})
	if out.Complete || len(out.Missing) == 0 || len(out.References) == 0 || !strings.Contains(strings.Join(out.Feedback, "\n"), "execute") {
		t.Fatalf("missing method either hid alternatives or was falsely resolved: %+v", out)
	}
}

func TestBusinessChainDoesNotExecuteControllerTemplatesInSQLSeedData(t *testing.T) {
	controller := "class Orders {\n @PostMapping(\"/remove\")\n public void remove(@RequestParam String id) {\n database.write(id);\n }\n}\n"
	root, files, index := semanticFixture(t, map[string]string{
		"Orders.java": controller,
		"db/init.sql": "CREATE TABLE templates(id INT, code TEXT);\nINSERT INTO templates VALUES (1, '\n" + controller + "');\n",
		"app.yml":     "generator: |\n" + controller,
	})
	x := buildBusinessChainIndex(context.Background(), root, files, index)
	if len(x.jobs) != 1 || x.jobs[0].Entry.FilePath != "Orders.java" {
		t.Fatalf("stored template became an executable business chain: %+v", x.jobs)
	}
	for _, path := range []string{"db/init.sql", "app.yml"} {
		out := x.resolver.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "source", FilePath: path}})
		if !out.Complete || len(out.References) == 0 || !strings.Contains(out.References[0].Code, "database.write") {
			t.Fatalf("configuration source was removed from evidence coverage: %s %+v", path, out)
		}
	}
}
