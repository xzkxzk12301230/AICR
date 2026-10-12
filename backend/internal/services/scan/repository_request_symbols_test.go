package scan

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestRepositoryRequestSymbolsSplitOnlyBetweenDeclarations(t *testing.T) {
	for _, tc := range []struct {
		symbol string
		count  int
		valid  bool
	}{
		{"Keystore#loadKeystore,Keystore#loadKey", 2, true},
		{"Keystore#loadKeystore(char[]), Keystore#loadKey(KeyStore,String,char[])", 2, true},
		{"Keystore#load(java.util.Map<String, Integer>,char[])", 1, true},
		{"Keystore#loadKeystore(char[]", 1, false},
		{"Keystore#loadKeystore,", 1, false},
		{"", 1, true},
	} {
		parts, valid := splitEvidenceRequestSymbols(tc.symbol)
		if valid != tc.valid || len(parts) != tc.count {
			t.Fatalf("unsafe declaration split for %q: parts=%v valid=%t", tc.symbol, parts, valid)
		}
	}
}

func TestRepositoryRequestSymbolsCasefoldOnlyUniqueHostSpelling(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"TenantConfig.java": `class TenantConfig {
  void paginationInterceptor() {}
  void inspect(char[] input) {}
  void INSPECT(String input) {}
}`})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"TenantConfig#paginationInterceptor", "tenantconfig#paginationinterceptor"} {
		got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", Symbol: symbol}})
		if len(missing) != 0 || got[0].Symbol != semanticMethodNamed(t, index, "TenantConfig", "paginationInterceptor").id {
			t.Fatalf("unique host declaration spelling was lost: got=%v missing=%v", got, missing)
		}
	}
	got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", Symbol: "TenantConfig#inspect(char[])"}})
	if len(missing) != 0 || got[0].Symbol != semanticMethodNamed(t, index, "TenantConfig", "inspect").id {
		t.Fatalf("exact declaration lost priority to a casefold collision: got=%v missing=%v", got, missing)
	}
	q := ai.EvidenceRequest{Kind: "service_callee", Symbol: "tenantconfig#InSpEcT(char[])"}
	got, missing, _ = r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{q})
	if len(missing) != 1 || got[0] != q || !strings.HasPrefix(missing[0], "ambiguous_java_declaration:") {
		t.Fatalf("casefold collision picked an arbitrary spelling: got=%v missing=%v", got, missing)
	}
}

func TestRepositoryRequestSymbolsBroadBareNameRemainsInventoryRetrieval(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"ConfigA.java": "class ConfigA { void inspect() {} }",
		"ConfigB.java": "class ConfigB { void inspect() {} }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	q := ai.EvidenceRequest{Kind: "service_callee", Symbol: "inspect"}
	got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{q})
	if len(missing) != 0 || len(got) != 1 || got[0] != q {
		t.Fatalf("broad declaration request was certified as a unique binding: got=%v missing=%v", got, missing)
	}
	result := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
	if !result.Complete || len(result.References) != 2 {
		t.Fatalf("broad selected declarations were starved by helper diagnostics: %+v", result)
	}
}

func TestRepositoryRequestSymbolsDoNotOwnOtherLanguageSymbols(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"Service.php":       `<?php namespace App; class Service { public function validatePermission() { return true; } }`,
		"Service.java":      "class Service { void inspect() {} }",
		"TenantConfig.java": "class TenantConfig { void paginationInterceptor() {} }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, q := range []ai.EvidenceRequest{
		{Kind: "service_callee", FilePath: "Service.php", Symbol: `App\Service#validatePermission`},
		{Kind: "service_callee", Symbol: `App\Service#validatePermission`},
		{Kind: "service_callee", Symbol: "Service#validatePermission"},
		{Kind: "policy", Symbol: "Gate#ability"},
		{Kind: "policy", Symbol: "can:vault-editor,vault"},
		{Kind: "source", FilePath: "Service.php", Symbol: "$this->validatePermission()", Line: 1},
		{Kind: "source", FilePath: "TenantConfig.java", Symbol: "TenantConfig.java"},
		{Kind: "model_scope", FilePath: "TenantConfig.java", Symbol: "TenantConfig"},
		{Kind: "source", FilePath: "TenantConfig.java", Symbol: "someConfigurationField", Line: 1},
	} {
		got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{q})
		if len(missing) != 0 || len(got) != 1 || got[0] != q {
			t.Fatalf("Java helper blocked existing language/config scope: q=%v got=%v missing=%v", q, got, missing)
		}
	}
	q := ai.EvidenceRequest{Kind: "source", FilePath: "TenantConfig.java", Symbol: "TenantConfig#unknown(char[])", Line: 1}
	got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{q})
	if len(missing) != 1 || got[0] != q {
		t.Fatalf("explicit unknown Java callable lost its unresolved target: got=%v missing=%v", got, missing)
	}
}

func TestRepositoryRequestSymbolsDeferNavigationAndUnindexedDeclarations(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/Controller.java": `class Controller { Service service; String entry(String name) { return service.search(name); } }`,
		"erp/src/Service.java":    `class Service { String search(String name) { return name; } }`,
		"erp/src/TenantConfig.java": `class TenantConfig {
  Object build() { return new Object() {
    public boolean doTableFilter(String name) { return name.equals("public"); }
  }; }
}`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, request := range []ai.EvidenceRequest{
		{Kind: "service_callee", Symbol: "search", FilePath: "erp/src/Controller.java"},
		{Kind: "service_callee", Symbol: "service.search", FilePath: "erp/src/Controller.java"},
		{Kind: "service_callee", Symbol: "Service", FilePath: "guessed/Service.java"},
		{Kind: "service_callee", Symbol: "doTableFilter", FilePath: "erp/src/TenantConfig.java"},
	} {
		got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{request})
		if len(missing) != 0 || len(got) != 1 || got[0] != request {
			t.Fatalf("navigation or unindexed source acquired a premature Java binding failure: request=%v got=%v missing=%v", request, got, missing)
		}
	}
}

func TestRepositoryRequestSymbolsBindKeystoreExactSignatureAndList(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Keystore.java": `package secure;
import java.security.KeyStore;
class Keystore {
  static KeyStore loadKeystore(char[] password) { return null; }
  static Object loadKey(KeyStore store, String alias, char[] password) { return null; }
}`})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"Keystore#loadKeystore(char[])", "secure.Keystore.loadKeystore(char[])", "Keystore::loadKeystore(char[])"} {
		request := ai.EvidenceRequest{Kind: "service_callee", FilePath: "Keystore.java", Symbol: symbol, Line: 99}
		got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{request})
		want := semanticMethodNamed(t, index, "secure.Keystore", "loadKeystore")
		if len(got) != 1 || len(missing) != 0 || got[0].Symbol != want.id || got[0].FilePath != "Keystore.java" || got[0].Line != 0 || got[0].EndLine != 0 || request.Symbol != symbol {
			t.Fatalf("exact char[] declaration was not bound without mutating input: got=%v missing=%v", got, missing)
		}
	}
	got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", FilePath: "Keystore.java", Symbol: "Keystore#loadKeystore,Keystore#loadKey"}})
	if len(got) != 2 || len(missing) != 0 || got[0].Symbol != semanticMethodNamed(t, index, "secure.Keystore", "loadKeystore").id || got[1].Symbol != semanticMethodNamed(t, index, "secure.Keystore", "loadKey").id {
		t.Fatalf("distinct requested methods were swallowed: got=%v missing=%v", got, missing)
	}
	got, missing, _ = r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", Symbol: "Keystore#loadKey(java.security.KeyStore,java.lang.String,char[])"}})
	if len(missing) != 0 || got[0].Symbol != semanticMethodNamed(t, index, "secure.Keystore", "loadKey").id {
		method := semanticMethodNamed(t, index, "secure.Keystore", "loadKey")
		t.Fatalf("exact qualified parameter types did not bind: got=%v missing=%v params=%+v imports=%v", got, missing, method.params, method.class.source.imports)
	}
}

func TestRepositoryRequestSymbolsNeverChooseAmbiguousOverload(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Keystore.java": `class Keystore {
  void loadKeystore(char password) {}
  void loadKeystore(char[] password) {}
  void loadKeystore(String password) {}
  void legacy(char password[]) {}
}`})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, symbol := range []string{"Keystore#loadKeystore", "Keystore#loadKeystore(int[])", "Keystore#legacy(char)"} {
		got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", Symbol: symbol, FilePath: "Keystore.java"}})
		if len(got) != 1 || got[0].Symbol != symbol || len(missing) != 1 {
			t.Fatalf("ambiguous or wrong parameter type picked an overload: got=%v missing=%v", got, missing)
		}
	}
	for _, symbol := range []string{"Keystore#loadKeystore(char[])", "Keystore#loadKeystore(char)", "Keystore#legacy(char[])"} {
		got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", Symbol: symbol, FilePath: "Keystore.java"}})
		if len(missing) != 0 || len(got) != 1 || !strings.Contains(got[0].Symbol, "@Keystore.java:") {
			t.Fatalf("exact overload was not selected: got=%v missing=%v", got, missing)
		}
	}
}

func TestRepositoryRequestSymbolsPreserveGenericShapeAndVarargs(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Keystore.java": `import java.util.Map;
class Keystore {
  void load(Map<String, Integer> options, char[] password) {}
  void use(String... names) {}
}`})
	r := newRepositoryEvidenceResolver(root, files, index)
	got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", FilePath: "Keystore.java", Symbol: "Keystore#load(java.util.Map<java.lang.String,java.lang.Integer>,char[]),Keystore#use(String...)"}})
	if len(got) != 2 || len(missing) != 0 || got[0].Symbol != semanticMethodNamed(t, index, "Keystore", "load").id || got[1].Symbol != semanticMethodNamed(t, index, "Keystore", "use").id {
		t.Fatalf("generic comma or varargs broke declaration identity: got=%v missing=%v", got, missing)
	}
	got, missing, _ = r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", FilePath: "Keystore.java", Symbol: "Keystore#load(Map<String,String>,char[])"}})
	if len(missing) != 1 || got[0].Symbol != "Keystore#load(Map<String,String>,char[])" {
		t.Fatalf("different generic declaration shape was certified exact: got=%v missing=%v", got, missing)
	}
}

func TestRepositoryRequestSymbolsRespectSelectedClassAndPath(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"moduleA/Keystore.java": "package secure; class Keystore { void loadKeystore(char[] password) {} }",
		"moduleB/Keystore.java": "package secure; class Keystore { void loadKeystore(char[] password) {} }",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	symbol := "secure.Keystore#loadKeystore(char[])"
	got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", Symbol: symbol}})
	if len(missing) != 1 || got[0].Symbol != symbol {
		t.Fatalf("duplicate qualified classes bound globally: got=%v missing=%v", got, missing)
	}
	got, missing, _ = r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "service_callee", Symbol: symbol, FilePath: "moduleA/Keystore.java"}})
	if len(missing) != 0 || got[0].FilePath != "moduleA/Keystore.java" || !strings.Contains(got[0].Symbol, "@moduleA/Keystore.java:") {
		t.Fatalf("exact selected class path was not honored: got=%v missing=%v", got, missing)
	}
	r = newRepositoryEvidenceResolver(root, []string{filepath.Join(root, "moduleA", "Keystore.java")}, index)
	request := ai.EvidenceRequest{Kind: "service_callee", Symbol: symbol, FilePath: "moduleB/Keystore.java"}
	got, missing, _ = r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{request})
	if len(missing) != 1 || got[0] != request {
		t.Fatalf("index-owned but unselected source was used or redirected: got=%v missing=%v", got, missing)
	}
}

func TestRepositoryRequestSymbolsKeepUnknownTargetsAndContinuationScope(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Keystore.java": "class Keystore { void loadKeystore(char[] password) {} }"})
	r := newRepositoryEvidenceResolver(root, files, index)
	got, missing, _ := r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{{Kind: "source", FilePath: "Keystore.java", Symbol: "Keystore#loadKeystore,Keystore#missing", Line: 1}})
	if len(got) != 2 || !strings.Contains(got[0].Symbol, "@Keystore.java:") || got[1].Symbol != "Keystore#missing" || len(missing) != 1 || !strings.Contains(missing[0], "Keystore#missing") {
		t.Fatalf("successful sibling target swallowed an unresolved method: got=%v missing=%v", got, missing)
	}
	for _, symbol := range []string{"Keystore#loadKeystore(char[])", "Keystore#loadKeystore,Keystore#missing", "Keystore#malformed("} {
		request := ai.EvidenceRequest{Kind: "source", FilePath: "Keystore.java", Symbol: symbol, Line: 2, EndLine: 4}
		got, missing, _ = r.normalizeEvidenceRequestSymbols([]ai.EvidenceRequest{request})
		if len(missing) != 0 || len(got) != 1 || got[0] != request {
			t.Fatalf("host continuation was rebound to the method head: got=%v missing=%v", got, missing)
		}
	}
}
