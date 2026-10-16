package ai

import "testing"

// JavaSecurity application.yml "spring.h2.console.enabled: true" was labelled
// CWE-200, -284, -489 or -16 across four scans; only CWE-16 reached the
// configuration contract, the others stayed pending under taint or logic.
func TestH2ConsoleConfigurationIsIntrinsicWhateverItsCWE(t *testing.T) {
	yml := "   9 |   h2:\n  10 |     console:\n  11 |       enabled: true\n  12 |   jpa:"
	for _, cwe := range []string{"CWE-200", "CWE-284", "CWE-489", "CWE-16"} {
		f := FindingInput{CWE: cwe, Title: "H2 控制台在应用内启用", Category: "访问控制缺陷", FilePath: "session-handling/src/main/resources/application.yml", LineNumber: 11, CodeSnippet: yml}
		if !findingUsesIntrinsicEvidence(f) || findingUsesLogicEvidence(f) {
			t.Fatalf("%s: H2 console configuration left the configuration contract", cwe)
		}
	}
	properties := FindingInput{CWE: "CWE-284", Title: "H2 console enabled", CodeSnippet: "spring.h2.console.enabled=true"}
	if !findingUsesIntrinsicEvidence(properties) {
		t.Fatal("the properties form was not recognized")
	}
	// Disabled, or another access-control finding, keeps its contract.
	disabled := FindingInput{CWE: "CWE-284", Title: "H2 控制台", CodeSnippet: "  h2:\n    console:\n      enabled: false"}
	other := FindingInput{CWE: "CWE-284", Title: "管理接口缺少访问控制", Category: "访问控制缺陷", CodeSnippet: "router.post('/admin/delete', remove)"}
	if findingUsesIntrinsicEvidence(disabled) || findingUsesIntrinsicEvidence(other) {
		t.Fatal("a disabled console or an unrelated access-control finding became a configuration weakness")
	}
}
