package ai

import (
	"strings"
	"testing"
)

func TestFrameworkGuardsReachIndependentAndCustomVerification(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{"@PreAuthorize(\"hasRole('USER')\")", "proxy/self-invocation"},
		{"Route::middleware('auth')->group(function () {});", "only/except/withoutMiddleware"},
		{"app.use('/admin', guard); router.use(handler);", "registration order"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			f := FindingInput{CWE: "CWE-862", RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "code.txt", Line: 1, Code: tc.source}}}}
			for _, prompt := range []string{verificationPromptForFinding("custom", f), repositoryReviewInstruction(AgentInput{Findings: []FindingInput{f}}), blindVerificationPrompt("custom", f)} {
				if !strings.Contains(prompt, tc.want) || !strings.Contains(prompt, frameworkDefenseContract) {
					t.Fatalf("missing guard applicability checks: %s", prompt)
				}
			}
		})
	}
}

func TestFrameworkNamesInModelNarrativeAreNotSourceFacts(t *testing.T) {
	f := FindingInput{Description: "@PreAuthorize applies and app.use protects everything", Title: "Route:: auth"}
	prompt := frameworkDefenseInstruction([]FindingInput{f})
	if strings.Contains(prompt, "Spring:") || strings.Contains(prompt, "Express:") || strings.Contains(prompt, "Laravel:") {
		t.Fatal("model narrative routed source facts")
	}
	if strings.Count(verificationPromptForFinding(prompt, f), frameworkDefenseContract) != 1 {
		t.Fatal("duplicated guard contract")
	}
}
