package ai

import (
	"context"
	"testing"
)

func TestClassLevelRemediationReplacement(t *testing.T) {
	original := `public class MD5 {
    public static final String ALGORITHM = "MD5";
}`
	replacement := `public class MD5 {
    public static final String ALGORITHM = "SHA-256";
}`
	source := RemediationSource{
		FilePath: "src/main/java/com/example/MD5.java",
		Line:     1,
		EndLine:  3,
		Code:     original,
		Complete: true,
	}

	code, reason := ValidateRemediationReplacement(source, replacement)
	if reason != "" {
		t.Fatalf("expected class replacement to be accepted, got reason: %s", reason)
	}
	if code != replacement {
		t.Fatalf("expected replacement to match, got %s", code)
	}
}

func TestRemediationTemplateResourceNotApplicable(t *testing.T) {
	templates := []string{
		"views/index.jsp",
		"db/migration/001.sql",
		"components/UserCard.vue",
		".yarnrc",
		"views/layout.html",
	}

	for _, path := range templates {
		source := RemediationSource{
			FilePath: path,
			Line:     1,
			EndLine:  10,
			Code:     "<div>Hello</div>",
			Complete: true,
		}
		finding := FindingInput{
			CandidateID:        "cand-tmpl-1",
			FilePath:           path,
			LineNumber:         5,
			Scanner:            "semgrep",
			VerificationStatus: "confirmed",
		}
		result, err := GenerateFindingRemediation(context.Background(), nil, finding, source)
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", path, err)
		}
		if result.Status != "not_applicable" {
			t.Fatalf("expected not_applicable for %s, got status %s", path, result.Status)
		}
	}
}
