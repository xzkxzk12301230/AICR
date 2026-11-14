package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestCompleteFunctionHeaderWithAnnotations(t *testing.T) {
	cases := []struct {
		name   string
		header string
		expect bool
	}{
		{
			name:   "Transactional annotation with rollbackFor class",
			header: `@Transactional(value = "default", rollbackFor = Exception.class) public void doSomething()`,
			expect: true,
		},
		{
			name:   "RequestMapping with params and defaultValue",
			header: `@RequestMapping(value = "/api/v1/test", method = RequestMethod.POST) public ResponseEntity<String> testEndpoint(@RequestParam(value = "foo", defaultValue = "bar") String foo)`,
			expect: true,
		},
		{
			name:   "Class declaration rejected",
			header: `public class MD5`,
			expect: false,
		},
		{
			name:   "Control statement rejected",
			header: `if (value == null)`,
			expect: false,
		},
		{
			name:   "Assignment statement rejected",
			header: `String x = doSomething()`,
			expect: false,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := completeFunctionHeader(c.header)
			if got != c.expect {
				t.Fatalf("completeFunctionHeader(%q) = %v; want %v", c.header, got, c.expect)
			}
		})
	}
}

func TestInjectRemediationAuthContext(t *testing.T) {
	tempDir := t.TempDir()
	authFile := filepath.Join(tempDir, "UserBusinessService.java")
	_ = os.WriteFile(authFile, []byte("public interface UserBusinessService { boolean checkRole(); }"), 0644)
	otherFile := filepath.Join(tempDir, "PaymentHelper.java")
	_ = os.WriteFile(otherFile, []byte("public class PaymentHelper {}"), 0644)

	// Auth finding should pick up UserBusinessService
	authFinding := models.Finding{
		CWE:      "CWE-284",
		FilePath: "controllers/UserController.java",
	}
	evidence := injectRemediationAuthContext(tempDir, authFinding, nil)
	if evidence == nil || len(evidence.References) == 0 {
		t.Fatalf("expected injected auth context references, got empty")
	}
	found := false
	for _, ref := range evidence.References {
		if filepath.Base(ref.FilePath) == "UserBusinessService.java" && ref.Kind == "targeted_remediation_auth_context" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected UserBusinessService.java to be injected into auth context")
	}

	// Non-auth finding should not inject
	nonAuthFinding := models.Finding{
		CWE:      "CWE-79",
		FilePath: "controllers/XssController.java",
	}
	evidence2 := injectRemediationAuthContext(tempDir, nonAuthFinding, nil)
	if evidence2 != nil && len(evidence2.References) > 0 {
		t.Fatalf("expected no injected references for XSS finding, got %d", len(evidence2.References))
	}
}

func TestGenerateFindingRemediationTemplateNotApplicable(t *testing.T) {
	finding := models.Finding{
		FilePath:           "webapp/WEB-INF/views/index.jsp",
		VerificationStatus: "confirmed",
	}
	finding.ID = "find-tmpl-1"
	f, res, err := GenerateFindingRemediation(context.Background(), nil, "", finding)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "not_applicable" {
		t.Fatalf("expected not_applicable, got %s", res.Status)
	}
	if f.FixCode != "" {
		t.Fatalf("expected empty FixCode for template file, got %q", f.FixCode)
	}
}
