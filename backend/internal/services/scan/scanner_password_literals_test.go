package scan

import (
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestBootstrapPasswordHashIsConcreteCredentialEvidence(t *testing.T) {
	for _, code := range []string{`const passwordHash = newAdminPassword.generateHash(salt, 'admin123');`, `const hash = bcrypt.hash('fixed-secret', salt);`, `passwordEncoder.encode("admin")`} {
		f := models.Finding{CWE: "CWE-798", Title: "硬编码默认管理员密码", FunctionCode: code, Description: "sample bootstrap default, deployment must be checked"}
		if !findingSecretHasConcreteExposureEvidence(f) || findingSecretLooksPlaceholder(f) {
			t.Fatalf("fixed password hashing lost: %s", code)
		}
		f.FilePath, f.LineNumber, f.Scanner, f.VerificationStatus = "backend/src/setup/setup.js", 18, "ai_llm", "confirmed"
		if d := evaluateFindingEvidenceContract(f); d.Action != "pass" {
			t.Fatalf("confirmed credential rejected by final gate: %+v", d)
		}
	}
	for _, code := range []string{`newAdminPassword.generateHash(salt, req.body.password)`, `genericHash.generateHash(input, 'sha256')`, `bcrypt.hash(process.env.PASSWORD, salt)`, `// bcrypt.hash('example', salt)`, `const example = "bcrypt.hash('example', salt)";`, `bcrypt.hash('${PASSWORD}', salt)`} {
		if hasLiteralPasswordHashInput(code) {
			t.Fatalf("invented fixed password: %s", code)
		}
	}
}
