package ai

// Regression cases recorded on 2026-10-11 (formerly storage_evidence_1011_test.go).

import (
	"strings"
	"testing"
)

func TestStorageMongooseUpdateRequiresExactExecutableWriteNode(t *testing.T) {
	for _, operation := range []string{"findOneAndUpdate", "findByIdAndUpdate", "findOneAndReplace", "replaceOne", "bulkWrite"} {
		t.Run(operation, func(t *testing.T) {
			write := "await UserPassword." + operation + "({ user: id }, { resetToken: token });"
			f := FindingInput{FilePath: "AdminPassword.js", LineNumber: 21, CWE: "CWE-312", Title: "密码重置令牌明文存储", CodeSnippet: "resetToken: String", RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "resetPassword.js", Line: 69, EndLine: 71, Code: "const token = generateToken();\n" + write + "\nreturn result;"}}}}
			d := findingVerificationDecision{VerificationStatus: "confirmed", DangerousCall: "proven", DefenseEffectiveness: "absent", ChainNodes: []FindingChainNode{{Role: "sink", FilePath: "resetPassword.js", Line: 70, Evidence: write}}}
			if !storageDecisionHasWrite(f, d) || evidenceRecoveryNeeded(f, d) {
				t.Fatal("source-bound mongoose write was incorrectly treated as a declaration")
			}
			for _, change := range []string{"wrong_line", "wrong_path", "propagation_role", "quoted_source", "comment_source"} {
				t.Run(change, func(t *testing.T) {
					bad := d
					bad.ChainNodes = append([]FindingChainNode(nil), d.ChainNodes...)
					candidate := f
					refs := *f.RepositoryEvidence
					refs.References = append([]RepositorySourceReference(nil), refs.References...)
					candidate.RepositoryEvidence = &refs
					switch change {
					case "wrong_line":
						bad.ChainNodes[0].Line--
					case "wrong_path":
						bad.ChainNodes[0].FilePath = "other/resetPassword.js"
					case "propagation_role":
						bad.ChainNodes[0].Role = "propagation"
					case "quoted_source":
						refs.References[0].Code = "const token = generateToken();\nconst documentation = `" + write + "`;\nreturn result;"
					case "comment_source":
						refs.References[0].Code = "/*\n" + write + "\n*/"
					}
					if storageDecisionHasWrite(candidate, bad) || !evidenceRecoveryNeeded(candidate, bad) {
						t.Fatal("invalid mongoose evidence bypassed exact executable write contract")
					}
				})
			}
		})
	}
}

func TestStorageMongooseMultilineWriteUsesOriginalStartingLine(t *testing.T) {
	write := "await UserPassword.findOneAndUpdate(\n  { user: id },\n  { resetToken: token }\n).exec();"
	f := FindingInput{FilePath: "AdminPassword.js", CWE: "CWE-312", RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "resetPassword.js", Line: 68, EndLine: 73, Code: "const token = generateToken();\n" + write + "\nreturn result;"}}}}
	d := findingVerificationDecision{ChainNodes: []FindingChainNode{{Role: "effect", FilePath: "resetPassword.js", Line: 69, Evidence: write}}}
	if !storageDecisionHasWrite(f, d) {
		t.Fatal("actual multiline findOneAndUpdate write was lost")
	}
	d.ChainNodes[0].Line = 71
	d.ChainNodes[0].Evidence = "{ resetToken: token }"
	if storageDecisionHasWrite(f, d) {
		t.Fatal("a resetToken property alone was accepted as a write")
	}
}

func TestStorageMongooseReadAndQuotedCallsDoNotSatisfyWrite(t *testing.T) {
	for _, code := range []string{
		"await UserPassword.findOne({ user: id });",
		"await UserPassword.findById(id);",
		"resetToken: String",
		"// await UserPassword.findOneAndUpdate({ user: id }, { resetToken: token });",
		"const help = 'UserPassword.findOneAndUpdate()';",
		"const fn = UserPassword.findOneAndUpdate;",
	} {
		if storageExecutableWrite(code) {
			t.Fatalf("read/field/example incorrectly classified as a write: %s", code)
		}
	}
	// Seeing a legitimate API only means that a write exists. It cannot fill
	// unrelated facets or prove that the sensitive value is stored untransformed.
	f := FindingInput{FilePath: "resetPassword.js", LineNumber: 1, CWE: "CWE-312", CodeSnippet: "await UserPassword.findOneAndUpdate({user:id}, {resetToken: encrypt(token)});"}
	d := findingVerificationDecision{VerificationStatus: "confirmed", DangerousCall: "unknown", DefenseEffectiveness: "unknown", ChainNodes: []FindingChainNode{{Role: "commit", FilePath: f.FilePath, Line: 1, Evidence: f.CodeSnippet}}}
	if !storageDecisionHasWrite(f, d) || !evidenceRecoveryNeeded(f, d) {
		t.Fatal("write API filled missing sensitive-value/transform verification")
	}
	if !strings.Contains(strings.Join(verificationRepairErrors(f, d), " "), "dangerous_call") {
		t.Fatal("unknown dangerous operation was not retained as a verification error")
	}
}
