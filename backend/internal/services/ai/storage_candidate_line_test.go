package ai

import "testing"

// 2026-10-15 idurar storePersist.js:32 (CWE-922): the finding is located at
// the localStorage write, but no chain node repeated it with a sink role.
func TestCandidateLineWriteSatisfiesTheStorageWriteCheck(t *testing.T) {
	persist := FindingInput{CWE: "CWE-922", Title: "客户端会话状态明文持久化于 localStorage", FilePath: "frontend/src/redux/storePersist.js", LineNumber: 32,
		CodeSnippet: "  30 | export const storePersist = {\n  31 |   set: (key, state) => {\n  32 |     window.localStorage.setItem(key, JSON.stringify(state));\n  33 |   },",
		ChainNodes:  []FindingChainNode{{Role: "source", FilePath: "frontend/src/redux/auth/actions.js", Line: 11, Evidence: "const data = await authService.login({ loginData });"}}}
	if CleartextStorageNeedsWriteEvidence(persist) {
		t.Fatal("the write at the candidate's own line was not accepted")
	}

	// A schema field is still no write (idurar AdminPassword.js:21), and a
	// commented-out write never counts.
	field := FindingInput{CWE: "CWE-312", Title: "重置令牌明文存储", FilePath: "backend/src/models/AdminPassword.js", LineNumber: 21,
		CodeSnippet: "  20 |   emailToken: String,\n  21 |   resetToken: String,\n  22 |   emailVerified: {"}
	commented := persist
	commented.CodeSnippet = "  31 |   set: (key, state) => {\n  32 |     // window.localStorage.setItem(key, JSON.stringify(state));\n  33 |   },"
	for name, f := range map[string]FindingInput{"schema field": field, "comment": commented} {
		if !CleartextStorageNeedsWriteEvidence(f) {
			t.Fatalf("%s was accepted as a storage write", name)
		}
	}
}
