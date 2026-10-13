package ai

// Regression cases recorded on 2026-10-10 (formerly blind_source_lines_1010_test.go).

import "testing"

func TestIndependentNodeRequiresExactOriginalLineForEveryRole(t *testing.T) {
	f, d := blindSQLFixture()
	for _, node := range d.ChainNodes {
		if _, _, ok := confirmationNodeSource(f, node); !ok {
			t.Fatalf("original line was rejected: %+v", node)
		}
		for delta := -3; delta <= 3; delta++ {
			if delta == 0 {
				continue
			}
			shifted := node
			shifted.Line += delta
			if _, _, ok := confirmationNodeSource(f, shifted); ok {
				t.Fatalf("quote was relocated from original line %d to claimed line %d", node.Line, shifted.Line)
			}
			if bound := bindIndependentDecisionNodes(f, findingVerificationDecision{ChainNodes: []FindingChainNode{shifted}}); len(bound) != 0 {
				t.Fatal("invalid line was retained with host function context")
			}
		}
	}
}

func TestIndependentNodeMultilineQuoteMustStayInsideContiguousSource(t *testing.T) {
	f := FindingInput{FilePath: "Guard.js", RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{
		{FilePath: "Guard.js", Line: 20, EndLine: 21, Code: "check(actor);\r\nwrite(object);"},
		{FilePath: "Guard.js", Line: 24, EndLine: 24, Code: "commit();"},
	}}}
	node := FindingChainNode{Role: "effect", FilePath: "Guard.js", Line: 20, Evidence: "  check(actor);\r\n  write(object);  "}
	if code, _, ok := confirmationNodeSource(f, node); !ok || code != "check(actor);\nwrite(object);" {
		t.Fatalf("exact multiline original quote was lost: valid=%v code=%q", ok, code)
	}
	for _, invalid := range []FindingChainNode{
		{FilePath: "Guard.js", Line: 21, Evidence: "check(actor);\nwrite(object);"},
		{FilePath: "Guard.js", Line: 21, Evidence: "write(object);\ncommit();"},
		{FilePath: "Guard.js", Line: 22, Evidence: "commit();"},
		{FilePath: "Guard.js", Line: 23, Evidence: "commit();"},
	} {
		if _, _, ok := confirmationNodeSource(f, invalid); ok {
			t.Fatalf("quote crossed source bounds or moved into a gap: %+v", invalid)
		}
	}
}

func TestIndependentSourceComparisonDoesNotRewriteOriginalStatement(t *testing.T) {
	f := FindingInput{RepositoryEvidence: &RepositoryEvidence{References: []RepositorySourceReference{{FilePath: "Guard.js", Line: 9, EndLine: 9, Code: "lineCount = request.getParameter(\"count\");"}}}}
	node := FindingChainNode{FilePath: "Guard.js", Line: 9, Evidence: "Count = request.getParameter(\"count\");"}
	if _, _, ok := confirmationNodeSource(f, node); ok {
		t.Fatal("rewriting original variable name made an invented statement match")
	}
	node.Evidence = "lineCount = request.getParameter(\"count\");"
	if _, _, ok := confirmationNodeSource(f, node); !ok {
		t.Fatal("exact original statement was lost")
	}
}
