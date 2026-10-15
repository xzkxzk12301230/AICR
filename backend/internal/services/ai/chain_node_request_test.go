package ai

import (
	"context"
	"strings"
	"testing"
)

// 2026-10-14 idurar emailVerfication.js:20: the blind judge confirmed with a
// source node at updateProfile.js:24, which it was never given and did not
// request. The contract voided the node and recovery ended after one round.
func TestBlindVerdictCitingUnsuppliedSourceFetchesIt(t *testing.T) {
	// Before the judge cites the location: no verdict yet, or a confirmed
	// verdict whose field repair already spent the free re-evaluation.
	_, fieldsMissing := blindSQLFixture()
	fieldsMissing.ExternalControllability = "unknown"
	for name, first := range map[string]findingVerificationDecision{
		"undecided":      {VerificationStatus: "needs_review"},
		"field repaired": fieldsMissing,
	} {
		t.Run(name, func(t *testing.T) { verifyCitedSourceIsFetched(t, first) })
	}
}

func verifyCitedSourceIsFetched(t *testing.T, first findingVerificationDecision) {
	f, verdict := blindSQLFixture()
	f.RepositoryEvidence.References[0].Code = "String id = input;\nreturn jdbcTemplate.queryForList(\"SELECT * FROM users WHERE id=\" + id);"
	verdict.ChainNodes = []FindingChainNode{
		{Role: "source", Name: "id", FilePath: "src/Controller.java", Line: 5, Evidence: `return dao.find(request.getParameter("id"));`},
		{Role: "sink", Name: "jdbcTemplate.queryForList", FilePath: "src/Dao.java", Line: 11, Evidence: `return jdbcTemplate.queryForList("SELECT * FROM users WHERE id=" + id);`},
	}
	reply := blindJSON(t, verdict)
	llm := &recoveryLLM{replies: []string{reply, reply, reply, reply}}
	var requested []string
	input := AgentInput{ResolveFindingEvidence: func(_ context.Context, _ FindingInput, requests []EvidenceRequest) EvidenceLookupResult {
		var refs []RepositorySourceReference
		for _, q := range requests {
			requested = append(requested, q.FilePath)
			if q.FilePath == "src/Controller.java" {
				refs = append(refs, RepositorySourceReference{Kind: "requested_method", FilePath: "src/Controller.java", Line: 4, EndLine: 6, Code: "public List find(HttpServletRequest request) {\n    return dao.find(request.getParameter(\"id\"));\n}"})
			}
		}
		return EvidenceLookupResult{Complete: true, References: refs}
	}}
	out, d, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, first, AgentConfirmer)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(requested, ","), "src/Controller.java") {
		t.Fatalf("the location the verdict cited was never fetched: %v", requested)
	}
	if d.VerificationStatus != "confirmed" || out.EvidenceRecovery.Blocked || out.EvidenceRecovery.StopReason != "decision_reached" {
		t.Fatalf("the verdict did not bind once its cited source was supplied: %q %#v", d.VerificationStatus, out.EvidenceRecovery)
	}

	// Locations already supplied are not requested again.
	if got := unsuppliedChainNodeRequests(out, d); len(got) != 0 {
		t.Fatalf("a supplied node location was requested: %+v", got)
	}
}
