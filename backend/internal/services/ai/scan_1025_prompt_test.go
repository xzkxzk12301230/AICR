package ai

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestScan1025PromptDropsStorageHashesWithoutDroppingEvidence(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "Service.php", Line: 9, EndLine: 10, Code: "checkOwner();\nwrite();"}
	packet := BusinessChainPacket{References: []RepositorySourceReference{ref}, Summaries: []FunctionSecuritySummary{{ID: "Service#write", SourceHash: strings.Repeat("a", 64)}}, Gaps: []string{"external_fact"}}
	manifest := businessChainSourceManifest(packet.References)
	review := &BusinessChainLookupReview{CurrentSource: manifest, Provided: manifest, RequestedAgain: manifest, OmittedSource: manifest, Missing: []string{"source_unavailable:Other.php"}, RequestStatuses: []EvidenceRequestStatus{{Status: "failed"}}, Reconcile: true}
	before, _ := json.Marshal([]interface{}{packet, review})
	view, reduced := businessChainPromptPacket(packet), businessChainPromptReview(review)
	after, _ := json.Marshal([]interface{}{view, reduced})
	if len(after) >= len(before)-200 || !reflect.DeepEqual(view.References, packet.References) || !reflect.DeepEqual(reduced.RequestStatuses, review.RequestStatuses) || !reflect.DeepEqual(reduced.Missing, review.Missing) || !reduced.Reconcile {
		t.Fatal("storage metadata reduction dropped evidence, status or gaps")
	}
	for _, m := range [][]BusinessChainSourceAvailability{reduced.CurrentSource, reduced.Provided, reduced.RequestedAgain, reduced.OmittedSource} {
		if len(m) != 1 || m[0].FilePath != ref.FilePath || m[0].Line != 9 || m[0].EndLine != 10 {
			t.Fatal("source availability coordinates lost")
		}
	}
	unchanged, _ := json.Marshal([]interface{}{packet, review})
	if string(before) != string(unchanged) {
		t.Fatal("prompt optimization changed durable checkpoint")
	}
	messages := businessChainMessagesWithLookupReview(BusinessChainJob{ID: "job"}, packet, nil, nil, nil, 100000, review)
	if !strings.Contains(messages[1].Content, sourceEvidenceID(ref)) || !strings.Contains(messages[1].Content, "9 | checkOwner();") || !strings.Contains(messages[1].Content, "source_unavailable:Other.php") {
		t.Fatal("model lost evidence IDs, source or unresolved gaps")
	}
	if strings.Contains(messages[1].Content, strings.Repeat("a", 64)) {
		t.Fatal("storage hash still sent")
	}
}

func TestScan1025CandidateDoesNotSpendRoundsOnAlreadyReadPages(t *testing.T) {
	f := recoveryCandidate()
	code := "read();\nauthorize();\nwrite();\nreturn;"
	f.RepositoryEvidence = &RepositoryEvidence{Complete: true, References: []RepositorySourceReference{{FilePath: "Policy.java", Line: 1, EndLine: 4, Code: code}}}
	request := EvidenceRequest{Kind: "source", FilePath: "Policy.java", Line: 2, EndLine: 3}
	d := findingVerificationDecision{VerificationStatus: "needs_review", EvidenceRequests: []EvidenceRequest{request}}
	llm := &recoveryLLM{replies: []string{blindJSON(t, d)}}
	lookups := 0
	input := AgentInput{ResolveFindingEvidence: func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{FilePath: "Policy.java", Line: 2, EndLine: 3, Code: "authorize();\nwrite();"}}}
	}}
	got, decision, _, err := recoverVerificationEvidence(context.Background(), recoveryAdapter(llm), input, f, d, AgentAnalyzer, f)
	if err != nil || lookups != 2 || len(llm.prompts) != 1 || got.EvidenceRecovery.StopReason != "no_new_evidence" || !got.EvidenceRecovery.Blocked || decision.VerificationStatus != "needs_review" {
		t.Fatalf("already-read pages consumed rounds or generated a verdict: err=%v lookups=%d calls=%d trace=%+v", err, lookups, len(llm.prompts), got.EvidenceRecovery)
	}
	for _, step := range got.EvidenceRecovery.Steps {
		if step.AddedReferences != 0 {
			t.Fatal("duplicate source reported as new")
		}
	}
}
