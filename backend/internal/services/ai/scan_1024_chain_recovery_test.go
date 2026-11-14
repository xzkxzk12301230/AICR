package ai

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestScan1024DiscoveryAbsenceRequiresEveryHostRequest(t *testing.T) {
	request := EvidenceRequest{Kind: "search_files", FilePath: "app/Observers", Symbol: "JournalObserver"}
	missing := []string{"inventory_not_found", "source_not_in_scan:app/Observers"}
	base := func() EvidenceLookupResult {
		return EvidenceLookupResult{Missing: append([]string(nil), missing...), RequestStatuses: []EvidenceRequestStatus{{Request: request, Status: "not_found", Missing: append([]string(nil), missing...)}}}
	}
	files, ok := sourceNotInScanLookupOnly([]EvidenceRequest{request}, base())
	if !ok || len(files) != 1 || files[0] != request.FilePath {
		t.Fatalf("verified absent discovery was treated as a second retrieval gap: %v %v", files, ok)
	}
	for _, mode := range []string{"missing_status", "wrong_request", "mixed_error", "unverified_inventory", "partial", "targets", "continuation", "new_source", "supplied_source", "complete", "second_request"} {
		t.Run(mode, func(t *testing.T) {
			lookup := base()
			requests := []EvidenceRequest{request}
			switch mode {
			case "missing_status":
				lookup.RequestStatuses = nil
			case "wrong_request":
				lookup.RequestStatuses[0].Request.Symbol = "OtherObserver"
			case "mixed_error":
				lookup.Missing = append(lookup.Missing, "local_lookup_unresolved:source:Other:app/Other.php")
			case "unverified_inventory":
				lookup.RequestStatuses[0].Missing = []string{"source_not_in_scan:app/Observers"}
			case "partial":
				lookup.RequestStatuses[0].Status = "partial"
			case "targets":
				lookup.RequestStatuses[0].Targets = []EvidenceRequest{{Kind: "source", FilePath: "app/Other.php"}}
			case "continuation":
				lookup.Continuations = []EvidenceRequest{{Kind: "source", FilePath: "entry.php", Line: 2}}
			case "new_source":
				lookup.References = []RepositorySourceReference{{FilePath: "app/Other.php", Line: 1, Code: "read();"}}
			case "supplied_source":
				lookup.RequestedReferences = []RepositorySourceReference{{FilePath: "app/Other.php", Line: 1, Code: "read();"}}
			case "complete":
				lookup.Complete = true
			case "second_request":
				requests = append(requests, EvidenceRequest{Kind: "search_files", FilePath: "app", Symbol: "JournalObserver"})
			}
			if _, ok := sourceNotInScanLookupOnly(requests, lookup); ok {
				t.Fatal("unproved, mixed or unfinished retrieval became absent-source terminal")
			}
		})
	}
}

func TestScan1024DiscoveryAbsencePersistsWithoutCompletingChecks(t *testing.T) {
	input := chainFixtureInput()
	request := EvidenceRequest{Kind: "search_files", FilePath: "app/Observers", Symbol: "JournalObserver"}
	var saved BusinessChainState
	lookups := 0
	input.SaveBusinessChainState = func(state BusinessChainState) error { saved = cloneChainState(t, state); return nil }
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		missing := []string{"inventory_not_found", "source_not_in_scan:app/Observers"}
		return EvidenceLookupResult{Missing: missing, RequestStatuses: []EvidenceRequestStatus{{Request: request, Status: "not_found", Missing: missing}}, Feedback: []string{"requested directory absent in selected snapshot"}}
	}
	llm := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string { return chainProgressReply(id, "unknown", request) }}
	got := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if got.Status != "incomplete" || got.Failure == nil || got.Failure.Kind != "source_not_in_scan" || !businessChainHasUnknown(got.Checks) || !reusableBusinessChainAbsentSource(saved, "entry.java") {
		t.Fatalf("verified discovery absence not persisted conservatively: %+v", got)
	}
	beforeCalls, beforeLookups := llm.calls, lookups
	input.BusinessChainStates = map[string]BusinessChainState{got.JobID: saved}
	resumed := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if resumed.Status != "incomplete" || llm.calls != beforeCalls || lookups != beforeLookups {
		t.Fatalf("same snapshot replayed a verified absence: %+v calls=%d lookups=%d", resumed, llm.calls, lookups)
	}
}

func TestScan1024AbsentSourceContextCannotContainMissingTarget(t *testing.T) {
	for _, mode := range []string{"requested_exact", "requested_child", "status_child", "packet_child", "other_context"} {
		t.Run(mode, func(t *testing.T) {
			request := EvidenceRequest{Kind: "search_files", FilePath: "app/Observers", Symbol: "JournalObserver"}
			missing := []string{"inventory_not_found", "source_not_in_scan:app/Observers"}
			lookup := EvidenceLookupResult{Missing: missing, RequestStatuses: []EvidenceRequestStatus{{Request: request, Status: "not_found", Missing: missing}}}
			ref := RepositorySourceReference{FilePath: "app/Observers/JournalObserver.php", Line: 1, EndLine: 1, Code: "observe();"}
			if mode == "requested_exact" {
				ref.FilePath = "app/Observers"
			}
			if mode == "other_context" {
				ref.FilePath = "app/pom.xml"
			}
			packet := BusinessChainPacket{References: []RepositorySourceReference{ref}}
			switch mode {
			case "status_child", "other_context":
				lookup.RequestStatuses[0].Targets = []EvidenceRequest{{Kind: "source", FilePath: ref.FilePath, Line: 1, EndLine: 1}}
			case "requested_exact", "requested_child":
				lookup.RequestedReferences = []RepositorySourceReference{ref}
			}
			if got := businessChainSourceNotInScanOnly([]EvidenceRequest{request}, lookup, packet, "entry.java"); got != (mode == "other_context") {
				t.Fatal("absent-source diagnosis accepted conflicting source or rejected unrelated complete context")
			}
		})
	}
}

func TestScan1024ChainRepairCoordinatesDoNotRepairReturnedVerdict(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "entry.php", Line: 40, EndLine: 42, Code: "\nrequireOwner();\nwrite();"}
	refs := []RepositorySourceReference{ref}
	node := FindingChainNode{FilePath: "entry.php", Line: 40, Evidence: "requireOwner();"}
	hint := businessChainCoordinateHints(node.FilePath, node.Line, node.Evidence, refs)
	if !strings.Contains(hint, `"line":41`) || !strings.Contains(hint, `"evidence_offset":1`) || !strings.Contains(hint, sourceEvidenceID(ref)) || strings.Contains(hint, `"line":40`) {
		t.Fatalf("repair omitted the exact source coordinates or offered blank source: %s", hint)
	}
	d := businessChainDecision{Checks: []BusinessChainCheck{{Dimension: "object_ownership", Status: "no_issue_observed", Reason: "claimed check", Evidence: []FindingChainNode{node}}}}
	if len(businessChainContractErrors(d, refs)) == 0 || d.Checks[0].Evidence[0].Line != 40 {
		t.Fatal("diagnostic silently repaired or accepted an invalid source-bound verdict")
	}
	ref.Truncated = true
	if got := businessChainCoordinateHints("entry.php", 41, "requireOwner();", []RepositorySourceReference{ref}); got != "" {
		t.Fatal("truncated reference offered as an immutable repair coordinate")
	}
}

func TestScan1024ChangedSingleDimensionCitationGetsOneRepair(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		llm := &chainContractLLM{reply: func(_ context.Context, messages []Message, call int) string {
			d, dims := incrementalReply(messages)
			if call == 1 {
				d.Checks[0].Evidence = []FindingChainNode{{FilePath: "entry.java", Line: 99, Evidence: "return service.read(key);"}}
			} else if call == 2 || stuck {
				if len(dims) != 1 || dims[0] != "object_ownership" || !strings.Contains(messages[1].Content, "host_source_coordinates") {
					t.Fatalf("single-dimension repair lost precise host hints: %v", dims)
				}
				d.Checks[0].Evidence = []FindingChainNode{{FilePath: "entry.java", Line: 2, Evidence: "return service.read(key);"}}
			}
			return encodedChain(d)
		}}
		got := RunBusinessChainAudits(context.Background(), llm, chainFixtureInput())[0]
		if got.Calls != 3 || (got.Status == "completed") == stuck {
			t.Fatalf("changed coordinate repair did not close or identical errors looped: stuck=%v %+v", stuck, got)
		}
	}
}

func TestScan1024AlreadySuppliedIntervalsDoNotConsumeAuditRounds(t *testing.T) {
	input := chainFixtureInput()
	prepare := input.PrepareBusinessChain
	var lines []string
	for i := 1; i <= 30; i++ {
		lines = append(lines, fmt.Sprintf("read%d();", i))
	}
	input.PrepareBusinessChain = func(ctx context.Context, job BusinessChainJob, budget int) BusinessChainPacket {
		packet := prepare(ctx, job, budget)
		packet.References = append(packet.References, RepositorySourceReference{FilePath: "policy.java", Line: 1, EndLine: 30, Code: strings.Join(lines, "\n")})
		return packet
	}
	lookups := 0
	input.ResolveFindingEvidence = func(context.Context, FindingInput, []EvidenceRequest) EvidenceLookupResult {
		lookups++
		return EvidenceLookupResult{Complete: true, References: []RepositorySourceReference{{Kind: "requested_source_page", FilePath: "policy.java", Line: lookups, EndLine: 20, Code: strings.Join(lines[lookups-1:20], "\n")}}}
	}
	llm := &chainAuditFixture{respond: func(id string, _ BusinessChainPacket) string {
		return chainProgressReply(id, "unknown", EvidenceRequest{Kind: "source", FilePath: "policy.java", Line: lookups + 1, EndLine: 20})
	}}
	got := RunBusinessChainAudits(context.Background(), llm, input)[0]
	if got.Status != "incomplete" || !businessChainHasUnknown(got.Checks) || got.Calls != 2 || lookups != 2 || !containsChainString(got.Gaps, "no_new_chain_source") {
		t.Fatalf("already supplied pages consumed fresh audit rounds or closed unknowns: %+v lookups=%d", got, lookups)
	}
	for _, step := range got.RecoverySteps {
		if step.AddedReferences != 0 {
			t.Fatalf("resegmented identical source counted as new: %+v", step)
		}
	}
}

func TestScan1024SourceIntervalCoverageDoesNotHideChangesOrHoles(t *testing.T) {
	ref := RepositorySourceReference{FilePath: "policy.java", Line: 2, EndLine: 3, Code: "authorize();\nwrite();"}
	current := RepositorySourceReference{FilePath: "policy.java", Line: 1, EndLine: 4, Code: "read();\nauthorize();\nwrite();\nreturn;"}
	if !businessChainSourceIntervalSupplied(ref, []RepositorySourceReference{current}) {
		t.Fatal("identical current source was not recognized")
	}
	for _, mode := range []string{"new_line", "changed_byte", "other_path", "truncated_current", "truncated_new", "missing_line", "split_intervals"} {
		t.Run(mode, func(t *testing.T) {
			next, prior := ref, []RepositorySourceReference{current}
			switch mode {
			case "new_line":
				next.EndLine, next.Code = 5, "authorize();\nwrite();\nreturn;\nsideEffect();"
			case "changed_byte":
				next.Code = "authorizeOtherTenant();\nwrite();"
			case "other_path":
				next.FilePath = "other/policy.java"
			case "truncated_current":
				prior[0].Truncated = true
			case "truncated_new":
				next.Truncated = true
			case "missing_line":
				prior[0].Code = "read();\nauthorize();\nreturn;"
			case "split_intervals":
				prior = []RepositorySourceReference{{FilePath: "policy.java", Line: 2, EndLine: 2, Code: "authorize();"}, {FilePath: "policy.java", Line: 3, EndLine: 3, Code: "write();"}}
			}
			if businessChainSourceIntervalSupplied(next, prior) {
				t.Fatal("new/changed/partial source was suppressed as already supplied")
			}
		})
	}
}
