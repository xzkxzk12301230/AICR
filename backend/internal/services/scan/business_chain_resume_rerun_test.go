package scan

import (
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestResumeDoesNotRerunScannerForTerminalIncompleteChains(t *testing.T) {
	jobs := []ai.BusinessChainJob{{ID: "done", SourceFingerprint: "fp"}, {ID: "stalled", SourceFingerprint: "fp"}}
	completed := map[string]ai.BusinessChainResult{"done": {JobID: "done", Status: "completed"}}
	stalled := ai.BusinessChainState{Policy: ai.BusinessChainPolicy, SourceFingerprint: "fp", Result: ai.BusinessChainResult{JobID: "stalled", Status: "incomplete", Gaps: []string{"no_new_chain_source"},
		Failure: &ai.AuditFailure{Code: "no_new_chain_source", Kind: "retrieval_stalled", NextAction: "refine_source_target", Retryable: false}}}
	states := map[string]ai.BusinessChainState{"stalled": stalled}
	if businessChainsNeedScannerRerun(jobs, completed, states) {
		t.Fatal("a terminal no-new-source chain forced the Scanner/Analyzer pipeline to rerun on resume")
	}
	// A retryable stop (e.g. interrupted by the pause itself) still resumes.
	interrupted := stalled
	interrupted.Result.Failure = &ai.AuditFailure{Code: "stage_interrupted", Kind: "interrupted", NextAction: "resume_checkpoint", Retryable: true}
	if !businessChainsNeedScannerRerun(jobs, completed, map[string]ai.BusinessChainState{"stalled": interrupted}) {
		t.Fatal("interrupted chain must resume through the Scanner stage")
	}
	// A checkpoint of another source snapshot is not terminal for this job.
	stale := stalled
	stale.SourceFingerprint = "old"
	if !businessChainsNeedScannerRerun(jobs, completed, map[string]ai.BusinessChainState{"stalled": stale}) {
		t.Fatal("stale checkpoint must not be reused")
	}
	if !businessChainsNeedScannerRerun(jobs, completed, nil) {
		t.Fatal("job without any checkpoint must run")
	}
}
