package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

func TestLargeReconUsesSameFullInventoryPlanWithoutModelRequests(t *testing.T) {
	paths := make([]string, 11126)
	for i := range paths {
		paths[i] = fmt.Sprintf("module-%d/src/Controller%d.java", i%10, i)
	}
	input := AgentInput{ProjectPath: ".", FilePaths: paths}
	llm := &sequenceLLM{}
	out, err := (&ReconAgent{llm: llm}).Execute(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if llm.calls != 0 {
		t.Fatal("large recon still waits for LLM")
	}
	var got ReconPlan
	if err := json.Unmarshal([]byte(downstreamReconPlan(out)), &got); err != nil {
		t.Fatal(err)
	}
	want := fallbackReconPlan(input)
	want.RepositoryFiles = got.RepositoryFiles
	want.PathBatches = got.PathBatches
	want.PathCoverageComplete = got.PathCoverageComplete
	want.Modules = got.Modules
	wantJSON, _ := json.Marshal(want)
	if downstreamReconPlan(out) != string(wantJSON) || got.RepositoryFiles != len(paths) || !got.PathCoverageComplete {
		t.Fatal("downstream plan or full inventory changed")
	}
	if out.Metadata["model_reviewed_paths"] != 0 || out.Metadata["model_path_coverage_complete"] != false {
		t.Fatal("local plan mislabeled as model review")
	}
	if len(input.FilePaths) != 11126 {
		t.Fatal("scanner paths truncated")
	}
}
