package ai

import (
	"context"
	"fmt"
	"testing"
	"time"
)

type emptyStopFixture struct {
	calls      int
	emptyCalls int
}

func (l *emptyStopFixture) Name() string                                              { return "empty-stop" }
func (l *emptyStopFixture) ChatStream(context.Context, []Message, func(string)) error { return nil }
func (l *emptyStopFixture) Chat(context.Context, []Message) (string, error) {
	l.calls++
	if l.calls <= l.emptyCalls {
		return "", fmt.Errorf("wrapped: %w", errEmptyCompletion)
	}
	return "[]", nil
}

func TestEmptyStopRetriesThenSplitsWithoutLosingInputs(t *testing.T) {
	old := llmTransientRetryDelays
	llmTransientRetryDelays = []time.Duration{0}
	defer func() { llmTransientRetryDelays = old }()
	fixture := &emptyStopFixture{emptyCalls: 2}
	out, err := (&ScannerAgent{llm: fixture}).Execute(context.Background(), AgentInput{Files: []string{"File: a.php\n1 | <?php\n2 | echo 'a';", "File: b.php\n1 | <?php\n2 | echo 'b';"}, Context: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	if partial, _ := agentOutputPartial(out); partial || fixture.calls != 4 {
		t.Fatalf("partial=%t calls=%d output=%#v", partial, fixture.calls, out)
	}
}
func TestReconPartitionsEveryPathUnderOutputComplexityBound(t *testing.T) {
	paths := make([]string, 1445)
	for i := range paths {
		paths[i] = fmt.Sprintf("app/Services/S%04d.php", i)
	}
	shards := buildReconPathShards(paths, 1000000)
	seen := map[string]bool{}
	for _, s := range shards {
		if len(s.paths) > 256 {
			t.Fatal("oversized shard")
		}
		for _, p := range s.paths {
			if seen[p] {
				t.Fatal("duplicate", p)
			}
			seen[p] = true
		}
	}
	if len(seen) != len(paths) || len(shards) < 6 {
		t.Fatalf("coverage=%d shards=%d", len(seen), len(shards))
	}
}
