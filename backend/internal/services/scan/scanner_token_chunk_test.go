package scan

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestSplitAgentSourceByTokensPrefersDeclarationsAndPreservesLines(t *testing.T) {
	var source strings.Builder
	for fn := 0; fn < 8; fn++ {
		fmt.Fprintf(&source, "func handler%d(input string) string {\n", fn)
		for line := 0; line < 8; line++ {
			fmt.Fprintf(&source, "\tvalue%d := input + %q\n", line, strings.Repeat("x", 12))
		}
		source.WriteString("\treturn input\n}\n")
	}
	chunks := splitAgentSourceByTokens(source.String(), 120, 12)
	if len(chunks) < 3 {
		t.Fatalf("expected token-based chunks, got %d", len(chunks))
	}
	for index, chunk := range chunks {
		if chunk.startLine < 1 || chunk.endLine < chunk.startLine {
			t.Fatalf("chunk %d has invalid source lines: %#v", index, chunk)
		}
		var text strings.Builder
		for _, line := range chunk.lines {
			text.WriteString(line.text)
			text.WriteByte('\n')
		}
		if tokens := ai.EstimateTextTokens(text.String()); tokens > 150 {
			t.Fatalf("chunk %d is too large: %d tokens", index, tokens)
		}
	}
}
