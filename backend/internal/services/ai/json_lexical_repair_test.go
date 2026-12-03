package ai

import (
	"encoding/json"
	"testing"
)

func TestLexicalJSONRepairFixesUnescapedQuotesEscapesAndNewlines(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantFixed bool
	}{
		{
			name:      "already valid json is untouched",
			input:     `{"job_id":"abc","checks":[{"dimension":"idempotency","status":"no_issue_observed"}]}`,
			wantFixed: false,
		},
		{
			name:      "unescaped inner quotes including comma-separated call args",
			input:     `{"job_id":"7fba33","checks":[{"dimension":"object_ownership","status":"candidate","reason":"调用 router.patch("/:entity/update/:id", catchErrors("update", "strict")) 时未校验归属","evidence":[{"evidence_id":"src_1234567890abcdef","line":"const x = req.body[\"id\"];\nif (a == \"paid\") return;"}]}]}`,
			wantFixed: true,
		},
		{
			name:      "raw newline and invalid backslash regex escape in code snippet",
			input:     "{\"job_id\":\"8528ae\",\"reason\":\"正则 /^\\d+\\s+\\$foo/ 匹配\n第二行说明\",\"evidence_requests\":[]}",
			wantFixed: true,
		},
		{
			name:      "truncated incomplete json is strictly rejected",
			input:     `{"job_id":"trunc","checks":[{"dimension":"object_ownership","reason":"cut off mid string`,
			wantFixed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, fixed := repairMalformedJSONStrings(tc.input)
			if fixed != tc.wantFixed {
				t.Fatalf("repairMalformedJSONStrings() fixed = %v, want %v (got=%s)", fixed, tc.wantFixed, got)
			}
			if tc.wantFixed && !json.Valid([]byte(got)) {
				t.Fatalf("expected valid JSON after repair, got: %s", got)
			}
		})
	}
}
