package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type lookupReplayCase struct {
	Description string           `json:"description"`
	Lookups     []RecordedLookup `json:"lookups"`
	MustDeliver []struct {
		FilePath string `json:"file_path"`
		Contains string `json:"contains"`
	} `json:"must_deliver"`
	MustMissing     []string `json:"must_missing"`
	MustFeedback    []string `json:"must_feedback"`
	MustNotMissing  []string `json:"must_not_missing"`
	MustNotFeedback []string `json:"must_not_feedback"`
}

// Every case is a lookup that once failed in a real scan (see each
// description). Adding one: testdata/lookupreplay/README.md.
func TestLookupReplayCorpus(t *testing.T) {
	cases, err := filepath.Glob("testdata/lookupreplay/*/case.json")
	if err != nil || len(cases) == 0 {
		t.Fatalf("no replay corpus: %v", err)
	}
	for _, file := range cases {
		dir := filepath.Dir(file)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var c lookupReplayCase
			if err := json.Unmarshal(raw, &c); err != nil || len(c.Lookups) == 0 {
				t.Fatalf("bad case: %v", err)
			}
			root, err := filepath.Abs(filepath.Join(dir, "source"))
			if err != nil {
				t.Fatal(err)
			}
			files, err := ReplaySourceFiles(root, "")
			if err != nil {
				t.Fatal(err)
			}
			replay := ReplayLookups(context.Background(), root, files, c.Lookups)
			if len(replay.Violations) != 0 {
				t.Fatalf("%s\n%s", c.Description, FormatLookupReplay(replay, 10))
			}
			var delivered, missing, feedback []string
			for _, result := range replay.Results {
				for _, ref := range append(result.References, result.RequestedReferences...) {
					delivered = append(delivered, ref.FilePath+"\x00"+ref.Code)
				}
				missing = append(missing, result.Missing...)
				feedback = append(feedback, result.Feedback...)
			}
			for _, want := range c.MustDeliver {
				found := false
				for _, entry := range delivered {
					path, code, _ := strings.Cut(entry, "\x00")
					found = found || path == want.FilePath && strings.Contains(code, want.Contains)
				}
				if !found {
					t.Errorf("%s\nno delivered %s contains %q", c.Description, want.FilePath, want.Contains)
				}
			}
			for _, want := range c.MustMissing {
				if !containsString(missing, want) {
					t.Errorf("%s\nmissing gap %q not reported: %v", c.Description, want, missing)
				}
			}
			for _, want := range c.MustFeedback {
				if !strings.Contains(strings.Join(feedback, "\n"), want) {
					t.Errorf("%s\nfeedback lacks %q: %v", c.Description, want, feedback)
				}
			}
			for _, unwanted := range c.MustNotMissing {
				if containsString(missing, unwanted) {
					t.Errorf("%s\ngap %q must not be reported: %v", c.Description, unwanted, missing)
				}
			}
			for _, unwanted := range c.MustNotFeedback {
				if strings.Contains(strings.Join(feedback, "\n"), unwanted) {
					t.Errorf("%s\nfeedback must not say %q: %v", c.Description, unwanted, feedback)
				}
			}
		})
	}
}
