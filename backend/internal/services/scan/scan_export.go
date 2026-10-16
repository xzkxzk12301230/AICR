package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// LoadScanExport reads one task directory of a scan export bundle
// (task_summary.json, findings.json, agent_checkpoints.json,
// agent_events.json). The bundle stores JSON columns as objects; the models
// keep them as JSON text, so nested values are re-encoded on the way in.
func LoadScanExport(dir string) (ScanHealthInput, error) {
	var input ScanHealthInput
	var tasks []models.ScanTask
	if err := loadExportRows(filepath.Join(dir, "task_summary.json"), &tasks); err != nil {
		return input, err
	}
	if len(tasks) == 0 {
		return input, fmt.Errorf("%s: task_summary.json has no task", dir)
	}
	input.Task = tasks[0]
	for name, target := range map[string]interface{}{
		"findings.json":          &input.Findings,
		"agent_checkpoints.json": &input.Checkpoints,
		"agent_events.json":      &input.Events,
	} {
		if err := loadExportRows(filepath.Join(dir, name), target); err != nil && !os.IsNotExist(err) {
			return input, err
		}
	}
	return input, nil
}

func loadExportRows(file string, target interface{}) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '{' {
		raw = append(append([]byte{'['}, raw...), ']')
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, row := range rows {
		for key, value := range row {
			if trimmed := bytes.TrimSpace(value); len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
				text, _ := json.Marshal(string(trimmed))
				row[key] = text
			}
		}
	}
	normalized, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(normalized, target); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

// RecordedLookup is one lookup a model asked for during a scan: the finding
// (or business-chain job) it served and the requests of that round.
type RecordedLookup struct {
	Origin   string               `json:"origin"`
	Finding  ai.FindingInput      `json:"finding"`
	Requests []ai.EvidenceRequest `json:"requests"`
}

// RecordedLookups extracts the lookups of a scan: each round of every final
// finding's evidence recovery and of every business-chain audit. Chain
// checkpoints do not record the job's entry location, so their lookups are
// anchored at the job only.
func RecordedLookups(input ScanHealthInput) []RecordedLookup {
	var lookups []RecordedLookup
	seen := map[string]bool{}
	add := func(origin string, f ai.FindingInput, requests []ai.EvidenceRequest) {
		if len(requests) == 0 {
			return
		}
		key, _ := json.Marshal([]interface{}{f.FilePath, f.LineNumber, f.CandidateID, requests})
		if seen[string(key)] {
			return
		}
		seen[string(key)] = true
		lookups = append(lookups, RecordedLookup{Origin: origin, Finding: f, Requests: requests})
	}
	for _, finding := range input.Findings {
		trace := recoveryTraceFromMetadata(finding.FindingMetadata)
		if trace == nil {
			continue
		}
		anchor := ai.FindingInput{CandidateID: finding.ID, FilePath: finding.FilePath, LineNumber: finding.LineNumber, CWE: finding.CWE, Title: finding.Title, Category: finding.Category}
		for _, step := range trace.Steps {
			add("recovery", anchor, step.Requests)
		}
	}
	for _, cp := range input.Checkpoints {
		if cp.AgentName != "Independent Business Chain Audit" {
			continue
		}
		var state struct {
			Result ai.BusinessChainResult `json:"result"`
		}
		if json.Unmarshal([]byte(cp.StateJSON), &state) != nil || state.Result.JobID == "" {
			continue
		}
		for _, review := range state.Result.LookupReviews {
			add("chain", ai.FindingInput{CandidateID: state.Result.JobID}, review.Requests)
		}
	}
	return lookups
}

// LookupReplay is the outcome of replaying recorded lookups against the
// current resolver.
type LookupReplay struct {
	Lookups    int               `json:"lookups"`
	Counts     map[string]int    `json:"counts"`
	Violations []LookupViolation `json:"violations"`
	Results    []ai.EvidenceLookupResult
}

// ReplaySourceFiles selects source under root exactly as a scan does.
func ReplaySourceFiles(root, config string) ([]string, error) {
	return collectFiles(root, "", config)
}

// ReplayLookups answers each recorded lookup with the current resolver over
// root and checks the lookup invariants. Recorded lookups come from a scan
// export (cmd/scancheck replay) or from the regression corpus under
// internal/services/scan/testdata/lookupreplay.
func ReplayLookups(ctx context.Context, root string, files []string, lookups []RecordedLookup) LookupReplay {
	index := buildRepositorySemanticIndex(ctx, root, files)
	resolver := newRepositoryEvidenceResolver(root, files, index)
	replay := LookupReplay{Counts: map[string]int{}}
	for _, lookup := range lookups {
		if ctx.Err() != nil {
			break
		}
		f := lookup.Finding
		f.EvidenceRecovery = nil
		result := resolver.resolve(ctx, f, lookup.Requests)
		replay.Lookups++
		replay.Results = append(replay.Results, result)
		for _, violation := range resolver.lookupViolations(f, lookup.Requests, result) {
			if violation.Anchor == "" && lookup.Origin == "chain" {
				violation.Anchor = "chain:" + f.CandidateID
			}
			replay.Counts[violation.Kind]++
			replay.Violations = append(replay.Violations, violation)
		}
	}
	sort.SliceStable(replay.Violations, func(i, j int) bool { return replay.Violations[i].Kind < replay.Violations[j].Kind })
	return replay
}

// FormatLookupReplay renders a replay for a terminal.
func FormatLookupReplay(replay LookupReplay, perKind int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "回放检索 %d 次，违例 %d 个\n", replay.Lookups, len(replay.Violations))
	shown := map[string]int{}
	for _, kind := range sortedLookupKinds(replay.Counts) {
		fmt.Fprintf(&b, "\n%s（%s）：%d 个\n", kind, lookupViolationLabel(kind), replay.Counts[kind])
		for _, v := range replay.Violations {
			if v.Kind != kind || shown[kind] >= perKind {
				continue
			}
			shown[kind]++
			fmt.Fprintf(&b, "  - %s %s：%s\n", v.Anchor, recoveryRequestLabel(v.Request), v.Detail)
		}
	}
	return b.String()
}
