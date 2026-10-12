package sandbox

import (
	"context"
	"encoding/json"
	"log"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Keep raw finding/error payloads, including evidence and untouched error kinds.
// Never clear a timeout unless the same configs successfully scanned its file.
type semgrepRetryEnvelope struct {
	Results []json.RawMessage `json:"results"`
	Errors  []json.RawMessage `json:"errors"`
	Paths   struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

func decodeSemgrepRetryEnvelope(raw string) (semgrepRetryEnvelope, bool) {
	var out semgrepRetryEnvelope
	i := strings.Index(raw, "{")
	if i < 0 {
		return out, false
	}
	err := json.NewDecoder(strings.NewReader(raw[i:])).Decode(&out)
	return out, err == nil && out.Paths.Scanned != nil
}

func semgrepTimeoutPath(raw json.RawMessage) string {
	var e struct {
		Type string `json:"type"`
		Path string `json:"path"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Type != "Timeout" {
		return ""
	}
	return normalizedSemgrepRetryPath(e.Path)
}

func normalizedSemgrepRetryPath(value string) string {
	value = strings.TrimPrefix(strings.ReplaceAll(value, "\\", "/"), "/workspace/")
	value = path.Clean(value)
	if value == "." || value == ".." || strings.HasPrefix(value, "../") || path.IsAbs(value) || strings.Contains(value, ":") || strings.ContainsRune(value, 0) {
		return ""
	}
	return value
}

func safeSemgrepRetryPath(root, relative string) bool {
	if relative == "" {
		return false
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(relative)))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(resolvedRoot, resolved)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func retrySemgrepTimeoutFiles(ctx context.Context, original ToolScanResult, root string, configs []string, execute func(context.Context, []string) ExecutionResult) ToolScanResult {
	first, ok := decodeSemgrepRetryEnvelope(original.RawOutput)
	if !ok || original.Success || !strings.HasPrefix(original.Error, "Semgrep reported ") || ctx.Err() != nil {
		return original
	}
	paths := map[string]bool{}
	for _, e := range first.Errors {
		p := semgrepTimeoutPath(e)
		if safeSemgrepRetryPath(root, p) {
			paths[p] = true
		}
	}
	var targets []string
	for p := range paths {
		targets = append(targets, p)
	}
	sort.Strings(targets)
	if len(targets) == 0 {
		return original
	}
	// Only a small tail of slow files is eligible. A widespread failure remains
	// visible and must not trigger a second whole-repository scan.
	if len(targets) > 8 {
		targets = targets[:8]
	}
	args := []string{"scan", "--json", "--metrics=off", "--no-git-ignore", "--disable-version-check", "--jobs", "1", "--timeout", "30", "--timeout-threshold", "0"}
	for _, c := range configs {
		args = append(args, "--config", c)
	}
	args = append(args, "--")
	for _, p := range targets {
		args = append(args, "./"+p)
	}
	retryCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	log.Printf("[AICR] Semgrep targeted timeout recovery: files=%d jobs=1 rule_timeout=30s total_budget<=180s", len(targets))
	retried := parseSemgrepResult(execute(retryCtx, args))
	second, ok := decodeSemgrepRetryEnvelope(retried.RawOutput)
	if !ok || (!retried.Success && !strings.HasPrefix(retried.Error, "Semgrep reported ")) {
		return original
	}
	scanned := map[string]bool{}
	for _, p := range second.Paths.Scanned {
		scanned[normalizedSemgrepRetryPath(p)] = true
	}
	blocked := map[string]bool{}
	globalError := false
	for _, raw := range second.Errors {
		var e struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(raw, &e) != nil || normalizedSemgrepRetryPath(e.Path) == "" {
			globalError = true
		} else {
			blocked[normalizedSemgrepRetryPath(e.Path)] = true
		}
	}
	selected := map[string]bool{}
	for _, p := range targets {
		selected[p] = true
	}
	remaining := make([]json.RawMessage, 0, len(first.Errors))
	resolved := 0
	for _, e := range first.Errors {
		p := semgrepTimeoutPath(e)
		if p != "" && selected[p] && scanned[p] && !blocked[p] && !globalError {
			resolved++
			continue
		}
		remaining = append(remaining, e)
	}
	// Preserve other/new errors. Deduplicate exact raw payloads only.
	seenErrors := map[string]bool{}
	first.Errors = nil
	for _, e := range append(remaining, second.Errors...) {
		if !seenErrors[string(e)] {
			seenErrors[string(e)] = true
			first.Errors = append(first.Errors, e)
		}
	}
	// Repeated file scans must not multiply findings, but keep distinct rules,
	// locations and messages. parseSemgrepResult preserves native evidence.
	first.Results = append(first.Results, second.Results...)
	combinedRaw, err := json.Marshal(first)
	if err != nil {
		return original
	}
	combined := parseSemgrepResult(ExecutionResult{Success: true, Stdout: string(combinedRaw)})
	seenFindings := map[string]bool{}
	findings := combined.Findings[:0]
	for _, f := range combined.Findings {
		key, _ := json.Marshal([]interface{}{f.RuleID, normalizedSemgrepRetryPath(f.FilePath), f.LineNumber, f.Column, f.EndLine, f.Message})
		if !seenFindings[string(key)] {
			seenFindings[string(key)] = true
			findings = append(findings, f)
		}
	}
	combined.Findings = findings
	log.Printf("[AICR] Semgrep targeted timeout recovery: resolved_errors=%d remaining_errors=%d", resolved, len(first.Errors))
	return combined
}
