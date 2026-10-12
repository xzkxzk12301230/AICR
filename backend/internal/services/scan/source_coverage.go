package scan

import (
	"io"
	"os"
	"sort"
)

// Source consumers share the same per-file safety boundary. The general rule
// scanner's 200 KiB limit must not silently omit code from auxiliary analysis.
const maxAuditableSourceBytes = 32 << 20
const sourceAnalysisShardLines = 512

func readAuditableSource(path string) ([]byte, string) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, "stat_error"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "symlink"
	}
	if !info.Mode().IsRegular() {
		return nil, "not_regular_file"
	}
	if info.Size() > maxAuditableSourceBytes {
		return nil, "source_byte_limit"
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "read_error"
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, maxAuditableSourceBytes+1))
	if err != nil {
		return nil, "read_error"
	}
	if len(content) > maxAuditableSourceBytes {
		return nil, "source_byte_limit"
	}
	return content, ""
}

type sourceAnalysisCoverage struct {
	EligibleFiles   int               `json:"eligible_files"`
	ProcessedFiles  int               `json:"processed_files"`
	ProcessedShards int               `json:"processed_shards"`
	ProcessedBytes  int64             `json:"processed_bytes"`
	SkipReasons     map[string]int    `json:"skip_reasons"`
	UncoveredFiles  map[string]string `json:"uncovered_files"`
}

func newSourceAnalysisCoverage(total int) sourceAnalysisCoverage {
	return sourceAnalysisCoverage{EligibleFiles: total, SkipReasons: map[string]int{}, UncoveredFiles: map[string]string{}}
}

func (c *sourceAnalysisCoverage) skip(path, reason string) {
	if _, exists := c.UncoveredFiles[path]; exists {
		return
	}
	c.UncoveredFiles[path] = reason
	c.SkipReasons[reason]++
}

func (c sourceAnalysisCoverage) complete() bool {
	return c.ProcessedFiles == c.EligibleFiles && len(c.UncoveredFiles) == 0
}

func (c sourceAnalysisCoverage) missingPaths() []string {
	paths := make([]string, 0, len(c.UncoveredFiles))
	for path := range c.UncoveredFiles {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}
