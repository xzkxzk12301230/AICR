package ai

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/aicr/platform/internal/database"
)

type projectSinkPattern struct {
	Category string
	RE       *regexp.Regexp
}

var projectSinkPatterns = []projectSinkPattern{
	{Category: "SQL Injection", RE: regexp.MustCompile(`(?i)\b(query|exec|execute|executemany|raw)\s*\(`)},
	{Category: "Command Injection", RE: regexp.MustCompile(`(?i)\b(system|popen|exec\.command|runtime\.exec|child_process\.(exec|spawn))\s*\(`)},
	{Category: "Path Traversal", RE: regexp.MustCompile(`(?i)\b(open|readfile|writefile|sendfile|filepath\.join|path\.join)\s*\(`)},
	{Category: "SSRF", RE: regexp.MustCompile(`(?i)\b(http\.(get|post)|requests\.(get|post)|urlopen|fetch|resttemplate)\s*\(`)},
	{Category: "Cross-Site Scripting (XSS)", RE: regexp.MustCompile(`(?i)(innerhtml|dangerouslysetinnerhtml|document\.write|mark_safe)`)},
	{Category: "Secret Exposure", RE: regexp.MustCompile(`(?i)\b(api[_-]?key|secret|password|token|private[_-]?key)\b\s*[:=]`)},
}

// SinkFinderAgent finds concrete sink-like lines in the actual project files
// and stores only evidence-backed nodes. It never invents files or line numbers.
type SinkFinderAgent struct {
	Ctx *BrainContext
}

func (a *SinkFinderAgent) Name() string {
	return "SinkFinderAgent"
}

func (a *SinkFinderAgent) Run(ctx context.Context, input map[string]interface{}) (map[string]interface{}, error) {
	if a.Ctx == nil {
		return nil, fmt.Errorf("brain context is required")
	}

	sinkNodeIDs := make([]string, 0)
	candidates := make([]map[string]interface{}, 0)
	for _, file := range a.Ctx.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(file)
		if err != nil || len(raw) == 0 || len(raw) > 2*1024*1024 {
			continue
		}
		for lineIndex, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			for _, pattern := range projectSinkPatterns {
				if !pattern.RE.MatchString(trimmed) {
					continue
				}
				nodeID := fmt.Sprintf("sink_%s_%d", a.Ctx.TaskID, len(sinkNodeIDs))
				sink := database.SinkNode{
					TaskID:       a.Ctx.TaskID,
					NodeID:       nodeID,
					FilePath:     file,
					LineNum:      lineIndex + 1,
					CodeSnippet:  trimmed,
					RiskCategory: pattern.Category,
				}
				if err := database.SaveSinkNode(ctx, sink); err != nil {
					return nil, fmt.Errorf("save sink %s: %w", nodeID, err)
				}
				sinkNodeIDs = append(sinkNodeIDs, nodeID)
				candidates = append(candidates, map[string]interface{}{
					"node_id": nodeID, "file_path": file, "line": lineIndex + 1,
					"category": pattern.Category, "evidence": trimmed,
				})
				break
			}
			if len(sinkNodeIDs) >= 500 {
				break
			}
		}
		if len(sinkNodeIDs) >= 500 {
			break
		}
	}

	a.Ctx.SharedKV["sink_node_ids"] = sinkNodeIDs
	a.Ctx.SharedKV["sink_candidates"] = candidates
	return map[string]interface{}{
		"found_sinks": len(sinkNodeIDs),
		"candidates":  candidates,
	}, nil
}
