package scan

import (
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
)

var diffHunkPattern = regexp.MustCompile(`@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

func collectIncrementalChangedLineMap(task *models.ScanTask, project *models.Project, rootPath string, files []string) map[string]map[int]bool {
	paths, hasExplicitPaths, baseRef, headRef, err := parseIncrementalConfig(task.Config)
	if err != nil {
		return nil
	}
	if hasExplicitPaths {
		_ = paths
		return nil
	}
	if baseRef != "" && headRef != "" {
		return markIncrementalImpactFiles(gitChangedLineMap(rootPath, baseRef, headRef), rootPath, files)
	}
	if project != nil && project.RepoType == "local" && isGitRepository(rootPath) {
		result := gitChangedLineMap(rootPath, "HEAD", "")
		if len(result) > 0 {
			return markIncrementalImpactFiles(result, rootPath, files)
		}
		return nil
	}
	return nil
}

func gitChangedLineMap(rootPath, baseRef, headRef string) map[string]map[int]bool {
	if validateGitRefs(baseRef, headRef) != nil {
		return nil
	}
	args := []string{"-C", rootPath, "diff", "--unified=0"}
	if strings.TrimSpace(headRef) != "" {
		args = append(args, baseRef+"..."+headRef)
	} else if strings.TrimSpace(baseRef) != "" {
		args = append(args, baseRef)
	}
	cmd := exec.Command("git", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil
	}
	return parseGitDiffChangedLines(string(output))
}

func parseGitDiffChangedLines(diffText string) map[string]map[int]bool {
	result := map[string]map[int]bool{}
	currentFile := ""
	for _, line := range strings.Split(diffText, "\n") {
		if strings.HasPrefix(line, "+++ b/") {
			currentFile = normalizeRelativePath(strings.TrimPrefix(line, "+++ b/"))
			continue
		}
		if currentFile == "" || !strings.HasPrefix(line, "@@ ") {
			continue
		}
		matches := diffHunkPattern.FindStringSubmatch(line)
		if len(matches) == 0 {
			continue
		}
		start, _ := strconv.Atoi(matches[1])
		count := 1
		if len(matches) > 2 && strings.TrimSpace(matches[2]) != "" {
			count, _ = strconv.Atoi(matches[2])
		}
		if count <= 0 {
			count = 1
		}
		lines := result[currentFile]
		if lines == nil {
			lines = map[int]bool{}
			result[currentFile] = lines
		}
		for i := 0; i < count; i++ {
			lines[start+i] = true
		}
	}
	return result
}

func filterFindingsToChangedLines(findings []models.Finding, changed map[string]map[int]bool) []models.Finding {
	if len(findings) == 0 || len(changed) == 0 {
		return findings
	}
	filtered := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		path := normalizeRelativePath(finding.FilePath)
		lines := changed[path]
		if len(lines) == 0 {
			continue
		}
		if lines[0] || finding.LineNumber <= 0 || lineNearChanged(lines, finding.LineNumber, 3) {
			finding.Description = appendTextBlock(finding.Description, "Incremental diff audit: finding is on or near changed lines.")
			filtered = append(filtered, finding)
		}
	}
	return filtered
}

func lineNearChanged(lines map[int]bool, line, radius int) bool {
	for i := line - radius; i <= line+radius; i++ {
		if lines[i] {
			return true
		}
	}
	return false
}

func describeChangedLineMap(changed map[string]map[int]bool) string {
	if len(changed) == 0 {
		return ""
	}
	return fmt.Sprintf("incremental diff hunks: %d changed files", len(changed))
}
