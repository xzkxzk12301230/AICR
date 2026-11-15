package scan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var incrementalDefinitionPattern = regexp.MustCompile(`(?m)\b(?:func|function|def|class|interface|type)\s+([A-Za-z_][A-Za-z0-9_]{3,})`)

// runGitChangedPaths preserves both sides of renames and deleted paths so
// impact analysis can still find callers when the changed file no longer exists.
func runGitChangedPaths(rootPath string, refs ...string) ([]string, error) {
	if err := validateGitRefs(refs...); err != nil {
		return nil, err
	}
	args := []string{"diff", "--name-status", "--find-renames", "--diff-filter=ACMRDTUXB"}
	args = append(args, refs...)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmdArgs := append([]string{"-C", rootPath}, args...)
	output, err := exec.CommandContext(ctx, "git", cmdArgs...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("git %s failed: %s", strings.Join(args, " "), trimCommandOutput(redactCredentials(string(output)), err))
	}
	return parseGitNameStatusOutput(string(output)), nil
}

func parseGitNameStatusOutput(output string) []string {
	var paths []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) < 2 {
			continue
		}
		status := strings.ToUpper(fields[0])
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if len(fields) >= 3 {
				paths = append(paths, fields[1], fields[2])
			}
			continue
		}
		paths = append(paths, fields[1])
	}
	return uniqueStrings(paths)
}

// expandIncrementalImpactFiles adds direct callers/importers of changed,
// renamed, or deleted units. The baseline content supplies exported symbols
// even when the old path is absent from the current worktree.
func expandIncrementalImpactFiles(rootPath string, allFiles, changedPaths []string, baseRef string) []string {
	direct := matchChangedFiles(rootPath, allFiles, changedPaths)
	selected := make(map[string]bool, len(direct))
	for _, file := range direct {
		selected[file] = true
	}
	tokens := map[string]bool{}
	for _, changedPath := range changedPaths {
		rel, ok := changedPathRelativeToRoot(rootPath, changedPath)
		if !ok {
			continue
		}
		base := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
		if len(base) >= 4 && !strings.EqualFold(base, "index") {
			tokens[strings.ToLower(base)] = true
		}
		module := strings.TrimSuffix(filepath.ToSlash(rel), filepath.Ext(rel))
		if len(module) >= 4 {
			tokens[strings.ToLower(module)] = true
		}
		if content := incrementalBaselineFile(rootPath, baseRef, rel); content != "" {
			for _, match := range incrementalDefinitionPattern.FindAllStringSubmatch(content, 80) {
				if len(match) > 1 {
					tokens[strings.ToLower(match[1])] = true
				}
			}
		}
	}
	if len(tokens) == 0 {
		return direct
	}
	for _, file := range allFiles {
		if selected[file] {
			continue
		}
		content, err := os.ReadFile(file)
		if err != nil || len(content) == 0 || len(content) > maxFileSizeBytes() {
			continue
		}
		lower := strings.ToLower(string(content))
		for token := range tokens {
			if len(token) >= 4 && strings.Contains(lower, token) {
				selected[file] = true
				break
			}
		}
	}
	result := make([]string, 0, len(selected))
	for _, file := range allFiles {
		if selected[file] {
			result = append(result, file)
		}
	}
	return result
}

func incrementalBaselineFile(rootPath, baseRef, rel string) string {
	if strings.TrimSpace(baseRef) == "" || strings.TrimSpace(rel) == "" {
		return ""
	}
	if ValidateGitRef(baseRef) != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "git", "-C", rootPath, "show", baseRef+":"+filepath.ToSlash(rel)).Output()
	if err != nil || len(output) > maxFileSizeBytes() {
		return ""
	}
	return string(output)
}

func markIncrementalImpactFiles(changed map[string]map[int]bool, rootPath string, files []string) map[string]map[int]bool {
	if changed == nil {
		changed = map[string]map[int]bool{}
	}
	for _, file := range files {
		rel := normalizeRelativePath(relativeDisplayPath(rootPath, file))
		if _, exists := changed[rel]; !exists {
			changed[rel] = map[int]bool{0: true}
		}
	}
	return changed
}
