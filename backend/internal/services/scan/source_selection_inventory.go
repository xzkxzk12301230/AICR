package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

const SourceSelectionPolicy = "selection-read-provenance-v2-composer-packages"

type SourceSelectionEntry struct {
	Path     string `json:"path"`
	Selected bool   `json:"selected"`
	Reason   string `json:"reason"`
	Bytes    int64  `json:"bytes,omitempty"`
	Subtree  bool   `json:"excluded_subtree,omitempty"`
}

type SourceSelectionInventory struct {
	Policy         string                 `json:"policy"`
	Complete       bool                   `json:"enumeration_complete"`
	ReadLimitBytes int64                  `json:"ai_source_read_limit_bytes"`
	SelectedFiles  int                    `json:"selected_files"`
	Counts         map[string]int         `json:"entry_reason_counts"`
	Entries        []SourceSelectionEntry `json:"entries"`
	Note           string                 `json:"note"`
}

func sourceDirectoryExcluded(name string) bool {
	switch name {
	case ".git", "node_modules", "miniprogram_npm", "vendor", "dist", "build", "__pycache__", ".idea", ".vscode", "target", "bin", "obj":
		return true
	}
	return false
}

// Record actual selection, not an invented 200 KiB auxiliary-source limit.
// Excluded trees are directory entries; their descendants are not counted as
// enumerated files. This follows the same no-symlink traversal as collectFiles.
func buildSourceSelectionInventory(ctx context.Context, root string, files []string, config ...string) SourceSelectionInventory {
	rawConfig := ""
	if len(config) > 0 {
		rawConfig = config[0]
	}
	out := SourceSelectionInventory{Policy: SourceSelectionPolicy, Complete: true, ReadLimitBytes: maxAuditableSourceBytes, SelectedFiles: len(files), Counts: map[string]int{}, Note: "selected means eligible, not read; excluded subtrees are not enumerated; actual requested intervals and pending pages are recorded in lookup request statuses"}
	cfg := parseScanSelection(rawConfig)
	selected := map[string]bool{}
	for _, f := range files {
		selected[normalizeRelativePath(relativeDisplayPath(root, f))] = true
	}
	err := filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(out.Entries) >= 100000 {
			out.Complete = false
			return filepath.SkipAll
		}
		if p == root {
			return err
		}
		entry := SourceSelectionEntry{Path: normalizeRelativePath(relativeDisplayPath(root, p))}
		if err != nil {
			entry.Reason = "enumeration_error"
			out.Complete = false
		} else if e.Type()&os.ModeSymlink != 0 {
			entry.Reason = "symlink"
		} else if e.IsDir() {
			if !cfg.skipSourceDir(entry.Path, e.Name()) {
				return nil
			}
			entry.Reason = "excluded_directory"
			entry.Subtree = true
		} else {
			info, statErr := e.Info()
			if statErr != nil {
				entry.Reason = "stat_error"
				out.Complete = false
			} else {
				entry.Bytes = info.Size()
				entry.Selected = selected[entry.Path]
				switch {
				case entry.Selected && info.Size() > maxAuditableSourceBytes:
					entry.Reason = "selected_exceeds_ai_read_limit"
				case entry.Selected:
					entry.Reason = "selected_not_yet_read"
				case !isScannableProjectFile(p, getFileExtensions("")):
					entry.Reason = "unsupported_file_type"
				case cfg.generatedSourceFile(p, entry.Path, info):
					entry.Reason = "generated_or_bundled_source"
				default:
					entry.Reason = sourceSelectionExclusion(entry.Path, rawConfig)
				}
			}
		}
		out.Entries = append(out.Entries, entry)
		out.Counts[entry.Reason]++
		if entry.Subtree {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		out.Complete = false
		out.Counts["enumeration_interrupted"]++
	}
	return out
}

func (r *repositoryEvidenceResolver) describeSourceScope(s ai.EvidenceRequestStatus) *ai.EvidenceSourceScope {
	if strings.TrimSpace(s.Request.FilePath) == "" {
		return nil
	}
	p := normalizeRelativePath(s.Request.FilePath)
	if p == "" {
		return nil
	}
	_, selected := r.allowed[p]
	out := &ai.EvidenceSourceScope{RequestedPath: p, UploadedState: r.uploadedPathState(p), Selected: selected, RequestedReadState: s.Status, ReadLimitBytes: maxAuditableSourceBytes}
	if out.UploadedState == "excluded" {
		out.UploadedState = "present"
	}
	if out.UploadedState == "" {
		out.UploadedState = "unknown"
	}
	if !selected {
		out.ExclusionReason = sourceSelectionExclusion(p, r.selectionConfig)
		if out.UploadedState == "absent" {
			out.ExclusionReason = "requested_path_absent"
		} else if out.UploadedState != "present" {
			out.ExclusionReason = "presence_not_verified"
		} else {
			cfg := parseScanSelection(r.selectionConfig)
			parts := strings.Split(p, "/")
			for i, segment := range parts[:len(parts)-1] {
				if cfg.skipSourceDir(strings.Join(parts[:i+1], "/"), segment) {
					out.ExclusionReason = "excluded_directory"
					break
				}
			}
			if out.ExclusionReason == "not_selected_for_this_scan" && isGeneratedOrBundledSourcePath(p) {
				out.ExclusionReason = "generated_or_bundled_source"
			}
		}
	}
	return out
}

func sourceSelectionExclusion(p, config string) string {
	cfg := parseScanSelection(config)
	if matchesAnyScanPattern(p, cfg.ExcludePatterns) {
		return "excluded_by_scan_pattern"
	}
	if len(cfg.TargetFiles) > 0 && !matchesAnyScanPattern(p, cfg.TargetFiles) {
		return "outside_target_selection"
	}
	return "not_selected_for_this_scan"
}
