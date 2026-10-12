package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCloneWorkspaceIsStableAndBoundToTask(t *testing.T) {
	root := t.TempDir()
	const taskID = "40c1d488-880a-4138-bdc5-2b0543595c67"
	first, err := cloneWorkspaceDir(root, taskID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := cloneWorkspaceDir(root, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if first != second || filepath.Dir(first) != root {
		t.Fatalf("workspace is not stable/bounded: first=%q second=%q root=%q", first, second, root)
	}
	if _, err := cloneWorkspaceDir(root, "../escape"); err == nil {
		t.Fatal("unsafe task id was accepted as a workspace path")
	}
}

func TestReusableCloneWorkspaceRequiresMatchingMarkerAndGitTree(t *testing.T) {
	root := t.TempDir()
	const taskID = "40c1d488-880a-4138-bdc5-2b0543595c67"
	const repoURL = "https://github.com/example/project.git"
	workspace, err := cloneWorkspaceDir(root, taskID)
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(workspace, "source")
	if err := os.MkdirAll(filepath.Join(destination, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := writeCloneWorkspaceMarker(workspace, taskID, repoURL, "main"); err != nil {
		t.Fatal(err)
	}
	if !reusableCloneWorkspace(workspace, destination, taskID, repoURL, "main") {
		t.Fatal("matching interrupted clone was not reusable")
	}
	if reusableCloneWorkspace(workspace, destination, taskID, repoURL, "release") {
		t.Fatal("workspace with a different branch was reused")
	}
	if reusableCloneWorkspace(workspace, destination, taskID, "https://github.com/example/other.git", "main") {
		t.Fatal("workspace with a different repository was reused")
	}
	const revision = "0123456789abcdef0123456789abcdef01234567"
	if reusableCloneWorkspace(workspace, destination, taskID, repoURL, "main", revision) {
		t.Fatal("unpinned workspace was reused for a revision-pinned task")
	}
	if err := writeCloneWorkspaceMarker(workspace, taskID, repoURL, "main", revision); err != nil {
		t.Fatal(err)
	}
	if !reusableCloneWorkspace(workspace, destination, taskID, repoURL, "main", revision) {
		t.Fatal("matching revision-pinned workspace was not reusable")
	}
}
