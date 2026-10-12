package scan

import (
	"os"
	"path/filepath"
	"testing"

	configpkg "github.com/aicr/platform/internal/config"
)

func TestStageSourceForSandboxCopiesSourceOutsideSharedWorkspace(t *testing.T) {
	previous := configpkg.Config
	workspace := filepath.Join(t.TempDir(), "workspace")
	configpkg.Config = &configpkg.AppConfig{
		SandboxEnabled:           true,
		SandboxWorkspaceRoot:     workspace,
		SandboxHostWorkspaceRoot: filepath.Join(t.TempDir(), "host-workspace"),
	}
	t.Cleanup(func() { configpkg.Config = previous })

	source := filepath.Join(t.TempDir(), "upload")
	if err := os.MkdirAll(filepath.Join(source, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	want := []byte("package main\n")
	if err := os.WriteFile(filepath.Join(source, "src", "main.go"), want, 0o600); err != nil {
		t.Fatal(err)
	}

	staged, cleanup, err := stageSourceForSandbox(source)
	if err != nil {
		t.Fatal(err)
	}
	if staged == source || !pathWithinRoot(workspace, staged) {
		t.Fatalf("source was not staged below shared workspace: %q", staged)
	}
	got, err := os.ReadFile(filepath.Join(staged, "src", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("staged content = %q, want %q", got, want)
	}
	info, err := os.Stat(filepath.Join(staged, "src", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o444 == 0 {
		t.Fatalf("staged source is not readable by the sandbox: %v", info.Mode())
	}

	cleanup()
	if _, err := os.Stat(filepath.Dir(staged)); !os.IsNotExist(err) {
		t.Fatalf("sandbox source snapshot was not cleaned up: %v", err)
	}
}

func TestStageSourceForSandboxReusesSourceAlreadyInSharedWorkspace(t *testing.T) {
	previous := configpkg.Config
	workspace := t.TempDir()
	configpkg.Config = &configpkg.AppConfig{
		SandboxEnabled:           true,
		SandboxWorkspaceRoot:     workspace,
		SandboxHostWorkspaceRoot: filepath.Join(t.TempDir(), "host-workspace"),
	}
	t.Cleanup(func() { configpkg.Config = previous })

	source := filepath.Join(workspace, "aicr-scan-1", "source")
	if err := os.MkdirAll(source, 0o750); err != nil {
		t.Fatal(err)
	}
	staged, cleanup, err := stageSourceForSandbox(source)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	absSource, _ := filepath.Abs(source)
	if staged != absSource {
		t.Fatalf("source already in shared workspace was copied: got %q, want %q", staged, absSource)
	}
}
