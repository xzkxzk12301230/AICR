package scan

import (
	"os"
	"path/filepath"
	"testing"
)

// Shared golden with scripts/test_scan_audit_workbench.py: preserves binary
// bytes and CRLF, with no newline normalization or per-file hash substitution.
func TestUploadFingerprintMatchesOfflineAuditGolden(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "repo"), 0o700); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(root, "repo", "a.txt"), filepath.Join(root, "repo", "z.bin")
	if err := os.WriteFile(a, []byte("line\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte{0, 255}, 0o600); err != nil {
		t.Fatal(err)
	}
	actual, err := sourceTreeFingerprint(root, []string{b, a})
	if err != nil {
		t.Fatal(err)
	}
	if actual != "2acc77aebe3d08264614f59194203925b439b8e6bc67b0e955699cd32d79cba3" {
		t.Fatalf("offline audit algorithm drift: %s", actual)
	}
}
