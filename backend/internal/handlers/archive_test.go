package handlers

import "testing"

func TestSafeExtractPathRejectsTraversal(t *testing.T) {
	if _, ok := safeExtractPath(t.TempDir(), "../../outside.txt"); ok {
		t.Fatal("path traversal was accepted")
	}
}

func TestExtractBudgetLimits(t *testing.T) {
	b := &extractBudget{}
	if err := b.reserve(maxArchiveEntryBytes + 1); err == nil {
		t.Fatal("oversized archive entry was accepted")
	}
	b = &extractBudget{}
	if err := b.reserve(maxArchiveBytes); err != nil {
		t.Fatalf("expected aggregate boundary-sized entry to be accepted: %v", err)
	}
}

func TestProjectArchiveLimits(t *testing.T) {
	if maxProjectArchiveUploadBytes != 10<<30 {
		t.Fatalf("upload limit = %d, want 10 GiB", maxProjectArchiveUploadBytes)
	}
	if maxArchiveFiles != 100000 {
		t.Fatalf("file limit = %d, want 100000", maxArchiveFiles)
	}
	if maxArchiveBytes != 1<<30 {
		t.Fatalf("aggregate limit = %d, want 1 GiB", maxArchiveBytes)
	}
}
