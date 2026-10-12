package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestHistoricalRepairCanUseArchivedOriginalAndPreserveVerdict(t *testing.T) {
	root := t.TempDir()
	original := "public void read(String id) {\n jdbcTemplate.queryForList(\"select * from accounts where id=\" + id);\n}"
	if err := os.WriteFile(filepath.Join(root, "Read.java"), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	finding := archiveFindingRepairSource(root, models.Finding{FilePath: "Read.java", LineNumber: 2, Scanner: "semgrep", VerificationStatus: "confirmed", Status: "open", CWE: "CWE-89", Category: "SQL注入", FindingMetadata: `{"custom":"preserve"}`})
	finding.FilePath = "repository/Read.java"
	updated, result, err := GenerateFindingRemediation(context.Background(), nil, "", finding)
	if err != nil || result.Status != "ready" || !strings.Contains(result.FixCode, "?") || updated.VerificationStatus != "confirmed" || updated.Status != "open" || result.FilePath != finding.FilePath {
		t.Fatalf("source-backed repair missing or verdict changed: %#v %v", result, err)
	}
	var metadata map[string]interface{}
	_ = json.Unmarshal([]byte(updated.FindingMetadata), &metadata)
	if metadata["custom"] != "preserve" || metadata["function_sources"] == nil {
		t.Fatal("repair overwrote source/other metadata")
	}
	updated.FixCode = "a truncated invalid snippet"
	detail := PrepareFindingRemediationForDetail(updated)
	if detail.FixCode != result.FixCode {
		t.Fatal("detail did not restore archived complete replacement")
	}
}

func TestArchivedRepairAPIContextSurvivesDetailValidation(t *testing.T) {
	root := t.TempDir()
	original := "const read = async (req, res) => {\n  return Model.findById(req.query.id);\n};"
	if err := os.WriteFile(filepath.Join(root, "read.js"), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	finding := archiveFindingRepairSource(root, models.Finding{FilePath: "read.js", LineNumber: 2, Scanner: "semgrep", VerificationStatus: "confirmed", Status: "open"})
	finding.ID = "read"
	finding.FindingMetadata = repositoryEvidenceMetadata(finding.FindingMetadata, &ai.RepositoryEvidence{References: []ai.RepositorySourceReference{{FilePath: "owner.js", Code: "function enforceOwner(user, id) { return Model.findOne({ _id: id, owner: user._id }); }"}}})
	finding.FixCode = "const read = async (req, res) => { return enforceOwner(req.user, req.query.id); };"
	updated, result, err := GenerateFindingRemediation(context.Background(), nil, "", finding)
	if err != nil || result.Status != "ready" || PrepareFindingRemediationForDetail(updated).FixCode != finding.FixCode {
		t.Fatalf("known scanned API lost during detail validation: %#v %v", result, err)
	}
	if updated.Status != finding.Status || updated.VerificationStatus != finding.VerificationStatus {
		t.Fatal("repair changed verdict/status")
	}
}

func TestRepairMissingSourceOrTrivyDoesNotInventCode(t *testing.T) {
	for _, finding := range []models.Finding{
		{FilePath: "read.js", VerificationStatus: "confirmed", Scanner: "semgrep", FixCode: "return safe();"},
		{FilePath: "package.json", VerificationStatus: "not_required", Scanner: "trivy", FixCode: "upgrade"},
	} {
		updated, result, err := GenerateFindingRemediation(context.Background(), nil, "", finding)
		if err != nil || result.Status == "ready" || updated.FixCode != "" || updated.VerificationStatus != finding.VerificationStatus {
			t.Fatalf("invented source or changed verdict: %#v %#v", updated, result)
		}
	}
}

func TestRepairConfigurationArchiveRetainsWholeFile(t *testing.T) {
	root := t.TempDir()
	code := "{\n  \"name\": \"app\",\n  \"dependencies\": {\"library\": \"1.0.0\"}\n}\n"
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	finding := archiveFindingRepairSource(root, models.Finding{FilePath: "package.json", LineNumber: 3, Scanner: "osv-scanner", VerificationStatus: "not_required"})
	source := findingRemediationSource(finding)
	if !source.Complete || source.Code != code || source.Line != 1 || source.EndLine != 5 {
		t.Fatalf("manifest was replaced with evidence window: %#v", source)
	}
}
