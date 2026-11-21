package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSBOMMavenCatalogPolicy(t *testing.T) {
	release := MavenLicenseDeclaration{Licenses: []string{"MIT", "GPL-2.0-only"}}
	if _, expr, risk := release.Classify(Policy{}); expr != "MIT OR GPL-2.0-only" || risk != "low" {
		t.Fatalf("Maven alternatives: %s %s", expr, risk)
	}
	release.Comments = []string{"Code only", "Documentation only"}
	if raw, expr, risk := release.Classify(Policy{}); !strings.Contains(raw, "Code only") || expr != "UNKNOWN" || risk != "unknown" {
		t.Fatalf("scoped licenses: %s %s %s", raw, expr, risk)
	}

	const gav = "com.google.code.gson:gson:2.8.9"
	release = MavenLicenseDeclaration{Licenses: []string{"MIT"}, DeclaredIn: gav, SHA256: strings.Repeat("aa", 32)}
	data, err := json.Marshal(MavenLicenseCatalog{gav: release})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "mirror.json")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	catalog, err := LoadMavenLicenseCatalog(file)
	if err != nil || catalog[gav].Licenses[0] != "MIT" || defaultMavenLicenses[gav].Licenses[0] != "Apache-2.0" {
		t.Fatalf("custom catalog override: %v", err)
	}
	if err := os.WriteFile(file, []byte(`{"invalid":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	catalog, err = LoadMavenLicenseCatalog(file)
	if err == nil || catalog[gav].Licenses[0] != "Apache-2.0" {
		t.Fatal("an invalid catalog must be reported and preserve bundled evidence")
	}
}
