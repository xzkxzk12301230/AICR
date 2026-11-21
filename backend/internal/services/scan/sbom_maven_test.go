package scan

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
)

func TestSBOMMavenModuleEvidenceAndVersions(t *testing.T) {
	const gson = "com.google.code.gson:gson"
	const root = "<project><dependencyManagement><dependencies><dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>9</version></dependency></dependencies></dependencyManagement></project>"
	const module = "<project><dependencies><dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>2.8.9</version></dependency><dependency><groupId>org.example</groupId><artifactId>tests</artifactId><scope>test</scope></dependency></dependencies></project>"
	dir, files, _ := semanticFixture(t, map[string]string{
		"pom.xml": root, "one/pom.xml": module, "two/pom.xml": module,
		"one/src/main/java/A.java": "import com.google.gson.Gson;\nimport com.google.crypto.tink.integration.awskms.AwsKmsClient;",
		"one/src/main/kotlin/B.kt": "import com.google.gson.*",
		"two/src/test/java/T.java": "import com.google.gson.Gson;",
		"two/src/main/java/C.java": "/*\nimport com.google.gson.Gson;\n*/",
	})
	g := inventoryPackage{ID: "g-one", Name: gson, Relationship: "direct"}
	g.Identifier.PURL = "pkg:maven/com.google.code.gson/gson?type=jar"
	shared := inventoryPackage{ID: "shared", Name: "com.example:shared", Version: "1.1", Relationship: "indirect"}
	report := []inventoryResult{
		{Target: "pom.xml", Packages: []inventoryPackage{{ID: "parent", Relationship: "root", DependsOn: []string{"one", "shared"}}, {ID: "one", Relationship: "workspace", DependsOn: []string{"g-one"}}, g, shared}},
		{Target: "one/pom.xml", Packages: []inventoryPackage{{ID: "one", Relationship: "root"}, g, shared, {Name: "com.google.crypto.tink:tink", Relationship: "direct"}, {Name: "com.google.crypto.tink:tink-awskms", Relationship: "direct"}}},
	}
	raw, _ := json.Marshal(map[string]any{"SchemaVersion": 2, "Results": report})
	source := scanSource{Root: dir, Prefix: "api", Files: files}
	rows, err := inventoryComponents(source, string(raw), sbom.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]models.SBOMComponent{}
	for _, r := range rows {
		key := r.ManifestPath + "#" + r.Name
		if _, ok := byKey[key]; ok {
			t.Fatalf("duplicate %s", key)
		}
		byKey[key] = r
	}
	got := byKey["api/one/pom.xml#"+gson]
	if got.Version != "2.8.9" || got.PURL != "pkg:maven/com.google.code.gson/gson@2.8.9?type=jar" || got.SemverKey == "" || got.UsageStatus != "in_use" || len(got.UsageEvidence) != 2 || !strings.HasPrefix(got.UsageEvidence[0], "api/one/src/main/") {
		t.Fatalf("module evidence/version: %+v", got)
	}
	if _, ok := byKey["api/pom.xml#"+gson]; ok {
		t.Fatal("workspace copy or management-only declaration attributed to root")
	}
	if byKey["api/pom.xml#com.example:shared"].Version != "1.1" {
		t.Fatal("lost parent's own transitive dependency")
	}
	if byKey["api/two/pom.xml#"+gson].UsageStatus != "unknown" || byKey["api/two/pom.xml#org.example:tests"].UsageStatus != "dev_only" {
		t.Fatal("test-only import or sibling evidence leaked across modules")
	}
	if byKey["api/one/pom.xml#com.google.crypto.tink:tink"].UsageStatus != "unknown" || byKey["api/one/pom.xml#com.google.crypto.tink:tink-awskms"].UsageStatus != "in_use" {
		t.Fatal("Maven siblings sharing a namespace were confused")
	}
	if err := fillMavenDeclaredVersions(context.Background(), source, rows, t.TempDir(), func(staged string) (string, error) {
		p, err := os.ReadFile(filepath.Join(staged, "two", "pom.xml"))
		if err != nil || !strings.Contains(string(p), "<scope>compile</scope>") {
			t.Fatal("missing scoped version probe", err)
		}
		p, err = os.ReadFile(filepath.Join(dir, "two", "pom.xml"))
		if err != nil || string(p) != module {
			t.Fatal("source POM changed", err)
		}
		return `{"SchemaVersion":2,"Results":[{"Target":"two/pom.xml","Packages":[{"Name":"org.example:tests","Version":"1.3.0","Relationship":"direct","Licenses":["MIT"]},{"Name":"other","Version":"7","Relationship":"indirect"}]}]}`, nil
	}, sbom.Policy{Deny: []string{"MIT"}}); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Name == "org.example:tests" && r.ManifestPath == "api/two/pom.xml" && (r.UsageStatus != "dev_only" || r.Version != "1.3.0" || r.PURL != "pkg:maven/org.example/tests@1.3.0" || r.LicenseSource != "Trivy" || r.LicenseRisk != "high") {
			t.Fatalf("version probe changed scope or missed version: %+v", r)
		}
	}
}

func TestSBOMMavenVersionPrecedence(t *testing.T) {
	for _, tc := range []struct{ version, constraint, purl, want string }{
		{"2.0.0", "1.0", "pkg:maven/com.example/lib@2.0.0", "2.0.0"},
		{"", "1.0", "pkg:maven/com.example/lib@2.0.0?classifier=tests", "2.0.0"},
		{"", "", "pkg:maven/com.example/lib@%24%7Bmissing%7D", ""},
		{"", "[2.0]", "", "2.0"}, {"", "${lib.version}", "", ""}, {"", "[1.0,2.0)", "", ""}, {"", "LATEST", "", ""},
	} {
		p := inventoryPackage{Name: "com.example:lib", Version: tc.version}
		p.Identifier.PURL = tc.purl
		completeInventoryVersion(&p, "maven", tc.constraint)
		if p.Version != tc.want {
			t.Errorf("%+v: got %q", tc, p.Version)
		}
	}
}

func TestSBOMMavenReleaseLicenseEvidence(t *testing.T) {
	catalog, err := sbom.LoadMavenLicenseCatalog("")
	if err != nil {
		t.Fatal(err)
	}
	policy := sbom.Policy{Deny: []string{"Apache-2.0"}}
	for _, tc := range []struct{ name, version, reported, spdx, risk, source string }{
		{"com.google.code.gson:gson", "2.8.9", "", "Apache-2.0", "high", "Maven POM · com.google.code.gson:gson:2.8.9"},
		{"com.google.guava:guava", "31.1-jre", "NOASSERTION", "Apache-2.0", "high", "Maven POM · com.google.guava:guava-parent:31.1-jre"},
		{"com.h2database:h2", "1.4.200", "", "MPL-2.0 OR EPL-1.0", "medium", "Maven POM · com.h2database:h2:1.4.200"},
		{"com.google.code.gson:gson", "2.8.8", "", "UNKNOWN", "unknown", ""},
		{"com.google.code.gson:gson", "", "", "UNKNOWN", "unknown", ""},
		{"com.google.code.gson:gson", "2.8.9", "MIT", "MIT", "low", "Trivy"},
		{"com.google.code.gson:gson", "2.8.9", "Vendor-specific terms", "UNKNOWN", "unknown", "Trivy"},
	} {
		row := models.SBOMComponent{Name: tc.name, Version: tc.version, Ecosystem: "maven", LicenseRaw: tc.reported}
		row.LicenseSPDX, row.LicenseRisk = policy.Classify(row.LicenseRaw)
		if !sbom.MissingLicense(row.LicenseRaw) {
			row.LicenseSource = "Trivy"
		}
		applyMavenLicense(&row, catalog, policy)
		if row.LicenseSPDX != tc.spdx || row.LicenseRisk != tc.risk || row.LicenseSource != tc.source {
			t.Errorf("%+v: got %+v", tc, row)
		}
	}
}

func TestSBOMRealMavenResolution(t *testing.T) {
	bin := os.Getenv("AICR_TEST_TRIVY")
	if bin == "" {
		t.Skip("set AICR_TEST_TRIVY to the Trivy executable")
	}
	dir, files, _ := semanticFixture(t, map[string]string{
		"pom.xml":     `<project><modelVersion>4.0.0</modelVersion><groupId>demo.local</groupId><artifactId>parent</artifactId><version>1</version><packaging>pom</packaging><modules><module>app</module></modules><properties><sdk.version>4.7.1</sdk.version></properties><dependencyManagement><dependencies><dependency><groupId>demo.lib</groupId><artifactId>sdk</artifactId><version>${sdk.version}</version></dependency></dependencies></dependencyManagement></project>`,
		"app/pom.xml": `<project><modelVersion>4.0.0</modelVersion><parent><groupId>demo.local</groupId><artifactId>parent</artifactId><version>1</version></parent><artifactId>app</artifactId><dependencies><dependency><groupId>demo.lib</groupId><artifactId>sdk</artifactId><scope>test</scope></dependency></dependencies></project>`,
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cache := t.TempDir()
	run := func(root string) (string, error) {
		cmd := exec.CommandContext(ctx, bin, inventoryTrivyArgs(os.DevNull, cache)...)
		cmd.Dir = root
		data, err := cmd.Output()
		return string(data), err
	}
	input := scanSource{Root: dir, Files: files}
	report, err := run(dir)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := inventoryComponents(input, report, sbom.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := fillMavenDeclaredVersions(ctx, input, rows, t.TempDir(), run, sbom.Policy{}); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ManifestPath != "app/pom.xml" || rows[0].UsageStatus != "dev_only" || rows[0].Version != "4.7.1" {
		t.Fatalf("test-scoped version from parent POM: %+v", rows)
	}
}
