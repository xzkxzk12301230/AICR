package scan

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestSBOMInventoryScopes(t *testing.T) {
	root := t.TempDir()
	source := scanSource{Root: root, Prefix: "api"}
	for rel, content := range map[string]string{
		"one/package.json": `{"dependencies":{"lib":"1","unused":"1","pg":"1","config-lib":"^2"},"devDependencies":{"test-lib":"2"}}`,
		"two/package.json": `{"dependencies":{"lib":"1"}}`,
		"one/entry.js":     `import lib from "lib"`,
		"one/other.js":     `require("lib")`,
		"one/env.yaml":     `adapter: "config-lib"`,
	} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		source.Files = append(source.Files, p)
	}
	pkgs := []inventoryPackage{{Name: "lib", Version: "1.0.0", Relationship: "direct", Licenses: []string{"MIT OR GPL-2.0"}}, {Name: "child", Relationship: "indirect"}, {Name: "test-lib", Dev: true, Relationship: "direct"}}
	report := map[string]any{"SchemaVersion": 2, "Results": []inventoryResult{{Target: "one/package-lock.json", Type: "npm", Packages: pkgs}, {Target: "two/package-lock.json", Type: "npm", Packages: pkgs[:1]}}}
	raw, _ := json.Marshal(report)
	rows, err := inventoryComponents(source, string(raw), sbom.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{"one/lib": "in_use", "two/lib": "declared_unused", "one/pg": "unknown", "one/test-lib": "dev_only", "one/child": "transitive", "one/config-lib": "in_use", "one/unused": "declared_unused"}
	for _, r := range rows {
		key := filepath.Base(filepath.Dir(r.ManifestPath)) + "/" + r.Name
		if r.UsageStatus != expected[key] {
			t.Errorf("%s: got %s, expected %s", key, r.UsageStatus, expected[key])
		}
		delete(expected, key)
		if key == "one/lib" && (len(r.UsageEvidence) != 2 || r.LicenseRisk != "low") {
			t.Errorf("evidence/license: %+v", r)
		}
		if key == "one/config-lib" && (r.Version != "" || r.VersionConstraint != "^2") {
			t.Errorf("unresolved version: %+v", r)
		}
	}
	if len(expected) != 0 {
		t.Fatalf("missing %v", expected)
	}
}

func TestSBOMPublicationPG(t *testing.T) {
	dsn := os.Getenv("AICR_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set AICR_TEST_DATABASE_URL")
	}
	db, err := gorm.Open(postgres.Open(dsn))
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := db.DB()
	defer pool.Close()
	tx := db.Begin()
	defer tx.Rollback()
	schema := "sbom_test_" + uuid.NewString()[:8]
	if err = tx.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatal(err)
	}
	if err = tx.Exec("SET LOCAL search_path TO " + schema).Error; err != nil {
		t.Fatal(err)
	}
	if err = tx.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatal(err)
	}
	u := models.User{Email: "owner@test.local", Username: "owner"}
	if err = tx.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	p := models.Project{Name: "inventory", OwnerID: u.ID}
	if err = tx.Create(&p).Error; err != nil {
		t.Fatal(err)
	}
	var tasks []models.ScanTask
	for i := 0; i < 3; i++ {
		task := models.ScanTask{Base: models.Base{CreatedAt: time.Now().Add(time.Duration(i) * time.Hour)}, ProjectID: p.ID, UserID: u.ID, Status: "running"}
		if err = tx.Create(&task).Error; err != nil {
			t.Fatal(err)
		}
		s := models.SBOMSnapshot{ProjectID: p.ID, ScanID: task.ID}
		if err = persistInventory(tx, s, []models.SBOMComponent{{Name: "lib", LicenseRisk: "high", UsageStatus: "in_use"}}); err != nil {
			t.Fatal(err)
		}
		if err = persistInventory(tx, s, nil); err != nil {
			t.Fatal(err)
		}
		var stored models.SBOMSnapshot
		if err := tx.Take(&stored, "scan_id=?", task.ID).Error; err != nil || stored.IsLatest || stored.TotalComponents != 1 || stored.HighRiskLicenseCount != 1 || stored.InUseCount != 1 {
			t.Fatalf("retried inventory: %v %+v", err, stored)
		}
		tasks = append(tasks, task)
	}
	for _, i := range []int{1, 0, 2} {
		if _, err := persistScanCompletion(tx, &tasks[i], "completed_with_warnings", "warning", time.Now()); err != nil {
			t.Fatal(err)
		}
		var latest []models.SBOMSnapshot
		if err := tx.Where("is_latest").Find(&latest).Error; err != nil {
			t.Fatal(err)
		}
		want := tasks[max(i, 1)].ID
		if len(latest) != 1 || latest[0].ScanID != want {
			t.Fatalf("after %d latest %v, want %s", i, latest, want)
		}
	}
}

func TestSBOMRealTrivy(t *testing.T) {
	bin := os.Getenv("AICR_TEST_TRIVY")
	if bin == "" {
		t.Skip("set AICR_TEST_TRIVY to the Trivy executable")
	}
	root := t.TempDir()
	for name, content := range map[string]string{
		"package.json":         `{"name":"app","version":"1.0.0","dependencies":{"lib":"1.0.0"},"devDependencies":{"devlib":"2.0.0"}}`,
		"package-lock.json":    `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"lib":"1.0.0"},"devDependencies":{"devlib":"2.0.0"}},"node_modules/lib":{"version":"1.0.0","license":"(MIT OR GPL-2.0)"},"node_modules/devlib":{"version":"2.0.0","dev":true}}}`,
		"app.js":               `require("lib")`,
		"requirements-dev.txt": "Flask==2.3.1",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := inventoryTrivyArgs(os.DevNull, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = root
	data, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	files, err := collectFiles(root, "")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := inventoryComponents(scanSource{Root: root, Files: files}, string(data), sbom.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"lib": "in_use", "devlib": "dev_only", "Flask": "dev_only", "flask": "dev_only"}
	if len(rows) != 3 {
		t.Fatalf("unexpected Trivy inventory: %+v", rows)
	}
	for _, r := range rows {
		if r.UsageStatus != want[r.Name] || r.PURL == "" {
			t.Fatalf("unexpected Trivy component: %+v", r)
		}
		if r.Name == "lib" && (r.LicenseSPDX != "MIT OR GPL-2.0-only" || len(r.UsageEvidence) != 1) {
			t.Fatalf("license/evidence: %+v", r)
		}
	}
}

func TestInventoryComponentsMergesDuplicateNpmCopiesInSameLockfile(t *testing.T) {
	root := t.TempDir()
	pkgJSON := filepath.Join(root, "backend", "package.json")
	if err := os.MkdirAll(filepath.Dir(pkgJSON), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkgJSON, []byte(`{"name":"backend","version":"1.0.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	source := scanSource{Root: root, Files: []string{pkgJSON}}

	ansiRuntime := inventoryPackage{
		ID:       "ansi-regex@5.0.1-runtime",
		Name:     "ansi-regex",
		Version:  "5.0.1",
		Indirect: true,
		Dev:      false,
	}
	ansiRuntime.Identifier.PURL = "pkg:npm/ansi-regex@5.0.1"

	ansiDev := inventoryPackage{
		ID:       "ansi-regex@5.0.1-dev",
		Name:     "ansi-regex",
		Version:  "5.0.1",
		Indirect: true,
		Dev:      true,
		Licenses: []string{"MIT"},
	}

	acornDevA := inventoryPackage{
		ID:       "acorn@8.11.2-a",
		Name:     "acorn",
		Version:  "8.11.2",
		Indirect: true,
		Dev:      true,
	}
	acornDevA.Identifier.PURL = "pkg:npm/acorn@8.11.2"

	acornDevB := inventoryPackage{
		ID:       "acorn@8.11.2-b",
		Name:     "acorn",
		Version:  "8.11.2",
		Indirect: true,
		Dev:      true,
	}
	acornDevB.Identifier.PURL = "pkg:npm/acorn@8.11.2"

	report := map[string]any{
		"SchemaVersion": 2,
		"Results": []inventoryResult{
			{
				Target:   "backend/package-lock.json",
				Type:     "npm",
				Packages: []inventoryPackage{ansiDev, ansiRuntime, acornDevA, acornDevB},
			},
		},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}

	rows, err := inventoryComponents(source, string(raw), sbom.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 deduplicated rows, got %d: %+v", len(rows), rows)
	}

	byName := map[string]models.SBOMComponent{}
	for _, row := range rows {
		if _, exists := byName[row.Name]; exists {
			t.Fatalf("duplicate component %s in rows: %+v", row.Name, rows)
		}
		byName[row.Name] = row
	}

	ansi, ok := byName["ansi-regex"]
	if !ok {
		t.Fatalf("missing ansi-regex in rows: %+v", rows)
	}
	if ansi.UsageStatus != "transitive" || ansi.Scope != "runtime" || ansi.DependencyType != "transitive" {
		t.Fatalf("unexpected ansi-regex usage/scope: %+v", ansi)
	}
	if ansi.PURL != "pkg:npm/ansi-regex@5.0.1" || ansi.LicenseSPDX != "MIT" {
		t.Fatalf("expected merged PURL and license on ansi-regex, got: %+v", ansi)
	}

	acorn, ok := byName["acorn"]
	if !ok {
		t.Fatalf("missing acorn in rows: %+v", rows)
	}
	if acorn.UsageStatus != "dev_only" || acorn.Scope != "dev" || acorn.DependencyType != "transitive" {
		t.Fatalf("unexpected acorn usage/scope: %+v", acorn)
	}
}

func TestInventoryDeduplicateManifestComponentsConstraintAndEvidencePrecedence(t *testing.T) {
	rows := []models.SBOMComponent{
		{
			ManifestPath:      "backend/package.json",
			Ecosystem:         "npm",
			Name:              "foo",
			Version:           "",
			VersionConstraint: "^1.0.0",
			DependencyType:    "direct",
			Scope:             "runtime",
			UsageStatus:       "unknown",
		},
		{
			ManifestPath:      "backend/package.json",
			Ecosystem:         "npm",
			Name:              "foo",
			Version:           "",
			VersionConstraint: "^2.0.0",
			DependencyType:    "direct",
			Scope:             "runtime",
			UsageStatus:       "unknown",
		},
		{
			ManifestPath:   "backend/package-lock.json",
			Ecosystem:      "npm",
			Name:           "bar",
			Version:        "3.1.0",
			DependencyType: "transitive",
			Scope:          "dev",
			UsageStatus:    "dev_only",
			UsageEvidence:  []string{"a.js:1", "b.js:2"},
			LicenseSPDX:    "UNKNOWN",
		},
		{
			ManifestPath:      "backend/package-lock.json",
			Ecosystem:         "npm",
			Name:              "bar",
			Version:           "3.1.0",
			VersionConstraint: "^3.0.0",
			PURL:              "pkg:npm/bar@3.1.0",
			SemverKey:         "00003.00001.00000",
			DependencyType:    "direct",
			Scope:             "runtime",
			UsageStatus:       "in_use",
			UsageEvidence:     []string{"b.js:2", "c.js:3"},
			LicenseRaw:        "Apache-2.0",
			LicenseSPDX:       "Apache-2.0",
			LicenseRisk:       "low",
			LicenseSource:     "Trivy",
		},
	}

	got := deduplicateManifestComponents(rows)
	if len(got) != 3 {
		t.Fatalf("expected 3 rows (2 distinct unpinned constraints + 1 merged resolved), got %d: %+v", len(got), got)
	}
	bar := got[2]
	if bar.UsageStatus != "in_use" || bar.DependencyType != "direct" || bar.Scope != "runtime" {
		t.Fatalf("unexpected precedence result: %+v", bar)
	}
	if bar.VersionConstraint != "^3.0.0" || bar.PURL != "pkg:npm/bar@3.1.0" || bar.SemverKey == "" || bar.LicenseSPDX != "Apache-2.0" {
		t.Fatalf("expected metadata and known license merged, got: %+v", bar)
	}
	if len(bar.UsageEvidence) != 3 || bar.UsageEvidence[0] != "a.js:1" || bar.UsageEvidence[1] != "b.js:2" || bar.UsageEvidence[2] != "c.js:3" {
		t.Fatalf("expected order-preserving deduplicated evidence, got: %+v", bar.UsageEvidence)
	}
}

func TestLocalLockfileLicenseExtractionFallback(t *testing.T) {
	root := t.TempDir()
	lockJSON := `{
		"lockfileVersion": 3,
		"packages": {
			"node_modules/@babel/template": {"version": "7.25.0", "license": "MIT"},
			"node_modules/nested/node_modules/brace-expansion": {"version": "2.0.1", "licenses": [{"type": "ISC"}]}
		}
	}`
	lockPath := filepath.Join(root, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(lockJSON), 0600); err != nil {
		t.Fatal(err)
	}
	source := scanSource{Root: root, Prefix: "proj", Files: []string{lockPath}}
	pkgs := []inventoryPackage{
		{Name: "@babel/template", Version: "7.25.0", Relationship: "indirect"},
		{Name: "brace-expansion", Version: "2.0.1", Relationship: "indirect"},
	}
	report, _ := json.Marshal(map[string]any{
		"SchemaVersion": 2,
		"Results":       []inventoryResult{{Target: "package-lock.json", Type: "npm", Packages: pkgs}},
	})
	rows, err := inventoryComponents(source, string(report), sbom.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(rows))
	}
	byName := map[string]models.SBOMComponent{}
	for _, r := range rows {
		byName[r.Name] = r
	}
	if byName["@babel/template"].LicenseSPDX != "MIT" || byName["@babel/template"].LicenseRisk != "low" || byName["@babel/template"].LicenseSource != "Lockfile" {
		t.Fatalf("expected MIT from lockfile, got %+v", byName["@babel/template"])
	}
	if byName["brace-expansion"].LicenseSPDX != "ISC" || byName["brace-expansion"].LicenseRisk != "low" || byName["brace-expansion"].LicenseSource != "Lockfile" {
		t.Fatalf("expected ISC from lockfile, got %+v", byName["brace-expansion"])
	}
}
