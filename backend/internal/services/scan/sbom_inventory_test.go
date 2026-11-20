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
