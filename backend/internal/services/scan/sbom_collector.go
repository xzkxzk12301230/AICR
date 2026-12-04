package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
	"github.com/aicr/platform/internal/services/sbom"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Called with the complete source list before any change filtering, agent
// work, index release or source cleanup.
func collectScanSBOM(db *gorm.DB, task *models.ScanTask, sources []scanSource) {
	ctx := activeScanContext(task.ID)
	if err := collectSnapshot(ctx, db, task, sources); err != nil && ctx.Err() == nil {
		recordScanWarning(db, task, fmt.Sprintf("SBOM 采集失败，保留上次完整资产快照：%v", err))
	}
}
func collectSnapshot(ctx context.Context, db *gorm.DB, task *models.ScanTask, sources []scanSource) error {
	db = db.WithContext(ctx)
	var existing int64
	if err := db.Model(&models.SBOMSnapshot{}).Where("scan_id = ?", task.ID).Count(&existing).Error; err != nil || existing > 0 {
		return err
	}
	manager := sandbox.DefaultManager()
	if !manager.IsAvailable() {
		return fmt.Errorf("Trivy 沙箱不可用")
	}
	selection := parseScanSelection(task.Config)
	limited := len(selection.TargetFiles) > 0 || len(selection.ExcludePatterns) > 0
	snapshot := models.SBOMSnapshot{ScanID: task.ID, ProjectID: task.ProjectID, CommitSHA: task.CommitSHA, Branch: task.Branch}
	policy, err := sbom.LoadPolicy(db)
	if err != nil {
		return err
	}
	licenseCatalog, err := sbom.LoadMavenLicenseCatalog(config.Config.SBOMMavenLicenseCatalog)
	if err != nil {
		recordScanNotice(db, task, fmt.Sprintf("Maven 自定义协议目录读取失败，本次使用内置发行版协议数据：%v", err))
	}
	var components []models.SBOMComponent
	for i, source := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		revision := ""
		if _, err := os.Lstat(filepath.Join(source.Root, ".git")); err == nil {
			revision = gitSourceRevision(source.Root)
		}
		if i == 0 {
			snapshot.CommitSHA = firstNonEmpty(revision, snapshot.CommitSHA)
			revision = snapshot.CommitSHA
			source.Branch = firstNonEmpty(task.Branch, source.Branch)
			snapshot.Branch = source.Branch
		}
		// The normal sandbox home is an empty tmpfs. Point only this read-only
		// inventory process at the image's offline .m2/repository.
		reportFor := func(root string) (string, error) {
			result := manager.ExecuteToolArgs(ctx, "trivy", root, map[string]string{"HOME": sandbox.SBOMMavenHome}, 0, "none", inventoryTrivyArgs("/dev/null", "/opt/trivy-cache")...)
			if !result.Success {
				return "", fmt.Errorf("%s: %s %s", source.Name, result.Error, truncateInventoryError(result.Stderr))
			}
			return result.Stdout, nil
		}
		report, err := reportFor(source.Root)
		if err != nil {
			return err
		}
		// A path-limited audit still inventories the full repository.
		if limited {
			source.Files, err = collectFiles(source.Root, "")
			if err != nil {
				return err
			}
		}
		rows, err := inventoryComponents(source, report, policy)
		if err != nil {
			return fmt.Errorf("%s: %w", source.Name, err)
		}
		if err := fillMavenDeclaredVersions(ctx, source, rows, config.Config.SandboxWorkspaceRoot, reportFor, policy); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			recordScanNotice(db, task, fmt.Sprintf("%s：Maven 声明版本补充解析失败，保留已采集的组件和版本：%v", source.Name, err))
		}
		for j := range rows {
			applyMavenLicense(&rows[j], licenseCatalog, policy)
			rows[j].Repository, rows[j].SourceBranch, rows[j].SourceCommit = source.Name, source.Branch, revision
		}
		components = append(components, rows...)
	}
	sbom.DefaultLicenseResolver().EnrichComponents(ctx, components, policy)
	return persistInventory(db, snapshot, components)
}

func inventoryTrivyArgs(configPath, cacheDir string) []string {
	return []string{"fs", "--quiet",
		"--config", configPath, "--cache-dir", cacheDir, "--cache-backend", "memory",
		"--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan",
		"--scanners", "license", "--include-dev-deps", "--list-all-pkgs",
		"--file-patterns", `pip:(^|/)requirements[^/]*\.txt$`, "--format", "json", "."}
}

func persistInventory(db *gorm.DB, snapshot models.SBOMSnapshot, components []models.SBOMComponent) error {
	for _, c := range components {
		if c.UsageStatus == "in_use" {
			snapshot.InUseCount++
		}
		switch c.LicenseRisk {
		case "high":
			snapshot.HighRiskLicenseCount++
		case "unknown":
			snapshot.UnknownLicenseCount++
		}
	}
	snapshot.TotalComponents = len(components)
	return db.Transaction(func(tx *gorm.DB) error {
		created := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "scan_id"}}, DoNothing: true}).Create(&snapshot)
		if created.Error != nil || created.RowsAffected == 0 {
			return created.Error
		}
		for i := range components {
			components[i].SnapshotID = snapshot.ID
			components[i].ProjectID = snapshot.ProjectID
		}
		if len(components) == 0 {
			return nil
		}
		return tx.CreateInBatches(&components, 100).Error
	})
}

func truncateInventoryError(message string) string {
	r := []rune(strings.TrimSpace(message))
	if len(r) > 500 {
		return string(r[:500]) + "…"
	}
	return string(r)
}

// Serialize publication per project. Choose by scan creation order so an
// older scan completing late cannot overwrite a newer revision's inventory.
func persistScanCompletion(db *gorm.DB, task *models.ScanTask, status, phase string, at time.Time) (int64, error) {
	var changed int64
	err := db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&models.ScanTask{}).Where("id = ? AND status NOT IN ?", task.ID, scanStoppedStatuses).Updates(map[string]interface{}{
			"status": status, "phase": phase, "completed_at": at,
		})
		changed = result.RowsAffected
		if result.Error != nil || changed == 0 {
			return result.Error
		}
		var project models.Project
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id").First(&project, "id = ?", task.ProjectID).Error; err != nil {
			return err
		}
		var latest models.SBOMSnapshot
		err := tx.Model(&models.SBOMSnapshot{}).Select("sbom_snapshots.id, sbom_snapshots.is_latest").
			Joins("JOIN scan_tasks t ON t.id = sbom_snapshots.scan_id AND t.deleted_at IS NULL").
			Where("sbom_snapshots.project_id = ? AND t.status IN ?", task.ProjectID, []string{"completed", "completed_with_warnings"}).
			Order("t.created_at DESC, t.id DESC").Take(&latest).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil || latest.IsLatest {
			return err
		}
		if err := tx.Model(&models.SBOMSnapshot{}).Where("project_id = ? AND is_latest", task.ProjectID).Update("is_latest", false).Error; err != nil {
			return err
		}
		return tx.Model(&latest).Update("is_latest", true).Error
	})
	return changed, err
}
