package handlers

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func (h *Handler) sbomExport(c *gin.Context) {
	format := c.DefaultQuery("format", "csv")
	if format != "csv" && format != "cyclonedx" {
		c.JSON(400, gin.H{"error": "invalid_format"})
		return
	}
	q, ok := h.inventorySnapshots(c, format == "csv")
	if !ok {
		return
	}
	filename, contentType := "sbom-components.csv", "text/csv; charset=utf-8"
	var snapshot *models.SBOMSnapshot
	if format == "cyclonedx" {
		if c.Query("project_id") == "" {
			c.JSON(400, gin.H{"error": "project_id_required"})
			return
		}
		snapshot, ok = snapshotForExport(c, q)
		if !ok {
			return
		}
		q = q.Where("s.id=?", snapshot.ID)
		filename, contentType = "sbom-"+snapshot.ScanID+".cdx.json", "application/json"
	}
	q, ok = inventoryRows(c, q, format == "csv")
	if !ok {
		return
	}
	// Finish the query before sending HTTP 200. Spool large exports to disk
	// so cancellation or a database error cannot deliver a successful partial BOM.
	f, err := os.CreateTemp("", "aicr-sbom-*")
	if sbomDBError(c, err) {
		return
	}
	defer os.Remove(f.Name())
	defer f.Close()
	w := bufio.NewWriter(f)
	if err = writeInventoryExport(w, detailQuery(q), snapshot); err == nil {
		err = w.Flush()
	}
	if sbomDBError(c, err) {
		return
	}
	if _, err = f.Seek(0, io.SeekStart); sbomDBError(c, err) {
		return
	}
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.Header("Content-Type", contentType)
	http.ServeContent(c.Writer, c.Request, filename, time.Time{}, f)
}

func writeInventoryExport(w io.Writer, q *gorm.DB, s *models.SBOMSnapshot) error {
	rows, err := q.Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	var csvOut *csv.Writer
	if s == nil {
		if _, err = io.WriteString(w, "\uFEFF"); err != nil {
			return err
		}
		csvOut = csv.NewWriter(w)
		csvOut.UseCRLF = true
		if err = csvOut.Write([]string{"项目", "代码库", "负责人", "部门", "分支", "提交", "扫描 ID", "组件", "版本", "声明约束", "生态", "PURL", "依赖类型", "作用域", "使用状态", "引用证据", "清单路径", "原始协议", "SPDX", "协议风险", "协议来源"}); err != nil {
			return err
		}
	} else {
		meta := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "serialNumber": "urn:uuid:" + s.ID,
			"metadata": map[string]any{"timestamp": s.CreatedAt.UTC().Format(time.RFC3339), "component": map[string]string{"type": "application", "name": s.ProjectID, "version": s.CommitSHA},
				"properties": []map[string]string{{"name": "aicr:scan_id", "value": s.ScanID}, {"name": "aicr:branch", "value": s.Branch}}}}
		header, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		if _, err = w.Write(header[:len(header)-1]); err != nil {
			return err
		}
		if _, err = io.WriteString(w, `,"components":[`); err != nil {
			return err
		}
	}
	first := true
	for rows.Next() {
		var row componentDetail
		if err := q.ScanRows(rows, &row); err != nil {
			return err
		}
		if csvOut != nil {
			fields := []string{row.ProjectName, row.Repository, row.Owner, row.Department, row.Branch, row.CommitSHA, row.ScanID, row.Name, row.Version, row.VersionConstraint, row.Ecosystem, row.PURL, row.DependencyType, row.Scope, row.UsageStatus, strings.Join(row.UsageEvidence, " | "), row.ManifestPath, row.LicenseRaw, row.LicenseSPDX, row.LicenseRisk, row.LicenseSource}
			for i, v := range fields {
				fields[i] = inventoryCSVCell(v)
			}
			if err := csvOut.Write(fields); err != nil {
				return err
			}
		} else {
			if !first {
				if _, err := io.WriteString(w, ","); err != nil {
					return err
				}
			}
			first = false
			if err := json.NewEncoder(w).Encode(bomComponent(row)); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if csvOut != nil {
		csvOut.Flush()
		return csvOut.Error()
	}
	_, err = io.WriteString(w, "]}")
	return err
}

func inventoryCSVCell(value string) string {
	clean := strings.TrimSpace(value)
	if (len(clean) > 0 && strings.ContainsRune("=+-@", rune(clean[0]))) || strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") {
		return "'" + value
	}
	return value
}

func bomComponent(c componentDetail) map[string]any {
	result := map[string]any{"type": "library", "bom-ref": c.ID, "name": c.Name}
	if c.Version != "" {
		result["version"] = c.Version
	}
	if c.PURL != "" {
		result["purl"] = c.PURL
	}
	if c.LicenseSPDX != "" && c.LicenseSPDX != "UNKNOWN" {
		result["licenses"] = []map[string]string{{"expression": c.LicenseSPDX}}
	} else if c.LicenseRaw != "" {
		result["licenses"] = []map[string]any{{"license": map[string]string{"name": c.LicenseRaw}}}
	}
	properties := []map[string]string{
		{"name": "aicr:repository", "value": c.Repository}, {"name": "aicr:source_commit", "value": c.CommitSHA}, {"name": "aicr:source_branch", "value": c.Branch},
		{"name": "aicr:manifest", "value": c.ManifestPath}, {"name": "aicr:usage", "value": c.UsageStatus},
		{"name": "aicr:license_risk", "value": c.LicenseRisk}, {"name": "aicr:dependency_type", "value": c.DependencyType}, {"name": "aicr:scope", "value": c.Scope},
	}
	if c.VersionConstraint != "" {
		properties = append(properties, map[string]string{"name": "aicr:version_constraint", "value": c.VersionConstraint})
	}
	if c.LicenseSource != "" {
		properties = append(properties, map[string]string{"name": "aicr:license_source", "value": c.LicenseSource})
	}
	for _, loc := range c.UsageEvidence {
		properties = append(properties, map[string]string{"name": "aicr:usage_evidence", "value": loc})
	}
	result["properties"] = properties
	return result
}
