package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func (h *Handler) registerSBOMRoutes(g *gin.RouterGroup) {
	reader := middleware.RequireRole(findingAuditRoles...)
	g.GET("/sbom/overview", reader, h.sbomOverview)
	g.GET("/sbom/components", reader, h.sbomComponents)
	g.GET("/sbom/licenses", reader, h.sbomLicenses)
	g.GET("/sbom/export", reader, h.sbomExport)
	g.GET("/projects/:id/sbom", reader, h.projectSBOM)
	admin := middleware.RequireRole(models.RoleSuperAdmin)
	g.GET("/sbom/policy", admin, h.sbomPolicy)
	g.PUT("/sbom/policy", admin, h.sbomPolicy)
}

func (h *Handler) inventorySnapshots(c *gin.Context, latest bool) (*gorm.DB, bool) {
	q := h.DB.WithContext(c.Request.Context()).Table("sbom_snapshots AS s").
		Joins("JOIN projects p ON p.id=s.project_id AND p.deleted_at IS NULL").
		Joins("JOIN scan_tasks t ON t.id=s.scan_id AND t.project_id=p.id AND t.deleted_at IS NULL").
		Where("s.deleted_at IS NULL")
	q = h.scopeByProjectColumn(q, middleware.GetUserRole(c), middleware.GetUserID(c), "s.project_id")
	projectID := c.Param("id")
	if projectID == "" {
		projectID = c.Query("project_id")
	}
	for _, f := range []struct{ value, column string }{{projectID, "p.id"}, {c.Query("department_id"), "p.department_id"}, {c.Query("scan_id"), "s.scan_id"}} {
		if f.value != "" {
			if _, err := uuid.Parse(f.value); err != nil {
				c.JSON(400, gin.H{"error": "invalid_id"})
				return nil, false
			}
			q = q.Where(f.column+" = ?", f.value)
		}
	}
	if c.Query("scan_id") != "" && projectID == "" {
		c.JSON(400, gin.H{"error": "project_id_required"})
		return nil, false
	}
	if latest && c.Query("scan_id") == "" {
		q = q.Where("s.is_latest")
	}
	if dept := c.Query("department"); dept != "" {
		q = q.Where("p.department_id IN (SELECT id FROM departments WHERE deleted_at IS NULL AND name ILIKE ?)", inventoryLike(dept))
	}
	return q, true
}

func inventoryLike(value string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(value) + "%"
}

func inventoryRows(c *gin.Context, q *gorm.DB, filter bool) (*gorm.DB, bool) {
	q = q.Joins("JOIN sbom_components c ON c.snapshot_id=s.id AND c.project_id=p.id AND c.deleted_at IS NULL")
	if !filter {
		return q, true
	}
	if name := strings.TrimSpace(c.Query("name")); name != "" {
		if c.Query("exact") == "true" {
			q = q.Where("lower(c.name)=lower(?)", name)
		} else {
			q = q.Where("c.name ILIKE ?", inventoryLike(name))
		}
	}
	for _, field := range []string{"version", "purl", "ecosystem", "usage_status", "license_risk", "license_spdx"} {
		if v := c.Query(field); v != "" {
			q = q.Where("c."+field+" = ?", v)
		}
	}
	if v := c.Query("version_range"); v != "" {
		bounds, err := sbom.ParseRange(v)
		if err != nil {
			c.JSON(400, gin.H{"error": "invalid_version_range", "message": "版本区间示例：>=2.0.0, <2.15.0"})
			return nil, false
		}
		q = q.Where("c.semver_key <> ''")
		for _, b := range bounds {
			q = q.Where(`c.semver_key COLLATE "C" `+b.Operator+" ?", b.Key)
		}
	}
	return q, true
}

func sbomDBError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	_ = c.Error(err)
	c.JSON(500, gin.H{"error": "inventory_query_failed", "message": "读取组件台账失败"})
	return true
}

type componentDetail struct {
	models.SBOMComponent
	ProjectName string `json:"project_name"`
	Owner       string `json:"owner"`
	Department  string `json:"department"`
	ScanID      string `json:"scan_id"`
	Branch      string `json:"branch"`
	CommitSHA   string `json:"commit_sha"`
}

func detailQuery(q *gorm.DB) *gorm.DB {
	return q.Joins("LEFT JOIN users u ON u.id=p.owner_id AND u.deleted_at IS NULL").
		Joins("LEFT JOIN departments d ON d.id=p.department_id AND d.deleted_at IS NULL").
		Select("c.*, p.name AS project_name, COALESCE(NULLIF(u.full_name,''),u.username,'') AS owner, COALESCE(d.name,'') AS department,s.scan_id, CASE WHEN COALESCE(c.repository,'')='' THEN s.branch ELSE c.source_branch END AS branch, CASE WHEN COALESCE(c.repository,'')='' THEN s.commit_sha ELSE c.source_commit END AS commit_sha").
		Order("p.name, c.ecosystem, c.name, c.version, c.manifest_path, c.id")
}

func inventoryPage(c *gin.Context, q *gorm.DB, items any, extra gin.H) {
	page := min(max(1, getIntQuery(c, "page", 1)), 10000000)
	size := min(max(1, getIntQuery(c, "page_size", 25)), 200)
	var total int64
	// Count the grouped result as well as ordinary component rows.
	countRows := q.Session(&gorm.Session{}).Select("1")
	delete(countRows.Statement.Clauses, "ORDER BY")
	if sbomDBError(c, q.Session(&gorm.Session{NewDB: true}).Table("(?) inventory_count", countRows).Count(&total).Error) {
		return
	}
	if sbomDBError(c, q.Limit(size).Offset((page-1)*size).Scan(items).Error) {
		return
	}
	if extra == nil {
		extra = gin.H{}
	}
	extra["items"], extra["total"], extra["page"], extra["page_size"] = items, total, page, size
	c.JSON(200, extra)
}

func (h *Handler) sbomComponents(c *gin.Context) {
	q, ok := h.inventorySnapshots(c, true)
	if !ok {
		return
	}
	q, ok = inventoryRows(c, q, true)
	if !ok {
		return
	}
	if c.Query("view") == "details" {
		rows := []componentDetail{}
		inventoryPage(c, detailQuery(q), &rows, nil)
		return
	}
	var groups = []struct {
		Name          string `json:"name"`
		Ecosystem     string `json:"ecosystem"`
		ProjectCount  int    `json:"project_count"`
		InUseProjects int    `json:"in_use_projects"`
		VersionCount  int    `json:"version_count"`
	}{}
	q = q.Select("c.name,c.ecosystem,count(distinct p.id) AS project_count,count(distinct p.id) FILTER (WHERE c.usage_status='in_use') AS in_use_projects,count(distinct NULLIF(c.version,'')) AS version_count").
		Group("c.ecosystem,c.name").Order("project_count DESC,c.name,c.ecosystem")
	inventoryPage(c, q, &groups, nil)
}

func (h *Handler) sbomLicenses(c *gin.Context) {
	q, ok := h.inventorySnapshots(c, true)
	if !ok {
		return
	}
	q, ok = inventoryRows(c, q, true)
	if !ok {
		return
	}
	rows := []struct {
		LicenseSPDX    string `gorm:"column:license_spdx" json:"license_spdx"`
		LicenseRisk    string `json:"license_risk"`
		ProjectCount   int    `json:"project_count"`
		ComponentCount int    `json:"component_count"`
	}{}
	q = q.Select("c.license_spdx,c.license_risk,count(distinct p.id) AS project_count,count(distinct (c.ecosystem,c.name,c.version)) AS component_count").
		Group("c.license_spdx,c.license_risk").Order("CASE c.license_risk WHEN 'high' THEN 0 WHEN 'unknown' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,c.license_spdx")
	inventoryPage(c, q, &rows, nil)
}

func (h *Handler) sbomOverview(c *gin.Context) {
	q, ok := h.inventorySnapshots(c, true)
	if !ok {
		return
	}
	var out struct {
		CoveredProjects int     `json:"covered_projects"`
		Components      int     `json:"components"`
		Occurrences     int     `json:"occurrences"`
		InUse           int     `json:"in_use"`
		InUseRatio      float64 `json:"in_use_ratio"`
		Low             int     `json:"low"`
		Medium          int     `json:"medium"`
		High            int     `json:"high"`
		Unknown         int     `json:"unknown"`
	}
	err := q.Joins("LEFT JOIN sbom_components c ON c.snapshot_id=s.id AND c.project_id=p.id AND c.deleted_at IS NULL").
		Select(`count(distinct p.id) AS covered_projects,count(distinct (c.ecosystem,c.name,c.version)) FILTER (WHERE c.id IS NOT NULL) AS components,count(c.id) AS occurrences,
		count(*) FILTER (WHERE c.usage_status='in_use') AS in_use,count(*) FILTER (WHERE c.license_risk='low') AS low,count(*) FILTER (WHERE c.license_risk='medium') AS medium,
		count(*) FILTER (WHERE c.license_risk='high') AS high,count(*) FILTER (WHERE c.license_risk='unknown') AS unknown`).Scan(&out).Error
	if sbomDBError(c, err) {
		return
	}
	if out.Occurrences > 0 {
		out.InUseRatio = float64(out.InUse) / float64(out.Occurrences)
	}
	c.JSON(200, out)
}

func snapshotForExport(c *gin.Context, q *gorm.DB) (*models.SBOMSnapshot, bool) {
	var s models.SBOMSnapshot
	selected := q.Session(&gorm.Session{})
	if c.Query("scan_id") == "" {
		selected = selected.Where("s.is_latest")
	}
	err := selected.Select("s.*").Take(&s).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		c.JSON(404, gin.H{"error": "snapshot_not_found", "message": "没有可查看的 SBOM 快照"})
		return nil, false
	}
	return &s, !sbomDBError(c, err)
}

func (h *Handler) projectSBOM(c *gin.Context) {
	q, ok := h.inventorySnapshots(c, false)
	if !ok {
		return
	}
	if c.Query("view") == "snapshots" {
		rows := []models.SBOMSnapshot{}
		inventoryPage(c, q.Select("s.*").Order("t.created_at DESC,t.id DESC"), &rows, nil)
		return
	}
	s, ok := snapshotForExport(c, q)
	if !ok {
		return
	}
	q, ok = inventoryRows(c, q.Where("s.id=?", s.ID), true)
	if !ok {
		return
	}
	rows := []componentDetail{}
	inventoryPage(c, detailQuery(q), &rows, gin.H{"snapshot": s})
}

func (h *Handler) sbomPolicy(c *gin.Context) {
	db := h.DB.WithContext(c.Request.Context())
	if c.Request.Method == http.MethodGet {
		p, err := sbom.LoadPolicy(db)
		if !sbomDBError(c, err) {
			c.JSON(200, p)
		}
		return
	}
	var p sbom.Policy
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(400, gin.H{"error": "invalid_policy"})
		return
	}
	if err := p.Normalize(); err != nil {
		c.JSON(400, gin.H{"error": "invalid_policy", "message": err.Error()})
		return
	}
	data, _ := json.Marshal(p)
	if !sbomDBError(c, db.Save(&models.SystemSetting{Key: sbom.PolicyKey, Value: string(data), Category: "sbom"}).Error) {
		c.JSON(200, p)
	}
}
