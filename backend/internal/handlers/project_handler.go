// Package handlers - 项目管理处理器
package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/scan"
	cryptoutil "github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type CreateProjectRequest struct {
	Name         string  `json:"name" binding:"required"`
	Description  string  `json:"description"`
	RepoType     string  `json:"repo_type" binding:"required,oneof=github gitlab gitea upload"`
	RepoURL      string  `json:"repo_url"`
	RepoBranch   string  `json:"repo_branch"`
	SSHCredID    *string `json:"ssh_cred_id"`
	DepartmentID *string `json:"department_id"`
	Language     string  `json:"language"`
}

func (h *Handler) userDepartmentID(userID string) string {
	if h.DB == nil || strings.TrimSpace(userID) == "" {
		return ""
	}
	var user models.User
	if err := h.DB.First(&user, "id = ?", userID).Error; err != nil || user.DepartmentID == nil {
		return ""
	}
	return strings.TrimSpace(*user.DepartmentID)
}

func (h *Handler) validateProjectDepartmentAssignment(c *gin.Context, reqDeptID *string) (*string, bool) {
	if reqDeptID == nil {
		return nil, true
	}
	trimmed := strings.TrimSpace(*reqDeptID)
	if trimmed == "" {
		return nil, true
	}
	if middleware.GetUserRole(c) != models.RoleSuperAdmin {
		callerDeptID := h.userDepartmentID(middleware.GetUserID(c))
		if callerDeptID == "" || callerDeptID != trimmed {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "无权将项目分配到其他部门"})
			return nil, false
		}
	}
	if !h.validateDepartmentID(c, &trimmed) {
		return nil, false
	}
	return &trimmed, true
}

// ListProjects 获取项目列表
func (h *Handler) ListProjects(c *gin.Context) {
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 20)
	search := c.Query("search")
	includeDeleted := c.Query("include_deleted") == "true"

	// 审计员：全局只读项目名列表（精简 DTO，不含仓库地址、凭据、描述、扫描配置）
	if roleListsProjectNamesOnly(role) {
		h.listProjectNames(c, page, pageSize, search)
		return
	}

	query := h.DB.Model(&models.Project{})
	if includeDeleted {
		query = query.Unscoped()
	}

	// 项目可见范围统一由 access_scope.go 决定：
	// super_admin/security_officer 全部；dept_admin 本部门+自己创建/参与；member 仅自己创建/参与；auditor 只有上面的项目名列表
	if !roleCanReadProjectData(role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	query = h.scopeByProjectColumn(query, role, userID, "projects.id")

	if search != "" {
		query = query.Where("name ILIKE ? OR description ILIKE ?", "%"+search+"%", "%"+search+"%")
	}

	var total int64
	query.Count(&total)

	var projects []models.Project
	query.Preload("Owner").Preload("Department").
		Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&projects)

	c.JSON(http.StatusOK, gin.H{
		"items":     projects,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// projectNameItem is the minimal project row for roles that may only see
// project names (auditor). It deliberately carries no repository URL,
// credentials, description, owner or scan configuration.
type projectNameItem struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	DepartmentName string    `json:"department_name"`
	CreatedAt      time.Time `json:"created_at"`
}

// listProjectNames answers GET /projects with the global, non-deleted project
// name list (projectNameItem). Search matches the project name only.
func (h *Handler) listProjectNames(c *gin.Context, page, pageSize int, search string) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 500 {
		pageSize = 500
	}
	query := h.DB.Table("projects").
		Joins("LEFT JOIN departments ON departments.id = projects.department_id AND departments.deleted_at IS NULL").
		Where("projects.deleted_at IS NULL")
	if search != "" {
		query = query.Where("projects.name ILIKE ?", "%"+search+"%")
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed"})
		return
	}
	items := []projectNameItem{}
	if err := query.Select("projects.id, projects.name, COALESCE(departments.name, '') AS department_name, projects.created_at").
		Order("projects.created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Scan(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"minimal":   true,
	})
}

// CreateProject 创建项目
func (h *Handler) CreateProject(c *gin.Context) {
	var req CreateProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	if !validateRepositoryInput(c, req.RepoType, req.RepoURL) {
		return
	}
	userID := middleware.GetUserID(c)
	if !h.canUseSSHCred(c, req.SSHCredID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "invalid_ssh_credential"})
		return
	}
	deptID, ok := h.validateProjectDepartmentAssignment(c, req.DepartmentID)
	if !ok {
		return
	}

	project := models.Project{
		Name:         req.Name,
		Description:  req.Description,
		RepoType:     req.RepoType,
		RepoURL:      req.RepoURL,
		RepoBranch:   req.RepoBranch,
		SSHCredID:    req.SSHCredID,
		OwnerID:      userID,
		DepartmentID: deptID,
		Language:     req.Language,
		Status:       "active",
	}

	if project.RepoBranch == "" {
		project.RepoBranch = "main"
	}

	if err := h.DB.Create(&project).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error", "message": "创建项目失败"})
		return
	}

	h.recordAuditLog(userID, "create_project", "project", project.ID, c)
	c.JSON(http.StatusCreated, project)
}

// GetProject 获取项目详情
func (h *Handler) GetProject(c *gin.Context) {
	id := c.Param("id")
	var project models.Project
	if err := h.DB.Preload("Owner").Preload("Department").Preload("ScanTasks", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at DESC").Limit(10)
	}).First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	c.JSON(http.StatusOK, project)
}

// UpdateProject 更新项目
func (h *Handler) UpdateProject(c *gin.Context) {
	id := c.Param("id")
	var req CreateProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	var project models.Project
	if err := h.DB.First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	if !h.canUseSSHCred(c, req.SSHCredID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "invalid_ssh_credential"})
		return
	}

	if !validateRepositoryInput(c, req.RepoType, req.RepoURL) {
		return
	}
	deptID, ok := h.validateProjectDepartmentAssignment(c, req.DepartmentID)
	if !ok {
		return
	}
	updates := map[string]interface{}{
		"name":        req.Name,
		"description": req.Description,
		"repo_type":   req.RepoType,
		"repo_url":    req.RepoURL,
		"repo_branch": req.RepoBranch,
		"ssh_cred_id": req.SSHCredID,
		"language":    req.Language,
	}
	if deptID != nil {
		updates["department_id"] = *deptID
	}
	if err := h.DB.Model(&project).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_error"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "已更新"})
}

// DeleteProject 删除项目
func (h *Handler) DeleteProject(c *gin.Context) {
	id := c.Param("id")
	// 删除上传的源代码目录
	var project models.Project
	if err := h.DB.First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	h.DB.Delete(&models.Project{}, "id = ?", id)
	h.syncProjectFindingTracks(id)
	h.recordAuditLog(middleware.GetUserID(c), "delete_project", "project", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

func (h *Handler) ListDeletedProjects(c *gin.Context) {
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	var projects []models.Project
	if !roleCanReadProjectData(role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	query := h.DB.Unscoped().Model(&models.Project{}).Where("projects.deleted_at IS NOT NULL")
	query = h.scopeByProjectColumn(query, role, userID, "projects.id")
	query.Order("deleted_at DESC").Find(&projects)
	c.JSON(http.StatusOK, gin.H{"items": projects, "total": len(projects)})
}

func (h *Handler) RestoreProject(c *gin.Context) {
	id := c.Param("id")
	var project models.Project
	if err := h.DB.Unscoped().First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	if err := h.DB.Unscoped().Model(&models.Project{}).Where("id = ?", id).Update("deleted_at", nil).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "restore_error"})
		return
	}
	h.syncProjectFindingTracks(id)
	h.recordAuditLog(middleware.GetUserID(c), "restore_project", "project", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "project restored"})
}

func (h *Handler) PermanentDeleteProject(c *gin.Context) {
	id := c.Param("id")
	var project models.Project
	if err := h.DB.Unscoped().First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	if project.RepoType == "upload" {
		_ = os.RemoveAll(filepath.Join("./uploads", project.ID))
	}
	_ = h.DB.Where("key = ?", scan.ProjectBusinessInvariantsSettingKey(id)).Delete(&models.SystemSetting{}).Error
	if err := h.DB.Unscoped().Delete(&models.Project{}, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "delete_error"})
		return
	}
	h.syncProjectFindingTracks(id)
	h.recordAuditLog(middleware.GetUserID(c), "permanent_delete_project", "project", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "project permanently deleted"})
}

type projectBusinessInvariantsRequest struct {
	Invariants         []string `json:"invariants"`
	BusinessInvariants []string `json:"business_invariants"`
	Replace            bool     `json:"replace"`
	Mode               string   `json:"mode"`
}

// GetProjectBusinessInvariants 获取项目级持久业务不变量规则
// GET /api/v1/projects/:id/business-invariants
func (h *Handler) GetProjectBusinessInvariants(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	var project models.Project
	if err := h.DB.First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	invariants := scan.LoadProjectBusinessInvariants(h.DB, project.ID)
	c.JSON(http.StatusOK, gin.H{
		"project_id":          project.ID,
		"invariants":          invariants,
		"business_invariants": invariants,
		"total":               len(invariants),
	})
}

// UpdateProjectBusinessInvariants 采纳/更新项目级持久业务不变量规则
// POST /api/v1/projects/:id/business-invariants
func (h *Handler) UpdateProjectBusinessInvariants(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	var project models.Project
	if err := h.DB.First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canWriteProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	var req projectBusinessInvariantsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	combined := make([]string, 0, len(req.Invariants)+len(req.BusinessInvariants))
	combined = append(combined, req.Invariants...)
	combined = append(combined, req.BusinessInvariants...)
	normalized := scan.NormalizeProjectBusinessInvariants(combined)
	replace := req.Replace || strings.EqualFold(strings.TrimSpace(req.Mode), "replace")
	if !replace && len(normalized) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": "invariants must not be empty"})
		return
	}

	saved, added, err := scan.SaveProjectBusinessInvariants(h.DB, project.ID, normalized, replace)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error", "message": err.Error()})
		return
	}

	h.recordAuditLog(middleware.GetUserID(c), "update_project_business_invariants", "project", project.ID, c)
	c.JSON(http.StatusOK, gin.H{
		"project_id":          project.ID,
		"invariants":          saved,
		"business_invariants": saved,
		"added":               added,
		"total":               len(saved),
	})
}

// UploadProjectCode 上传项目源代码（zip/tar.gz 压缩包）
// POST /api/v1/projects/:id/upload
func (h *Handler) UploadProjectCode(c *gin.Context) {
	id := c.Param("id")
	var project models.Project
	if err := h.DB.First(&project, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "项目不存在"})
		return
	}

	if project.RepoType != "upload" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_repo_type", "message": "仅上传代码类型项目可上传源码"})
		return
	}

	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no_file", "message": "请上传代码压缩包"})
		return
	}

	// 单个项目源码压缩包最大 10GB。
	if file.Size > maxProjectArchiveUploadBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file_too_large", "message": "压缩包不能超过 10GB"})
		return
	}

	// 创建上传目录。重新上传时先清理旧源码，避免历史文件混入扫描结果。
	uploadDir := getProjectUploadDir(project.ID)
	if err := validateUploadPath("./uploads", uploadDir); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_path", "message": err.Error()})
		return
	}
	if err := os.RemoveAll(uploadDir); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "cleanup_error", "message": "清理旧代码失败"})
		return
	}
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "mkdir_error", "message": "创建目录失败"})
		return
	}

	// 保存压缩包
	filename := filepath.Base(file.Filename)
	if filename == "." || filename == string(os.PathSeparator) || filename == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_filename", "message": "文件名无效"})
		return
	}
	zipPath := filepath.Join(uploadDir, filename)
	if err := validateUploadPath(uploadDir, zipPath); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_path", "message": err.Error()})
		return
	}
	if err := c.SaveUploadedFile(file, zipPath); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_error", "message": "保存文件失败"})
		return
	}

	// 解压
	ext := filepath.Ext(filename)
	switch ext {
	case ".zip":
		if err := unzipFile(zipPath, uploadDir); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "unzip_error", "message": "解压失败: " + err.Error()})
			return
		}
	case ".gz", ".tgz":
		if err := untarFile(zipPath, uploadDir); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "untar_error", "message": "解压失败: " + err.Error()})
			return
		}
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported_format", "message": "仅支持 .zip / .tar.gz 格式"})
		return
	}

	// 删除压缩包
	os.Remove(zipPath)

	// 更新项目状态
	h.DB.Model(&project).Update("repo_url", uploadDir)

	h.recordAuditLog(middleware.GetUserID(c), "upload_code", "project", project.ID, c)
	c.JSON(http.StatusOK, gin.H{
		"message": "代码上传成功",
		"path":    uploadDir,
	})
}

// unzipFile 解压 zip 文件
func unzipFile(zipPath, destDir string) error {
	// 使用系统命令 unzip（Linux/macOS）或 PowerShell（Windows）
	// 简化实现：调用 archive/zip
	return extractZip(zipPath, destDir)
}

// untarFile 解压 tar.gz 文件
func untarFile(tarPath, destDir string) error {
	return extractTarGz(tarPath, destDir)
}

// getProjectUploadDir 获取项目上传目录
func getProjectUploadDir(projectID string) string {
	return filepath.Join("./uploads", projectID)
}

// validateUploadPath 防止路径穿越
func validateUploadPath(baseDir, targetPath string) error {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("invalid path: path traversal detected")
	}
	return nil
}

func sshCredentialEncryptionKey() []byte {
	seed := ""
	if config.Config != nil {
		seed = config.Config.EncryptionKey
		if seed == "" {
			seed = config.Config.JWTSecret
		}
	}
	return cryptoutil.DeriveKey("aicr-ssh-cred:" + seed)
}

func encryptSSHPrivateKey(privateKey string) (string, error) {
	return cryptoutil.AESEncryptString(sshCredentialEncryptionKey(), privateKey)
}

func (h *Handler) canUseSSHCred(c *gin.Context, credID *string) bool {
	if credID == nil || strings.TrimSpace(*credID) == "" {
		return true
	}

	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)

	query := h.DB.Model(&models.SSHCred{}).Where("id = ?", *credID)
	if role != models.RoleSuperAdmin {
		query = query.Where("user_id = ?", userID)
	}

	var count int64
	query.Count(&count)
	return count > 0
}

// ==================== SSH 凭证 ====================

// ListSSHCreds 获取 SSH 凭证列表
func (h *Handler) ListSSHCreds(c *gin.Context) {
	userID := middleware.GetUserID(c)
	var creds []models.SSHCred
	h.DB.Where("user_id = ?", userID).Find(&creds)
	c.JSON(http.StatusOK, gin.H{"items": creds})
}

// CreateSSHCred 创建 SSH 凭证
func (h *Handler) CreateSSHCred(c *gin.Context) {
	var req struct {
		Name       string `json:"name" binding:"required"`
		Host       string `json:"host"`
		Username   string `json:"username"`
		PrivateKey string `json:"private_key" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	encryptedKey, err := encryptSSHPrivateKey(req.PrivateKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "encrypt_error", "message": "加密失败"})
		return
	}

	cred := models.SSHCred{
		Name:        req.Name,
		UserID:      middleware.GetUserID(c),
		Host:        req.Host,
		Username:    req.Username,
		PrivateKey:  encryptedKey,
		Fingerprint: fingerprintSSHPrivateKey(req.PrivateKey),
	}
	h.DB.Create(&cred)
	c.JSON(http.StatusCreated, cred)
}

// DeleteSSHCred 删除 SSH 凭证
func (h *Handler) DeleteSSHCred(c *gin.Context) {
	id := c.Param("id")
	userID := middleware.GetUserID(c)
	h.DB.Where("id = ? AND user_id = ?", id, userID).Delete(&models.SSHCred{})
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

func (h *Handler) GenerateSSHKey(c *gin.Context) {
	var req struct {
		Bits int `json:"bits"`
	}
	_ = c.ShouldBindJSON(&req)
	if req.Bits == 0 {
		req.Bits = 4096
	}
	if req.Bits < 2048 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "weak_key"})
		return
	}
	key, err := rsa.GenerateKey(rand.Reader, req.Bits)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "generate_error"})
		return
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	publicKey := "ssh-rsa " + base64.StdEncoding.EncodeToString(marshalSSHRSA(&key.PublicKey))
	c.JSON(http.StatusOK, gin.H{"private_key": string(privatePEM), "public_key": publicKey, "bits": req.Bits})
}

func (h *Handler) TestSSHCred(c *gin.Context) {
	var cred models.SSHCred
	if err := h.DB.First(&cred, "id = ? AND user_id = ?", c.Param("id"), middleware.GetUserID(c)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	privateKey, err := decryptSSHPrivateKeyForHandler(cred.PrivateKey)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "message": err.Error()})
		return
	}
	if err := parsePrivateKey(privateKey); err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "message": err.Error()})
		return
	}
	response := gin.H{
		"ok":           true,
		"message":      "private key is valid",
		"fingerprint":  fingerprintSSHPrivateKey(privateKey),
		"host_checked": false,
	}
	if strings.TrimSpace(cred.Host) != "" {
		reachable, address, message := testSSHHostReachability(cred.Host)
		response["host_checked"] = true
		response["address"] = address
		response["reachable"] = reachable
		if !reachable {
			response["ok"] = false
			response["message"] = "private key is valid, but SSH host is unreachable: " + message
		}
	}
	c.JSON(http.StatusOK, response)
}

func (h *Handler) ClearSSHKnownHosts(c *gin.Context) {
	h.DB.Save(&models.SystemSetting{Key: "ssh.known_hosts", Value: "", Category: "ssh"})
	c.JSON(http.StatusOK, gin.H{"message": "known hosts cleared"})
}

func decryptSSHPrivateKeyForHandler(value string) (string, error) {
	plain, err := cryptoutil.AESDecryptString(sshCredentialEncryptionKey(), value)
	if err == nil {
		return plain, nil
	}
	if strings.Contains(value, "PRIVATE KEY") {
		return value, nil
	}
	return "", err
}

func parsePrivateKey(value string) error {
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		return fmt.Errorf("invalid PEM")
	}
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return nil
	}
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return nil
	}
	return fmt.Errorf("unsupported private key format")
}

func testSSHHostReachability(host string) (bool, string, string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return false, "", "host is empty"
	}
	address := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		address = net.JoinHostPort(host, "22")
	}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return false, address, err.Error()
	}
	_ = conn.Close()
	return true, address, "reachable"
}

func fingerprintSSHPrivateKey(value string) string {
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		return ""
	}
	var pub *rsa.PublicKey
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		pub = &key.PublicKey
	} else if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if key, ok := parsed.(*rsa.PrivateKey); ok {
			pub = &key.PublicKey
		}
	}
	if pub == nil {
		return ""
	}
	sum := sha256.Sum256(marshalSSHRSA(pub))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func marshalSSHRSA(pub *rsa.PublicKey) []byte {
	var b bytes.Buffer
	writeSSHString(&b, []byte("ssh-rsa"))
	writeSSHString(&b, sshPositiveBytes(int64(pub.E)))
	writeSSHString(&b, pub.N.Bytes())
	return b.Bytes()
}

func writeSSHString(b *bytes.Buffer, value []byte) {
	_ = binary.Write(b, binary.BigEndian, uint32(len(value)))
	b.Write(value)
}

func sshPositiveBytes(value int64) []byte {
	if value == 0 {
		return []byte{0}
	}
	var out []byte
	for value > 0 {
		out = append([]byte{byte(value & 0xff)}, out...)
		value >>= 8
	}
	return out
}

// ==================== 审计规则 ====================

// ListAuditRules 获取审计规则列表
func (h *Handler) ListAuditRules(c *gin.Context) {
	var rules []models.AuditRule
	query := h.DB.Model(&models.AuditRule{})

	if category := c.Query("category"); category != "" {
		query = query.Where("category = ?", category)
	}
	if lang := c.Query("language"); lang != "" {
		query = query.Where("language = ? OR language = 'multi'", lang)
	}
	if active := c.Query("active"); active != "" {
		query = query.Where("is_active = ?", active == "true")
	}

	query.Order("is_builtin DESC, created_at DESC").Find(&rules)
	c.JSON(http.StatusOK, gin.H{"items": rules})
}

type auditRuleUpdateRequest struct {
	RuleSetID   *string `json:"rule_set_id"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Category    *string `json:"category"`
	Severity    *string `json:"severity"`
	Language    *string `json:"language"`
	Pattern     *string `json:"pattern"`
	RuleType    *string `json:"rule_type"`
	IsActive    *bool   `json:"is_active"`
	CWE         *string `json:"cwe"`
}

func auditRuleUpdateFields(req auditRuleUpdateRequest) map[string]interface{} {
	updates := map[string]interface{}{}
	if req.RuleSetID != nil {
		trimmed := strings.TrimSpace(*req.RuleSetID)
		if trimmed == "" {
			updates["rule_set_id"] = nil
		} else {
			updates["rule_set_id"] = trimmed
		}
	}
	if req.Name != nil {
		updates["name"] = *req.Name
	}
	if req.Description != nil {
		updates["description"] = *req.Description
	}
	if req.Category != nil {
		updates["category"] = *req.Category
	}
	if req.Severity != nil {
		updates["severity"] = *req.Severity
	}
	if req.Language != nil {
		updates["language"] = *req.Language
	}
	if req.Pattern != nil {
		updates["pattern"] = *req.Pattern
	}
	if req.RuleType != nil {
		updates["rule_type"] = *req.RuleType
	}
	if req.IsActive != nil {
		updates["is_active"] = *req.IsActive
	}
	if req.CWE != nil {
		updates["cwe"] = *req.CWE
	}
	return updates
}

// CreateAuditRule 创建审计规则
func (h *Handler) CreateAuditRule(c *gin.Context) {
	var rule models.AuditRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	rule.Base = models.Base{}
	rule.IsBuiltin = false
	if err := h.DB.Create(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}
	c.JSON(http.StatusCreated, rule)
}

// UpdateAuditRule 更新审计规则
func (h *Handler) UpdateAuditRule(c *gin.Context) {
	role := middleware.GetUserRole(c)
	if role != models.RoleSuperAdmin && role != models.RoleDeptAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	id := c.Param("id")
	var req auditRuleUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	var existing models.AuditRule
	if err := h.DB.First(&existing, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if existing.IsBuiltin && role != models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "builtin", "message": "仅超级管理员可修改内置规则"})
		return
	}

	updates := auditRuleUpdateFields(req)
	if len(updates) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no_editable_fields"})
		return
	}
	if err := h.DB.Model(&existing).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_error"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "已更新"})
}

// DeleteAuditRule 删除审计规则
func (h *Handler) DeleteAuditRule(c *gin.Context) {
	id := c.Param("id")
	// 内置规则不能删除
	var rule models.AuditRule
	h.DB.First(&rule, "id = ?", id)
	if rule.IsBuiltin {
		c.JSON(http.StatusBadRequest, gin.H{"error": "builtin", "message": "内置规则不能删除"})
		return
	}
	h.DB.Delete(&models.AuditRule{}, "id = ?", id)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

func (h *Handler) GetAuditRule(c *gin.Context) {
	var rule models.AuditRule
	if err := h.DB.Preload("RuleSet").First(&rule, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, rule)
}

func (h *Handler) ToggleAuditRule(c *gin.Context) {
	var rule models.AuditRule
	if err := h.DB.First(&rule, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	rule.IsActive = !rule.IsActive
	h.DB.Save(&rule)
	c.JSON(http.StatusOK, rule)
}

func (h *Handler) ExportAuditRules(c *gin.Context) {
	var sets []models.AuditRuleSet
	var rules []models.AuditRule
	h.DB.Order("created_at ASC").Find(&sets)
	h.DB.Order("created_at ASC").Find(&rules)
	c.JSON(http.StatusOK, gin.H{"version": "renew-rules-v1", "rule_sets": sets, "rules": rules})
}

func (h *Handler) ImportAuditRules(c *gin.Context) {
	var payload struct {
		RuleSets []models.AuditRuleSet `json:"rule_sets"`
		Rules    []models.AuditRule    `json:"rules"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	importedSets := 0
	importedRules := 0
	ruleSetIDMap := make(map[string]string, len(payload.RuleSets))
	for _, set := range payload.RuleSets {
		oldID := set.ID
		set.ID = ""
		set.IsBuiltin = false
		if err := h.DB.Create(&set).Error; err == nil {
			if oldID != "" {
				ruleSetIDMap[oldID] = set.ID
			}
			importedSets++
		}
	}
	for _, rule := range payload.Rules {
		if rule.RuleSetID != nil {
			if mappedID, ok := ruleSetIDMap[*rule.RuleSetID]; ok {
				rule.RuleSetID = &mappedID
			} else {
				rule.RuleSetID = nil
			}
		}
		rule.ID = ""
		rule.IsBuiltin = false
		if err := h.DB.Create(&rule).Error; err == nil {
			importedRules++
		}
	}
	c.JSON(http.StatusOK, gin.H{"imported_rule_sets": importedSets, "imported_rules": importedRules})
}

func (h *Handler) ListAuditRuleSets(c *gin.Context) {
	var sets []models.AuditRuleSet
	h.DB.Preload("Rules").Order("is_builtin DESC, created_at DESC").Find(&sets)
	c.JSON(http.StatusOK, gin.H{"items": sets})
}

func (h *Handler) CreateAuditRuleSet(c *gin.Context) {
	var set models.AuditRuleSet
	if err := c.ShouldBindJSON(&set); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	set.IsBuiltin = false
	if strings.TrimSpace(set.Version) == "" {
		set.Version = "v1"
	}
	h.DB.Create(&set)
	h.snapshotAuditRuleSet(set.ID, set.Version, set.Source, firstNonEmpty(set.ChangeLog, "created"))
	c.JSON(http.StatusCreated, set)
}

func (h *Handler) UpdateAuditRuleSet(c *gin.Context) {
	var set models.AuditRuleSet
	if err := c.ShouldBindJSON(&set); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	id := c.Param("id")
	if strings.TrimSpace(set.Version) == "" {
		set.Version = time.Now().Format("20060102150405")
	}
	h.DB.Model(&models.AuditRuleSet{}).Where("id = ?", id).Updates(set)
	h.snapshotAuditRuleSet(id, set.Version, set.Source, firstNonEmpty(set.ChangeLog, "updated"))
	c.JSON(http.StatusOK, gin.H{"message": "rule set updated"})
}

func (h *Handler) ListAuditRuleSetVersions(c *gin.Context) {
	var versions []models.AuditRuleSetVersion
	h.DB.Where("rule_set_id = ?", c.Param("id")).Order("created_at DESC").Find(&versions)
	c.JSON(http.StatusOK, gin.H{"items": versions, "total": len(versions)})
}

func (h *Handler) snapshotAuditRuleSet(ruleSetID, version, source, changeLog string) {
	if strings.TrimSpace(ruleSetID) == "" {
		return
	}
	var rules []models.AuditRule
	h.DB.Where("rule_set_id = ?", ruleSetID).Order("created_at ASC").Find(&rules)
	raw, _ := json.Marshal(rules)
	if strings.TrimSpace(version) == "" {
		version = time.Now().Format("20060102150405")
	}
	_ = h.DB.Create(&models.AuditRuleSetVersion{
		RuleSetID: ruleSetID,
		Version:   version,
		Source:    strings.TrimSpace(source),
		ChangeLog: strings.TrimSpace(changeLog),
		RulesJSON: string(raw),
	}).Error
}

func (h *Handler) DeleteAuditRuleSet(c *gin.Context) {
	var set models.AuditRuleSet
	if err := h.DB.First(&set, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if set.IsBuiltin {
		c.JSON(http.StatusBadRequest, gin.H{"error": "builtin"})
		return
	}
	h.DB.Model(&models.AuditRule{}).Where("rule_set_id = ?", set.ID).Update("rule_set_id", nil)
	h.DB.Delete(&models.AuditRuleSet{}, "id = ?", set.ID)
	c.JSON(http.StatusOK, gin.H{"message": "rule set deleted"})
}

// ==================== 提示词模板 ====================

// ListPromptTemplates 获取提示词模板列表
func (h *Handler) ListPromptTemplates(c *gin.Context) {
	var templates []models.PromptTemplate
	h.DB.Order("is_builtin DESC, created_at DESC").Find(&templates)
	c.JSON(http.StatusOK, gin.H{"items": templates})
}

// CreatePromptTemplate 创建提示词模板
func (h *Handler) CreatePromptTemplate(c *gin.Context) {
	if !requirePromptAdministrator(c) {
		return
	}
	var tpl models.PromptTemplate
	if err := c.ShouldBindJSON(&tpl); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	tpl.IsBuiltin = false
	tpl.Base = models.Base{}
	if !h.promptMutation(c, func(tx *gorm.DB) error {
		if err := tx.Create(&tpl).Error; err != nil {
			return err
		}
		return clearOtherPromptDefaults(tx, tpl)
	}) {
		return
	}
	h.recordAuditLog(middleware.GetUserID(c), "create_prompt_template", "prompt_template", tpl.ID, c)
	c.JSON(http.StatusCreated, tpl)
}

// UpdatePromptTemplate 更新提示词模板
func (h *Handler) UpdatePromptTemplate(c *gin.Context) {
	if !requirePromptAdministrator(c) {
		return
	}
	id := c.Param("id")
	var req promptUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if !h.promptMutation(c, func(tx *gorm.DB) error {
		var existing models.PromptTemplate
		if err := tx.First(&existing, "id = ?", id).Error; err != nil {
			return err
		}
		// Server-owned IDs, timestamps and builtin flag cannot be mass-assigned.
		updates := promptUpdateFields(req, &existing)
		if err := tx.Model(&existing).Updates(updates).Error; err != nil {
			return err
		}
		return clearOtherPromptDefaults(tx, existing)
	}) {
		return
	}
	h.recordAuditLog(middleware.GetUserID(c), "update_prompt_template", "prompt_template", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已更新"})
}

// DeletePromptTemplate 删除提示词模板
func (h *Handler) DeletePromptTemplate(c *gin.Context) {
	if !requirePromptAdministrator(c) {
		return
	}
	id := c.Param("id")
	var tpl models.PromptTemplate
	if err := h.DB.First(&tpl, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if tpl.IsBuiltin {
		c.JSON(http.StatusBadRequest, gin.H{"error": "builtin", "message": "内置模板不能删除"})
		return
	}
	if !h.promptMutation(c, func(tx *gorm.DB) error { return tx.Delete(&models.PromptTemplate{}, "id = ?", id).Error }) {
		return
	}
	h.recordAuditLog(middleware.GetUserID(c), "delete_prompt_template", "prompt_template", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

func (h *Handler) GetPromptTemplate(c *gin.Context) {
	var tpl models.PromptTemplate
	if err := h.DB.First(&tpl, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, tpl)
}

func (h *Handler) SetDefaultPromptTemplate(c *gin.Context) {
	if !requirePromptAdministrator(c) {
		return
	}
	var tpl models.PromptTemplate
	if !h.promptMutation(c, func(tx *gorm.DB) error {
		if err := tx.First(&tpl, "id = ?", c.Param("id")).Error; err != nil {
			return err
		}
		tpl.IsDefault = true
		if err := clearOtherPromptDefaults(tx, tpl); err != nil {
			return err
		}
		return tx.Model(&tpl).Update("is_default", true).Error
	}) {
		return
	}
	h.recordAuditLog(middleware.GetUserID(c), "set_default_prompt_template", "prompt_template", tpl.ID, c)
	c.JSON(http.StatusOK, gin.H{"message": "default prompt updated"})
}

func (h *Handler) TestPromptTemplate(c *gin.Context) {
	if !requirePromptAdministrator(c) {
		return
	}
	var req struct {
		TemplateID string            `json:"template_id"`
		Content    string            `json:"content"`
		Variables  map[string]string `json:"variables"`
		System     string            `json:"system"`
		DryRun     bool              `json:"dry_run"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	content := req.Content
	if req.TemplateID != "" {
		var tpl models.PromptTemplate
		if err := h.DB.First(&tpl, "id = ?", req.TemplateID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "template_not_found"})
			return
		}
		content = tpl.Content
	}
	for key, value := range req.Variables {
		content = strings.ReplaceAll(content, "{{"+key+"}}", value)
		content = strings.ReplaceAll(content, "{"+key+"}", value)
	}
	if strings.TrimSpace(content) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "empty_prompt"})
		return
	}
	if req.DryRun {
		c.JSON(http.StatusOK, gin.H{"rendered": content, "length": len(content), "executed": false})
		return
	}
	runtimeConfig := ai.EffectiveRuntimeConfig(h.DB, middleware.GetUserID(c))
	if !ai.RuntimeConfigAvailable(runtimeConfig) {
		c.JSON(http.StatusConflict, gin.H{"error": "llm_not_configured", "rendered": content})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 90*time.Second)
	defer cancel()
	started := time.Now()
	adapter := ai.NewAdapterWithRuntimeConfig(runtimeConfig)
	messages := []ai.Message{
		{Role: "system", Content: firstNonEmpty(req.System, "Execute the supplied audit prompt and return the requested result without adding unrelated content.")},
		{Role: "user", Content: content},
	}
	budget := ai.PromptBudgetForRuntime(runtimeConfig)
	estimatedInput := ai.EstimateMessageTokens(messages)
	response, callErr := ai.ChatWithOverflowRetry(ctx, adapter, messages)
	if callErr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "llm_test_failed", "message": callErr.Error(), "rendered": content, "executed": true, "estimated_input_tokens": estimatedInput, "token_budget": budget})
		return
	}
	c.JSON(http.StatusOK, gin.H{"rendered": content, "response": response, "length": len(content), "executed": true, "duration_ms": time.Since(started).Milliseconds(), "provider": runtimeConfig.Provider, "model": runtimeConfig.Model, "estimated_input_tokens": estimatedInput, "token_budget": budget})
}
