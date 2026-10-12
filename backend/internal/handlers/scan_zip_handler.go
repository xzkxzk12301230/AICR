package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

var (
	errInvalidScanType   = errors.New("invalid scan type")
	errInvalidScanConfig = errors.New("scan config must be valid JSON")
)

func (h *Handler) UploadZipAndScan(c *gin.Context) {
	projectID := strings.TrimSpace(c.PostForm("project_id"))
	if projectID == "" {
		projectID = strings.TrimSpace(c.Query("project_id"))
	}
	if projectID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "project_id_required"})
		return
	}
	project, ok := h.loadProjectByIDForAccess(c, projectID)
	if !ok {
		return
	}
	if !h.canWriteProject(c, project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no_file"})
		return
	}
	if file.Size > maxProjectArchiveUploadBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file_too_large"})
		return
	}
	uploadDir, err := h.saveProjectArchive(c, project, file.Filename, func(path string) error {
		return c.SaveUploadedFile(file, path)
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "archive_error", "message": err.Error()})
		return
	}
	submissionCtx, releaseSubmission, admitted := beginScanSubmission(c)
	if !admitted {
		return
	}
	defer releaseSubmission()
	task, err := h.createScanTaskFromConfig(c, project, c.PostForm("scan_type"), c.PostForm("scan_config"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan_error", "message": err.Error()})
		return
	}
	taskCopy := *task
	if err := scan.EnqueueScan(h.DB, &taskCopy, submissionCtx); err != nil {
		if respondScanSubmissionPaused(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "queue_error", "message": err.Error()})
		return
	}
	releaseSubmission()
	c.JSON(http.StatusCreated, gin.H{"task": task, "path": uploadDir})
}

func (h *Handler) ScanStoredZip(c *gin.Context) {
	var req struct {
		ProjectID  string      `json:"project_id"`
		ScanType   string      `json:"scan_type"`
		ScanConfig interface{} `json:"scan_config"`
	}
	_ = c.ShouldBindJSON(&req)
	if req.ProjectID == "" {
		req.ProjectID = c.Query("project_id")
	}
	project, ok := h.loadProjectByIDForAccess(c, req.ProjectID)
	if !ok {
		return
	}
	if !h.canWriteProject(c, project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	root, hasRoot := localProjectSourceRoot(project)
	if !hasRoot {
		c.JSON(http.StatusBadRequest, gin.H{"error": "source_not_available"})
		return
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "source_not_available"})
		return
	}
	configJSON := "{}"
	if req.ScanConfig != nil {
		raw, _ := json.Marshal(req.ScanConfig)
		configJSON = string(raw)
	}
	submissionCtx, releaseSubmission, admitted := beginScanSubmission(c)
	if !admitted {
		return
	}
	defer releaseSubmission()
	task, err := h.createScanTaskFromConfig(c, project, req.ScanType, configJSON)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan_error", "message": err.Error()})
		return
	}
	taskCopy := *task
	if err := scan.EnqueueScan(h.DB, &taskCopy, submissionCtx); err != nil {
		if respondScanSubmissionPaused(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "queue_error", "message": err.Error()})
		return
	}
	releaseSubmission()
	c.JSON(http.StatusCreated, task)
}

func (h *Handler) UploadProjectZip(c *gin.Context) {
	project, ok := h.loadProjectForAccess(c)
	if !ok {
		return
	}
	if !h.canWriteProject(c, project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
		return
	}
	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no_file"})
		return
	}
	if file.Size > maxProjectArchiveUploadBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file_too_large"})
		return
	}
	uploadDir, err := h.saveProjectArchive(c, project, file.Filename, func(path string) error {
		return c.SaveUploadedFile(file, path)
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "archive_error", "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "zip uploaded", "path": uploadDir})
}

func (h *Handler) saveProjectArchive(c *gin.Context, project *models.Project, filename string, save func(string) error) (string, error) {
	uploadDir := getProjectUploadDir(project.ID)
	if err := validateUploadPath("./uploads", uploadDir); err != nil {
		return "", err
	}
	parentDir := filepath.Dir(uploadDir)
	if err := os.MkdirAll(parentDir, 0755); err != nil {
		return "", err
	}
	stagingDir, err := os.MkdirTemp(parentDir, filepath.Base(uploadDir)+"-staging-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stagingDir)
	if err := validateUploadPath("./uploads", stagingDir); err != nil {
		return "", err
	}

	filename = filepath.Base(filename)
	if filename == "" || filename == "." {
		return "", os.ErrInvalid
	}
	archivePath := filepath.Join(stagingDir, filename)
	if err := validateUploadPath(stagingDir, archivePath); err != nil {
		return "", err
	}
	if err := save(archivePath); err != nil {
		return "", err
	}
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".zip":
		if err := extractZip(archivePath, stagingDir); err != nil {
			return "", err
		}
	case ".gz", ".tgz":
		if err := extractTarGz(archivePath, stagingDir); err != nil {
			return "", err
		}
	default:
		return "", os.ErrInvalid
	}
	_ = os.Remove(archivePath)

	backupDir := ""
	if _, err := os.Stat(uploadDir); err == nil {
		backupDir = filepath.Join(parentDir, filepath.Base(uploadDir)+"-backup-"+time.Now().Format("20060102150405.000000000"))
		if err := validateUploadPath("./uploads", backupDir); err != nil {
			return "", err
		}
		if err := os.Rename(uploadDir, backupDir); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.Rename(stagingDir, uploadDir); err != nil {
		if backupDir != "" {
			_ = os.Rename(backupDir, uploadDir)
		}
		return "", err
	}
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}

	if err := h.DB.Model(project).Updates(map[string]interface{}{"repo_type": "upload", "repo_url": uploadDir}).Error; err != nil {
		return "", err
	}
	h.recordAuditLog(middleware.GetUserID(c), "upload_zip", "project", project.ID, c)
	return uploadDir, nil
}

func (h *Handler) createScanTaskFromConfig(c *gin.Context, project *models.Project, scanType, configJSON string) (*models.ScanTask, error) {
	scanType = strings.TrimSpace(scanType)
	if scanType == "" {
		scanType = "agent"
	}
	if !isAllowedScanType(scanType) {
		return nil, errInvalidScanType
	}
	configJSON = strings.TrimSpace(configJSON)
	if configJSON == "" {
		configJSON = "{}"
	}
	if !json.Valid([]byte(configJSON)) {
		return nil, errInvalidScanConfig
	}
	task := &models.ScanTask{
		ProjectID: project.ID,
		UserID:    middleware.GetUserID(c),
		Status:    "pending",
		ScanType:  scanType,
		Config:    configJSON,
	}
	if err := h.DB.Create(task).Error; err != nil {
		return nil, err
	}
	return task, nil
}

func (h *Handler) loadProjectByIDForAccess(c *gin.Context, projectID string) (*models.Project, bool) {
	if strings.TrimSpace(projectID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "project_id_required"})
		return nil, false
	}
	var project models.Project
	if err := h.DB.First(&project, "id = ?", projectID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return nil, false
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return nil, false
	}
	return &project, true
}
