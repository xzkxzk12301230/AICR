package handlers

import (
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
)

func (h *Handler) canWriteProject(c *gin.Context, project *models.Project) bool {
	if project == nil {
		return false
	}
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	if role == models.RoleSuperAdmin {
		return true
	}
	// Only project writer roles (access_scope.go) may modify a project;
	// security_officer and auditor never do, even as a project member.
	if !roleCanModifyProjects(role) || strings.TrimSpace(userID) == "" {
		return false
	}
	if project.OwnerID == userID {
		return true
	}
	var member models.ProjectMember
	if h.DB.Where("project_id = ? AND user_id = ?", project.ID, userID).First(&member).Error == nil {
		return member.Role == "maintainer" || member.Role == "editor"
	}
	if role == models.RoleDeptAdmin && project.DepartmentID != nil {
		var user models.User
		if h.DB.Select("department_id").First(&user, "id = ?", userID).Error == nil && user.DepartmentID != nil {
			return *user.DepartmentID == *project.DepartmentID
		}
	}
	return false
}

func (h *Handler) requireProjectWrite() gin.HandlerFunc {
	return h.requireProjectWriteScope(false)
}

func (h *Handler) requireProjectWriteAllowDeleted() gin.HandlerFunc {
	return h.requireProjectWriteScope(true)
}

func (h *Handler) requireProjectWriteScope(allowDeleted bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var project models.Project
		query := h.DB
		if allowDeleted {
			query = query.Unscoped()
		}
		if query.First(&project, "id = ?", c.Param("id")).Error != nil {
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
			return
		}
		if !h.canWriteProject(c, &project) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "project_write_forbidden"})
			return
		}
		c.Next()
	}
}
func validProjectRole(role string) bool {
	switch role {
	case "maintainer", "editor", "viewer":
		return true
	}
	return false
}

func (h *Handler) canManageProjectMembers(c *gin.Context, project *models.Project) bool {
	if middleware.GetUserRole(c) == models.RoleSuperAdmin || project.OwnerID == middleware.GetUserID(c) {
		return true
	}
	var count int64
	h.DB.Model(&models.ProjectMember{}).Where("project_id = ? AND user_id = ? AND role = ?", project.ID, middleware.GetUserID(c), "maintainer").Count(&count)
	return count > 0
}

func (h *Handler) ListProjectMembers(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canAccessProject(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	var members []models.ProjectMember
	h.DB.Preload("User").Where("project_id = ?", project.ID).Order("created_at").Find(&members)
	c.JSON(http.StatusOK, gin.H{"items": members})
}

func (h *Handler) AddProjectMember(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canManageProjectMembers(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	var req struct {
		UserID string `json:"user_id"`
		Email  string `json:"email"`
		Role   string `json:"role"`
	}
	if c.ShouldBindJSON(&req) != nil || (!validProjectRole(req.Role)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	var user models.User
	query := h.DB.Where("id = ?", req.UserID)
	if strings.TrimSpace(req.UserID) == "" {
		query = h.DB.Where("LOWER(email) = ?", strings.ToLower(strings.TrimSpace(req.Email)))
	}
	if query.First(&user).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user_not_found"})
		return
	}
	if user.ID == project.OwnerID {
		c.JSON(http.StatusConflict, gin.H{"error": "owner_already_member"})
		return
	}
	member := models.ProjectMember{ProjectID: project.ID, UserID: user.ID, Role: req.Role, AddedBy: middleware.GetUserID(c)}
	if err := h.DB.Where(models.ProjectMember{ProjectID: project.ID, UserID: user.ID}).Assign(models.ProjectMember{Role: req.Role, AddedBy: member.AddedBy}).FirstOrCreate(&member).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "save_failed"})
		return
	}
	h.DB.Preload("User").First(&member, "id = ?", member.ID)
	c.JSON(http.StatusCreated, member)
}

func (h *Handler) UpdateProjectMember(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canManageProjectMembers(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if c.ShouldBindJSON(&req) != nil || !validProjectRole(req.Role) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_role"})
		return
	}
	result := h.DB.Model(&models.ProjectMember{}).Where("id = ? AND project_id = ?", c.Param("member_id"), project.ID).Update("role", req.Role)
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "member_not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "member_updated"})
}

func (h *Handler) DeleteProjectMember(c *gin.Context) {
	var project models.Project
	if h.DB.First(&project, "id = ?", c.Param("id")).Error != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project_not_found"})
		return
	}
	if !h.canManageProjectMembers(c, &project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	result := h.DB.Where("id = ? AND project_id = ?", c.Param("member_id"), project.ID).Delete(&models.ProjectMember{})
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "member_not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "member_removed"})
}
