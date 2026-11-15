// Package handlers - 成员管理处理器
package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// ==================== 成员管理 ====================

type CreateMemberRequest struct {
	Email        string  `json:"email" binding:"required,email"`
	Username     string  `json:"username" binding:"required,min=3,max=50"`
	Password     string  `json:"password" binding:"required,min=8"`
	FullName     string  `json:"full_name" binding:"required"`
	Phone        string  `json:"phone"`
	Role         string  `json:"role" binding:"required,oneof=dept_admin member auditor security_officer"`
	DepartmentID *string `json:"department_id"`
}

type UpdateMemberRequest struct {
	FullName     string  `json:"full_name"`
	Phone        string  `json:"phone"`
	AvatarURL    string  `json:"avatar_url"`
	DepartmentID *string `json:"department_id"`
}

type UpdateRoleRequest struct {
	Role string `json:"role" binding:"required,oneof=super_admin dept_admin member auditor security_officer"`
}

// ListMembers 获取成员列表
func (h *Handler) listMembersLegacy(c *gin.Context) {
	currentRole := middleware.GetUserRole(c)
	currentID := middleware.GetUserID(c)

	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 20)
	search := c.Query("search")
	role := c.Query("role")
	deptID := c.Query("department_id")

	query := h.DB.Model(&models.User{})

	// 部门管理员只能看到自己部门的成员
	if currentRole == models.RoleDeptAdmin {
		var admin models.User
		h.DB.First(&admin, "id = ?", currentID)
		if admin.DepartmentID != nil {
			query = query.Where("department_id = ?", *admin.DepartmentID)
		}
	}

	if search != "" {
		query = query.Where("email ILIKE ? OR username ILIKE ? OR full_name ILIKE ?",
			"%"+search+"%", "%"+search+"%", "%"+search+"%")
	}
	if role != "" {
		query = query.Where("role = ?", role)
	}
	if deptID != "" {
		query = query.Where("department_id = ?", deptID)
	}

	var total int64
	query.Count(&total)

	var users []models.User
	query.Preload("Department").
		Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&users)

	c.JSON(http.StatusOK, gin.H{
		"items":     users,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// CreateMember 创建成员（管理员操作）
func (h *Handler) createMemberLegacy(c *gin.Context) {
	var req CreateMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	// 检查邮箱和用户名是否已存在
	var count int64
	h.DB.Model(&models.User{}).Where("email = ? OR username = ?", req.Email, req.Username).Count(&count)
	if count > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "exists", "message": "邮箱或用户名已存在"})
		return
	}

	// 部门管理员只能创建普通成员/审计员
	currentRole := middleware.GetUserRole(c)
	if currentRole == models.RoleDeptAdmin && req.Role == models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "无权创建超级管理员"})
		return
	}

	hashed, _ := auth.HashPassword(req.Password)
	user := models.User{
		Email:          req.Email,
		Username:       req.Username,
		HashedPassword: hashed,
		FullName:       req.FullName,
		Phone:          req.Phone,
		Role:           req.Role,
		DepartmentID:   req.DepartmentID,
		IsActive:       true,
	}

	if err := h.DB.Create(&user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error", "message": "创建失败"})
		return
	}

	h.recordAuditLog(middleware.GetUserID(c), "create_member", "user", user.ID, c)
	c.JSON(http.StatusCreated, toUserInfo(&user))
}

// GetMember 获取成员详情
func (h *Handler) getMemberLegacy(c *gin.Context) {
	id := c.Param("id")
	var user models.User
	if err := h.DB.Preload("Department").First(&user, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, user)
}

// UpdateMember 更新成员信息
func (h *Handler) updateMemberLegacy(c *gin.Context) {
	id := c.Param("id")
	var req UpdateMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	var user models.User
	if err := h.DB.First(&user, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	updates := map[string]interface{}{}
	if req.FullName != "" {
		updates["full_name"] = req.FullName
	}
	if req.Phone != "" {
		updates["phone"] = req.Phone
	}
	if req.AvatarURL != "" {
		updates["avatar_url"] = req.AvatarURL
	}
	if req.DepartmentID != nil {
		updates["department_id"] = req.DepartmentID
	}

	h.DB.Model(&user).Updates(updates)
	c.JSON(http.StatusOK, toUserInfo(&user))
}

// DeleteMember 删除成员（软删除）
func (h *Handler) deleteMemberLegacy(c *gin.Context) {
	id := c.Param("id")
	currentID := middleware.GetUserID(c)

	if id == currentID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "self_delete", "message": "不能删除自己"})
		return
	}

	var user models.User
	if err := h.DB.First(&user, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	// 不能删除超级管理员（除非自己是超级管理员）
	currentRole := middleware.GetUserRole(c)
	if user.Role == models.RoleSuperAdmin && currentRole != models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "无权删除超级管理员"})
		return
	}

	h.DB.Delete(&user)
	h.recordAuditLog(currentID, "delete_member", "user", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

// UpdateMemberRole 更新成员角色
func (h *Handler) updateMemberRoleLegacy(c *gin.Context) {
	id := c.Param("id")
	var req UpdateRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	currentRole := middleware.GetUserRole(c)
	// 部门管理员不能设置超级管理员
	if currentRole == models.RoleDeptAdmin && req.Role == models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "无权设置超级管理员"})
		return
	}

	var user models.User
	if err := h.DB.First(&user, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}

	// 不能修改超级管理员角色（除非自己是超级管理员）
	if user.Role == models.RoleSuperAdmin && currentRole != models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	h.DB.Model(&user).Update("role", req.Role)
	h.recordAuditLog(middleware.GetUserID(c), "update_role", "user", id, c)
	c.JSON(http.StatusOK, toUserInfo(&user))
}

// UpdateMemberStatus 更新成员状态（启用/禁用）
func (h *Handler) updateMemberStatusLegacy(c *gin.Context) {
	id := c.Param("id")
	var req struct {
		IsActive bool `json:"is_active"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	if id == middleware.GetUserID(c) && !req.IsActive {
		c.JSON(http.StatusBadRequest, gin.H{"error": "self_disable", "message": "不能禁用自己"})
		return
	}

	h.DB.Model(&models.User{}).Where("id = ?", id).Update("is_active", req.IsActive)
	c.JSON(http.StatusOK, gin.H{"message": "状态已更新"})
}

// ==================== 部门管理 ====================

type CreateDepartmentRequest struct {
	Name        string  `json:"name" binding:"required"`
	Description string  `json:"description"`
	ParentID    *string `json:"parent_id"`
	ManagerID   *string `json:"manager_id"`
}

// ListDepartments 获取部门列表
func (h *Handler) listDepartmentsLegacy(c *gin.Context) {
	var depts []models.Department
	h.DB.Preload("Users").Find(&depts)
	c.JSON(http.StatusOK, gin.H{"items": depts})
}

// CreateDepartment 创建部门
func (h *Handler) createDepartmentLegacy(c *gin.Context) {
	var req CreateDepartmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	dept := models.Department{
		Name:        req.Name,
		Description: req.Description,
		ParentID:    req.ParentID,
		ManagerID:   req.ManagerID,
	}

	if err := h.DB.Create(&dept).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_error"})
		return
	}

	c.JSON(http.StatusCreated, dept)
}

// UpdateDepartment 更新部门
func (h *Handler) updateDepartmentLegacy(c *gin.Context) {
	id := c.Param("id")
	var req CreateDepartmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	h.DB.Model(&models.Department{}).Where("id = ?", id).Updates(map[string]interface{}{
		"name":        req.Name,
		"description": req.Description,
		"parent_id":   req.ParentID,
		"manager_id":  req.ManagerID,
	})

	c.JSON(http.StatusOK, gin.H{"message": "已更新"})
}

// DeleteDepartment 删除部门
func (h *Handler) deleteDepartmentLegacy(c *gin.Context) {
	id := c.Param("id")
	// 检查是否有成员
	var count int64
	h.DB.Model(&models.User{}).Where("department_id = ?", id).Count(&count)
	if count > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "not_empty", "message": "部门下还有成员，无法删除"})
		return
	}
	h.DB.Delete(&models.Department{}, "id = ?", id)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

// ==================== API Token 管理 ====================

// ListAPITokens 获取当前用户的 API Token 列表
func (h *Handler) ListAPITokens(c *gin.Context) {
	userID := middleware.GetUserID(c)
	var tokens []models.APIToken
	h.DB.Where("user_id = ?", userID).Order("created_at DESC").Find(&tokens)
	items := make([]gin.H, 0, len(tokens))
	for _, token := range tokens {
		items = append(items, gin.H{
			"id":            token.ID,
			"name":          token.Name,
			"token_prefix":  token.TokenPrefix,
			"token_preview": token.TokenPrefix,
			"scopes":        parseAPITokenScopes(token.Scopes),
			"project_ids":   nonNilStrings(parseAPITokenProjectIDs(token.ProjectIDs)),
			"lineage_id":    apiTokenLineage(token),
			"rotated_from":  token.RotatedFromID,
			"last_used_at":  token.LastUsedAt,
			"expires_at":    token.ExpiresAt,
			"is_active":     token.IsActive,
			"created_at":    token.CreatedAt,
		})
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

// CreateAPIToken 创建 API Token
func (h *Handler) CreateAPIToken(c *gin.Context) {
	userID := middleware.GetUserID(c)
	var req struct {
		Name        string   `json:"name" binding:"required"`
		ExpiresAt   *string  `json:"expires_at"` // ISO8601
		ExpiresDays int      `json:"expires_days"`
		Scopes      []string `json:"scopes"`
		ProjectIDs  []string `json:"project_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	projectIDs, ok := h.validateTokenProjectIDs(c, req.ProjectIDs)
	if !ok {
		return
	}

	// 生成 token: aicr_<random>
	token := generateAPIToken()
	hashed := hashToken(token)
	scopes := normalizeAPITokenScopes(req.Scopes)
	scopesRaw, _ := json.Marshal(scopes)
	var expiresAt *time.Time
	if req.ExpiresDays > 0 {
		value := time.Now().AddDate(0, 0, req.ExpiresDays)
		expiresAt = &value
	} else if req.ExpiresAt != nil && strings.TrimSpace(*req.ExpiresAt) != "" {
		value, err := time.Parse(time.RFC3339, strings.TrimSpace(*req.ExpiresAt))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_expires_at"})
			return
		}
		expiresAt = &value
	}

	projectIDsRaw, _ := json.Marshal(projectIDs)
	tokenID := uuid.New().String()
	apiToken := models.APIToken{
		Base:        models.Base{ID: tokenID},
		UserID:      userID,
		Name:        req.Name,
		TokenHash:   hashed,
		TokenPrefix: token[:12],
		Scopes:      string(scopesRaw),
		ProjectIDs:  string(projectIDsRaw),
		LineageID:   tokenID,
		ExpiresAt:   expiresAt,
		IsActive:    true,
	}

	if err := h.DB.Create(&apiToken).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_failed"})
		return
	}

	// 只在创建时返回完整 token
	c.JSON(http.StatusCreated, gin.H{
		"id":           apiToken.ID,
		"name":         apiToken.Name,
		"token":        token, // 完整 token，仅此一次显示
		"token_prefix": apiToken.TokenPrefix,
		"scopes":       scopes,
		"project_ids":  projectIDs,
		"lineage_id":   apiToken.LineageID,
		"expires_at":   apiToken.ExpiresAt,
		"created_at":   apiToken.CreatedAt,
	})
}

// DeleteAPIToken 删除 API Token
func (h *Handler) DeleteAPIToken(c *gin.Context) {
	id := c.Param("id")
	userID := middleware.GetUserID(c)
	h.DB.Where("id = ? AND user_id = ?", id, userID).Delete(&models.APIToken{})
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

// ==================== 辅助函数 ====================

func getIntQuery(c *gin.Context, key string, def int) int {
	v := c.Query(key)
	if v == "" {
		return def
	}
	n := def
	fmt.Sscanf(v, "%d", &n)
	return n
}

func generateAPIToken() string {
	// 生成 aicr_ 开头的 token
	return "aicr_" + strings.ReplaceAll(generateRandomString(40), "-", "")
}

func hashToken(token string) string {
	// 使用 SHA256 哈希
	return hashSHA256(token)
}

func parseAPITokenScopes(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return normalizeAPITokenScopes(nil)
	}
	var scopes []string
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		return normalizeAPITokenScopes(nil)
	}
	return normalizeAPITokenScopes(scopes)
}

func normalizeAPITokenScopes(values []string) []string {
	allowed := map[string]bool{
		scopeScanTrigger:    true,
		scopeScanRead:       true,
		scopeProjectRead:    true,
		scopeFindingRead:    true,
		scopeScanList:       true,
		scopeCallbackManage: true,
	}
	defaults := []string{"scan:trigger", "scan:read", "project:read", "finding:read"}
	if len(values) == 0 {
		return defaults
	}
	seen := map[string]bool{}
	scopes := make([]string, 0, len(values))
	for _, value := range values {
		scope := strings.TrimSpace(value)
		if scope == "" || !allowed[scope] || seen[scope] {
			continue
		}
		seen[scope] = true
		scopes = append(scopes, scope)
	}
	if len(scopes) == 0 {
		return defaults
	}
	return scopes
}
