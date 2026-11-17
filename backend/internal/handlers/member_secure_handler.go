package handlers

import (
	"net/http"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

func (h *Handler) ListMembers(c *gin.Context) {
	currentRole := middleware.GetUserRole(c)
	currentID := middleware.GetUserID(c)

	page := getIntQuery(c, "page", 1)
	pageSize := getIntQuery(c, "page_size", 20)
	search := c.Query("search")
	role := c.Query("role")
	deptID := c.Query("department_id")

	query := h.DB.Model(&models.User{})
	if currentRole == models.RoleDeptAdmin {
		admin, ok := h.currentMemberAdmin(c, currentID)
		if !ok || admin.DepartmentID == nil {
			c.JSON(http.StatusOK, gin.H{"items": []models.User{}, "total": 0, "page": page, "page_size": pageSize})
			return
		}
		query = query.Where("department_id = ? AND role IN ?", *admin.DepartmentID, []string{models.RoleMember, models.RoleAuditor})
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

	c.JSON(http.StatusOK, gin.H{"items": users, "total": total, "page": page, "page_size": pageSize})
}

func (h *Handler) CreateMember(c *gin.Context) {
	var req CreateMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	currentRole := middleware.GetUserRole(c)
	currentID := middleware.GetUserID(c)
	if currentRole == models.RoleDeptAdmin {
		admin, ok := h.currentMemberAdmin(c, currentID)
		if !ok || admin.DepartmentID == nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "部门管理员未绑定部门"})
			return
		}
		if !roleCreatableBy(currentRole, req.Role) {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "部门管理员只能创建本部门的普通成员或审计员；部门管理员、安全运营仅超级管理员可授予"})
			return
		}
		if req.DepartmentID != nil && *req.DepartmentID != *admin.DepartmentID {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "不能创建其他部门成员"})
			return
		}
		deptID := *admin.DepartmentID
		req.DepartmentID = &deptID
	}
	if !h.validateDepartmentID(c, req.DepartmentID) {
		return
	}

	var count int64
	h.DB.Model(&models.User{}).Where("email = ? OR username = ?", req.Email, req.Username).Count(&count)
	if count > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "exists", "message": "邮箱或用户名已存在"})
		return
	}

	hashed, err := auth.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "hash_error"})
		return
	}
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

	h.recordAuditLog(currentID, "create_member", "user", user.ID, c)
	c.JSON(http.StatusCreated, toUserInfo(&user))
}

func (h *Handler) GetMember(c *gin.Context) {
	var user models.User
	if err := h.DB.Preload("Department").First(&user, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.requireCanManageMember(c, &user) {
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) UpdateMember(c *gin.Context) {
	var req UpdateMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	var user models.User
	if err := h.DB.First(&user, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.requireCanManageMember(c, &user) {
		return
	}

	if req.DepartmentID != nil {
		if !h.validateDepartmentID(c, req.DepartmentID) {
			return
		}
		if middleware.GetUserRole(c) == models.RoleDeptAdmin {
			admin, ok := h.currentMemberAdmin(c, middleware.GetUserID(c))
			if !ok || admin.DepartmentID == nil || *req.DepartmentID != *admin.DepartmentID {
				c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "不能将成员移动到其他部门"})
				return
			}
		}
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
	if len(updates) > 0 {
		h.DB.Model(&user).Updates(updates)
	}
	c.JSON(http.StatusOK, toUserInfo(&user))
}

func (h *Handler) DeleteMember(c *gin.Context) {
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
	if !h.requireCanManageMember(c, &user) {
		return
	}
	if !roleDeletableBy(middleware.GetUserRole(c), user.Role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "部门管理员不能删除审计员，只能禁用或启用"})
		return
	}

	h.DB.Delete(&user)
	h.recordAuditLog(currentID, "delete_member", "user", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

func (h *Handler) UpdateMemberRole(c *gin.Context) {
	var req UpdateRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	currentRole := middleware.GetUserRole(c)
	if !roleGrantableBy(currentRole, req.Role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "部门管理员只能设置普通成员角色；部门管理员、安全运营、审计员仅超级管理员可授予"})
		return
	}

	var user models.User
	if err := h.DB.First(&user, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.requireCanManageMember(c, &user) {
		return
	}
	if user.Role == req.Role {
		c.JSON(http.StatusConflict, gin.H{"error": "role_unchanged", "message": roleUnchangedMessage(req.Role)})
		return
	}
	if !roleChangeableBy(currentRole, user.Role, req.Role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "部门管理员不能修改审计员或将成员改为其他角色"})
		return
	}

	h.DB.Model(&user).Update("role", req.Role)
	h.recordAuditLog(middleware.GetUserID(c), "update_role", "user", user.ID, c)
	c.JSON(http.StatusOK, toUserInfo(&user))
}

func (h *Handler) UpdateMemberStatus(c *gin.Context) {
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

	var user models.User
	if err := h.DB.First(&user, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.requireCanManageMember(c, &user) {
		return
	}

	if err := h.DB.Model(&user).Update("is_active", req.IsActive).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_failed", "message": "账号状态更新失败"})
		return
	}
	h.recordAuditLog(middleware.GetUserID(c), "update_member_status", "user", id, c)
	c.JSON(http.StatusOK, gin.H{"message": "状态已更新"})
}

func (h *Handler) ListDepartments(c *gin.Context) {
	currentRole := middleware.GetUserRole(c)
	query := h.DB.Model(&models.Department{})
	if currentRole == models.RoleDeptAdmin {
		admin, ok := h.currentMemberAdmin(c, middleware.GetUserID(c))
		if !ok || admin.DepartmentID == nil {
			c.JSON(http.StatusOK, gin.H{"items": []models.Department{}})
			return
		}
		query = query.Where("id = ?", *admin.DepartmentID)
	}

	var depts []models.Department
	query.Preload("Users").Find(&depts)
	c.JSON(http.StatusOK, gin.H{"items": depts})
}

func (h *Handler) CreateDepartment(c *gin.Context) {
	if middleware.GetUserRole(c) != models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "只有超级管理员可以创建部门"})
		return
	}
	var req CreateDepartmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	if !h.validateDepartmentID(c, req.ParentID) || !h.validateManagerID(c, req.ManagerID) {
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

func (h *Handler) UpdateDepartment(c *gin.Context) {
	if middleware.GetUserRole(c) != models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "只有超级管理员可以更新部门"})
		return
	}
	id := c.Param("id")
	var req CreateDepartmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if req.ParentID != nil && *req.ParentID == id {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_parent", "message": "不能将部门设为自己的上级"})
		return
	}
	if !h.validateDepartmentID(c, req.ParentID) || !h.validateManagerID(c, req.ManagerID) {
		return
	}

	result := h.DB.Model(&models.Department{}).Where("id = ?", id).Updates(map[string]interface{}{
		"name":        req.Name,
		"description": req.Description,
		"parent_id":   req.ParentID,
		"manager_id":  req.ManagerID,
	})
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "已更新"})
}

func (h *Handler) DeleteDepartment(c *gin.Context) {
	if middleware.GetUserRole(c) != models.RoleSuperAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "只有超级管理员可以删除部门"})
		return
	}
	id := c.Param("id")

	var count int64
	h.DB.Model(&models.User{}).Where("department_id = ?", id).Count(&count)
	if count > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "not_empty", "message": "部门下还有成员，无法删除"})
		return
	}
	h.DB.Model(&models.Department{}).Where("parent_id = ?", id).Count(&count)
	if count > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "has_children", "message": "部门下还有子部门，无法删除"})
		return
	}

	result := h.DB.Delete(&models.Department{}, "id = ?", id)
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "已删除"})
}

func (h *Handler) requireCanManageMember(c *gin.Context, target *models.User) bool {
	if h.canManageMember(c, target) {
		return true
	}
	c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "message": "无权管理该成员"})
	return false
}

func (h *Handler) canManageMember(c *gin.Context, target *models.User) bool {
	role := middleware.GetUserRole(c)
	if role == models.RoleSuperAdmin {
		return roleManageableBy(role, target.Role)
	}
	if role != models.RoleDeptAdmin {
		return false
	}

	admin, ok := h.currentMemberAdmin(c, middleware.GetUserID(c))
	if !ok || admin.DepartmentID == nil || target.DepartmentID == nil {
		return false
	}
	if *admin.DepartmentID != *target.DepartmentID {
		return false
	}
	// dept_admin manages member and auditor accounts of its own department
	// (roleManageableBy); it creates auditors only in its own department
	// (roleCreatableBy), never changes an auditor's role or turns a member
	// into an auditor (roleChangeableBy) and never deletes an auditor
	// (roleDeletableBy).
	return roleManageableBy(role, target.Role)
}

func (h *Handler) currentMemberAdmin(c *gin.Context, userID string) (*models.User, bool) {
	var admin models.User
	if err := h.DB.First(&admin, "id = ?", userID).Error; err != nil {
		return nil, false
	}
	return &admin, true
}

func (h *Handler) validateDepartmentID(c *gin.Context, deptID *string) bool {
	if deptID == nil {
		return true
	}
	if *deptID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_department", "message": "部门不能为空"})
		return false
	}
	var count int64
	h.DB.Model(&models.Department{}).Where("id = ?", *deptID).Count(&count)
	if count == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_department", "message": "部门不存在"})
		return false
	}
	return true
}

func (h *Handler) validateManagerID(c *gin.Context, managerID *string) bool {
	if managerID == nil {
		return true
	}
	if *managerID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_manager", "message": "负责人不能为空"})
		return false
	}
	var count int64
	h.DB.Model(&models.User{}).Where("id = ?", *managerID).Count(&count)
	if count == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_manager", "message": "负责人不存在"})
		return false
	}
	return true
}

// roleUnchangedMessage is the 409 message when a role change sets the role
// the account already has (most often a dept_admin setting member on a
// member by mistake).
func roleUnchangedMessage(role string) string {
	labels := map[string]string{
		models.RoleSuperAdmin:      "超级管理员",
		models.RoleDeptAdmin:       "部门管理员",
		models.RoleMember:          "普通成员",
		models.RoleSecurityOfficer: "安全运营",
		models.RoleAuditor:         "审计员",
	}
	if label, ok := labels[role]; ok {
		return "该用户已经是" + label + "了，无需修改"
	}
	return "该用户已经是该角色了，无需修改"
}
