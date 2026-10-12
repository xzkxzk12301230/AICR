// Package handlers - 系统初始化向导处理器
// 功能：检查初始化状态、设置超级管理员密码
package handlers

import (
	"net/http"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

// SetupStatusRequest 请求结构（无）

// SetupStatusResponse 初始化状态响应
type SetupStatusResponse struct {
	SetupCompleted bool   `json:"setup_completed"`
	LicenseValid   bool   `json:"license_valid"`
	Step           string `json:"step"` // "license" | "setup" | "done"
}

// GetSetupStatus 获取系统初始化状态
// GET /api/v1/setup/status
func (h *Handler) GetSetupStatus(c *gin.Context) {
	// 检查 admin 账号
	var admin models.User
	err := h.DB.Where("username = ?", "admin").First(&admin).Error

	setupCompleted := false
	if err == nil {
		// admin 存在，检查密码是否已设置
		setupCompleted = admin.HashedPassword != ""
	}

	// 判断当前步骤
	step := "done"
	licenseValid := h.License.IsValid()
	if !licenseValid {
		step = "license"
	} else if !setupCompleted {
		step = "setup"
	}

	c.JSON(http.StatusOK, SetupStatusResponse{
		SetupCompleted: setupCompleted,
		LicenseValid:   licenseValid,
		Step:           step,
	})
}

// SetupAdminRequest 设置超管密码请求
type SetupAdminRequest struct {
	Password   string `json:"password" binding:"required,min=8"`
	ConfirmPwd string `json:"confirm_password" binding:"required"`
	Email      string `json:"email" binding:"required,email"`
	FullName   string `json:"full_name"`
}

// SetupAdmin 设置超级管理员密码（首次部署）
// POST /api/v1/setup/admin
func (h *Handler) SetupAdmin(c *gin.Context) {
	var req SetupAdminRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "invalid_request",
			"message": err.Error(),
		})
		return
	}

	// 校验两次密码一致
	if req.Password != req.ConfirmPwd {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "password_mismatch",
			"message": "两次输入的密码不一致",
		})
		return
	}

	// 查找 admin 账号
	var admin models.User
	if err := h.DB.Where("username = ?", "admin").First(&admin).Error; err != nil {
		// 如果不存在则初始化一个空的 admin 账号
		admin = models.User{
			Username: "admin",
			Email:    req.Email,
			Role:     models.RoleSuperAdmin,
			IsActive: true,
		}
		if err := h.DB.Create(&admin).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error":   "create_admin_error",
				"message": "创建管理员账号失败",
			})
			return
		}
	}

	// 如果已设置密码，拒绝重复设置（除非通过认证）
	if admin.HashedPassword != "" {
		c.JSON(http.StatusConflict, gin.H{
			"error":   "already_setup",
			"message": "管理员密码已设置，如需修改请登录后修改密码",
		})
		return
	}

	// 哈希密码
	hashed, err := auth.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":   "hash_error",
			"message": "密码处理失败",
		})
		return
	}

	// 更新 admin 账号
	updates := map[string]interface{}{
		"hashed_password": hashed,
		"email":           req.Email,
		"full_name":       req.FullName,
	}
	if req.FullName == "" {
		updates["full_name"] = "System Administrator"
	}

	if err := h.DB.Model(&admin).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":   "update_error",
			"message": "更新管理员信息失败",
		})
		return
	}

	// 记录审计日志
	h.recordAuditLog(admin.ID, "setup_admin", "system", "", c)

	c.JSON(http.StatusOK, gin.H{
		"message":  "超级管理员设置成功",
		"username": "admin",
		"email":    req.Email,
		"next":     "请使用 admin 账号登录系统",
	})
}
