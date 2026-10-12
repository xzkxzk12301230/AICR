package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

func (h *Handler) ResetMemberPassword(c *gin.Context) {
	var target models.User
	if err := h.DB.First(&target, "id = ?", c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.requireCanManageMember(c, &target) {
		return
	}
	if target.IsLDAP {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ldap_user", "message": "LDAP users cannot reset local password"})
		return
	}

	var req struct {
		Password string `json:"password"`
	}
	_ = c.ShouldBindJSON(&req)

	generated := false
	password := strings.TrimSpace(req.Password)
	if password == "" {
		password = generateTemporaryPassword()
		generated = true
	}
	if len(password) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "weak_password", "message": "password must be at least 8 characters"})
		return
	}

	hashed, err := auth.HashPassword(password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "hash_error"})
		return
	}
	if err := h.DB.Model(&target).Updates(map[string]interface{}{
		"hashed_password": hashed,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_error"})
		return
	}

	h.recordAuditLog(middleware.GetUserID(c), "reset_password", "user", target.ID, c)
	resp := gin.H{"message": "password reset", "generated": generated}
	if generated {
		resp["temporary_password"] = password
	}
	c.JSON(http.StatusOK, resp)
}

func generateTemporaryPassword() string {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("Aicr-%d", time.Now().UnixNano())
	}
	return "Aicr-" + base64.RawURLEncoding.EncodeToString(buf)
}
