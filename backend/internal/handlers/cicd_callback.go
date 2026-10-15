package handlers

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
)

const (
	cicdCallbackCategory     = "cicd_callback"
	cicdCallbackPrefix       = "cicd.callback."
	cicdCallbackSentPrefix   = "cicd.callback.sent."
	cicdCallbackResultPrefix = "cicd.callback.result."
)

type cicdCallbackConfig struct {
	URL   string `json:"url"`
	Token string `json:"token,omitempty"`
}

func (h *Handler) CICDRegisterCallback(c *gin.Context) {
	principal, err := h.cicdAuthenticate(c, "scan:trigger")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}

	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.principalCanAccessProject(principal, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	var req struct {
		URL   string `json:"url" binding:"required,url"`
		Token string `json:"token"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}

	if err := h.saveCICDCallback(id, req.URL, req.Token); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_callback", "message": err.Error()})
		return
	}
	if isTerminalScanStatus(task.Status) {
		go h.dispatchCICDCallback(id)
	} else {
		go h.waitAndDispatchCICDCallback(id)
	}

	c.JSON(http.StatusOK, gin.H{"message": "callback registered", "url": req.URL})
}

// validateCallbackURL applies the callback address rule shared by per-scan
// and registered callbacks: a URL whose host does not resolve to a loopback
// or link-local address (private network addresses are allowed).
func validateCallbackURL(raw string) (string, error) {
	callbackURL := strings.TrimSpace(raw)
	parsed, err := url.ParseRequestURI(callbackURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("invalid callback url")
	}
	ips, err := net.LookupIP(parsed.Hostname())
	if err != nil {
		return "", fmt.Errorf("unable to resolve host")
	}
	for _, ip := range ips {
		if !callbackAddressAllowed(ip) {
			return "", fmt.Errorf("callback url cannot point to loopback or link-local addresses")
		}
	}
	return callbackURL, nil
}

func (h *Handler) saveCICDCallback(scanID, callbackURL, token string) error {
	callbackURL, err := validateCallbackURL(callbackURL)
	if err != nil {
		return err
	}
	encryptedToken := ""
	if strings.TrimSpace(token) != "" {
		encryptedToken, err = encryptAuthSettingSecret(token)
		if err != nil {
			return err
		}
	}
	raw, err := json.Marshal(cicdCallbackConfig{URL: callbackURL, Token: encryptedToken})
	if err != nil {
		return err
	}
	return h.DB.Save(&models.SystemSetting{
		Key:       cicdCallbackPrefix + scanID,
		Value:     string(raw),
		Category:  cicdCallbackCategory,
		UpdatedAt: time.Now(),
	}).Error
}

func (h *Handler) loadCICDCallback(scanID string) (*cicdCallbackConfig, error) {
	var setting models.SystemSetting
	if err := h.DB.First(&setting, "key = ?", cicdCallbackPrefix+scanID).Error; err != nil {
		return nil, err
	}
	var cfg cicdCallbackConfig
	if err := json.Unmarshal([]byte(setting.Value), &cfg); err != nil {
		return nil, err
	}
	if cfg.Token != "" {
		cfg.Token = decryptAuthSettingSecret(cfg.Token)
	}
	return &cfg, nil
}

func (h *Handler) waitAndDispatchCICDCallback(scanID string) {
	deadline := time.Now().Add(24 * time.Hour)
	for time.Now().Before(deadline) {
		var task models.ScanTask
		if err := h.DB.First(&task, "id = ?", scanID).Error; err != nil {
			return
		}
		if isTerminalScanStatus(task.Status) {
			h.dispatchCICDCallback(scanID)
			return
		}
		time.Sleep(5 * time.Second)
	}
}

// dispatchCICDCallback notifies the receivers of a finished scan. Delivery
// goes through the durable callback queue (retries, delivery records); the
// per-scan callback is merged with registered callbacks that share its url
// and token, and is still sent at most once.
func (h *Handler) dispatchCICDCallback(scanID string) {
	h.emitScanEvent(scanID)
}

func (h *Handler) cicdCallbackAlreadySent(scanID string) bool {
	var count int64
	h.DB.Model(&models.SystemSetting{}).Where("key = ?", cicdCallbackSentPrefix+scanID).Count(&count)
	return count > 0
}

func (h *Handler) markCICDCallbackSent(scanID string) {
	_ = h.DB.Save(&models.SystemSetting{
		Key:       cicdCallbackSentPrefix + scanID,
		Value:     time.Now().Format(time.RFC3339),
		Category:  cicdCallbackCategory,
		UpdatedAt: time.Now(),
	}).Error
}

func (h *Handler) recordCICDCallbackResult(scanID string, ok bool, message string) {
	raw, _ := json.Marshal(gin.H{
		"ok":      ok,
		"message": message,
		"time":    time.Now().Format(time.RFC3339),
	})
	_ = h.DB.Save(&models.SystemSetting{
		Key:       cicdCallbackResultPrefix + scanID,
		Value:     string(raw),
		Category:  cicdCallbackCategory,
		UpdatedAt: time.Now(),
	}).Error
}
