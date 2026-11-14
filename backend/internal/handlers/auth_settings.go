package handlers

import (
	"encoding/base64"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/aicr/platform/internal/services/reponet"
	appcrypto "github.com/aicr/platform/pkg/crypto"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	authSettingCategory = "auth"
	authSettingPrefix   = "auth."
	secretValuePrefix   = "enc:"
)

// LoadStoredRuntimeSettings applies persisted runtime settings after database
// migration, so auth behavior does not silently fall back to env defaults.
func LoadStoredRuntimeSettings(db *gorm.DB) {
	reponet.ConfigureStore(db)
	if db == nil {
		return
	}
	if err := applyStoredAuthSettings(db); err != nil {
		log.Printf("[Settings] load auth settings failed: %v", err)
	}
	if err := ai.ApplyStoredGlobalRuntimeConfig(db); err != nil {
		log.Printf("[Settings] load global AI settings failed: %v", err)
	}
	if err := applyStoredSandboxSettings(db); err != nil {
		log.Printf("[Settings] load sandbox settings failed: %v", err)
	}
	if err := applyStoredScanRuntimeSettings(db); err != nil {
		log.Printf("[Settings] load scan runtime settings failed: %v", err)
	}
}

func applyStoredScanRuntimeSettings(db *gorm.DB) error {
	keys := []string{"ai_agent_max_file_inputs", "ai_agent_max_findings", "ai_agent_global_concurrency"}
	var settings []models.SystemSetting
	if err := db.Where("category = ? AND key IN ?", "general", keys).Find(&settings).Error; err != nil {
		return err
	}
	for _, setting := range settings {
		switch setting.Key {
		case "ai_agent_max_file_inputs":
			value, err := parseAIDeepReviewLimit(setting.Value)
			if err != nil {
				log.Printf("[Settings] ignore invalid %s=%q: %v", setting.Key, setting.Value, err)
				continue
			}
			config.Config.AIAgentMaxFileInputs = value
		case "ai_agent_max_findings":
			value, err := parseAIDeepReviewLimit(setting.Value)
			if err != nil {
				log.Printf("[Settings] ignore invalid %s=%q: %v", setting.Key, setting.Value, err)
				continue
			}
			config.Config.AIAgentMaxFindings = value
		case "ai_agent_global_concurrency":
			value, err := parseAIAgentGlobalConcurrency(setting.Value)
			if err != nil {
				log.Printf("[Settings] ignore invalid %s=%q: %v", setting.Key, setting.Value, err)
				continue
			}
			config.Config.AIAgentGlobalConcurrency = value
			config.Config.AIAgentConcurrency = value
		}
	}
	return nil
}

func applyStoredAuthSettings(db *gorm.DB) error {
	var settings []models.SystemSetting
	if err := db.Where("category = ?", authSettingCategory).Find(&settings).Error; err != nil {
		return err
	}
	values := make(map[string]string, len(settings))
	for _, setting := range settings {
		values[setting.Key] = setting.Value
	}
	applyAuthSettingValues(values)
	return nil
}

func (h *Handler) buildAuthSettingsResponse() gin.H {
	_ = applyStoredAuthSettings(h.DB)
	return gin.H{
		"local": gin.H{
			"enabled": config.Config.AuthLocalEnabled,
		},
		"ldap": gin.H{
			"enabled":       config.Config.AuthLDAPEnabled,
			"server":        config.Config.LDAPServer,
			"port":          config.Config.LDAPPort,
			"base_dn":       config.Config.LDAPBaseDN,
			"bind_dn":       config.Config.LDAPBindDN,
			"bind_pass_set": config.Config.LDAPBindPass != "",
			"use_tls":       config.Config.LDAPUseTLS,
		},
		"oauth": gin.H{
			"enabled":           config.Config.AuthOAuthEnabled,
			"google_client_id":  config.Config.OAuthGoogleClientID,
			"google_secret_set": config.Config.OAuthGoogleClientSecret != "",
			"ms_client_id":      config.Config.OAuthMicrosoftClientID,
			"ms_secret_set":     config.Config.OAuthMicrosoftSecret != "",
		},
		"two_fa": gin.H{
			"enabled":       config.Config.Auth2FAEnabled,
			"totp_enabled":  config.Config.AuthTOTPEnabled,
			"email_enabled": config.Config.AuthEmail2FAEnabled,
		},
		"smtp": gin.H{
			"host":         config.Config.SMTPHost,
			"port":         config.Config.SMTPPort,
			"user":         config.Config.SMTPUser,
			"from":         config.Config.SMTPFrom,
			"password_set": config.Config.SMTPPassword != "",
		},
	}
}

func (h *Handler) UpdateAuthSettings(c *gin.Context) {
	var req map[string]interface{}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "message": err.Error()})
		return
	}
	if err := h.updateAuthSettingsFromRequest(req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_auth_settings", "message": err.Error()})
		return
	}
	h.recordAuditLog(c.GetString("user_id"), "update_auth_settings", "settings", "", c)
	c.JSON(200, gin.H{"message": "认证设置已更新", "settings": h.buildAuthSettingsResponse()})
}

func (h *Handler) updateAuthSettingsFromRequest(req map[string]interface{}) error {
	updates := flattenAuthSettings(req)
	if len(updates) == 0 {
		return nil
	}

	localEnabled := config.Config.AuthLocalEnabled
	ldapEnabled := config.Config.AuthLDAPEnabled
	if v, ok := updates["auth.local_enabled"]; ok {
		localEnabled = parseBoolString(v, localEnabled)
	}
	if v, ok := updates["auth.ldap_enabled"]; ok {
		ldapEnabled = parseBoolString(v, ldapEnabled)
	}
	if !localEnabled && !ldapEnabled {
		return fmt.Errorf("local or LDAP auth must remain enabled")
	}

	ldapServer := config.Config.LDAPServer
	if v, ok := updates["auth.ldap_server"]; ok {
		ldapServer = strings.TrimSpace(v)
	}
	if ldapEnabled && ldapServer == "" {
		return fmt.Errorf("LDAP server is required when LDAP auth is enabled")
	}

	for key, value := range updates {
		if isSecretAuthSetting(key) {
			if strings.TrimSpace(value) == "" {
				continue
			}
			encrypted, err := encryptAuthSettingSecret(value)
			if err != nil {
				return err
			}
			value = encrypted
		}

		setting := models.SystemSetting{
			Key:       key,
			Value:     value,
			Category:  authSettingCategory,
			UpdatedAt: time.Now(),
		}
		if err := h.DB.Save(&setting).Error; err != nil {
			return err
		}
	}

	applyAuthSettingValues(updates)
	return nil
}

func flattenAuthSettings(req map[string]interface{}) map[string]string {
	updates := map[string]string{}
	put := func(key string, value interface{}) {
		if str, ok := authSettingString(value); ok {
			updates[authSettingPrefix+key] = str
		}
	}
	putBool := func(key string, value interface{}) {
		if str, ok := authSettingBoolString(value); ok {
			updates[authSettingPrefix+key] = str
		}
	}
	putInt := func(key string, value interface{}) {
		if str, ok := authSettingIntString(value); ok {
			updates[authSettingPrefix+key] = str
		}
	}

	putBool("local_enabled", req["local_enabled"])
	putBool("ldap_enabled", req["ldap_enabled"])
	put("ldap_server", req["ldap_server"])
	putInt("ldap_port", req["ldap_port"])
	put("ldap_base_dn", req["ldap_base_dn"])
	put("ldap_bind_dn", req["ldap_bind_dn"])
	put("ldap_bind_pass", req["ldap_bind_pass"])
	put("ldap_bind_pass", req["ldap_bind_password"])
	putBool("ldap_use_tls", req["ldap_use_tls"])
	putBool("oauth_enabled", req["oauth_enabled"])
	put("oauth_google_client_id", req["google_client_id"])
	put("oauth_google_client_secret", req["google_client_secret"])
	put("oauth_ms_client_id", req["ms_client_id"])
	put("oauth_ms_client_secret", req["ms_client_secret"])
	putBool("two_fa_enabled", req["two_fa_enabled"])
	putBool("totp_enabled", req["totp_enabled"])
	putBool("email_2fa_enabled", req["email_2fa_enabled"])
	put("smtp_host", req["smtp_host"])
	putInt("smtp_port", req["smtp_port"])
	put("smtp_user", req["smtp_user"])
	put("smtp_password", req["smtp_password"])
	put("smtp_from", req["smtp_from"])

	if local, ok := asMap(req["local"]); ok {
		putBool("local_enabled", local["enabled"])
	}
	if ldap, ok := asMap(req["ldap"]); ok {
		putBool("ldap_enabled", ldap["enabled"])
		put("ldap_server", ldap["server"])
		putInt("ldap_port", ldap["port"])
		put("ldap_base_dn", ldap["base_dn"])
		put("ldap_bind_dn", ldap["bind_dn"])
		put("ldap_bind_pass", ldap["bind_pass"])
		put("ldap_bind_pass", ldap["bind_password"])
		putBool("ldap_use_tls", ldap["use_tls"])
	}
	if oauth, ok := asMap(req["oauth"]); ok {
		putBool("oauth_enabled", oauth["enabled"])
		put("oauth_google_client_id", oauth["google_client_id"])
		put("oauth_google_client_secret", oauth["google_client_secret"])
		put("oauth_ms_client_id", oauth["ms_client_id"])
		put("oauth_ms_client_secret", oauth["ms_client_secret"])
	}
	if twoFA, ok := asMap(req["two_fa"]); ok {
		putBool("two_fa_enabled", twoFA["enabled"])
		putBool("totp_enabled", twoFA["totp_enabled"])
		putBool("email_2fa_enabled", twoFA["email_enabled"])
	}
	if smtpCfg, ok := asMap(req["smtp"]); ok {
		put("smtp_host", smtpCfg["host"])
		putInt("smtp_port", smtpCfg["port"])
		put("smtp_user", smtpCfg["user"])
		put("smtp_password", smtpCfg["password"])
		put("smtp_from", smtpCfg["from"])
	}

	return updates
}

func applyAuthSettingValues(values map[string]string) {
	if v, ok := values["auth.local_enabled"]; ok {
		config.Config.AuthLocalEnabled = parseBoolString(v, config.Config.AuthLocalEnabled)
	}
	if v, ok := values["auth.ldap_enabled"]; ok {
		config.Config.AuthLDAPEnabled = parseBoolString(v, config.Config.AuthLDAPEnabled)
	}
	if v, ok := values["auth.oauth_enabled"]; ok {
		config.Config.AuthOAuthEnabled = parseBoolString(v, config.Config.AuthOAuthEnabled)
	}
	if v, ok := values["auth.two_fa_enabled"]; ok {
		config.Config.Auth2FAEnabled = parseBoolString(v, config.Config.Auth2FAEnabled)
	}
	if v, ok := values["auth.totp_enabled"]; ok {
		config.Config.AuthTOTPEnabled = parseBoolString(v, config.Config.AuthTOTPEnabled)
	}
	if v, ok := values["auth.email_2fa_enabled"]; ok {
		config.Config.AuthEmail2FAEnabled = parseBoolString(v, config.Config.AuthEmail2FAEnabled)
	}
	if v, ok := values["auth.ldap_server"]; ok {
		config.Config.LDAPServer = strings.TrimSpace(v)
	}
	if v, ok := values["auth.ldap_port"]; ok {
		config.Config.LDAPPort = parseIntString(v, config.Config.LDAPPort)
	}
	if v, ok := values["auth.ldap_base_dn"]; ok {
		config.Config.LDAPBaseDN = strings.TrimSpace(v)
	}
	if v, ok := values["auth.ldap_bind_dn"]; ok {
		config.Config.LDAPBindDN = strings.TrimSpace(v)
	}
	if v, ok := values["auth.ldap_bind_pass"]; ok {
		config.Config.LDAPBindPass = decryptAuthSettingSecret(v)
	}
	if v, ok := values["auth.ldap_use_tls"]; ok {
		config.Config.LDAPUseTLS = parseBoolString(v, config.Config.LDAPUseTLS)
	}
	if v, ok := values["auth.oauth_google_client_id"]; ok {
		config.Config.OAuthGoogleClientID = strings.TrimSpace(v)
	}
	if v, ok := values["auth.oauth_google_client_secret"]; ok {
		config.Config.OAuthGoogleClientSecret = decryptAuthSettingSecret(v)
	}
	if v, ok := values["auth.oauth_ms_client_id"]; ok {
		config.Config.OAuthMicrosoftClientID = strings.TrimSpace(v)
	}
	if v, ok := values["auth.oauth_ms_client_secret"]; ok {
		config.Config.OAuthMicrosoftSecret = decryptAuthSettingSecret(v)
	}
	if v, ok := values["auth.smtp_host"]; ok {
		config.Config.SMTPHost = strings.TrimSpace(v)
	}
	if v, ok := values["auth.smtp_port"]; ok {
		config.Config.SMTPPort = parseIntString(v, config.Config.SMTPPort)
	}
	if v, ok := values["auth.smtp_user"]; ok {
		config.Config.SMTPUser = strings.TrimSpace(v)
	}
	if v, ok := values["auth.smtp_password"]; ok {
		config.Config.SMTPPassword = decryptAuthSettingSecret(v)
	}
	if v, ok := values["auth.smtp_from"]; ok {
		config.Config.SMTPFrom = strings.TrimSpace(v)
	}
}

func asMap(value interface{}) (map[string]interface{}, bool) {
	switch typed := value.(type) {
	case map[string]interface{}:
		return typed, true
	case gin.H:
		return map[string]interface{}(typed), true
	default:
		return nil, false
	}
}

func authSettingString(value interface{}) (string, bool) {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed), true
	case fmt.Stringer:
		return strings.TrimSpace(typed.String()), true
	default:
		return "", false
	}
}

func authSettingBoolString(value interface{}) (string, bool) {
	switch typed := value.(type) {
	case bool:
		return strconv.FormatBool(typed), true
	case string:
		if typed == "" {
			return "", false
		}
		if parsed, err := strconv.ParseBool(typed); err == nil {
			return strconv.FormatBool(parsed), true
		}
	default:
		return "", false
	}
	return "", false
}

func authSettingIntString(value interface{}) (string, bool) {
	switch typed := value.(type) {
	case int:
		return strconv.Itoa(typed), true
	case int64:
		return strconv.FormatInt(typed, 10), true
	case float64:
		return strconv.Itoa(int(typed)), true
	case string:
		if typed == "" {
			return "", false
		}
		if parsed, err := strconv.Atoi(typed); err == nil {
			return strconv.Itoa(parsed), true
		}
	}
	return "", false
}

func parseBoolString(value string, fallback bool) bool {
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}
	return parsed
}

func parseIntString(value string, fallback int) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}
	return parsed
}

func isSecretAuthSetting(key string) bool {
	switch key {
	case "auth.ldap_bind_pass", "auth.oauth_google_client_secret", "auth.oauth_ms_client_secret", "auth.smtp_password":
		return true
	default:
		return false
	}
}

func encryptAuthSettingSecret(value string) (string, error) {
	ciphertext, err := appcrypto.AESEncrypt(authSettingSecretKey(), []byte(value))
	if err != nil {
		return "", err
	}
	return secretValuePrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decryptAuthSettingSecret(value string) string {
	if !strings.HasPrefix(value, secretValuePrefix) {
		return value
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, secretValuePrefix))
	if err != nil {
		return ""
	}
	plaintext, err := appcrypto.AESDecrypt(authSettingSecretKey(), raw)
	if err != nil {
		return ""
	}
	return string(plaintext)
}

func authSettingSecretKey() []byte {
	seed := config.Config.EncryptionKey
	if seed == "" {
		seed = config.Config.JWTSecret
	}
	return appcrypto.DeriveKey("aicr-auth-settings:" + seed)
}
