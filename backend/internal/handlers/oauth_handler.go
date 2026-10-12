package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

type oauthProviderConfig struct{ Name, ClientID, Secret, AuthURL, TokenURL, UserURL, Scope string }

func oauthConfig(provider string) (oauthProviderConfig, bool) {
	switch provider {
	case "google":
		return oauthProviderConfig{"google", config.Config.OAuthGoogleClientID, config.Config.OAuthGoogleClientSecret, "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", "https://openidconnect.googleapis.com/v1/userinfo", "openid email profile"}, true
	case "microsoft":
		return oauthProviderConfig{"microsoft", config.Config.OAuthMicrosoftClientID, config.Config.OAuthMicrosoftSecret, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", "https://login.microsoftonline.com/common/oauth2/v2.0/token", "https://graph.microsoft.com/v1.0/me", "openid email profile User.Read"}, true
	}
	return oauthProviderConfig{}, false
}
func oauthCallbackURI(c *gin.Context, provider string) string {
	scheme := "https"
	if c.Request.TLS == nil {
		scheme = "http"
	}
	if forwarded := c.GetHeader("X-Forwarded-Proto"); forwarded != "" {
		scheme = strings.Split(forwarded, ",")[0]
	}
	return fmt.Sprintf("%s://%s/api/v1/auth/oauth/%s/callback", scheme, c.Request.Host, provider)
}
func randomOAuthState() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (h *Handler) OAuthLogin(c *gin.Context) {
	provider := c.Param("provider")
	cfg, ok := oauthConfig(provider)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "provider_not_found"})
		return
	}
	if !config.Config.AuthOAuthEnabled || cfg.ClientID == "" || cfg.Secret == "" {
		c.JSON(http.StatusConflict, gin.H{"error": "oauth_not_configured"})
		return
	}
	state, err := randomOAuthState()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "state_failed"})
		return
	}
	redirectURI := oauthCallbackURI(c, provider)
	h.DB.Where("expires_at < ?", time.Now()).Delete(&models.OAuthLoginState{})
	if h.DB.Create(&models.OAuthLoginState{State: state, Provider: provider, RedirectURI: redirectURI, ExpiresAt: time.Now().Add(10 * time.Minute)}).Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "state_failed"})
		return
	}
	values := url.Values{"client_id": {cfg.ClientID}, "redirect_uri": {redirectURI}, "response_type": {"code"}, "scope": {cfg.Scope}, "state": {state}, "prompt": {"select_account"}}
	c.Redirect(http.StatusFound, cfg.AuthURL+"?"+values.Encode())
}

func (h *Handler) OAuthCallback(c *gin.Context) {
	provider := c.Param("provider")
	cfg, ok := oauthConfig(provider)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "provider_not_found"})
		return
	}
	stateValue := c.Query("state")
	code := c.Query("code")
	if stateValue == "" || code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_callback"})
		return
	}
	var state models.OAuthLoginState
	tx := h.DB.Where("state = ? AND provider = ?", stateValue, provider).First(&state)
	if tx.Error != nil || state.ExpiresAt.Before(time.Now()) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_oauth_state"})
		return
	}
	h.DB.Delete(&state)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {cfg.ClientID}, "client_secret": {cfg.Secret}, "redirect_uri": {state.RedirectURI}}
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenURL, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "token_exchange_failed"})
		return
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	var tokenData struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if json.Unmarshal(body, &tokenData) != nil || tokenData.AccessToken == "" {
		c.JSON(http.StatusBadGateway, gin.H{"error": "token_exchange_failed", "provider_error": tokenData.Error})
		return
	}
	userRequest, _ := http.NewRequestWithContext(ctx, http.MethodGet, cfg.UserURL, nil)
	userRequest.Header.Set("Authorization", "Bearer "+tokenData.AccessToken)
	userResponse, err := http.DefaultClient.Do(userRequest)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "userinfo_failed"})
		return
	}
	defer userResponse.Body.Close()
	userBody, _ := io.ReadAll(io.LimitReader(userResponse.Body, 2<<20))
	var profile struct {
		Sub               string `json:"sub"`
		ID                string `json:"id"`
		Email             string `json:"email"`
		UserPrincipalName string `json:"userPrincipalName"`
		Name              string `json:"name"`
		Picture           string `json:"picture"`
	}
	if json.Unmarshal(userBody, &profile) != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "userinfo_failed"})
		return
	}
	subject := firstNonEmpty(profile.Sub, profile.ID)
	email := strings.ToLower(strings.TrimSpace(firstNonEmpty(profile.Email, profile.UserPrincipalName)))
	if subject == "" || email == "" {
		c.JSON(http.StatusBadGateway, gin.H{"error": "oauth_identity_incomplete"})
		return
	}
	field := "google_sub"
	if provider == "microsoft" {
		field = "microsoft_sub"
	}
	var user models.User
	err = h.DB.Where(field+" = ? OR LOWER(email) = ?", subject, email).First(&user).Error
	if err != nil {
		username := strings.Split(email, "@")[0]
		base := username
		for suffix := 1; ; suffix++ {
			var count int64
			h.DB.Model(&models.User{}).Where("username = ?", username).Count(&count)
			if count == 0 {
				break
			}
			username = fmt.Sprintf("%s%d", base, suffix)
		}
		user = models.User{Email: email, Username: username, FullName: profile.Name, AvatarURL: profile.Picture, Role: models.RoleMember, IsActive: false}
		if provider == "google" {
			user.GoogleSub = subject
		} else {
			user.MicrosoftSub = subject
		}
		if h.DB.Create(&user).Error != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "user_create_failed"})
			return
		}
	} else {
		updates := map[string]interface{}{field: subject}
		if profile.Name != "" {
			updates["full_name"] = profile.Name
		}
		if profile.Picture != "" {
			updates["avatar_url"] = profile.Picture
		}
		h.DB.Model(&user).Updates(updates)
		if !user.IsActive {
			c.JSON(http.StatusForbidden, gin.H{"error": "account_disabled"})
			return
		}
	}
	if !user.IsActive {
		c.JSON(http.StatusForbidden, gin.H{"error": "account_disabled", "message": "账号尚未启用，请联系管理员。"})
		return
	}
	// OAuth does not currently implement a local TOTP challenge. Never bypass enrollment.
	if !requireAccountTOTP(c, user, "") {
		return
	}
	accessToken, refreshToken, err := auth.GenerateTokenPair(user.ID, user.Email, user.Role)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token_error"})
		return
	}
	fragment := url.Values{"access_token": {accessToken}, "refresh_token": {refreshToken}, "user": {string(mustJSON(toUserInfo(&user)))}}
	c.Redirect(http.StatusFound, "/oauth/callback#"+fragment.Encode())
}
func mustJSON(value interface{}) []byte { raw, _ := json.Marshal(value); return raw }
