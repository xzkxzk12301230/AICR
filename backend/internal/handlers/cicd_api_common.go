package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// API token scopes. scan:list and callback:manage were added for the
// vulnerability-management integration; tokens created earlier keep exactly
// the scopes they were issued with.
const (
	scopeScanTrigger    = "scan:trigger"
	scopeScanRead       = "scan:read"
	scopeScanList       = "scan:list"
	scopeProjectRead    = "project:read"
	scopeFindingRead    = "finding:read"
	scopeCallbackManage = "callback:manage"
)

var (
	errAPITokenMissing      = errors.New("API token is required")
	errAPITokenInvalid      = errors.New("token not found or inactive")
	errAPITokenExpired      = errors.New("token expired")
	errAPITokenUser         = errors.New("token owner is disabled or missing")
	errAPITokenInsufficient = errors.New("insufficient token scope")
)

const cicdPrincipalContextKey = "cicd_principal"

// cicdPrincipal is an authenticated API token with its owner and limits.
type cicdPrincipal struct {
	Token      models.APIToken
	User       models.User
	Scopes     []string
	ProjectIDs []string // empty: the owner's whole project access
}

func (p *cicdPrincipal) hasAnyScope(scopes ...string) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, required := range scopes {
		for _, scope := range p.Scopes {
			if scope == required {
				return true
			}
		}
	}
	return false
}

// tokenAllowsProject applies only the token's own project limit; callers
// combine it with the owner's access through principalCanAccessProject.
func (p *cicdPrincipal) tokenAllowsProject(projectID string) bool {
	if len(p.ProjectIDs) == 0 {
		return true
	}
	for _, id := range p.ProjectIDs {
		if id == projectID {
			return true
		}
	}
	return false
}

func (p *cicdPrincipal) lineage() string { return apiTokenLineage(p.Token) }

func apiTokenLineage(token models.APIToken) string {
	if strings.TrimSpace(token.LineageID) != "" {
		return token.LineageID
	}
	return token.ID
}

func parseAPITokenProjectIDs(raw string) []string {
	var ids []string
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &ids) != nil {
		return nil
	}
	return uniqueConfigStrings(ids)
}

// authenticateAPIToken resolves a raw token. Scope is checked last so the
// principal is available (for auditing) even when it lacks the scope.
func (h *Handler) authenticateAPIToken(raw string, requiredScopes ...string) (*cicdPrincipal, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errAPITokenMissing
	}
	var token models.APIToken
	if err := h.DB.Where("token_hash = ? AND is_active = ?", hashSHA256(raw), true).First(&token).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, errAPITokenInvalid
		}
		return nil, err
	}
	if token.ExpiresAt != nil && token.ExpiresAt.Before(time.Now()) {
		return nil, errAPITokenExpired
	}
	var user models.User
	if err := h.DB.First(&user, "id = ?", token.UserID).Error; err != nil || !user.IsActive {
		return nil, errAPITokenUser
	}
	principal := &cicdPrincipal{
		Token:      token,
		User:       user,
		Scopes:     parseAPITokenScopes(token.Scopes),
		ProjectIDs: parseAPITokenProjectIDs(token.ProjectIDs),
	}
	if !principal.hasAnyScope(requiredScopes...) {
		return principal, errAPITokenInsufficient
	}
	h.DB.Model(&models.APIToken{}).Where("id = ?", token.ID).UpdateColumn("last_used_at", time.Now())
	return principal, nil
}

// cicdAuthenticate authenticates the request's X-AICR-Token and records the
// principal on the context for the audit log. Any of requiredScopes suffices.
func (h *Handler) cicdAuthenticate(c *gin.Context, requiredScopes ...string) (*cicdPrincipal, error) {
	principal, err := h.authenticateAPIToken(c.GetString("api_token"), requiredScopes...)
	if principal != nil {
		c.Set(cicdPrincipalContextKey, principal)
	}
	return principal, err
}

// requireCICDScope is the authentication step of the integration endpoints:
// 401 when the token is missing, unknown, expired or its owner is disabled,
// 403 when it lacks every one of the scopes.
func (h *Handler) requireCICDScope(c *gin.Context, requiredScopes ...string) (*cicdPrincipal, bool) {
	principal, err := h.cicdAuthenticate(c, requiredScopes...)
	switch {
	case err == nil:
		return principal, true
	case errors.Is(err, errAPITokenInsufficient):
		respondAPIError(c, http.StatusForbidden, "insufficient_scope", "token lacks required scope: "+strings.Join(requiredScopes, " or "))
	case errors.Is(err, errAPITokenMissing), errors.Is(err, errAPITokenInvalid), errors.Is(err, errAPITokenExpired), errors.Is(err, errAPITokenUser):
		respondAPIError(c, http.StatusUnauthorized, "invalid_token", err.Error())
	default:
		respondAPIError(c, http.StatusInternalServerError, "internal_error", "token lookup failed")
	}
	return nil, false
}

func (h *Handler) principalCanAccessProject(principal *cicdPrincipal, project *models.Project) bool {
	if principal == nil || project == nil {
		return false
	}
	return principal.tokenAllowsProject(project.ID) && h.canUserAccessProject(&principal.User, project)
}

// scopeToPrincipalProjects restricts column (a project id column) to the
// projects the principal may see. includeDeleted keeps soft-deleted projects
// so their tombstones still reach consumers.
func (h *Handler) scopeToPrincipalProjects(query *gorm.DB, principal *cicdPrincipal, column string, includeDeleted bool) *gorm.DB {
	if len(principal.ProjectIDs) > 0 {
		query = query.Where(column+" IN ?", principal.ProjectIDs)
	}
	if principal.User.Role == models.RoleSuperAdmin {
		return query
	}
	projects := h.DB.Model(&models.Project{})
	if includeDeleted {
		projects = projects.Unscoped()
	}
	members := h.DB.Model(&models.ProjectMember{}).Select("project_id").Where("user_id = ?", principal.User.ID)
	condition := h.DB.Where("owner_id = ?", principal.User.ID).Or("id IN (?)", members)
	if principal.User.DepartmentID != nil && strings.TrimSpace(*principal.User.DepartmentID) != "" {
		condition = condition.Or("department_id = ?", *principal.User.DepartmentID)
	}
	return query.Where(column+" IN (?)", projects.Select("id").Where(condition))
}

// respondAPIError writes the integration error envelope
// {"error": {"code": "...", "message": "..."}}.
func respondAPIError(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
}

// ---- pagination ----

const (
	defaultPageSize = 100
	maxPageSize     = 500
)

func parsePageSize(c *gin.Context) (int, bool) {
	raw := strings.TrimSpace(c.Query("page_size"))
	if raw == "" {
		return defaultPageSize, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		respondAPIError(c, http.StatusBadRequest, "invalid_page_size", "page_size must be a positive integer")
		return 0, false
	}
	if value > maxPageSize {
		value = maxPageSize
	}
	return value, true
}

// pageCursor is an opaque keyset position: a timestamp and an id.
type pageCursor struct {
	Time string `json:"u"`
	ID   string `json:"f"`
}

func encodeCursor(at time.Time, id string) string {
	raw, _ := json.Marshal(pageCursor{Time: at.UTC().Format(time.RFC3339Nano), ID: id})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursor(value string) (time.Time, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return time.Time{}, "", err
	}
	var cursor pageCursor
	if err := json.Unmarshal(raw, &cursor); err != nil {
		return time.Time{}, "", err
	}
	at, err := time.Parse(time.RFC3339Nano, cursor.Time)
	if err != nil || strings.TrimSpace(cursor.ID) == "" {
		return time.Time{}, "", fmt.Errorf("invalid cursor")
	}
	return at, cursor.ID, nil
}

// applyCursor continues an ascending (timeColumn, idColumn) keyset.
func applyCursor(c *gin.Context, query *gorm.DB, timeColumn, idColumn string) (*gorm.DB, bool) {
	value := strings.TrimSpace(c.Query("cursor"))
	if value == "" {
		return query, true
	}
	at, id, err := decodeCursor(value)
	if err != nil {
		respondAPIError(c, http.StatusBadRequest, "invalid_cursor", "cursor is malformed; pass next_cursor from the previous page")
		return nil, false
	}
	return query.Where(fmt.Sprintf("(%s > ? OR (%s = ? AND %s > ?))", timeColumn, timeColumn, idColumn), at, at, id), true
}

func parseRFC3339Param(c *gin.Context, name string) (time.Time, bool, bool) {
	raw := strings.TrimSpace(c.Query(name))
	if raw == "" {
		return time.Time{}, false, true
	}
	value, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		respondAPIError(c, http.StatusBadRequest, "invalid_"+name, name+" must be an RFC3339 time with a time zone, e.g. 2026-10-15T10:00:00+08:00")
		return time.Time{}, false, false
	}
	return value, true, true
}

func splitListParam(c *gin.Context, name string) []string {
	values := []string{}
	for _, raw := range c.QueryArray(name) {
		for _, part := range strings.Split(raw, ",") {
			if part = strings.TrimSpace(part); part != "" {
				values = append(values, part)
			}
		}
	}
	return uniqueConfigStrings(values)
}

// ---- rate limiting ----

// tokenRateLimiter is a fixed one-minute window per token. The backend runs
// as a single instance, so process memory is the shared state.
type tokenRateLimiter struct {
	mu      sync.Mutex
	windows map[string]*rateWindow
	sweptAt time.Time
}

type rateWindow struct {
	start time.Time
	count int
}

var cicdRateLimiter = &tokenRateLimiter{windows: map[string]*rateWindow{}}

func cicdRateLimitPerMinute() int {
	if config.Config != nil && config.Config.CICDRateLimitPerMinute > 0 {
		if config.Config.CICDRateLimitPerMinute < 60 {
			return 60
		}
		return config.Config.CICDRateLimitPerMinute
	}
	return 300
}

// allow counts one request and reports whether it fits the window, the
// remaining budget, and the seconds until the window resets.
func (l *tokenRateLimiter) allow(key string, limit int, now time.Time) (bool, int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.sweptAt) > 5*time.Minute {
		for k, window := range l.windows {
			if now.Sub(window.start) >= time.Minute {
				delete(l.windows, k)
			}
		}
		l.sweptAt = now
	}
	window := l.windows[key]
	if window == nil || now.Sub(window.start) >= time.Minute {
		window = &rateWindow{start: now}
		l.windows[key] = window
	}
	reset := int(math.Ceil(window.start.Add(time.Minute).Sub(now).Seconds()))
	if reset < 1 {
		reset = 1
	}
	if window.count >= limit {
		return false, 0, reset
	}
	window.count++
	return true, limit - window.count, reset
}

// cicdRateLimit returns 429 with Retry-After once a token exceeds its
// per-minute budget.
func (h *Handler) cicdRateLimit() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.GetHeader("X-AICR-Token")
		if raw == "" {
			c.Next()
			return
		}
		limit := cicdRateLimitPerMinute()
		allowed, remaining, reset := cicdRateLimiter.allow(hashSHA256(raw), limit, time.Now())
		c.Header("X-RateLimit-Limit", strconv.Itoa(limit))
		c.Header("X-RateLimit-Remaining", strconv.Itoa(remaining))
		c.Header("X-RateLimit-Reset", strconv.Itoa(reset))
		if !allowed {
			c.Header("Retry-After", strconv.Itoa(reset))
			respondAPIError(c, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("more than %d requests per minute for this token", limit))
			return
		}
		c.Next()
	}
}

// ---- audit ----

// cicdAuditLog writes one audit record per call made with a valid token. The
// record names the token by id and prefix; the token itself is never logged.
func (h *Handler) cicdAuditLog() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		value, ok := c.Get(cicdPrincipalContextKey)
		if !ok || h.DB == nil {
			return
		}
		principal, ok := value.(*cicdPrincipal)
		if !ok || principal == nil {
			return
		}
		fullPath := c.FullPath()
		if fullPath == "" {
			fullPath = c.Request.URL.Path
		}
		detail, _ := json.Marshal(gin.H{
			"method":       c.Request.Method,
			"path":         fullPath,
			"request_path": c.Request.URL.Path,
			"query":        c.Request.URL.RawQuery,
			"status":       c.Writer.Status(),
			"token_id":     principal.Token.ID,
			"token_name":   principal.Token.Name,
			"token_prefix": principal.Token.TokenPrefix,
		})
		entry := models.AuditLog{
			UserID:    principal.User.ID,
			Action:    cicdAuditAction(c.Request.Method, fullPath),
			Resource:  "api_token",
			ResID:     principal.Token.ID,
			Detail:    string(detail),
			IP:        c.ClientIP(),
			UserAgent: c.Request.UserAgent(),
		}
		if err := h.DB.Create(&entry).Error; err != nil {
			log.Printf("[Audit] cicd call record failed action=%s token=%s: %v", entry.Action, entry.ResID, err)
		}
	}
}

func cicdAuditAction(method, path string) string {
	path = strings.TrimPrefix(strings.Trim(path, "/"), "api/v1/")
	path = strings.ReplaceAll(path, "/:", "_")
	path = strings.ReplaceAll(path, "/", "_")
	path = strings.ReplaceAll(path, "-", "_")
	action := strings.ToLower("api_" + method + "_" + path)
	if len(action) > 100 {
		action = action[:100]
	}
	return action
}
