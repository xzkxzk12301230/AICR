package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/findingtrack"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const minCallbackSecretLength = 16

type callbackRequest struct {
	Name         *string   `json:"name"`
	Scope        *string   `json:"scope"`
	ProjectID    *string   `json:"project_id"`
	URL          *string   `json:"url"`
	Token        *string   `json:"token"`
	Secret       *string   `json:"secret"`
	Events       *[]string `json:"events"`
	Enabled      *bool     `json:"enabled"`
	RotateSecret bool      `json:"rotate_secret"`
}

func callbackView(callback models.CICDCallback) gin.H {
	return gin.H{
		"callback_id": callback.ID,
		"name":        callback.Name,
		"scope":       callback.Scope,
		"project_id":  callback.ProjectID,
		"url":         callback.URL,
		"events":      callbackEvents(callback),
		"enabled":     callback.Enabled,
		"has_token":   callback.TokenEncrypted != "",
		"signing": gin.H{
			"algorithm":        "HMAC-SHA256",
			"signature_header": callbackSignatureHeader,
			"timestamp_header": callbackTimestampHeader,
			"signed_payload":   "timestamp + \".\" + raw body",
		},
		"created_at": findingtrack.FormatTime(callback.CreatedAt),
		"updated_at": findingtrack.FormatTime(callback.UpdatedAt),
	}
}

func normalizeCallbackEvents(values []string) ([]string, error) {
	if len(values) == 0 {
		return append([]string{}, defaultCallbackEvents...), nil
	}
	events := []string{}
	for _, value := range uniqueConfigStrings(values) {
		value = strings.ToLower(value)
		if !containsString(callbackEventNames, value) {
			return nil, fmt.Errorf("unknown event %q; allowed: %s", value, strings.Join(callbackEventNames, ", "))
		}
		events = append(events, value)
	}
	return events, nil
}

// loadOwnedCallback finds a callback of the principal's token lineage; other
// tokens' callbacks are reported as not found.
func (h *Handler) loadOwnedCallback(c *gin.Context, principal *cicdPrincipal) (*models.CICDCallback, bool) {
	var callback models.CICDCallback
	if err := h.DB.First(&callback, "id = ? AND token_lineage_id = ?", c.Param("id"), principal.lineage()).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			respondAPIError(c, http.StatusNotFound, "not_found", "callback not found")
		} else {
			respondAPIError(c, http.StatusInternalServerError, "query_failed", "failed to load callback")
		}
		return nil, false
	}
	return &callback, true
}

// applyCallbackRequest validates and applies create/update fields. It
// returns a newly set secret (shown to the caller once) if any.
func (h *Handler) applyCallbackRequest(c *gin.Context, principal *cicdPrincipal, callback *models.CICDCallback, req callbackRequest, creating bool) (string, bool) {
	if req.Name != nil {
		callback.Name = strings.TrimSpace(*req.Name)
	}
	if req.Scope != nil || creating {
		scope := "token"
		if req.Scope != nil && strings.TrimSpace(*req.Scope) != "" {
			scope = strings.ToLower(strings.TrimSpace(*req.Scope))
		}
		if scope != "token" && scope != "project" {
			respondAPIError(c, http.StatusBadRequest, "invalid_scope", "scope must be token or project")
			return "", false
		}
		callback.Scope = scope
	}
	if req.ProjectID != nil {
		projectID := strings.TrimSpace(*req.ProjectID)
		if projectID == "" {
			callback.ProjectID = nil
		} else {
			callback.ProjectID = &projectID
		}
	}
	if callback.Scope == "project" {
		if callback.ProjectID == nil {
			respondAPIError(c, http.StatusBadRequest, "project_id_required", "scope=project requires project_id")
			return "", false
		}
		var project models.Project
		if err := h.DB.First(&project, "id = ?", *callback.ProjectID).Error; err != nil || !h.principalCanAccessProject(principal, &project) {
			respondAPIError(c, http.StatusForbidden, "project_forbidden", "project not visible to this token")
			return "", false
		}
	} else {
		callback.ProjectID = nil
	}
	if req.URL != nil || creating {
		raw := ""
		if req.URL != nil {
			raw = *req.URL
		}
		validated, err := validateCallbackURL(raw)
		if err == nil && !strings.HasPrefix(strings.ToLower(validated), "http://") && !strings.HasPrefix(strings.ToLower(validated), "https://") {
			err = fmt.Errorf("callback url must use http or https")
		}
		if err != nil {
			respondAPIError(c, http.StatusBadRequest, "invalid_url", err.Error())
			return "", false
		}
		callback.URL = validated
	}
	if req.Token != nil {
		token := strings.TrimSpace(*req.Token)
		callback.TokenEncrypted = ""
		if token != "" {
			encrypted, err := encryptAuthSettingSecret(token)
			if err != nil {
				respondAPIError(c, http.StatusInternalServerError, "encrypt_failed", "failed to store token")
				return "", false
			}
			callback.TokenEncrypted = encrypted
		}
	}
	if req.Events != nil || creating {
		var values []string
		if req.Events != nil {
			values = *req.Events
		}
		events, err := normalizeCallbackEvents(values)
		if err != nil {
			respondAPIError(c, http.StatusBadRequest, "invalid_events", err.Error())
			return "", false
		}
		raw, _ := json.Marshal(events)
		callback.Events = string(raw)
	}
	if req.Enabled != nil {
		callback.Enabled = *req.Enabled
	} else if creating {
		callback.Enabled = true
	}
	newSecret := ""
	switch {
	case req.Secret != nil && strings.TrimSpace(*req.Secret) != "":
		newSecret = strings.TrimSpace(*req.Secret)
		if len(newSecret) < minCallbackSecretLength {
			respondAPIError(c, http.StatusBadRequest, "invalid_secret", fmt.Sprintf("secret must be at least %d characters", minCallbackSecretLength))
			return "", false
		}
	case creating || req.RotateSecret:
		newSecret = "whsec_" + generateRandomString(48)
	}
	if newSecret != "" {
		encrypted, err := encryptAuthSettingSecret(newSecret)
		if err != nil {
			respondAPIError(c, http.StatusInternalServerError, "encrypt_failed", "failed to store secret")
			return "", false
		}
		callback.SecretEncrypted = encrypted
	}
	return newSecret, true
}

// CICDCreateCallback registers a callback for every scan the token can see
// (scope=token) or one project (scope=project). The signing secret is
// returned only in this response.
// POST /api/v1/cicd/callbacks
func (h *Handler) CICDCreateCallback(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeCallbackManage)
	if !ok {
		return
	}
	var req callbackRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondAPIError(c, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	callback := models.CICDCallback{UserID: principal.User.ID, TokenLineageID: principal.lineage(), CreatedByTokenID: principal.Token.ID}
	secret, ok := h.applyCallbackRequest(c, principal, &callback, req, true)
	if !ok {
		return
	}
	if err := h.DB.Create(&callback).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "create_failed", "failed to create callback")
		return
	}
	view := callbackView(callback)
	view["secret"] = secret
	c.JSON(http.StatusCreated, view)
}

// CICDListCallbacks lists the callbacks of the token's lineage.
// GET /api/v1/cicd/callbacks?page_size=&cursor=
func (h *Handler) CICDListCallbacks(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeCallbackManage)
	if !ok {
		return
	}
	pageSize, ok := parsePageSize(c)
	if !ok {
		return
	}
	query := h.DB.Model(&models.CICDCallback{}).Where("token_lineage_id = ?", principal.lineage())
	query, ok = applyCursor(c, query, "created_at", "id")
	if !ok {
		return
	}
	var callbacks []models.CICDCallback
	if err := query.Order("created_at ASC, id ASC").Limit(pageSize + 1).Find(&callbacks).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "query_failed", "failed to load callbacks")
		return
	}
	hasMore := len(callbacks) > pageSize
	if hasMore {
		callbacks = callbacks[:pageSize]
	}
	items := make([]gin.H, 0, len(callbacks))
	for _, callback := range callbacks {
		items = append(items, callbackView(callback))
	}
	nextCursor := strings.TrimSpace(c.Query("cursor"))
	if len(callbacks) > 0 {
		last := callbacks[len(callbacks)-1]
		nextCursor = encodeCursor(last.CreatedAt, last.ID)
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "next_cursor": nextCursor, "has_more": hasMore})
}

// CICDUpdateCallback enables, disables or edits a callback.
// PATCH /api/v1/cicd/callbacks/:id
func (h *Handler) CICDUpdateCallback(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeCallbackManage)
	if !ok {
		return
	}
	callback, ok := h.loadOwnedCallback(c, principal)
	if !ok {
		return
	}
	var req callbackRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondAPIError(c, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	secret, ok := h.applyCallbackRequest(c, principal, callback, req, false)
	if !ok {
		return
	}
	if err := h.DB.Save(callback).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "update_failed", "failed to update callback")
		return
	}
	view := callbackView(*callback)
	if secret != "" {
		view["secret"] = secret
	}
	c.JSON(http.StatusOK, view)
}

// CICDDeleteCallback deletes a callback; its pending retries stop.
// DELETE /api/v1/cicd/callbacks/:id
func (h *Handler) CICDDeleteCallback(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeCallbackManage)
	if !ok {
		return
	}
	callback, ok := h.loadOwnedCallback(c, principal)
	if !ok {
		return
	}
	if err := h.DB.Delete(callback).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "delete_failed", "failed to delete callback")
		return
	}
	now := time.Now()
	h.DB.Model(&models.CICDCallbackJob{}).Where("callback_id = ? AND state = ?", callback.ID, callbackStatePending).
		Updates(map[string]interface{}{"state": callbackStateFailed, "last_error": "callback deleted", "next_attempt_at": nil, "updated_at": now})
	h.DB.Model(&models.CICDCallbackDelivery{}).Where("callback_id = ? AND final_status = ?", callback.ID, callbackStatePending).
		UpdateColumn("final_status", callbackStateFailed)
	c.JSON(http.StatusOK, gin.H{"callback_id": callback.ID, "deleted": true})
}

// CICDTestCallback sends one callback.test event and returns the attempt.
// POST /api/v1/cicd/callbacks/:id/test
func (h *Handler) CICDTestCallback(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeCallbackManage)
	if !ok {
		return
	}
	callback, ok := h.loadOwnedCallback(c, principal)
	if !ok {
		return
	}
	now := time.Now()
	event, err := h.ensureCallbackEvent("test:"+newPrefixedID(""), eventCallbackTest, "", "", now, func(eventID string) map[string]interface{} {
		return map[string]interface{}{
			"event_id":    eventID,
			"event":       eventCallbackTest,
			"occurred_at": findingtrack.FormatTime(now),
			"callback_id": callback.ID,
			"message":     "AICR 回调连通性测试",
		}
	})
	if err != nil {
		respondAPIError(c, http.StatusInternalServerError, "event_failed", "failed to create test event")
		return
	}
	delivery, ok := h.runSingleAttempt(c, event, callback.ID, callbackKindTest, callback.URL)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"event_id": event.ID, "delivery": deliveryView(*delivery), "succeeded": delivery.FinalStatus == callbackStateSucceeded})
}

// runSingleAttempt queues a one-attempt job and runs it synchronously.
func (h *Handler) runSingleAttempt(c *gin.Context, event *models.CICDCallbackEvent, callbackID, kind, url string) (*models.CICDCallbackDelivery, bool) {
	now := time.Now()
	future := now.Add(callbackClaimDuration)
	job := models.CICDCallbackJob{
		ID: newPrefixedID("job_"), EventID: event.ID, TargetKey: kind + ":" + newPrefixedID(""), CallbackID: callbackID,
		ScanID: event.ScanID, TargetKind: kind, URL: url, MaxAttempts: 1, State: callbackStatePending,
		NextAttemptAt: &now, ClaimedUntil: &future, CreatedAt: now, UpdatedAt: now,
	}
	if err := h.DB.Create(&job).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "queue_failed", "failed to queue delivery")
		return nil, false
	}
	return h.attemptCallbackJob(&job), true
}

// CICDListCallbackDeliveries lists a callback's delivery attempts, newest
// first. GET /api/v1/cicd/callbacks/:id/deliveries?status=&since=&page_size=&cursor=
func (h *Handler) CICDListCallbackDeliveries(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeCallbackManage)
	if !ok {
		return
	}
	callback, ok := h.loadOwnedCallback(c, principal)
	if !ok {
		return
	}
	pageSize, ok := parsePageSize(c)
	if !ok {
		return
	}
	query := h.DB.Model(&models.CICDCallbackDelivery{}).Where("callback_id = ?", callback.ID)
	if statuses := splitListParam(c, "status"); len(statuses) > 0 {
		for _, status := range statuses {
			if status != callbackStatePending && status != callbackStateSucceeded && status != callbackStateFailed {
				respondAPIError(c, http.StatusBadRequest, "invalid_status", "status must be pending, succeeded or failed")
				return
			}
		}
		query = query.Where("final_status IN ?", statuses)
	}
	if since, present, valid := parseRFC3339Param(c, "since"); !valid {
		return
	} else if present {
		query = query.Where("created_at > ?", since)
	}
	if value := strings.TrimSpace(c.Query("cursor")); value != "" {
		at, id, err := decodeCursor(value)
		if err != nil {
			respondAPIError(c, http.StatusBadRequest, "invalid_cursor", "cursor is malformed; pass next_cursor from the previous page")
			return
		}
		query = query.Where("(created_at < ? OR (created_at = ? AND id < ?))", at, at, id)
	}
	var deliveries []models.CICDCallbackDelivery
	if err := query.Order("created_at DESC, id DESC").Limit(pageSize + 1).Find(&deliveries).Error; err != nil {
		respondAPIError(c, http.StatusInternalServerError, "query_failed", "failed to load deliveries")
		return
	}
	hasMore := len(deliveries) > pageSize
	if hasMore {
		deliveries = deliveries[:pageSize]
	}
	items := make([]gin.H, 0, len(deliveries))
	for _, delivery := range deliveries {
		items = append(items, deliveryView(delivery))
	}
	nextCursor := strings.TrimSpace(c.Query("cursor"))
	if len(deliveries) > 0 {
		last := deliveries[len(deliveries)-1]
		nextCursor = encodeCursor(last.CreatedAt, last.ID)
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "next_cursor": nextCursor, "has_more": hasMore})
}

func deliveryView(delivery models.CICDCallbackDelivery) gin.H {
	nextRetry := ""
	if delivery.NextRetryAt != nil {
		nextRetry = findingtrack.FormatTime(*delivery.NextRetryAt)
	}
	return gin.H{
		"delivery_id":   delivery.ID,
		"callback_id":   delivery.CallbackID,
		"event_id":      delivery.EventID,
		"event":         delivery.Event,
		"attempt":       delivery.Attempt,
		"url":           delivery.URL,
		"status_code":   delivery.StatusCode,
		"error":         delivery.Error,
		"duration_ms":   delivery.DurationMs,
		"created_at":    findingtrack.FormatTime(delivery.CreatedAt),
		"next_retry_at": nextRetry,
		"final_status":  delivery.FinalStatus,
	}
}

// CICDRedeliver sends an event again once, with its original event_id, and
// records the attempt as a new delivery.
// POST /api/v1/cicd/deliveries/:id/redeliver
func (h *Handler) CICDRedeliver(c *gin.Context) {
	principal, ok := h.requireCICDScope(c, scopeCallbackManage)
	if !ok {
		return
	}
	var original models.CICDCallbackDelivery
	if err := h.DB.First(&original, "id = ?", c.Param("id")).Error; err != nil || original.CallbackID == "" {
		respondAPIError(c, http.StatusNotFound, "not_found", "delivery not found")
		return
	}
	var callback models.CICDCallback
	if err := h.DB.First(&callback, "id = ? AND token_lineage_id = ?", original.CallbackID, principal.lineage()).Error; err != nil {
		respondAPIError(c, http.StatusNotFound, "not_found", "delivery not found")
		return
	}
	var event models.CICDCallbackEvent
	if err := h.DB.First(&event, "id = ?", original.EventID).Error; err != nil {
		respondAPIError(c, http.StatusGone, "event_expired", "the event is no longer retained")
		return
	}
	delivery, ok := h.runSingleAttempt(c, &event, callback.ID, callbackKindRedeliver, callback.URL)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"event_id": event.ID, "redelivered_from": original.ID, "delivery": deliveryView(*delivery), "succeeded": delivery.FinalStatus == callbackStateSucceeded})
}
