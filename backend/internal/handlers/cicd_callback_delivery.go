package handlers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/findingtrack"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Callback event names. Scan events fire once per scan reaching a final
// state; finding.updated is a coalesced per-project hint.
const (
	eventScanCompleted  = "scan.completed"
	eventScanFailed     = "scan.failed"
	eventScanCancelled  = "scan.cancelled"
	eventFindingUpdated = "finding.updated"
	eventCallbackTest   = "callback.test"
)

var (
	callbackEventNames    = []string{eventScanCompleted, eventScanFailed, eventScanCancelled, eventFindingUpdated}
	defaultCallbackEvents = []string{eventScanCompleted, eventScanFailed, eventScanCancelled}
	// callbackRetryDelays follow attempts 1..5; attempt 6 is the last.
	callbackRetryDelays = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, time.Hour, 6 * time.Hour}
)

const (
	callbackTimeout          = 15 * time.Second
	callbackMaxAttempts      = 6
	callbackClaimDuration    = 2 * time.Minute
	callbackRetention        = 30 * 24 * time.Hour
	callbackMaxRetryAfter    = 6 * time.Hour
	callbackWorkerPoll       = 5 * time.Second
	callbackWorkerBatch      = 20
	callbackWorkerConcurrent = 8

	callbackEventsActivatedKey   = "cicd.events.activated_at"
	findingUpdatedWatermarkKey   = "cicd.finding_updated.watermark"
	findingUpdatedWindow         = time.Minute
	findingUpdatedMaxIDs         = 100
	callbackUserAgent            = "AICR-CICD-Callback/1.0"
	callbackSignatureHeader      = "X-AICR-Signature"
	callbackTimestampHeader      = "X-AICR-Timestamp"
	callbackSignatureTolerance   = 5 * time.Minute
	callbackStateSucceeded       = "succeeded"
	callbackStateFailed          = "failed"
	callbackStatePending         = "pending"
	callbackKindSubscription     = "callback"
	callbackKindScan             = "scan"
	callbackKindTest             = "test"
	callbackKindRedeliver        = "redeliver"
	callbackSettingCategory      = "integration"
	callbackLegacyStatusOverride = "raw_status"
)

var (
	callbackEmitMu sync.Mutex
	callbackWake   = make(chan struct{}, 1)
	callbackOnce   sync.Once
	// callbackAddressAllowed enforces the registration rule (no loopback or
	// link-local targets) on every connection, including redirects and DNS
	// changes after registration. Tests replace it to reach httptest servers.
	callbackAddressAllowed = func(ip net.IP) bool {
		return !(ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified())
	}
)

func newPrefixedID(prefix string) string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	return prefix + hex.EncodeToString(buf)
}

func callbackTargetKey(url, token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(url) + "\x00" + token))
	return hex.EncodeToString(sum[:])
}

// signCallback returns the X-AICR-Signature value for a body sent at ts.
func signCallback(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%d.", ts)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyCallbackSignature is the receiver-side check documented for
// integrators: the signature matches and the timestamp is within 5 minutes.
// (Rejecting an event_id seen before is the receiver's own bookkeeping.)
func VerifyCallbackSignature(secret, timestamp, signature string, body []byte, now time.Time) bool {
	ts, err := strconv.ParseInt(strings.TrimSpace(timestamp), 10, 64)
	if err != nil {
		return false
	}
	sent := time.Unix(ts, 0)
	if now.Sub(sent) > callbackSignatureTolerance || sent.Sub(now) > callbackSignatureTolerance {
		return false
	}
	return hmac.Equal([]byte(signCallback(secret, ts, body)), []byte(strings.TrimSpace(signature)))
}

func scanEventName(status string) string {
	switch status {
	case "completed", "completed_with_warnings":
		return eventScanCompleted
	case "failed":
		return eventScanFailed
	case "cancelled":
		return eventScanCancelled
	}
	return ""
}

// StartIntegrationWorkers starts finding tracking maintenance and the
// callback delivery worker. Called once from main after migrations.
func (h *Handler) StartIntegrationWorkers() {
	if h == nil || h.DB == nil {
		return
	}
	callbackOnce.Do(func() {
		h.DB.Model(&models.APIToken{}).Where("lineage_id IS NULL OR lineage_id = ''").UpdateColumn("lineage_id", gorm.Expr("id"))
		h.ensureCallbackActivation()
		findingtrack.Start(h.DB)
		go h.callbackWorkerLoop()
	})
}

func (h *Handler) ensureCallbackActivation() time.Time {
	var setting models.SystemSetting
	if h.DB.First(&setting, "key = ?", callbackEventsActivatedKey).Error == nil {
		if value, err := time.Parse(time.RFC3339Nano, setting.Value); err == nil {
			return value
		}
	}
	now := time.Now()
	h.DB.Save(&models.SystemSetting{Key: callbackEventsActivatedKey, Value: now.UTC().Format(time.RFC3339Nano), Category: callbackSettingCategory, UpdatedAt: now})
	return now
}

func wakeCallbackWorker() {
	select {
	case callbackWake <- struct{}{}:
	default:
	}
}

func (h *Handler) callbackWorkerLoop() {
	poll := time.NewTicker(callbackWorkerPoll)
	defer poll.Stop()
	minute := time.NewTicker(time.Minute)
	defer minute.Stop()
	hour := time.NewTicker(time.Hour)
	defer hour.Stop()
	h.sweepScanEvents()
	for {
		select {
		case <-poll.C:
		case <-callbackWake:
		case <-minute.C:
			h.sweepScanEvents()
			h.emitFindingUpdatedEvents()
		case <-hour.C:
			h.purgeCallbackHistory()
		}
		h.runDueCallbackJobs()
	}
}

// sweepScanEvents emits events for finished scans the completion hook did
// not reach (for example a queued scan cancelled before it ran). Scans that
// finished before the feature was activated are marked without sending.
func (h *Handler) sweepScanEvents() {
	activated := h.ensureCallbackActivation()
	terminal := []string{"completed", "completed_with_warnings", "failed", "cancelled"}
	h.DB.Model(&models.ScanTask{}).
		Where("events_emitted_at IS NULL AND status IN ? AND COALESCE(completed_at, updated_at) < ?", terminal, activated).
		UpdateColumn("events_emitted_at", time.Now())
	var ids []string
	h.DB.Model(&models.ScanTask{}).
		Where("events_emitted_at IS NULL AND status IN ? AND tracks_synced_at IS NOT NULL", terminal).
		Order("completed_at ASC").Limit(200).Pluck("id", &ids)
	for _, id := range ids {
		h.emitScanEvent(id)
	}
}

// emitScanEvent creates the end-of-scan event and one delivery job per
// distinct receiver. It is idempotent; calling it again only adds receivers
// that were registered since (for example a per-scan callback).
func (h *Handler) emitScanEvent(scanID string) {
	callbackEmitMu.Lock()
	defer callbackEmitMu.Unlock()
	var task models.ScanTask
	if err := h.DB.First(&task, "id = ?", scanID).Error; err != nil {
		return
	}
	eventName := scanEventName(task.Status)
	if eventName == "" {
		return
	}
	var project models.Project
	if err := h.DB.First(&project, "id = ?", task.ProjectID).Error; err != nil {
		h.DB.Model(&models.ScanTask{}).Where("id = ?", task.ID).UpdateColumn("events_emitted_at", time.Now())
		return
	}
	task.Project = &project
	occurredAt := time.Now()
	if task.CompletedAt != nil {
		occurredAt = *task.CompletedAt
	}
	event, err := h.ensureCallbackEvent("scan:"+task.ID+":"+eventName, eventName, task.ID, task.ProjectID, occurredAt, func(eventID string) map[string]interface{} {
		return h.scanEventPayload(&task, eventID, eventName, occurredAt)
	})
	if err != nil {
		log.Printf("[Callback] create event for scan %s failed: %v", task.ID, err)
		return
	}
	created := 0
	seen := map[string]bool{}
	for _, target := range h.scanEventTargets(&task, &project, eventName, occurredAt) {
		key := callbackTargetKey(target.URL, target.Token)
		if seen[key] {
			continue
		}
		seen[key] = true
		if h.ensureCallbackJob(event, target, key, task.ID) {
			created++
		}
	}
	h.DB.Model(&models.ScanTask{}).Where("id = ?", task.ID).UpdateColumn("events_emitted_at", time.Now())
	if created > 0 {
		wakeCallbackWorker()
	}
}

type callbackTarget struct {
	Kind       string
	CallbackID string
	URL        string
	Token      string
	Secret     string
}

// scanEventTargets lists every receiver of a scan event: enabled
// registrations whose owner can see the project, then the legacy per-scan
// callback if it has not been delivered yet.
func (h *Handler) scanEventTargets(task *models.ScanTask, project *models.Project, eventName string, occurredAt time.Time) []callbackTarget {
	targets := []callbackTarget{}
	for _, callback := range h.matchingCallbacks(task.ProjectID, eventName, occurredAt) {
		targets = append(targets, callbackTarget{
			Kind:       callbackKindSubscription,
			CallbackID: callback.ID,
			URL:        callback.URL,
			Token:      decryptAuthSettingSecret(callback.TokenEncrypted),
			Secret:     decryptAuthSettingSecret(callback.SecretEncrypted),
		})
	}
	if !h.cicdCallbackAlreadySent(task.ID) {
		if legacy, err := h.loadCICDCallback(task.ID); err == nil && legacy != nil && legacy.URL != "" {
			targets = append(targets, callbackTarget{Kind: callbackKindScan, URL: legacy.URL, Token: legacy.Token})
		}
	}
	return targets
}

// matchingCallbacks returns enabled registrations for the event that cover
// the project, were created before the event occurred, and whose token
// lineage still has an active token allowed to see the project.
func (h *Handler) matchingCallbacks(projectID, eventName string, occurredAt time.Time) []models.CICDCallback {
	var callbacks []models.CICDCallback
	h.DB.Where("enabled = ? AND (scope = ? OR (scope = ? AND project_id = ?))", true, "token", "project", projectID).
		Order("created_at ASC, id ASC").Find(&callbacks)
	var project models.Project
	if h.DB.First(&project, "id = ?", projectID).Error != nil {
		return nil
	}
	principals := map[string]*cicdPrincipal{}
	result := []models.CICDCallback{}
	for _, callback := range callbacks {
		if callback.CreatedAt.After(occurredAt) || !containsString(callbackEvents(callback), eventName) {
			continue
		}
		principal, cached := principals[callback.TokenLineageID]
		if !cached {
			principal = h.lineagePrincipal(callback.TokenLineageID)
			principals[callback.TokenLineageID] = principal
		}
		if principal == nil || !h.principalCanAccessProject(principal, &project) {
			continue
		}
		result = append(result, callback)
	}
	return result
}

// lineagePrincipal returns the newest active, unexpired token of a lineage.
func (h *Handler) lineagePrincipal(lineage string) *cicdPrincipal {
	var token models.APIToken
	if err := h.DB.Where("lineage_id = ? AND is_active = ? AND (expires_at IS NULL OR expires_at > ?)", lineage, true, time.Now()).
		Order("created_at DESC").First(&token).Error; err != nil {
		return nil
	}
	var user models.User
	if err := h.DB.First(&user, "id = ?", token.UserID).Error; err != nil || !user.IsActive {
		return nil
	}
	return &cicdPrincipal{Token: token, User: user, Scopes: parseAPITokenScopes(token.Scopes), ProjectIDs: parseAPITokenProjectIDs(token.ProjectIDs)}
}

func callbackEvents(callback models.CICDCallback) []string {
	var events []string
	if json.Unmarshal([]byte(callback.Events), &events) != nil || len(events) == 0 {
		return defaultCallbackEvents
	}
	return events
}

// scanEventPayload is the scan event body: the documented event fields plus
// every field of the original per-scan callback body, so receivers of either
// kind keep working.
func (h *Handler) scanEventPayload(task *models.ScanTask, eventID, eventName string, occurredAt time.Time) map[string]interface{} {
	payload := map[string]interface{}{}
	for key, value := range callbackPayload(task) {
		payload[key] = value
	}
	branch, commit := scanBranchAndCommit(task, task.Project)
	counts := h.scanStatusCounts([]string{task.ID})[task.ID]
	triggerSource := task.TriggerSource
	if triggerSource == "" {
		triggerSource = "web"
	}
	payload["event_id"] = eventID
	payload["event"] = eventName
	payload["occurred_at"] = findingtrack.FormatTime(occurredAt)
	payload["repo"] = findingtrack.RepoName(task.Project)
	payload["branch"] = branch
	payload["commit"] = commit
	payload["trigger_source"] = triggerSource
	payload["raw_status"] = task.Status
	payload["status"] = normalizeScanStatus(task.Status)
	payload["counts"] = map[string]int{"critical": task.Critical, "high": task.High, "medium": task.Medium, "low": task.Low, "info": task.Info}
	payload["confirmed_count"] = counts["confirmed"]
	payload["candidate_count"] = counts["candidate"]
	return payload
}

// ensureCallbackEvent returns the event for dedupeKey, creating it once.
func (h *Handler) ensureCallbackEvent(dedupeKey, eventName, scanID, projectID string, occurredAt time.Time, build func(eventID string) map[string]interface{}) (*models.CICDCallbackEvent, error) {
	var event models.CICDCallbackEvent
	if err := h.DB.First(&event, "dedupe_key = ?", dedupeKey).Error; err == nil {
		return &event, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	id := newPrefixedID("evt_")
	raw, err := json.Marshal(build(id))
	if err != nil {
		return nil, err
	}
	event = models.CICDCallbackEvent{ID: id, Event: eventName, DedupeKey: dedupeKey, ScanID: scanID, ProjectID: projectID, Payload: string(raw), OccurredAt: occurredAt, CreatedAt: time.Now()}
	if err := h.DB.Clauses(clause.OnConflict{DoNothing: true}).Create(&event).Error; err != nil {
		return nil, err
	}
	if err := h.DB.First(&event, "dedupe_key = ?", dedupeKey).Error; err != nil {
		return nil, err
	}
	return &event, nil
}

// ensureCallbackJob queues the event for one receiver unless it already is.
func (h *Handler) ensureCallbackJob(event *models.CICDCallbackEvent, target callbackTarget, key, scanID string) bool {
	now := time.Now()
	job := models.CICDCallbackJob{
		ID: newPrefixedID("job_"), EventID: event.ID, TargetKey: key, CallbackID: target.CallbackID, ScanID: scanID,
		TargetKind: target.Kind, URL: target.URL, MaxAttempts: callbackMaxAttempts, State: callbackStatePending,
		NextAttemptAt: &now, CreatedAt: now, UpdatedAt: now,
	}
	result := h.DB.Clauses(clause.OnConflict{DoNothing: true}).Create(&job)
	if result.Error != nil {
		log.Printf("[Callback] queue event %s for %s failed: %v", event.ID, target.Kind, result.Error)
		return false
	}
	return result.RowsAffected > 0
}

// runDueCallbackJobs claims due jobs and attempts them concurrently.
func (h *Handler) runDueCallbackJobs() {
	now := time.Now()
	var jobs []models.CICDCallbackJob
	if err := h.DB.Where("state = ? AND next_attempt_at <= ? AND (claimed_until IS NULL OR claimed_until < ?)", callbackStatePending, now, now).
		Order("next_attempt_at ASC").Limit(callbackWorkerBatch).Find(&jobs).Error; err != nil {
		return
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, callbackWorkerConcurrent)
	for i := range jobs {
		job := jobs[i]
		claimUntil := now.Add(callbackClaimDuration)
		claim := h.DB.Model(&models.CICDCallbackJob{}).
			Where("id = ? AND state = ? AND (claimed_until IS NULL OR claimed_until < ?)", job.ID, callbackStatePending, now).
			UpdateColumn("claimed_until", claimUntil)
		if claim.Error != nil || claim.RowsAffected != 1 {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			h.attemptCallbackJob(&job)
		}()
	}
	wg.Wait()
}

// resolveCallbackTarget reads the receiver's current address and secrets.
func (h *Handler) resolveCallbackTarget(job *models.CICDCallbackJob) (callbackTarget, error) {
	switch job.TargetKind {
	case callbackKindScan:
		legacy, err := h.loadCICDCallback(job.ScanID)
		if err != nil || legacy == nil || legacy.URL == "" {
			return callbackTarget{}, fmt.Errorf("per-scan callback no longer registered")
		}
		return callbackTarget{Kind: callbackKindScan, URL: legacy.URL, Token: legacy.Token}, nil
	default:
		var callback models.CICDCallback
		if err := h.DB.First(&callback, "id = ?", job.CallbackID).Error; err != nil {
			return callbackTarget{}, fmt.Errorf("callback deleted")
		}
		if !callback.Enabled && job.TargetKind == callbackKindSubscription {
			return callbackTarget{}, fmt.Errorf("callback disabled")
		}
		return callbackTarget{
			Kind:       job.TargetKind,
			CallbackID: callback.ID,
			URL:        callback.URL,
			Token:      decryptAuthSettingSecret(callback.TokenEncrypted),
			Secret:     decryptAuthSettingSecret(callback.SecretEncrypted),
		}, nil
	}
}

type callbackAttemptResult struct {
	statusCode int
	err        error
	retryAfter time.Duration
	duration   time.Duration
}

// attemptCallbackJob performs one HTTP attempt, records it and schedules
// the next one: 2xx succeeds; 5xx, 408, 429, timeouts and connection errors
// retry after 30s, 2m, 10m, 1h, 6h (429 honours Retry-After); any other
// response fails at once because it usually means a misconfiguration.
func (h *Handler) attemptCallbackJob(job *models.CICDCallbackJob) *models.CICDCallbackDelivery {
	var event models.CICDCallbackEvent
	attempt := job.Attempts + 1
	started := time.Now()
	result := callbackAttemptResult{}
	targetURL := job.URL
	deliveryID := newPrefixedID("dlv_")
	if err := h.DB.First(&event, "id = ?", job.EventID).Error; err != nil {
		result.err = callbackConfigError{fmt.Errorf("event missing")}
	} else if target, err := h.resolveCallbackTarget(job); err != nil {
		result.err = callbackConfigError{err}
	} else {
		targetURL = target.URL
		body := []byte(event.Payload)
		if target.Kind == callbackKindScan {
			body = legacyScanBody(body)
		}
		result = sendCallback(target, &event, body, deliveryID)
	}

	state := callbackStatePending
	var next *time.Time
	retryable := false
	switch {
	case result.err == nil && result.statusCode >= 200 && result.statusCode < 300:
		state = callbackStateSucceeded
	case result.err != nil && result.statusCode == 0 && isConfigurationFailure(result.err):
		state = callbackStateFailed
	case result.err != nil, result.statusCode >= 500, result.statusCode == http.StatusRequestTimeout, result.statusCode == http.StatusTooManyRequests:
		retryable = true
	default:
		state = callbackStateFailed
	}
	if retryable {
		if attempt >= job.MaxAttempts || attempt > len(callbackRetryDelays) {
			state = callbackStateFailed
		} else {
			delay := callbackRetryDelays[attempt-1]
			if result.statusCode == http.StatusTooManyRequests && result.retryAfter > 0 {
				delay = result.retryAfter
			}
			when := time.Now().Add(delay)
			next = &when
		}
	}
	errText := ""
	if result.err != nil {
		errText = result.err.Error()
	} else if state != callbackStateSucceeded {
		errText = fmt.Sprintf("callback status %d", result.statusCode)
	}
	delivery := models.CICDCallbackDelivery{
		ID:          deliveryID,
		JobID:       job.ID,
		CallbackID:  job.CallbackID,
		EventID:     job.EventID,
		Event:       event.Event,
		Attempt:     attempt,
		URL:         targetURL,
		StatusCode:  result.statusCode,
		Error:       errText,
		DurationMs:  result.duration.Milliseconds(),
		CreatedAt:   started,
		NextRetryAt: next,
		FinalStatus: state,
	}
	if err := h.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&delivery).Error; err != nil {
			return err
		}
		updates := map[string]interface{}{
			"attempts": attempt, "state": state, "next_attempt_at": next, "claimed_until": nil,
			"last_error": errText, "updated_at": time.Now(), "url": targetURL,
		}
		if err := tx.Model(&models.CICDCallbackJob{}).Where("id = ?", job.ID).Updates(updates).Error; err != nil {
			return err
		}
		if state != callbackStatePending {
			return tx.Model(&models.CICDCallbackDelivery{}).Where("job_id = ?", job.ID).UpdateColumn("final_status", state).Error
		}
		return nil
	}); err != nil {
		log.Printf("[Callback] record delivery for job %s failed: %v", job.ID, err)
	}
	job.Attempts, job.State, job.NextAttemptAt = attempt, state, next
	if job.ScanID != "" && (state == callbackStateSucceeded || state == callbackStateFailed) {
		h.settleLegacyCallback(job, state == callbackStateSucceeded, errText)
	}
	return &delivery
}

// settleLegacyCallback keeps the original per-scan bookkeeping: once the
// per-scan receiver got the event (directly or merged into a registration
// with the same url and token) it is marked sent and never sent again.
func (h *Handler) settleLegacyCallback(job *models.CICDCallbackJob, ok bool, message string) {
	legacy, err := h.loadCICDCallback(job.ScanID)
	if err != nil || legacy == nil || callbackTargetKey(legacy.URL, legacy.Token) != job.TargetKey {
		return
	}
	if ok {
		h.markCICDCallbackSent(job.ScanID)
		h.recordCICDCallbackResult(job.ScanID, true, "ok")
		return
	}
	h.recordCICDCallbackResult(job.ScanID, false, message)
}

// legacyScanBody gives a per-scan-only receiver the original "status"
// semantics (the raw AICR scan status).
func legacyScanBody(body []byte) []byte {
	payload := map[string]interface{}{}
	if json.Unmarshal(body, &payload) != nil {
		return body
	}
	if raw, ok := payload[callbackLegacyStatusOverride].(string); ok && raw != "" {
		payload["status"] = raw
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return body
	}
	return encoded
}

type callbackConfigError struct{ error }

func isConfigurationFailure(err error) bool {
	var configErr callbackConfigError
	return errors.As(err, &configErr)
}

var callbackHTTPClient = &http.Client{
	Timeout: callbackTimeout,
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           guardedCallbackDial,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: callbackTimeout,
		MaxIdleConns:          20,
		IdleConnTimeout:       60 * time.Second,
	},
}

func guardedCallbackDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var lastErr error = fmt.Errorf("callback host %s did not resolve", host)
	for _, addr := range addresses {
		if !callbackAddressAllowed(addr.IP) {
			lastErr = callbackConfigError{fmt.Errorf("callback url resolves to a loopback or link-local address")}
			continue
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(addr.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// sendCallback POSTs one event. The token goes in Authorization and
// X-AICR-Callback-Token as before; registrations with a secret also sign
// the body with X-AICR-Timestamp and X-AICR-Signature.
func sendCallback(target callbackTarget, event *models.CICDCallbackEvent, body []byte, deliveryID string) callbackAttemptResult {
	started := time.Now()
	req, err := http.NewRequest(http.MethodPost, target.URL, bytes.NewReader(body))
	if err == nil && req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		err = fmt.Errorf("unsupported callback url scheme %q", req.URL.Scheme)
	}
	if err != nil {
		return callbackAttemptResult{err: callbackConfigError{err}, duration: time.Since(started)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", callbackUserAgent)
	req.Header.Set("X-AICR-Event-Id", event.ID)
	req.Header.Set("X-AICR-Event", event.Event)
	req.Header.Set("X-AICR-Delivery-Id", deliveryID)
	if target.Token != "" {
		req.Header.Set("Authorization", "Bearer "+target.Token)
		req.Header.Set("X-AICR-Callback-Token", target.Token)
	}
	if target.Secret != "" {
		ts := time.Now().Unix()
		req.Header.Set(callbackTimestampHeader, strconv.FormatInt(ts, 10))
		req.Header.Set(callbackSignatureHeader, signCallback(target.Secret, ts, body))
	}
	resp, err := callbackHTTPClient.Do(req)
	if err != nil {
		var configErr callbackConfigError
		if errors.As(err, &configErr) {
			return callbackAttemptResult{err: configErr, duration: time.Since(started)}
		}
		return callbackAttemptResult{err: err, duration: time.Since(started)}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return callbackAttemptResult{
		statusCode: resp.StatusCode,
		retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		duration:   time.Since(started),
	}
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	var delay time.Duration
	if seconds, err := strconv.Atoi(value); err == nil {
		delay = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(value); err == nil {
		delay = at.Sub(now)
	}
	if delay < time.Second {
		delay = time.Second
	}
	if delay > callbackMaxRetryAfter {
		delay = callbackMaxRetryAfter
	}
	return delay
}

// emitFindingUpdatedEvents coalesces track status changes per project into
// one finding.updated hint per minute (count plus up to 100 finding_ids).
func (h *Handler) emitFindingUpdatedEvents() {
	now := time.Now()
	windowStart := now.Add(-findingUpdatedWindow)
	var setting models.SystemSetting
	if h.DB.First(&setting, "key = ?", findingUpdatedWatermarkKey).Error == nil {
		if value, err := time.Parse(time.RFC3339Nano, setting.Value); err == nil {
			windowStart = value
		}
	}
	saveWatermark := func() {
		h.DB.Save(&models.SystemSetting{Key: findingUpdatedWatermarkKey, Value: now.UTC().Format(time.RFC3339Nano), Category: callbackSettingCategory, UpdatedAt: now})
	}
	var subscribed int64
	h.DB.Model(&models.CICDCallback{}).Where("enabled = ? AND events::text LIKE ?", true, "%"+eventFindingUpdated+"%").Count(&subscribed)
	if subscribed == 0 {
		saveWatermark()
		return
	}
	var changes []struct {
		ID        string
		ProjectID string
	}
	h.DB.Model(&models.FindingTrack{}).Select("id, project_id").
		Where("status_changed_at > ? AND status_changed_at <= ? AND prev_status <> '' AND deleted = ?", windowStart, now, false).
		Order("project_id, status_changed_at, id").Scan(&changes)
	byProject := map[string][]string{}
	order := []string{}
	for _, change := range changes {
		if _, ok := byProject[change.ProjectID]; !ok {
			order = append(order, change.ProjectID)
		}
		byProject[change.ProjectID] = append(byProject[change.ProjectID], change.ID)
	}
	queued := 0
	for _, projectID := range order {
		ids := byProject[projectID]
		callbacks := h.matchingCallbacks(projectID, eventFindingUpdated, now)
		if len(callbacks) == 0 {
			continue
		}
		listed := ids
		if len(listed) > findingUpdatedMaxIDs {
			listed = listed[:findingUpdatedMaxIDs]
		}
		event, err := h.ensureCallbackEvent(fmt.Sprintf("finding:%s:%d", projectID, now.UnixNano()), eventFindingUpdated, "", projectID, now, func(eventID string) map[string]interface{} {
			return map[string]interface{}{
				"event_id":     eventID,
				"event":        eventFindingUpdated,
				"occurred_at":  findingtrack.FormatTime(now),
				"project_id":   projectID,
				"count":        len(ids),
				"finding_ids":  listed,
				"truncated":    len(ids) > len(listed),
				"window_start": findingtrack.FormatTime(windowStart),
				"window_end":   findingtrack.FormatTime(now),
				"note":         "仅作提示，明细以 GET /api/v1/cicd/findings 增量接口为准",
			}
		})
		if err != nil {
			log.Printf("[Callback] create finding.updated event for project %s failed: %v", projectID, err)
			return
		}
		seen := map[string]bool{}
		for _, callback := range callbacks {
			target := callbackTarget{Kind: callbackKindSubscription, CallbackID: callback.ID, URL: callback.URL, Token: decryptAuthSettingSecret(callback.TokenEncrypted)}
			key := callbackTargetKey(target.URL, target.Token)
			if seen[key] {
				continue
			}
			seen[key] = true
			if h.ensureCallbackJob(event, target, key, "") {
				queued++
			}
		}
	}
	saveWatermark()
	if queued > 0 {
		wakeCallbackWorker()
	}
}

// purgeCallbackHistory keeps 30 days of events, finished jobs and attempts.
func (h *Handler) purgeCallbackHistory() {
	cutoff := time.Now().Add(-callbackRetention)
	h.DB.Where("created_at < ?", cutoff).Delete(&models.CICDCallbackDelivery{})
	h.DB.Where("state <> ? AND updated_at < ?", callbackStatePending, cutoff).Delete(&models.CICDCallbackJob{})
	h.DB.Where("created_at < ? AND NOT EXISTS (SELECT 1 FROM cicd_callback_jobs j WHERE j.event_id = cicd_callback_events.id)", cutoff).Delete(&models.CICDCallbackEvent{})
}
