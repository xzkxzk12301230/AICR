package models

import (
	"time"

	"gorm.io/gorm"
)

// FindingTrack is the stable identity of one issue across the scans of a
// project branch. Each scan stores its own Finding rows; the rows that match
// the same fingerprint share a track whose ID is the external finding_id.
// The track keeps a denormalized snapshot of the latest observation so the
// incremental sync API reads a single table ordered by (updated_at, id).
type FindingTrack struct {
	ID              string     `gorm:"primaryKey;size:40" json:"finding_id"`
	ProjectID       string     `gorm:"type:uuid;not null;index;uniqueIndex:idx_finding_track_identity,priority:1" json:"project_id"`
	Branch          string     `gorm:"size:200;not null;uniqueIndex:idx_finding_track_identity,priority:2" json:"branch"`
	Fingerprint     string     `gorm:"size:80;not null;uniqueIndex:idx_finding_track_identity,priority:3" json:"fingerprint"`
	SnippetHash     string     `gorm:"size:64;index" json:"-"`
	RuleID          string     `gorm:"size:200;index" json:"rule_id"`
	FunctionName    string     `gorm:"size:255" json:"-"`
	Repo            string     `gorm:"size:500" json:"repo"`
	CommitSHA       string     `gorm:"size:80" json:"commit"`
	ScanID          string     `gorm:"size:40" json:"scan_id"`
	FirstSeenScanID string     `gorm:"size:40" json:"first_seen_scan_id"`
	LastSeenScanID  string     `gorm:"size:40;index" json:"last_seen_scan_id"`
	LastSeenAt      *time.Time `json:"-"`
	// LatestRowID is the Finding row of the latest observation.
	LatestRowID  string `gorm:"size:40" json:"-"`
	FilePath     string `gorm:"size:500" json:"file"`
	LineStart    int    `json:"line_start"`
	LineEnd      int    `json:"line_end"`
	CWE          string `gorm:"type:jsonb;default:'[]'" json:"-"`
	Title        string `gorm:"size:500" json:"title"`
	Description  string `gorm:"type:text" json:"description"`
	Solution     string `gorm:"type:text" json:"solution"`
	Severity     string `gorm:"size:20;index" json:"severity"`
	Confidence   string `gorm:"size:20" json:"confidence"`
	Status       string `gorm:"size:20;index" json:"status"`
	StatusSource string `gorm:"size:20" json:"-"` // scan | review
	// PrevStatus is the status before the latest change ("" for a new track),
	// which tells a re-judgement apart from a first appearance.
	PrevStatus      string    `gorm:"size:20" json:"-"`
	StatusChangedAt time.Time `gorm:"index" json:"status_changed_at"`
	ReviewedBy      string    `gorm:"size:100" json:"reviewed_by"`
	ReviewComment   string    `gorm:"type:text" json:"review_comment"`
	CodeSnippet     string    `gorm:"type:text" json:"code_snippet"`
	Extra           string    `gorm:"type:jsonb;default:'{}'" json:"-"`
	// Deleted marks a tombstone: every observation of the issue was deleted.
	Deleted      bool       `gorm:"not null;default:false;index" json:"deleted"`
	TombstonedAt *time.Time `gorm:"index" json:"-"`
	// ContentHash covers every exported field except the timestamps, so a
	// re-sync that changes nothing leaves updated_at untouched.
	ContentHash string    `gorm:"size:64" json:"-"`
	CreatedAt   time.Time `gorm:"autoCreateTime:false" json:"created_at"`
	UpdatedAt   time.Time `gorm:"autoUpdateTime:false;index:idx_finding_track_sync,priority:1" json:"updated_at"`
	// SyncKey duplicates ID so the composite (updated_at, id) cursor index can
	// be declared on a non-primary-key column with GORM tags.
	SyncKey string `gorm:"size:40;index:idx_finding_track_sync,priority:2" json:"-"`
}

func (FindingTrack) TableName() string { return "finding_tracks" }

func (t *FindingTrack) BeforeSave(tx *gorm.DB) error {
	t.SyncKey = t.ID
	t.CWE = defaultJSONArray(t.CWE)
	t.Extra = defaultJSONObject(t.Extra)
	t.Title = validUTF8Text(t.Title)
	t.Description = validUTF8Text(t.Description)
	t.Solution = validUTF8Text(t.Solution)
	t.CodeSnippet = validUTF8Text(t.CodeSnippet)
	t.ReviewComment = validUTF8Text(t.ReviewComment)
	t.FilePath = validUTF8Text(t.FilePath)
	return nil
}

// CICDCallback is a callback registered once for every scan the owning token
// can see (scope=token) or for one project (scope=project). Ownership follows
// the token lineage so a rotated token keeps managing its callbacks.
type CICDCallback struct {
	Base
	UserID           string  `gorm:"type:uuid;index;not null" json:"-"`
	TokenLineageID   string  `gorm:"size:40;index;not null" json:"-"`
	CreatedByTokenID string  `gorm:"type:uuid" json:"-"`
	Name             string  `gorm:"size:200" json:"name"`
	Scope            string  `gorm:"size:20;not null;default:token" json:"scope"`
	ProjectID        *string `gorm:"type:uuid;index" json:"project_id"`
	URL              string  `gorm:"size:1000;not null" json:"url"`
	TokenEncrypted   string  `gorm:"type:text" json:"-"`
	SecretEncrypted  string  `gorm:"type:text" json:"-"`
	Events           string  `gorm:"type:jsonb;default:'[]'" json:"-"`
	Enabled          bool    `gorm:"not null;default:true;index" json:"enabled"`
}

func (CICDCallback) TableName() string { return "cicd_callbacks" }

func (c *CICDCallback) BeforeSave(tx *gorm.DB) error {
	c.Events = defaultJSONArray(c.Events)
	return nil
}

// CICDCallbackEvent is one notification (for example a scan reaching a final
// state). Its ID is the event_id that every delivery and retry repeats.
type CICDCallbackEvent struct {
	ID         string    `gorm:"primaryKey;size:40" json:"event_id"`
	Event      string    `gorm:"size:40;index;not null" json:"event"`
	DedupeKey  string    `gorm:"size:200;uniqueIndex;not null" json:"-"`
	ScanID     string    `gorm:"size:40;index" json:"scan_id,omitempty"`
	ProjectID  string    `gorm:"size:40;index" json:"project_id,omitempty"`
	Payload    string    `gorm:"type:jsonb;default:'{}'" json:"-"`
	OccurredAt time.Time `json:"occurred_at"`
	CreatedAt  time.Time `gorm:"index" json:"created_at"`
}

func (CICDCallbackEvent) TableName() string { return "cicd_callback_events" }

func (e *CICDCallbackEvent) BeforeSave(tx *gorm.DB) error {
	e.Payload = defaultJSONObject(e.Payload)
	return nil
}

// CICDCallbackJob drives the attempts of one event towards one receiver.
// TargetKey (a hash of url and token) makes a receiver get an event once even
// when several registrations point to it.
type CICDCallbackJob struct {
	ID            string     `gorm:"primaryKey;size:40" json:"job_id"`
	EventID       string     `gorm:"size:40;not null;uniqueIndex:idx_callback_job_target,priority:1" json:"event_id"`
	TargetKey     string     `gorm:"size:80;not null;uniqueIndex:idx_callback_job_target,priority:2" json:"-"`
	CallbackID    string     `gorm:"size:40;index" json:"callback_id"`
	ScanID        string     `gorm:"size:40;index" json:"scan_id,omitempty"`
	TargetKind    string     `gorm:"size:20;not null" json:"target_kind"` // callback | scan | test | redeliver
	URL           string     `gorm:"size:1000" json:"url"`
	Attempts      int        `gorm:"not null;default:0" json:"attempts"`
	MaxAttempts   int        `gorm:"not null;default:6" json:"max_attempts"`
	State         string     `gorm:"size:20;not null;default:pending;index" json:"state"`
	NextAttemptAt *time.Time `gorm:"index" json:"next_attempt_at"`
	ClaimedUntil  *time.Time `json:"-"`
	LastError     string     `gorm:"type:text" json:"last_error"`
	CreatedAt     time.Time  `gorm:"index" json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (CICDCallbackJob) TableName() string { return "cicd_callback_jobs" }

// CICDCallbackDelivery records one HTTP attempt. FinalStatus follows the job:
// pending while retries remain, then succeeded or failed on every attempt.
type CICDCallbackDelivery struct {
	ID          string     `gorm:"primaryKey;size:40" json:"delivery_id"`
	JobID       string     `gorm:"size:40;index;not null" json:"-"`
	CallbackID  string     `gorm:"size:40;index:idx_callback_delivery_list,priority:1" json:"callback_id"`
	EventID     string     `gorm:"size:40;index" json:"event_id"`
	Event       string     `gorm:"size:40" json:"event"`
	Attempt     int        `json:"attempt"`
	URL         string     `gorm:"size:1000" json:"url"`
	StatusCode  int        `json:"status_code"`
	Error       string     `gorm:"type:text" json:"error"`
	DurationMs  int64      `json:"duration_ms"`
	CreatedAt   time.Time  `gorm:"index:idx_callback_delivery_list,priority:2" json:"created_at"`
	NextRetryAt *time.Time `json:"next_retry_at"`
	FinalStatus string     `gorm:"size:20;index" json:"final_status"`
}

func (CICDCallbackDelivery) TableName() string { return "cicd_callback_deliveries" }
