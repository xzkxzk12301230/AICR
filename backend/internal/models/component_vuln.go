package models

import (
	"time"

	"gorm.io/gorm"
)

const VulnerabilityFeedStaleThreshold = 48 * time.Hour

// VulnerabilityFeedStatus tracks the freshness and health of each external
// component vulnerability intelligence feed (OSV, Trivy DB, CISA KEV, EPSS).
type VulnerabilityFeedStatus struct {
	FeedName      string     `gorm:"primaryKey;size:40" json:"feed_name"`
	DisplayName   string     `gorm:"size:100" json:"display_name"`
	SourceURL     string     `gorm:"size:500" json:"source_url"`
	FeedVersion   string     `gorm:"size:160" json:"feed_version"`
	LastAttemptAt *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	RecordCount   int        `json:"record_count"`
	LastError     string     `gorm:"type:text" json:"last_error,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (VulnerabilityFeedStatus) TableName() string { return "vulnerability_feed_statuses" }

func (s VulnerabilityFeedStatus) IsStale(now time.Time) bool {
	if s.LastSuccessAt == nil || s.LastSuccessAt.IsZero() {
		return true
	}
	return now.Sub(*s.LastSuccessAt) > VulnerabilityFeedStaleThreshold
}

// SBOMComponentVuln stores daily continuous vulnerability matches against a
// project's latest SBOM snapshot without mutating historical ScanTask records.
type SBOMComponentVuln struct {
	Base
	ProjectID         string     `gorm:"type:uuid;not null;index;uniqueIndex:idx_sbom_comp_vuln_identity,priority:1" json:"project_id"`
	SnapshotID        string     `gorm:"type:uuid;not null;index" json:"snapshot_id"`
	ComponentID       string     `gorm:"type:uuid;index" json:"component_id,omitempty"`
	Ecosystem         string     `gorm:"size:40;index" json:"ecosystem"`
	ComponentName     string     `gorm:"size:255;not null;index" json:"component_name"`
	PURL              string     `gorm:"column:purl;size:500;index" json:"purl"`
	PURLKey           string     `gorm:"column:purl_key;size:300;not null;uniqueIndex:idx_sbom_comp_vuln_identity,priority:2" json:"-"`
	Version           string     `gorm:"size:120" json:"version"`
	VersionConstraint string     `gorm:"size:160" json:"version_constraint,omitempty"`
	VersionKey        string     `gorm:"size:160;not null;uniqueIndex:idx_sbom_comp_vuln_identity,priority:3" json:"-"`
	ManifestPath      string     `gorm:"size:500" json:"manifest_path"`
	UsageStatus       string     `gorm:"size:40;index" json:"usage_status"`
	AdvisoryID        string     `gorm:"size:80;not null;index;uniqueIndex:idx_sbom_comp_vuln_identity,priority:4" json:"advisory_id"`
	AliasesJSON       string     `gorm:"type:jsonb;default:'[]'" json:"aliases_json"`
	Title             string     `gorm:"size:500" json:"title"`
	Summary           string     `gorm:"type:text" json:"summary,omitempty"`
	Severity          string     `gorm:"size:20;index" json:"severity"`
	CVSSScore         float64    `json:"cvss_score"`
	CWE               string     `gorm:"size:120" json:"cwe,omitempty"`
	FixedVersion      string     `gorm:"size:200" json:"fixed_version,omitempty"`
	PublishedAt       *time.Time `json:"published_at,omitempty"`
	SourcesJSON       string     `gorm:"type:jsonb;default:'[]'" json:"sources_json"`
	ConfidenceLevel   string     `gorm:"size:20" json:"confidence_level"`
	InKEV             bool       `gorm:"default:false;index" json:"in_kev"`
	EPSSScore         float64    `json:"epss_score"`
	FeedVersion       string     `gorm:"size:160" json:"feed_version,omitempty"`
	MatchKind         string     `gorm:"size:30;index" json:"match_kind"`
	Origin            string     `gorm:"size:30;index" json:"origin"`
	LinkedFindingID   string     `gorm:"size:40;index" json:"linked_finding_id,omitempty"`
	LinkedTrackID     string     `gorm:"size:40;index" json:"linked_track_id,omitempty"`
	PriorityScore     float64    `gorm:"index" json:"priority_score"`
	PriorityTier      string     `gorm:"size:20;index" json:"priority_tier"`
	Status            string     `gorm:"size:30;default:active;index" json:"status"`
	FirstDetectedAt   time.Time  `gorm:"index" json:"first_detected_at"`
	LastSeenAt        time.Time  `json:"last_seen_at"`
	ResolvedAt        *time.Time `json:"resolved_at,omitempty"`
	AlertedAt         *time.Time `json:"alerted_at,omitempty"`
}

func (SBOMComponentVuln) TableName() string { return "sbom_component_vulns" }

func (v *SBOMComponentVuln) BeforeCreate(tx *gorm.DB) error {
	if err := v.Base.BeforeCreate(tx); err != nil {
		return err
	}
	v.normalize()
	return nil
}

func (v *SBOMComponentVuln) BeforeSave(tx *gorm.DB) error {
	v.normalize()
	return nil
}

func (v *SBOMComponentVuln) normalize() {
	v.ComponentName = validUTF8Text(v.ComponentName)
	v.PURL = validUTF8Text(v.PURL)
	v.PURLKey = validUTF8Text(v.PURLKey)
	v.Version = validUTF8Text(v.Version)
	v.VersionConstraint = validUTF8Text(v.VersionConstraint)
	v.VersionKey = validUTF8Text(v.VersionKey)
	v.ManifestPath = validUTF8Text(v.ManifestPath)
	v.AdvisoryID = validUTF8Text(v.AdvisoryID)
	v.Title = limitedUTF8Text(v.Title, 500)
	v.Summary = validUTF8Text(v.Summary)
	v.FixedVersion = limitedUTF8Text(v.FixedVersion, 200)
	v.AliasesJSON = defaultJSONArray(v.AliasesJSON)
	v.SourcesJSON = defaultJSONArray(v.SourcesJSON)
}

// ComponentVulnSyncRun records each daily or manual rematch execution and delta digest.
type ComponentVulnSyncRun struct {
	Base
	Trigger                  string     `gorm:"size:30" json:"trigger"`
	Status                   string     `gorm:"size:30;index" json:"status"`
	StartedAt                time.Time  `gorm:"index" json:"started_at"`
	CompletedAt              *time.Time `json:"completed_at,omitempty"`
	DurationMs               int64      `json:"duration_ms"`
	CoveredProjects          int        `json:"covered_projects"`
	StaleProjects            int        `json:"stale_projects"`
	UniquePinnedComponents   int        `json:"unique_pinned_components"`
	UniqueUnpinnedComponents int        `json:"unique_unpinned_components"`
	ActiveConfirmedCount     int        `json:"active_confirmed_count"`
	PotentialUnpinnedCount   int        `json:"potential_unpinned_count"`
	ProductionAffectedCount  int        `json:"production_affected_count"`
	KEVAffectedCount         int        `json:"kev_affected_count"`
	AddedCount               int        `json:"added_count"`
	NewlyDisclosedCount      int        `json:"newly_disclosed_count"`
	KEVEscalatedCount        int        `json:"kev_escalated_count"`
	ResolvedCount            int        `json:"resolved_count"`
	WithdrawnCount           int        `gorm:"default:0" json:"withdrawn_count"`
	ErrorMsg                 string     `gorm:"type:text" json:"error_msg,omitempty"`
	SummaryJSON              string     `gorm:"type:jsonb;default:'{}'" json:"summary_json"`
}

func (ComponentVulnSyncRun) TableName() string { return "component_vuln_sync_runs" }

func (r *ComponentVulnSyncRun) BeforeCreate(tx *gorm.DB) error {
	if err := r.Base.BeforeCreate(tx); err != nil {
		return err
	}
	r.SummaryJSON = defaultJSONObject(r.SummaryJSON)
	r.ErrorMsg = validUTF8Text(r.ErrorMsg)
	return nil
}

func (r *ComponentVulnSyncRun) BeforeSave(tx *gorm.DB) error {
	r.SummaryJSON = defaultJSONObject(r.SummaryJSON)
	r.ErrorMsg = validUTF8Text(r.ErrorMsg)
	return nil
}
