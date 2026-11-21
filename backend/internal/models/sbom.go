package models

// A completed inventory is immutable. Only publication of the latest snapshot
// is deferred until the owning scan succeeds.
type SBOMSnapshot struct {
	Base
	ProjectID            string    `gorm:"type:uuid;not null;index:idx_sbom_project_latest;uniqueIndex:idx_sbom_one_latest,where:is_latest" json:"project_id"`
	ScanID               string    `gorm:"type:uuid;not null;uniqueIndex" json:"scan_id"`
	Scan                 *ScanTask `gorm:"foreignKey:ScanID;constraint:OnDelete:CASCADE" json:"-"`
	CommitSHA            string    `json:"commit_sha"`
	Branch               string    `json:"branch"`
	IsLatest             bool      `gorm:"not null;index:idx_sbom_project_latest" json:"is_latest"`
	TotalComponents      int       `json:"total_components"`
	InUseCount           int       `json:"in_use_count"`
	HighRiskLicenseCount int       `json:"high_risk_license_count"`
	UnknownLicenseCount  int       `json:"unknown_license_count"`
}

func (SBOMSnapshot) TableName() string { return "sbom_snapshots" }

type SBOMComponent struct {
	Base
	Repository        string        `json:"repository"`
	SourceBranch      string        `json:"source_branch"`
	SourceCommit      string        `json:"source_commit"`
	SnapshotID        string        `gorm:"type:uuid;not null;index" json:"snapshot_id"`
	Snapshot          *SBOMSnapshot `gorm:"foreignKey:SnapshotID;constraint:OnDelete:CASCADE" json:"-"`
	ProjectID         string        `gorm:"type:uuid;not null;index" json:"project_id"`
	PURL              string        `gorm:"column:purl;index" json:"purl"`
	Name              string        `gorm:"not null;index:idx_sbom_name,expression:lower(name)" json:"name"`
	Version           string        `json:"version"`
	VersionConstraint string        `json:"version_constraint,omitempty"`
	SemverKey         string        `gorm:"index" json:"-"`
	Ecosystem         string        `json:"ecosystem"`
	DependencyType    string        `json:"dependency_type"`
	Scope             string        `json:"scope"`
	UsageStatus       string        `gorm:"index" json:"usage_status"`
	UsageEvidence     []string      `gorm:"serializer:json;type:jsonb" json:"usage_evidence"`
	ManifestPath      string        `json:"manifest_path"`
	LicenseRaw        string        `json:"license_raw"`
	LicenseSource     string        `json:"license_source,omitempty"`
	LicenseSPDX       string        `gorm:"column:license_spdx" json:"license_spdx"`
	LicenseRisk       string        `gorm:"index" json:"license_risk"`
}

func (SBOMComponent) TableName() string { return "sbom_components" }
