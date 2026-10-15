package findingtrack

import (
	"encoding/json"
	"time"

	"github.com/aicr/platform/internal/models"
)

// TimeFormat is used for every integration timestamp: RFC3339 with the
// server time zone and sub-second precision, so two updates within one
// second still compare as different versions.
const TimeFormat = time.RFC3339Nano

// FormatTime renders t in the server time zone, or "" for the zero time.
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(time.Local).Format(TimeFormat)
}

// View is the unified finding object (R1) returned by the integration APIs.
type View struct {
	FindingID       string                 `json:"finding_id"`
	Fingerprint     string                 `json:"fingerprint"`
	ProjectID       string                 `json:"project_id"`
	Repo            string                 `json:"repo"`
	Branch          string                 `json:"branch"`
	Commit          string                 `json:"commit"`
	ScanID          string                 `json:"scan_id"`
	FirstSeenScanID string                 `json:"first_seen_scan_id"`
	LastSeenScanID  string                 `json:"last_seen_scan_id"`
	File            string                 `json:"file"`
	LineStart       int                    `json:"line_start"`
	LineEnd         int                    `json:"line_end"`
	RuleID          string                 `json:"rule_id"`
	CWE             []string               `json:"cwe"`
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Solution        string                 `json:"solution"`
	Severity        string                 `json:"severity"`
	Confidence      string                 `json:"confidence"`
	Status          string                 `json:"status"`
	StatusChangedAt string                 `json:"status_changed_at"`
	ReviewedBy      string                 `json:"reviewed_by"`
	ReviewComment   string                 `json:"review_comment"`
	CodeSnippet     string                 `json:"code_snippet"`
	CreatedAt       string                 `json:"created_at"`
	UpdatedAt       string                 `json:"updated_at"`
	Extra           map[string]interface{} `json:"extra"`
}

// Tombstone stands in for a finding whose observations were all deleted.
type Tombstone struct {
	FindingID string `json:"finding_id"`
	Deleted   bool   `json:"deleted"`
	ProjectID string `json:"project_id"`
	Branch    string `json:"branch"`
	UpdatedAt string `json:"updated_at"`
}

// Render returns the tombstone for a deleted track and the full view otherwise.
func Render(track models.FindingTrack) interface{} {
	if track.Deleted {
		return Tombstone{FindingID: track.ID, Deleted: true, ProjectID: track.ProjectID, Branch: track.Branch, UpdatedAt: FormatTime(track.UpdatedAt)}
	}
	return NewView(track)
}

// NewView renders the full unified object of a track.
func NewView(track models.FindingTrack) View {
	cwe := []string{}
	_ = json.Unmarshal([]byte(track.CWE), &cwe)
	if cwe == nil {
		cwe = []string{}
	}
	extra := map[string]interface{}{}
	_ = json.Unmarshal([]byte(track.Extra), &extra)
	if extra == nil {
		extra = map[string]interface{}{}
	}
	return View{
		FindingID:       track.ID,
		Fingerprint:     track.Fingerprint,
		ProjectID:       track.ProjectID,
		Repo:            track.Repo,
		Branch:          track.Branch,
		Commit:          track.CommitSHA,
		ScanID:          track.ScanID,
		FirstSeenScanID: track.FirstSeenScanID,
		LastSeenScanID:  track.LastSeenScanID,
		File:            track.FilePath,
		LineStart:       track.LineStart,
		LineEnd:         track.LineEnd,
		RuleID:          track.RuleID,
		CWE:             cwe,
		Title:           track.Title,
		Description:     track.Description,
		Solution:        track.Solution,
		Severity:        track.Severity,
		Confidence:      track.Confidence,
		Status:          track.Status,
		StatusChangedAt: FormatTime(track.StatusChangedAt),
		ReviewedBy:      track.ReviewedBy,
		ReviewComment:   track.ReviewComment,
		CodeSnippet:     track.CodeSnippet,
		CreatedAt:       FormatTime(track.CreatedAt),
		UpdatedAt:       FormatTime(track.UpdatedAt),
		Extra:           extra,
	}
}
