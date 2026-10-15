package handlers

import (
	"net/http"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
	"github.com/gin-gonic/gin"
)

func (h *Handler) DownloadScanSARIF(c *gin.Context) {
	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").Preload("Findings2").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.canAccessProject(c, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	c.Header("Content-Disposition", "attachment; filename=aicr-"+safeShortID(id)+".sarif")
	c.JSON(http.StatusOK, buildSARIFReport(task, benchmarkReportableFindings(task.Findings2)))
}

// CICDDownloadScanSARIF serves SARIF to CI with the same token and project
// checks as the other CI/CD endpoints (the middleware only requires a token
// header to be present).
func (h *Handler) CICDDownloadScanSARIF(c *gin.Context) {
	principal, err := h.cicdAuthenticate(c, "finding:read", "scan:read")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
		return
	}
	id := c.Param("id")
	var task models.ScanTask
	if err := h.DB.Preload("Project").Preload("Findings2").First(&task, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	if !h.principalCanAccessProject(principal, task.Project) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	c.Header("Content-Disposition", "attachment; filename=aicr-"+safeShortID(id)+".sarif")
	c.JSON(http.StatusOK, buildSARIFReport(task, benchmarkReportableFindings(task.Findings2)))
}

func buildSARIFReport(task models.ScanTask, findings []models.Finding) gin.H {
	rulesByID := map[string]gin.H{}
	results := make([]gin.H, 0, len(findings))
	for _, finding := range findings {
		ruleID := sarifRuleID(finding)
		if _, exists := rulesByID[ruleID]; !exists {
			rulesByID[ruleID] = gin.H{
				"id":               ruleID,
				"name":             firstNonEmpty(finding.Category, finding.Title, "AICR finding"),
				"shortDescription": gin.H{"text": firstNonEmpty(finding.Title, finding.Category, "Security finding")},
				"fullDescription":  gin.H{"text": firstNonEmpty(finding.Description, finding.DataFlow, finding.Suggestion)},
				"help":             gin.H{"text": firstNonEmpty(finding.Suggestion, finding.VerificationReason)},
				"properties": gin.H{
					"cwe":      finding.CWE,
					"scanner":  finding.Scanner,
					"category": finding.Category,
				},
			}
		}
		result := gin.H{
			"ruleId":  ruleID,
			"level":   sarifLevel(finding),
			"rank":    sarifConfidenceRank(finding),
			"message": gin.H{"text": firstNonEmpty(finding.Title, finding.Description, "Security finding")},
			"locations": []gin.H{{
				"physicalLocation": gin.H{
					"artifactLocation": gin.H{"uri": filepathToSARIFURI(finding.FilePath)},
					"region": gin.H{
						"startLine": firstPositive(finding.LineNumber, 1),
						"endLine":   firstPositive(finding.EndLine, finding.LineNumber, 1),
					},
				},
			}},
			"properties": gin.H{
				"status":              finding.Status,
				"confidence":          finding.Confidence,
				"verification_status": finding.VerificationStatus,
				"verification_reason": finding.VerificationReason,
				"confidence_tier":     scan.FindingConfidenceTier(finding),
				"evidence_grade":      finding.EvidenceGrade,
				"evidence_json":       finding.EvidenceJSON,
			},
		}
		if finding.TrackID != "" {
			// The stable finding_id lets SARIF consumers match results across scans.
			result["partialFingerprints"] = gin.H{"aicrFindingId/v1": finding.TrackID}
		}
		results = append(results, result)
	}
	rules := make([]gin.H, 0, len(rulesByID))
	for _, rule := range rulesByID {
		rules = append(rules, rule)
	}
	return gin.H{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []gin.H{{
			"tool": gin.H{
				"driver": gin.H{
					"name":           "renew AICR",
					"informationUri": "https://local.aicr/renew",
					"rules":          rules,
				},
			},
			"automationDetails": gin.H{"id": task.ID},
			"originalUriBaseIds": gin.H{
				"PROJECTROOT": gin.H{"uri": "./"},
			},
			"results": results,
		}},
	}
}

func sarifRuleID(finding models.Finding) string {
	key := strings.ToLower(strings.TrimSpace(firstNonEmpty(finding.CWE, finding.Category, finding.Title, finding.Scanner)))
	key = strings.ReplaceAll(key, " ", "_")
	key = strings.ReplaceAll(key, "/", "_")
	if key == "" {
		return "aicr.security_finding"
	}
	return "aicr." + key
}

func sarifLevel(finding models.Finding) string {
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func filepathToSARIFURI(value string) string {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if value == "" {
		return "unknown"
	}
	return strings.TrimPrefix(value, "/")
}

func safeShortID(id string) string {
	if len(id) >= 8 {
		return id[:8]
	}
	if id == "" {
		return "scan"
	}
	return id
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 1
}

// sarifConfidenceRank maps the confidence tier to SARIF's 0-100 rank so code
// scanning UIs order deterministic confirmations before model-only ones.
func sarifConfidenceRank(finding models.Finding) float64 {
	switch scan.FindingConfidenceTier(finding) {
	case scan.ConfidenceTierConfirmed:
		return 90
	case scan.ConfidenceTierLikely:
		return 70
	case scan.ConfidenceTierNeedsReview:
		return 40
	case scan.ConfidenceTierInformational:
		return 10
	}
	return 0
}
