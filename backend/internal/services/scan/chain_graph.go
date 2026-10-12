package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/aicr/platform/internal/database"
	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

type findingChainNodePayload struct {
	Role              string `json:"role"`
	Name              string `json:"name"`
	FilePath          string `json:"file_path"`
	Line              int    `json:"line"`
	LineNumber        int    `json:"line_number"`
	Evidence          string `json:"evidence"`
	FunctionCode      string `json:"function_code"`
	FunctionStartLine int    `json:"function_start_line"`
}

func persistFindingChainGraph(ctx context.Context, db *gorm.DB, finding models.Finding) {
	if db == nil || strings.TrimSpace(finding.ID) == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	db = db.WithContext(ctx)

	if err := db.Where("finding_id = ?", finding.ID).Delete(&models.FindingChainEdge{}).Error; err != nil {
		logScanChainGraphError(finding, "delete edges", err)
	}
	if err := db.Where("finding_id = ?", finding.ID).Delete(&models.FindingChainNode{}).Error; err != nil {
		logScanChainGraphError(finding, "delete nodes", err)
	}

	payloads := normalizedFindingChainPayloads(finding)
	if len(payloads) == 0 {
		return
	}

	_, expandedNodes := PrepareFindingFunctionSources(finding, nil)
	savedNodes := make([]models.FindingChainNode, 0, len(payloads))
	for i, payload := range payloads {
		line := payload.Line
		if line <= 0 {
			line = payload.LineNumber
		}
		node := models.FindingChainNode{
			FindingID:  finding.ID,
			ScanTaskID: finding.ScanTaskID,
			ProjectID:  finding.ProjectID,
			NodeKey:    findingChainNodeKey(payload, i),
			Role:       normalizeChainGraphRole(payload.Role, i, len(payloads)),
			Name:       firstNonEmpty(payload.Name, payload.Role, finding.Title),
			FilePath:   normalizeRelativePath(firstNonEmpty(payload.FilePath, finding.FilePath)),
			LineNumber: line,
			Evidence:   strings.TrimSpace(payload.Evidence),
			OrderIndex: i,
			Source:     firstNonEmpty(finding.Scanner, "finding"),
		}
		normalizeFindingChainNodeForStorage(&node)
		if node.LineNumber <= 0 {
			node.LineNumber = finding.LineNumber
		}
		for _, expanded := range expandedNodes {
			if sameFunctionNode(node, expanded) {
				node.FunctionCode, node.FunctionName = expanded.FunctionCode, expanded.FunctionName
				node.FunctionStartLine, node.FunctionEndLine = expanded.FunctionStartLine, expanded.FunctionEndLine
				node.FunctionSourceStatus, node.FunctionSourceReason = expanded.FunctionSourceStatus, expanded.FunctionSourceReason
				break
			}
		}
		if err := db.Create(&node).Error; err != nil {
			logScanChainGraphError(finding, "create node", err)
			continue
		}
		savedNodes = append(savedNodes, node)
	}

	neoNodes := make([]database.CallChainNode, 0, len(savedNodes))
	for _, node := range savedNodes {
		neoNodes = append(neoNodes, database.CallChainNode{TaskID: finding.ScanTaskID, NodeID: node.ID, FilePath: node.FilePath, LineNum: node.LineNumber, FuncName: node.Name, CodeSnippet: node.Evidence})
	}
	if err := database.SaveFindingCallChain(ctx, finding.ScanTaskID, finding.ID, neoNodes, finding.Status == "confirmed" || finding.VerificationStatus == "confirmed"); err != nil && !strings.Contains(err.Error(), "not initialized") {
		logScanChainGraphError(finding, "save neo4j chain", err)
	}
	for i := 0; i+1 < len(savedNodes); i++ {
		edge := models.FindingChainEdge{
			FindingID:    finding.ID,
			ScanTaskID:   finding.ScanTaskID,
			ProjectID:    finding.ProjectID,
			SourceNodeID: savedNodes[i].ID,
			TargetNodeID: savedNodes[i+1].ID,
			EdgeType:     "flows_to",
			Evidence:     fmt.Sprintf("%s -> %s", savedNodes[i].Role, savedNodes[i+1].Role),
			OrderIndex:   i,
		}
		if err := db.Create(&edge).Error; err != nil {
			logScanChainGraphError(finding, "create edge", err)
		}
	}
}

// normalizeFindingChainNodeForStorage keeps generated labels inside the
// database column contracts. FilePath is deliberately not shortened: it is
// source identity and must continue to point to the real file shown to users.
func normalizeFindingChainNodeForStorage(node *models.FindingChainNode) {
	if node == nil {
		return
	}
	node.NodeKey = truncateUTF8Text(node.NodeKey, 700, "")
	node.Role = truncateUTF8Text(node.Role, 60, "")
	node.Name = truncateUTF8Text(node.Name, 300, "")
	node.Source = truncateUTF8Text(node.Source, 80, "")
}

func normalizedFindingChainPayloads(finding models.Finding) []findingChainNodePayload {
	raw := strings.TrimSpace(finding.ChainNodes)
	payloads := make([]findingChainNodePayload, 0)
	if raw != "" && raw != "null" && raw != "[]" {
		_ = json.Unmarshal([]byte(raw), &payloads)
	}
	normalized := make([]findingChainNodePayload, 0, len(payloads))
	for _, payload := range payloads {
		if strings.TrimSpace(payload.FilePath) == "" {
			payload.FilePath = finding.FilePath
		}
		if payload.Line <= 0 && payload.LineNumber <= 0 {
			payload.Line = finding.LineNumber
		}
		if strings.TrimSpace(payload.Name) == "" && strings.TrimSpace(payload.Evidence) == "" {
			continue
		}
		normalized = append(normalized, payload)
	}
	if len(normalized) > 0 {
		return normalized
	}
	if archive := findingFunctionArchive(finding); len(archive.Nodes) > 0 {
		for _, node := range archive.Nodes {
			normalized = append(normalized, findingChainNodePayload{Role: node.Role, Name: node.Name, FilePath: node.FilePath, Line: node.LineNumber, Evidence: node.Evidence, FunctionCode: node.FunctionCode, FunctionStartLine: node.FunctionStartLine})
		}
		return normalized
	}
	return []findingChainNodePayload{{
		Role:     "sink",
		Name:     firstNonEmpty(finding.Title, finding.Category, "finding"),
		FilePath: finding.FilePath,
		Line:     finding.LineNumber,
		Evidence: firstNonEmpty(finding.CodeSnippet, finding.Description),
	}}
}

func findingChainNodeKey(payload findingChainNodePayload, index int) string {
	line := payload.Line
	if line <= 0 {
		line = payload.LineNumber
	}
	key := strings.ToLower(fmt.Sprintf("%s|%s|%d|%s|%d",
		strings.TrimSpace(payload.Role),
		normalizeRelativePath(payload.FilePath),
		line,
		strings.TrimSpace(payload.Name),
		index,
	))
	return truncateUTF8Text(key, 700, "")
}

func normalizeChainGraphRole(role string, index, total int) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "source", "entry", "input":
		return "source"
	case "sink", "dangerous_call":
		return "sink"
	case "defense", "guard", "sanitizer", "validation":
		return "defense"
	case "propagation", "flow", "transform", "assignment":
		return "propagation"
	default:
		if total > 0 && index == total-1 {
			return "sink"
		}
		if index == 0 {
			return "source"
		}
		return "propagation"
	}
}

func logScanChainGraphError(finding models.Finding, action string, err error) {
	if err == nil {
		return
	}
	taskID := finding.ScanTaskID
	if taskID == "" {
		taskID = "unknown"
	}
	log.Printf("[Scan %s] chain graph %s failed for finding %s: %v", taskID, action, finding.ID, err)
}
