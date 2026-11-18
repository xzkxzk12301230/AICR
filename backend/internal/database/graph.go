package database

import (
	"context"
	"fmt"
	"strings"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// SinkNode 表示危险汇聚点
type SinkNode struct {
	TaskID       string
	NodeID       string
	FilePath     string
	LineNum      int
	CodeSnippet  string
	RiskCategory string
}

// CallChainNode 表示调用链上的节点
type CallChainNode struct {
	TaskID      string
	NodeID      string
	FilePath    string
	LineNum     int
	FuncName    string
	CodeSnippet string
}

// SaveSinkNode 保存危险汇聚点
func SaveSinkNode(ctx context.Context, sink SinkNode) error {
	if Neo4jDB == nil {
		return fmt.Errorf("neo4j not initialized")
	}
	session := Neo4jDB.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
		MERGE (t:Task {id: $taskId})
		MERGE (s:SinkNode {id: $nodeId})
		SET s.filePath = $filePath, s.lineNum = $lineNum, s.codeSnippet = $codeSnippet, s.riskCategory = $riskCategory
		MERGE (t)-[:HAS_SINK]->(s)
		`
		params := map[string]any{
			"taskId":       sink.TaskID,
			"nodeId":       sink.NodeID,
			"filePath":     sink.FilePath,
			"lineNum":      sink.LineNum,
			"codeSnippet":  sink.CodeSnippet,
			"riskCategory": sink.RiskCategory,
		}
		return tx.Run(ctx, query, params)
	})
	return err
}

// SaveCallChainEdge 保存调用链路关系 source -> target
func SaveCallChainEdge(ctx context.Context, sourceID string, target CallChainNode) error {
	if Neo4jDB == nil {
		return fmt.Errorf("neo4j not initialized")
	}
	session := Neo4jDB.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
		MATCH (src {id: $sourceId})
		MERGE (tgt:CallChainNode {id: $targetId})
		SET tgt.filePath = $filePath, tgt.lineNum = $lineNum, tgt.funcName = $funcName, tgt.codeSnippet = $codeSnippet
		MERGE (src)-[:FLOW]->(tgt)
		`
		params := map[string]any{
			"sourceId":    sourceID,
			"targetId":    target.NodeID,
			"filePath":    target.FilePath,
			"lineNum":     target.LineNum,
			"funcName":    target.FuncName,
			"codeSnippet": target.CodeSnippet,
		}
		return tx.Run(ctx, query, params)
	})
	return err
}

// MarkChainCompleted 标记链路为分析完成并记录结果
func MarkChainCompleted(ctx context.Context, nodeID string, hasVulnerability bool) error {
	if Neo4jDB == nil {
		return fmt.Errorf("neo4j not initialized")
	}
	session := Neo4jDB.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
		MATCH (n {id: $nodeId})
		MERGE (n)-[:HAS_RESULT]->(r:AnalysisResult {id: $nodeId + "_result"})
		SET r.hasVulnerability = $hasVulnerability, r.status = 'completed'
		`
		params := map[string]any{
			"nodeId":           nodeID,
			"hasVulnerability": hasVulnerability,
		}
		return tx.Run(ctx, query, params)
	})
	return err
}

// SaveFindingCallChain atomically persists every source/propagation/sink node and edge.
func SaveFindingCallChain(ctx context.Context, taskID, findingID string, nodes []CallChainNode, hasVulnerability bool) error {
	if Neo4jDB == nil {
		return fmt.Errorf("neo4j not initialized")
	}
	if len(nodes) == 0 {
		return nil
	}
	session := Neo4jDB.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)
	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		if _, err := tx.Run(ctx, `MERGE (t:Task {id:$taskId})`, map[string]any{"taskId": taskID}); err != nil {
			return nil, err
		}
		for i, node := range nodes {
			params := map[string]any{"taskId": taskID, "findingId": findingID, "nodeId": node.NodeID, "filePath": node.FilePath, "lineNum": node.LineNum, "funcName": node.FuncName, "codeSnippet": node.CodeSnippet, "order": i}
			if _, err := tx.Run(ctx, `MATCH (t:Task {id:$taskId}) MERGE (n:CallChainNode {id:$nodeId}) SET n.findingId=$findingId,n.filePath=$filePath,n.lineNum=$lineNum,n.funcName=$funcName,n.codeSnippet=$codeSnippet,n.order=$order MERGE (t)-[:HAS_CHAIN_NODE]->(n)`, params); err != nil {
				return nil, err
			}
			if i > 0 {
				params["sourceId"] = nodes[i-1].NodeID
				if _, err := tx.Run(ctx, `MATCH (src:CallChainNode {id:$sourceId}),(tgt:CallChainNode {id:$nodeId}) MERGE (src)-[r:FLOW {findingId:$findingId}]->(tgt) SET r.order=$order`, params); err != nil {
					return nil, err
				}
			}
		}
		_, err := tx.Run(ctx, `MATCH (n:CallChainNode {id:$nodeId}) MERGE (n)-[:HAS_RESULT]->(r:AnalysisResult {id:$findingId}) SET r.hasVulnerability=$hasVulnerability,r.status='completed',r.taskId=$taskId`, map[string]any{"nodeId": nodes[len(nodes)-1].NodeID, "findingId": findingID, "hasVulnerability": hasVulnerability, "taskId": taskID})
		return nil, err
	})
	return err
}

// FindingCallChainBatchItem describes one finding's call chain for bulk Neo4j persistence.
type FindingCallChainBatchItem struct {
	FindingID        string
	Nodes            []CallChainNode
	HasVulnerability bool
}

// SaveTaskCallChainsBatch persists multiple finding call chains in bounded UNWIND
// transactions over a single Neo4j session, avoiding per-finding session/RTT overhead.
func SaveTaskCallChainsBatch(ctx context.Context, taskID string, chains []FindingCallChainBatchItem) error {
	if Neo4jDB == nil {
		return fmt.Errorf("neo4j not initialized")
	}
	if strings.TrimSpace(taskID) == "" || len(chains) == 0 {
		return nil
	}
	session := Neo4jDB.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	const chunkSize = 200
	for start := 0; start < len(chains); start += chunkSize {
		end := start + chunkSize
		if end > len(chains) {
			end = len(chains)
		}
		chunk := chains[start:end]
		nodeRows := make([]map[string]any, 0, len(chunk)*3)
		edgeRows := make([]map[string]any, 0, len(chunk)*2)
		resultRows := make([]map[string]any, 0, len(chunk))
		for _, chain := range chunk {
			if len(chain.Nodes) == 0 || strings.TrimSpace(chain.FindingID) == "" {
				continue
			}
			for i, node := range chain.Nodes {
				nodeRows = append(nodeRows, map[string]any{
					"findingId":   chain.FindingID,
					"nodeId":      node.NodeID,
					"filePath":    node.FilePath,
					"lineNum":     node.LineNum,
					"funcName":    node.FuncName,
					"codeSnippet": node.CodeSnippet,
					"order":       i,
				})
				if i > 0 {
					edgeRows = append(edgeRows, map[string]any{
						"sourceId":  chain.Nodes[i-1].NodeID,
						"targetId":  node.NodeID,
						"findingId": chain.FindingID,
						"order":     i,
					})
				}
			}
			resultRows = append(resultRows, map[string]any{
				"nodeId":           chain.Nodes[len(chain.Nodes)-1].NodeID,
				"findingId":        chain.FindingID,
				"hasVulnerability": chain.HasVulnerability,
			})
		}
		if len(nodeRows) == 0 {
			continue
		}
		_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
			if _, err := tx.Run(ctx, `MERGE (t:Task {id:$taskId})`, map[string]any{"taskId": taskID}); err != nil {
				return nil, err
			}
			if _, err := tx.Run(ctx, `UNWIND $nodes AS item MATCH (t:Task {id:$taskId}) MERGE (n:CallChainNode {id:item.nodeId}) SET n.findingId=item.findingId,n.filePath=item.filePath,n.lineNum=item.lineNum,n.funcName=item.funcName,n.codeSnippet=item.codeSnippet,n.order=item.order MERGE (t)-[:HAS_CHAIN_NODE]->(n)`, map[string]any{"taskId": taskID, "nodes": nodeRows}); err != nil {
				return nil, err
			}
			if len(edgeRows) > 0 {
				if _, err := tx.Run(ctx, `UNWIND $edges AS edge MATCH (src:CallChainNode {id:edge.sourceId}),(tgt:CallChainNode {id:edge.targetId}) MERGE (src)-[r:FLOW {findingId:edge.findingId}]->(tgt) SET r.order=edge.order`, map[string]any{"edges": edgeRows}); err != nil {
					return nil, err
				}
			}
			if len(resultRows) > 0 {
				if _, err := tx.Run(ctx, `UNWIND $results AS res MATCH (n:CallChainNode {id:res.nodeId}) MERGE (n)-[:HAS_RESULT]->(r:AnalysisResult {id:res.findingId}) SET r.hasVulnerability=res.hasVulnerability,r.status='completed',r.taskId=$taskId`, map[string]any{"taskId": taskID, "results": resultRows}); err != nil {
					return nil, err
				}
			}
			return nil, nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
