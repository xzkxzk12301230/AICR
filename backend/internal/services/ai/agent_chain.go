package ai

import (
	"context"
	"fmt"

	"github.com/aicr/platform/internal/database"
)

// ChainAnalyzerAgent persists decisions that were produced by a real verifier.
// It refuses to invent a vulnerability decision when no verification evidence
// has been supplied by the caller.
type ChainAnalyzerAgent struct {
	Ctx *BrainContext
}

func (a *ChainAnalyzerAgent) Name() string {
	return "ChainAnalyzerAgent"
}

func (a *ChainAnalyzerAgent) Run(ctx context.Context, input map[string]interface{}) (map[string]interface{}, error) {
	if a.Ctx == nil {
		return nil, fmt.Errorf("brain context is required")
	}
	sinkIDs := sharedStringSlice(a.Ctx.SharedKV["sink_node_ids"])
	confirmedIDs := sharedStringSlice(a.Ctx.SharedKV["confirmed_sink_ids"])
	rejectedIDs := sharedStringSlice(a.Ctx.SharedKV["rejected_sink_ids"])
	if len(sinkIDs) > 0 && len(confirmedIDs) == 0 && len(rejectedIDs) == 0 {
		return nil, fmt.Errorf("chain verification evidence is required for %d sink candidates", len(sinkIDs))
	}

	known := make(map[string]bool, len(sinkIDs))
	for _, id := range sinkIDs {
		known[id] = true
	}
	analyzed := 0
	for _, decision := range []struct {
		IDs        []string
		Vulnerable bool
	}{{confirmedIDs, true}, {rejectedIDs, false}} {
		for _, nodeID := range decision.IDs {
			if len(known) > 0 && !known[nodeID] {
				return nil, fmt.Errorf("verification references unknown sink %s", nodeID)
			}
			if err := database.MarkChainCompleted(ctx, nodeID, decision.Vulnerable); err != nil {
				return nil, fmt.Errorf("persist chain decision for %s: %w", nodeID, err)
			}
			analyzed++
		}
	}

	return map[string]interface{}{
		"analyzed_chains": analyzed,
		"vulns_found":     len(confirmedIDs),
		"rejected":        len(rejectedIDs),
	}, nil
}

func sharedStringSlice(value interface{}) []string {
	switch typed := value.(type) {
	case []string:
		return typed
	case []interface{}:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok && text != "" {
				result = append(result, text)
			}
		}
		return result
	default:
		return nil
	}
}
