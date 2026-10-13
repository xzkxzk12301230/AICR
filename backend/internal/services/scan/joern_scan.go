package scan

import (
	"encoding/json"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sandbox"
)

// scanJoernEnabled: a task's "joern" flag wins over the deployment default
// (AICR_JOERN_ENABLED). Incremental scans never run it: building a CPG costs
// minutes regardless of how few files changed.
func scanJoernEnabled(task *models.ScanTask) bool {
	if task == nil || task.ScanType == "incremental" {
		return false
	}
	config := map[string]interface{}{}
	_ = json.Unmarshal([]byte(firstNonEmpty(task.Config, "{}")), &config)
	if enabled, ok := config["joern"].(bool); ok {
		return enabled
	}
	return sandbox.JoernEnabledByEnvironment()
}
