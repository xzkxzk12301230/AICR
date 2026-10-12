package scan

import "github.com/aicr/platform/internal/config"

// Bound per-task source retention independently of the 32 MiB single-file
// limit. Input overflow remains explicit; it never means scanned or safe.
func maxAIAgentSourceBytes() int64 {
	mb := 128
	if config.Config != nil && config.Config.AIAgentMaxSourceMB > 0 {
		mb = config.Config.AIAgentMaxSourceMB
	}
	return int64(min(mb, 1024)) << 20
}
