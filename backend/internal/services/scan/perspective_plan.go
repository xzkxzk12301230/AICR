package scan

import (
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

// The perspective plan picks the scanner inputs that get extra
// category-focused passes. Selection is deterministic and data-driven: an
// input qualifies when a security-model sink matches one of its code lines
// (the family to focus on is the sink's category), and entry slices also get
// an access-control pass when they take an object identifier and touch data.

const (
	defaultPerspectiveSamples     = 2
	defaultPerspectiveTemperature = 0.4
	defaultPerspectiveMaxRequests = 200
)

var (
	sliceLinePattern = regexp.MustCompile(`^Line ([^\s|][^|]*?):(\d+) \| ?(.*)$`)
	chunkLinePattern = regexp.MustCompile(`^Line (\d+) \| ?(.*)$`)
	// An entry that receives an object identifier and reaches persistence is
	// an object-authorization candidate whatever its sinks are.
	objectIdentifierPattern = regexp.MustCompile(`(?i)(@PathVariable|@RequestParam|req\.(params|query|body)|request\.(args|form|json|GET|POST)|\$request->|c\.(Param|Query))[^\n]{0,80}\b(id|\w+Id|\w+_id|uuid)\b`)
	dataAccessPattern       = regexp.MustCompile(`(?i)\b(repository|mapper|dao|findBy\w*|findOne|findById|getById|selectById|deleteById|updateById|save|delete|update|query|where|first|find|objects\.(get|filter))\s*\(`)
)

func scanPerspectivePassesEnabled(task *models.ScanTask) bool {
	if task == nil {
		return false
	}
	config := map[string]interface{}{}
	_ = json.Unmarshal([]byte(firstNonEmpty(task.Config, "{}")), &config)
	if enabled, ok := config["perspective_passes"].(bool); ok && !enabled {
		return false
	}
	dimensions := parseScanSelection(task.Config).Dimensions
	if len(dimensions) == 0 {
		return true
	}
	for _, dimension := range dimensions {
		if strings.EqualFold(strings.TrimSpace(dimension), "security") {
			return true
		}
	}
	return false
}

func envPositiveInt(name string, fallback int) int {
	if value, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name))); err == nil && value >= 0 {
		return value
	}
	return fallback
}

// buildScannerPerspectivePlan returns nil when nothing qualifies or passes
// are disabled. Stability-mode scans keep the focused prompts but sample at
// temperature 0 so paired scans stay comparable.
func buildScannerPerspectivePlan(task *models.ScanTask, inputs []string, library *securityModelLibrary, executionMode string) *ai.ScannerPerspectivePlan {
	if !scanPerspectivePassesEnabled(task) || library == nil || len(inputs) == 0 {
		return nil
	}
	samples := envPositiveInt("AI_AGENT_PERSPECTIVE_SAMPLES", defaultPerspectiveSamples)
	maxRequests := envPositiveInt("AI_AGENT_PERSPECTIVE_MAX_REQUESTS", defaultPerspectiveMaxRequests)
	if samples == 0 || maxRequests == 0 {
		return nil
	}
	temperature := defaultPerspectiveTemperature
	if value, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv("AI_AGENT_PERSPECTIVE_TEMPERATURE")), 64); err == nil && value >= 0 && value <= 1 {
		temperature = value
	}
	if strings.EqualFold(strings.TrimSpace(executionMode), "stability") {
		temperature = 0
	}
	plan := &ai.ScannerPerspectivePlan{Samples: samples, Temperature: temperature, MaxRequests: maxRequests}
	var sinkInputs []ai.ScannerPerspectiveInput
	for _, input := range inputs {
		categories := perspectiveCategoriesForInput(input, library)
		entry := isEntrySliceInput(input)
		if entry && objectIdentifierPattern.MatchString(input) && dataAccessPattern.MatchString(input) && !stringSliceContainsFold(categories, "object_authorization") {
			categories = append(categories, "object_authorization")
		}
		if len(categories) == 0 {
			continue
		}
		item := ai.ScannerPerspectiveInput{Fingerprint: ai.ScannerInputFingerprint(input), Categories: categories, Reason: "sink_model"}
		if entry {
			item.Reason = "entry_slice"
			plan.Inputs = append(plan.Inputs, item)
			continue
		}
		sinkInputs = append(sinkInputs, item)
	}
	// Entry slices first: under the request cap, reachable code wins.
	plan.Inputs = append(plan.Inputs, sinkInputs...)
	if len(plan.Inputs) == 0 {
		return nil
	}
	return plan
}

// perspectiveCategoriesForInput matches every code line of a scanner input
// (file chunk or entry slice) against the sink models for its own file.
func perspectiveCategoriesForInput(input string, library *securityModelLibrary) []string {
	var categories []string
	chunkPath := ""
	for index, line := range strings.Split(input, "\n") {
		if index == 0 && strings.HasPrefix(line, "File: ") {
			chunkPath = strings.TrimSpace(strings.TrimPrefix(line, "File: "))
			if cut := strings.Index(chunkPath, " (part "); cut > 0 {
				chunkPath = chunkPath[:cut]
			}
			continue
		}
		filePath, code := chunkPath, ""
		if match := sliceLinePattern.FindStringSubmatch(line); match != nil && !chunkLinePattern.MatchString(line) {
			filePath, code = match[1], match[3]
		} else if match := chunkLinePattern.FindStringSubmatch(line); match != nil && chunkPath != "" {
			code = match[2]
		} else {
			continue
		}
		if shouldSkipSinkDiscoveryLine(code) {
			continue
		}
		for _, category := range library.matchingSinks(filePath, code) {
			category = normalizeSecurityModelCategory(category)
			if !stringSliceContainsFold(categories, category) {
				categories = append(categories, category)
			}
		}
	}
	return categories
}

func scannerPerspectivePlanJSON(plan *ai.ScannerPerspectivePlan) string {
	if plan == nil {
		return ""
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return ""
	}
	return string(raw)
}

func perspectivePlanSummary(plan *ai.ScannerPerspectivePlan) map[string]interface{} {
	if plan == nil {
		return nil
	}
	byCategory := map[string]int{}
	entries := 0
	for _, item := range plan.Inputs {
		if item.Reason == "entry_slice" {
			entries++
		}
		for _, category := range item.Categories {
			byCategory[category]++
		}
	}
	return map[string]interface{}{
		"inputs": len(plan.Inputs), "entry_slices": entries, "by_category": byCategory,
		"samples": plan.Samples, "temperature": plan.Temperature, "max_requests": plan.MaxRequests,
	}
}
