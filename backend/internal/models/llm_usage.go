package models

import "time"

// LLMUsageEvent stores only metering metadata. Prompts, responses and keys are
// deliberately never persisted in this table.
type LLMUsageEvent struct {
	Base
	UsageDate       string    `gorm:"size:10;not null;index" json:"usage_date"`
	OccurredAt      time.Time `gorm:"not null;index" json:"occurred_at"`
	TaskID          string    `gorm:"size:64;index" json:"task_id"`
	Stage           string    `gorm:"size:80" json:"stage"`
	Provider        string    `gorm:"size:80;not null" json:"provider"`
	Model           string    `gorm:"size:160" json:"model"`
	InputTokens     int64     `gorm:"not null;default:0" json:"input_tokens"`
	OutputTokens    int64     `gorm:"not null;default:0" json:"output_tokens"`
	InputEstimated  bool      `gorm:"not null;default:false" json:"input_estimated"`
	OutputEstimated bool      `gorm:"not null;default:false" json:"output_estimated"`
	Stream          bool      `gorm:"not null;default:false" json:"stream"`
}

func (LLMUsageEvent) TableName() string { return "llm_usage_events" }

// LLMUsageSummary is a transient task-level total. It is not persisted on
// scan_tasks because an active task's usage changes after each model request.
type LLMUsageSummary struct {
	InputTokens           int64 `json:"input_tokens"`
	OutputTokens          int64 `json:"output_tokens"`
	EstimatedInputTokens  int64 `json:"estimated_input_tokens"`
	EstimatedOutputTokens int64 `json:"estimated_output_tokens"`
	Requests              int64 `json:"requests"`
}
