package handlers

import (
	"net/http"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type dailyLLMUsage struct {
	Date                  string `json:"date"`
	InputTokens           int64  `json:"input_tokens"`
	OutputTokens          int64  `json:"output_tokens"`
	EstimatedInputTokens  int64  `json:"estimated_input_tokens"`
	EstimatedOutputTokens int64  `json:"estimated_output_tokens"`
	Requests              int64  `json:"requests"`
}

var llmUsageTimezone = time.FixedZone("Asia/Shanghai", 8*60*60)

type taskLLMUsageRow struct {
	TaskID string `gorm:"column:task_id"`
	models.LLMUsageSummary
}

// attachTaskLLMUsage fetches one aggregate for all visible task IDs. A nil
// summary means no metered model call exists (including pre-deployment scans).
func attachTaskLLMUsage(db *gorm.DB, tasks ...*models.ScanTask) error {
	if len(tasks) == 0 {
		return nil
	}
	ids := make([]string, 0, len(tasks))
	for _, task := range tasks {
		if task != nil && task.ID != "" {
			ids = append(ids, task.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	var rows []taskLLMUsageRow
	if err := db.Model(&models.LLMUsageEvent{}).
		Select(`task_id,
			COALESCE(SUM(input_tokens), 0) AS input_tokens,
			COALESCE(SUM(output_tokens), 0) AS output_tokens,
			COALESCE(SUM(CASE WHEN input_estimated THEN input_tokens ELSE 0 END), 0) AS estimated_input_tokens,
			COALESCE(SUM(CASE WHEN output_estimated THEN output_tokens ELSE 0 END), 0) AS estimated_output_tokens,
			COALESCE(SUM(cached_input_tokens), 0) AS cached_input_tokens,
			COUNT(*) AS requests`).
		Where("task_id IN ?", ids).Group("task_id").Scan(&rows).Error; err != nil {
		return err
	}
	byTask := make(map[string]models.LLMUsageSummary, len(rows))
	for _, row := range rows {
		byTask[row.TaskID] = row.LLMUsageSummary
	}
	for _, task := range tasks {
		if task == nil {
			continue
		}
		if summary, ok := byTask[task.ID]; ok {
			task.LLMUsage = &summary
		}
	}
	return nil
}

func fillDailyLLMUsage(start time.Time, days int, rows []dailyLLMUsage) []dailyLLMUsage {
	byDate := make(map[string]dailyLLMUsage, len(rows))
	for _, row := range rows {
		byDate[row.Date] = row
	}
	result := make([]dailyLLMUsage, 0, days)
	for day := 0; day < days; day++ {
		date := start.AddDate(0, 0, day).Format("2006-01-02")
		row := byDate[date]
		row.Date = date
		result = append(result, row)
	}
	return result
}

// GetLLMUsageStats returns near-real-time daily counts; the frontend polls
// this small aggregate while a scan is running. No prompt/response text is
// exposed by the endpoint.
func (h *Handler) GetLLMUsageStats(c *gin.Context) {
	days := getIntQuery(c, "days", 7)
	if days < 1 {
		days = 7
	}
	if days > 90 {
		days = 90
	}
	now := time.Now().In(llmUsageTimezone)
	start := now.AddDate(0, 0, 1-days)
	from, today := start.Format("2006-01-02"), now.Format("2006-01-02")
	var rows []dailyLLMUsage
	err := h.DB.Model(&models.LLMUsageEvent{}).
		Select(`usage_date AS date,
			COALESCE(SUM(input_tokens), 0) AS input_tokens,
			COALESCE(SUM(output_tokens), 0) AS output_tokens,
			COALESCE(SUM(CASE WHEN input_estimated THEN input_tokens ELSE 0 END), 0) AS estimated_input_tokens,
			COALESCE(SUM(CASE WHEN output_estimated THEN output_tokens ELSE 0 END), 0) AS estimated_output_tokens,
			COUNT(*) AS requests`).
		Where("usage_date >= ? AND usage_date <= ?", from, today).
		Group("usage_date").Order("usage_date ASC").Scan(&rows).Error
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "llm_usage_query_failed"})
		return
	}
	daily := fillDailyLLMUsage(start, days, rows)
	c.JSON(http.StatusOK, gin.H{
		"timezone":   "Asia/Shanghai",
		"updated_at": time.Now().UTC(),
		"days":       days,
		"today":      daily[len(daily)-1],
		"daily":      daily,
	})
}
