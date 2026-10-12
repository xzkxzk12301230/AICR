package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestFillDailyLLMUsageIncludesZeroDaysAndKeepsInputOutputSeparate(t *testing.T) {
	start := time.Date(2026, 9, 21, 0, 0, 0, 0, llmUsageTimezone)
	rows := []dailyLLMUsage{{Date: "2026-09-21", InputTokens: 100, OutputTokens: 30, Requests: 2},
		{Date: "2026-09-23", InputTokens: 70, OutputTokens: 20, EstimatedOutputTokens: 20, Requests: 1}}
	days := fillDailyLLMUsage(start, 3, rows)
	if len(days) != 3 || days[1].Date != "2026-09-22" || days[1].InputTokens != 0 || days[1].OutputTokens != 0 ||
		days[2].InputTokens != 70 || days[2].OutputTokens != 20 || days[2].EstimatedOutputTokens != 20 {
		t.Fatalf("daily token aggregation lost a day or mixed directions: %#v", days)
	}
}

func TestGetLLMUsageStatsReturnsTodayAndDailySeries(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	today := time.Now().In(llmUsageTimezone).Format("2006-01-02")
	mock.ExpectQuery(`(?s)SELECT .*FROM "llm_usage_events"`).
		WillReturnRows(sqlmock.NewRows([]string{"date", "input_tokens", "output_tokens", "estimated_input_tokens", "estimated_output_tokens", "requests"}).
			AddRow(today, 120, 35, 0, 10, 2))
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/dashboard/llm-usage?days=7", nil)
	(&Handler{DB: db}).GetLLMUsageStats(c)
	if w.Code != 200 {
		t.Fatalf("usage endpoint returned %d: %s", w.Code, w.Body.String())
	}
	var response struct {
		Today dailyLLMUsage   `json:"today"`
		Daily []dailyLLMUsage `json:"daily"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Daily) != 7 || response.Today.Date != today || response.Today.InputTokens != 120 ||
		response.Today.OutputTokens != 35 || response.Today.EstimatedOutputTokens != 10 {
		t.Fatalf("wrong live daily usage response: %#v", response)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAttachTaskLLMUsageAggregatesVisibleTasksWithoutNPlusOne(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	first, second := &models.ScanTask{Base: models.Base{ID: "task-a"}}, &models.ScanTask{Base: models.Base{ID: "task-b"}}
	mock.ExpectQuery(`(?s)SELECT task_id,.*FROM "llm_usage_events".*task_id IN`).
		WithArgs("task-a", "task-b").
		WillReturnRows(sqlmock.NewRows([]string{"task_id", "input_tokens", "output_tokens", "estimated_input_tokens", "estimated_output_tokens", "requests"}).
			AddRow("task-a", 1200000, 300000, 50000, 0, 4))
	if err := attachTaskLLMUsage(db, first, second); err != nil {
		t.Fatal(err)
	}
	if first.LLMUsage == nil || first.LLMUsage.InputTokens != 1200000 || first.LLMUsage.OutputTokens != 300000 ||
		first.LLMUsage.EstimatedInputTokens != 50000 || first.LLMUsage.Requests != 4 || second.LLMUsage != nil {
		t.Fatalf("task usage association is incorrect: first=%#v second=%#v", first.LLMUsage, second.LLMUsage)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
