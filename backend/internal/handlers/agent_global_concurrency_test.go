package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/services/ai"
	"github.com/gin-gonic/gin"
)

func TestAgentGlobalConcurrencySettingsValidationAndRuntimeCap(t *testing.T) {
	prevCfg := config.Config
	config.Config = &config.AppConfig{
		AIAgentConcurrency:       12,
		AIAgentGlobalConcurrency: 12,
	}
	defer func() { config.Config = prevCfg }()

	// 1. Out-of-range / non-integer values are rejected with 400.
	for _, invalid := range []string{"0", "51", "abc"} {
		db, _ := securityDB(t)
		router := gin.New()
		h := &Handler{DB: db}
		router.PUT("/settings", h.UpdateSettings)
		w := securityRequest(router, http.MethodPut, "/settings", `{"ai_agent_global_concurrency":"`+invalid+`"}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_agent_global_concurrency") {
			t.Fatalf("expected 400 invalid_agent_global_concurrency for %q, got %d %s", invalid, w.Code, w.Body.String())
		}
	}

	// 2. Valid update persists, hot-updates config.Config, appears in GetSettings, and governs ai.AgentRuntimeConfig.
	db, mock := securityDB(t)
	mock.ExpectExec(`UPDATE "system_settings" SET`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO "audit_logs"`).WillReturnResult(sqlmock.NewResult(0, 1))
	router := gin.New()
	h := &Handler{DB: db}
	router.PUT("/settings", h.UpdateSettings)
	router.GET("/settings", h.GetSettings)

	w := securityRequest(router, http.MethodPut, "/settings", `{"ai_agent_global_concurrency":"24"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("UpdateSettings failed: %d %s", w.Code, w.Body.String())
	}
	if config.Config.AIAgentGlobalConcurrency != 24 || config.Config.AIAgentConcurrency != 24 {
		t.Fatalf("expected hot-updated global concurrency 24, got global=%d legacy=%d",
			config.Config.AIAgentGlobalConcurrency, config.Config.AIAgentConcurrency)
	}

	// GetSettings reads general settings first; mock empty rows and inspect scan_config.
	mock.ExpectQuery(`SELECT \* FROM "system_settings"`).WillReturnRows(sqlmock.NewRows([]string{"key", "value", "category"}))
	gw := securityRequest(router, http.MethodGet, "/settings", "")
	if gw.Code != http.StatusOK {
		t.Fatalf("GetSettings failed: %d %s", gw.Code, gw.Body.String())
	}
	var payload struct {
		ScanConfig struct {
			AIAgentGlobalConcurrency    int `json:"ai_agent_global_concurrency"`
			AIAgentGlobalConcurrencyMax int `json:"ai_agent_global_concurrency_max"`
		} `json:"scan_config"`
	}
	if err := json.Unmarshal(gw.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal GetSettings: %v", err)
	}
	if payload.ScanConfig.AIAgentGlobalConcurrency != 24 || payload.ScanConfig.AIAgentGlobalConcurrencyMax != config.MaxAIAgentGlobalConcurrency {
		t.Fatalf("unexpected scan_config: %+v", payload.ScanConfig)
	}

	if got := ai.AgentRuntimeConfig(ai.RuntimeConfig{Concurrent: 30}).Concurrent; got != 24 {
		t.Fatalf("expected AgentRuntimeConfig to cap 30 at 24, got %d", got)
	}
	if got := ai.AgentRuntimeConfig(ai.RuntimeConfig{Concurrent: 20}).Concurrent; got != 20 {
		t.Fatalf("expected AgentRuntimeConfig to allow 20 below cap 24, got %d", got)
	}
}

func TestApplyStoredScanRuntimeSettingsLoadsAgentGlobalConcurrency(t *testing.T) {
	prevCfg := config.Config
	config.Config = &config.AppConfig{
		AIAgentConcurrency:       8,
		AIAgentGlobalConcurrency: 8,
	}
	defer func() { config.Config = prevCfg }()

	db, mock := securityDB(t)
	mock.ExpectQuery(`SELECT \* FROM "system_settings"`).WillReturnRows(
		sqlmock.NewRows([]string{"key", "value", "category"}).
			AddRow("ai_agent_global_concurrency", "30", "general").
			AddRow("ai_agent_max_file_inputs", "2500", "general"),
	)

	if err := applyStoredScanRuntimeSettings(db); err != nil {
		t.Fatalf("applyStoredScanRuntimeSettings failed: %v", err)
	}
	if config.Config.AIAgentGlobalConcurrency != 30 || config.Config.AIAgentConcurrency != 30 {
		t.Fatalf("expected stored global concurrency 30, got global=%d legacy=%d",
			config.Config.AIAgentGlobalConcurrency, config.Config.AIAgentConcurrency)
	}
	if config.Config.AIAgentMaxFileInputs != 2500 {
		t.Fatalf("expected stored max file inputs 2500, got %d", config.Config.AIAgentMaxFileInputs)
	}
}
