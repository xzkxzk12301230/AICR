package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/middleware"
	"github.com/gin-gonic/gin"
)

func cicdRouter(h *Handler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	group := r.Group("/api/v1/cicd")
	group.Use(middleware.APITokenAuth())
	group.GET("/scan/:id/sarif", h.CICDDownloadScanSARIF)
	group.GET("/scan/:id/gate", h.CICDGetQualityGate)
	return r
}

// Regression: the SARIF route only had the header-presence middleware, so any
// non-empty token value downloaded any scan's findings.
func TestCICDSARIFRejectsUnknownToken(t *testing.T) {
	for _, path := range []string{"/api/v1/cicd/scan/some-task/sarif", "/api/v1/cicd/scan/some-task/gate"} {
		db, mock := securityDB(t)
		mock.ExpectQuery(`SELECT .*"api_tokens"`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
		h := &Handler{DB: db}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-AICR-Token", "anything")
		cicdRouter(h).ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d body=%s", path, w.Code, w.Body.String())
		}
	}
}
