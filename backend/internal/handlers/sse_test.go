package handlers

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestWriteSSEFlushesImmediately(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)

	prepareSSE(context)
	writeSSE(context, "progress", gin.H{"scanned": 1})

	if !recorder.Flushed {
		t.Fatal("SSE response was not flushed")
	}
	if got := recorder.Header().Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", got)
	}
	if body := recorder.Body.String(); body == "" {
		t.Fatal("SSE response body is empty")
	}
}
