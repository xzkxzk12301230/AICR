package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEmbeddingServiceEnforcesIndependentConcurrencyLimit(t *testing.T) {
	sharedEmbeddingLimiters = sync.Map{}
	t.Cleanup(func() { sharedEmbeddingLimiters = sync.Map{} })

	var active int32
	var maximum int32
	started := make(chan struct{}, 3)
	release := make(chan struct{}, 3)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		current := atomic.AddInt32(&active, 1)
		for {
			seen := atomic.LoadInt32(&maximum)
			if current <= seen || atomic.CompareAndSwapInt32(&maximum, seen, current) {
				break
			}
		}
		started <- struct{}{}
		<-release
		atomic.AddInt32(&active, -1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": []map[string]interface{}{{"embedding": []float32{0.1, 0.2}}},
		})
	}))
	defer server.Close()

	service := newEmbeddingService("test-embedding", server.URL, "test-key", 0, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errCh := make(chan error, 3)
	for i := 0; i < 3; i++ {
		go func() {
			_, err := service.Embed(ctx, "test")
			errCh <- err
		}()
	}

	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("two embedding requests did not start")
		}
	}
	select {
	case <-started:
		t.Fatal("third embedding request bypassed the configured limit")
	case <-time.After(100 * time.Millisecond):
	}

	release <- struct{}{}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("queued embedding request did not start after a token was released")
	}
	release <- struct{}{}
	release <- struct{}{}

	for i := 0; i < 3; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("Embed() error = %v", err)
		}
	}
	if got := atomic.LoadInt32(&maximum); got != 2 {
		t.Fatalf("maximum concurrent embedding requests = %d, want 2", got)
	}
}
