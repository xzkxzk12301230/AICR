package scan

import (
	"fmt"
	"sync"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// Heartbeats report elapsed time, never manufacture processed units or ETA.
// Finish joins the ticker before publishing completion, preventing stale events.
func startPreparationProgress(db *gorm.DB, task *models.ScanTask, key, label string, total int) (func(int), func()) {
	if db == nil || task == nil {
		return func(int) {}, func() {}
	}
	started := time.Now()
	var mu sync.Mutex
	processed := 0
	var lastCompleted time.Time
	emit := func(status string) {
		mu.Lock()
		done, last := processed, lastCompleted
		mu.Unlock()
		elapsed := time.Since(started).Round(time.Second)
		message := fmt.Sprintf("%s：已耗时 %s；当前单元处理数尚未提供", label, elapsed)
		if total >= 0 {
			message = fmt.Sprintf("%s：已处理 %d/%d，已耗时 %s", label, done, total, elapsed)
		}
		if status == "completed" {
			message = fmt.Sprintf("%s已完成，耗时 %s", label, elapsed)
		}
		if status == "interrupted" {
			message = fmt.Sprintf("%s未完整完成：已处理 %d/%d，耗时 %s", label, done, total, elapsed)
		}
		metadata := map[string]interface{}{"stage": key, "label": label, "processed": done, "total": total, "elapsed_seconds": time.Since(started).Seconds(), "started_at": started.UTC(), "last_completed_at": nil, "heartbeat_only": status == "running"}
		if !last.IsZero() {
			metadata["last_completed_at"] = last.UTC()
		}
		recordAgentEvent(db, task.ID, "preparation_progress", "preparation", "本地分析编排", "analysis", key, status, message, metadata)
	}
	emit("started")
	stop, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-activeScanContext(task.ID).Done():
				return
			case <-ticker.C:
				emit("running")
			}
		}
	}()
	var once sync.Once
	return func(n int) {
			mu.Lock()
			if n > processed {
				processed = n
				lastCompleted = time.Now()
			}
			mu.Unlock()
		}, func() {
			once.Do(func() {
				close(stop)
				<-ended
				mu.Lock()
				incomplete := total >= 0 && processed < total
				mu.Unlock()
				if incomplete {
					emit("interrupted")
				} else {
					emit("completed")
				}
			})
		}
}
