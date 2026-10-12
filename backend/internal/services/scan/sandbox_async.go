package scan

import (
	"strings"
	"sync"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// The worker owns a task value copy. Join before source cleanup or AI review;
// a background tool must never access a deleted checkout or race task fields.
func startSandboxScan(db *gorm.DB, task *models.ScanTask, root, language string, files []string) func() []models.Finding {
	workerTask := *task
	workerTask.ErrorMsg = ""
	done := make(chan struct{})
	var result []models.Finding
	go func() {
		defer close(done)
		result = runSandboxToolsScanSelected(db, &workerTask, root, language, files)
	}()
	var once sync.Once
	return func() []models.Finding {
		once.Do(func() {
			<-done
			for _, warning := range strings.Split(workerTask.ErrorMsg, "\n") {
				recordScanWarning(db, task, warning)
			}
		})
		return result
	}
}
