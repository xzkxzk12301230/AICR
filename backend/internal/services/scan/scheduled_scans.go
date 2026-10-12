package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

func cronFieldMatches(field string, value, min, max int) bool {
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			return true
		}
		if strings.HasPrefix(part, "*/") {
			step, err := strconv.Atoi(strings.TrimPrefix(part, "*/"))
			if err == nil && step > 0 && (value-min)%step == 0 {
				return true
			}
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			low, e1 := strconv.Atoi(bounds[0])
			high, e2 := strconv.Atoi(bounds[1])
			if e1 == nil && e2 == nil && low >= min && high <= max && value >= low && value <= high {
				return true
			}
			continue
		}
		exact, err := strconv.Atoi(part)
		if err == nil && exact == value && exact >= min && exact <= max {
			return true
		}
	}
	return false
}
func CronNext(expression string, after time.Time) (time.Time, error) {
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		return time.Time{}, fmt.Errorf("cron must contain minute hour day month weekday")
	}
	candidate := after.Truncate(time.Minute).Add(time.Minute)
	for i := 0; i < 527040; i++ {
		if cronFieldMatches(fields[0], candidate.Minute(), 0, 59) && cronFieldMatches(fields[1], candidate.Hour(), 0, 23) && cronFieldMatches(fields[2], candidate.Day(), 1, 31) && cronFieldMatches(fields[3], int(candidate.Month()), 1, 12) && cronFieldMatches(fields[4], int(candidate.Weekday()), 0, 6) {
			return candidate, nil
		}
		candidate = candidate.Add(time.Minute)
	}
	return time.Time{}, fmt.Errorf("cron has no run time within one year")
}
func ValidateCron(expression string) error { _, err := CronNext(expression, time.Now()); return err }

func triggerDueSchedules(db *gorm.DB) {
	if db == nil {
		return
	}
	now := time.Now()
	var schedules []models.ScanSchedule
	if db.Where("enabled = ? AND next_run_at <= ?", true, now).Order("next_run_at").Limit(100).Find(&schedules).Error != nil {
		return
	}
	for _, schedule := range schedules {
		ctx, release, admissionErr := BeginScanSubmission(context.Background())
		if admissionErr != nil {
			return
		}
		var queuedTask *models.ScanTask
		err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var locked models.ScanSchedule
			if err := tx.First(&locked, "id = ?", schedule.ID).Error; err != nil {
				return err
			}
			if !locked.Enabled || locked.NextRunAt.After(now) {
				return nil
			}
			next, err := CronNext(locked.Cron, now)
			if err != nil {
				tx.Model(&locked).Update("enabled", false)
				return err
			}
			configJSON := locked.Config
			if !json.Valid([]byte(configJSON)) {
				configJSON = "{}"
			}
			task := &models.ScanTask{ProjectID: locked.ProjectID, UserID: locked.CreatorID, Status: "pending", ScanType: locked.ScanType, Priority: locked.Priority, Config: configJSON}
			if err := tx.Create(task).Error; err != nil {
				return err
			}
			runAt := now
			if err := tx.Model(&locked).Where("next_run_at = ?", locked.NextRunAt).Updates(map[string]interface{}{"last_run_at": &runAt, "last_task_id": task.ID, "next_run_at": next}).Error; err != nil {
				return err
			}
			queuedTask = task
			return nil
		})
		if err == nil && queuedTask != nil {
			_ = EnqueueScan(db, queuedTask, ctx)
		}
		release()
	}
}
func (s *Scheduler) scheduleWorker() {
	defer s.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	triggerDueSchedules(s.db)
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.recoverOrphanedTasks()
			triggerDueSchedules(s.db)
		}
	}
}
