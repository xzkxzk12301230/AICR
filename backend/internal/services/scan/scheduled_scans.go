package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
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

var errScheduleAlreadyClaimed = errors.New("scheduled scan already claimed")

func triggerDueSchedules(db *gorm.DB) {
	triggerDueSchedulesWithDeps(db, time.Now(), BeginScanSubmission, func(db *gorm.DB, task *models.ScanTask, ctx context.Context) error {
		return EnqueueScan(db, task, ctx)
	})
}

func triggerDueSchedulesWithDeps(
	db *gorm.DB,
	now time.Time,
	beginSubmission func(context.Context) (context.Context, func(), error),
	enqueue func(*gorm.DB, *models.ScanTask, context.Context) error,
) {
	if db == nil {
		return
	}
	if beginSubmission == nil {
		beginSubmission = BeginScanSubmission
	}
	if enqueue == nil {
		enqueue = func(db *gorm.DB, task *models.ScanTask, ctx context.Context) error {
			return EnqueueScan(db, task, ctx)
		}
	}
	var schedules []models.ScanSchedule
	if db.Where("enabled = ? AND next_run_at <= ?", true, now).Order("next_run_at").Limit(100).Find(&schedules).Error != nil {
		return
	}
	for _, schedule := range schedules {
		ctx, release, admissionErr := beginSubmission(context.Background())
		if admissionErr != nil {
			return
		}
		var queuedTask *models.ScanTask
		var claimedScheduleID string
		var claimedPrevNextRunAt time.Time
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
			prevNextRunAt := locked.NextRunAt
			runAt := now
			res := tx.Model(&locked).Where("next_run_at = ?", prevNextRunAt).Updates(map[string]interface{}{"last_run_at": &runAt, "last_task_id": task.ID, "next_run_at": next})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return errScheduleAlreadyClaimed
			}
			claimedScheduleID = locked.ID
			claimedPrevNextRunAt = prevNextRunAt
			queuedTask = task
			return nil
		})
		if err == nil && queuedTask != nil {
			if enqueueErr := enqueue(db, queuedTask, ctx); enqueueErr != nil {
				log.Printf("[Scheduler] failed to enqueue scheduled scan schedule=%s task=%s: %v", claimedScheduleID, queuedTask.ID, enqueueErr)
				failedAt := time.Now()
				_ = db.Model(&models.ScanTask{}).
					Where("id = ? AND status = ?", queuedTask.ID, "pending").
					Updates(map[string]interface{}{
						"status":       "failed",
						"phase":        "enqueue_failed",
						"error_msg":    enqueueErr.Error(),
						"completed_at": &failedAt,
					}).Error
				if !errors.Is(enqueueErr, gorm.ErrRecordNotFound) {
					_ = db.Model(&models.ScanSchedule{}).
						Where("id = ? AND last_task_id = ?", claimedScheduleID, queuedTask.ID).
						Update("next_run_at", claimedPrevNextRunAt).Error
				}
			}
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
