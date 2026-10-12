package handlers

import (
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
)

func TestBuildScanCompletionNotification(t *testing.T) {
	task := &models.ScanTask{
		Base: models.Base{ID: "task-1"}, UserID: "user-1", ProjectID: "project-1",
		ScanType: "agent", Status: "completed_with_warnings", Findings: 7,
		Project: &models.Project{Name: "测试项目"},
	}
	notification, ok := buildScanCompletionNotification(task)
	if !ok {
		t.Fatal("expected terminal scan notification")
	}
	if notification.Title != "Agent 扫描完成（有警告）" {
		t.Fatalf("unexpected title: %q", notification.Title)
	}
	if notification.Link != "/agent-tasks?task_id=task-1" {
		t.Fatalf("unexpected link: %q", notification.Link)
	}
	if !strings.Contains(notification.Message, "7 个漏洞") {
		t.Fatalf("missing finding count: %q", notification.Message)
	}
}

func TestBuildScanCompletionNotificationRejectsRunningTask(t *testing.T) {
	_, ok := buildScanCompletionNotification(&models.ScanTask{
		Base: models.Base{ID: "task-1"}, UserID: "user-1", Status: "running",
	})
	if ok {
		t.Fatal("running tasks must not create completion notifications")
	}
}
