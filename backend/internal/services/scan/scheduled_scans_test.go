package scan

import (
	"testing"
	"time"
)

func TestCronNext(t *testing.T) {
	after := time.Date(2026, 7, 11, 10, 1, 30, 0, time.UTC)
	next, err := CronNext("*/15 * * * *", after)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 7, 11, 10, 15, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("got %v want %v", next, want)
	}
}
func TestCronValidationRejectsMalformed(t *testing.T) {
	if ValidateCron("every minute") == nil {
		t.Fatal("expected malformed cron rejection")
	}
}
