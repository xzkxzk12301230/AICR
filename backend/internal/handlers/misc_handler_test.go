package handlers

import "testing"

func TestParseAuditLogTimeDateRange(t *testing.T) {
	from, ok := parseAuditLogTime("2026-07-01", false)
	if !ok {
		t.Fatal("date_from was not parsed")
	}
	if from.Hour() != 0 || from.Minute() != 0 || from.Second() != 0 {
		t.Fatalf("date_from = %v, want start of day", from)
	}

	to, ok := parseAuditLogTime("2026-07-01", true)
	if !ok {
		t.Fatal("date_to was not parsed")
	}
	if to.Hour() != 23 || to.Minute() != 59 || to.Second() != 59 {
		t.Fatalf("date_to = %v, want end of day", to)
	}
}

func TestParseAIDeepReviewLimit(t *testing.T) {
	if got, err := parseAIDeepReviewLimit("1200"); err != nil || got != 1200 {
		t.Fatalf("parseAIDeepReviewLimit() = %d, %v", got, err)
	}
	for _, value := range []string{"", "0", "5001", "many"} {
		if _, err := parseAIDeepReviewLimit(value); err == nil {
			t.Fatalf("parseAIDeepReviewLimit(%q) unexpectedly succeeded", value)
		}
	}
}
