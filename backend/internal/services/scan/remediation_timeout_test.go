package scan

import (
	"testing"
	"time"
)

func TestRemediationFindingTimeoutFollowsRequestTimeout(t *testing.T) {
	for seconds, want := range map[int]time.Duration{0: 5 * time.Minute, 150: 7*time.Minute + 30*time.Second, 900: 20 * time.Minute} {
		if got := remediationFindingTimeout(seconds); got != want {
			t.Errorf("request timeout %d s: finding timeout %s, want %s", seconds, got, want)
		}
	}
}
