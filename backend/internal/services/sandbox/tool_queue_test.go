package sandbox

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTruffleHogTimeoutAndSelectedScope(t *testing.T) {
	t.Setenv("AICR_TRUFFLEHOG_SCAN_HISTORY", "")
	t.Setenv("AICR_TRUFFLEHOG_TIMEOUT_SECONDS", "")
	if TruffleHogTimeoutSeconds(0, 3600) != 600 || TruffleHogTimeoutSeconds(0, 120) != 120 || TruffleHogTimeoutSeconds(900, 3600) != 900 {
		t.Fatal("incorrect timeout")
	}
	t.Setenv("AICR_TRUFFLEHOG_TIMEOUT_SECONDS", "1500")
	if TruffleHogTimeoutSeconds(0, 3600) != 1500 {
		t.Fatal("operator override ignored")
	}
	if strings.Contains(truffleHogCommand("."), "trufflehog git") || !strings.Contains(truffleHogCommand("."), "--no-verification") {
		t.Fatal("current-source offline scan unexpectedly expanded")
	}
	t.Setenv("AICR_TRUFFLEHOG_SCAN_HISTORY", "true")
	if strings.Contains(truffleHogCommand("src/main.go"), "trufflehog git") || !strings.Contains(truffleHogCommand("."), "trufflehog git") {
		t.Fatal("targeted scan expanded to entire git history")
	}
}

func TestToolQueueSlowJobDoesNotBlockOtherLane(t *testing.T) {
	release, fastDone := make(chan struct{}), make(chan struct{})
	var active, peak atomic.Int32
	work := func(name string, slow bool) ToolJob {
		return ToolJob{Tool: name, Execute: func() ToolScanResult {
			n := active.Add(1)
			defer active.Add(-1)
			for p := peak.Load(); n > p; p = peak.Load() {
				if peak.CompareAndSwap(p, n) {
					break
				}
			}
			if slow {
				<-release
			} else if name == "third" {
				close(fastDone)
			}
			return ToolScanResult{Tool: name, Success: true}
		}}
	}
	done := make(chan []ToolScanResult, 1)
	go func() {
		done <- RunToolJobs(context.Background(), []ToolJob{work("slow", true), work("second", false), work("third", false)}, 2, nil)
	}()
	select {
	case <-fastDone:
	case <-time.After(3 * time.Second):
		close(release)
		<-done
		t.Fatal("slow tool blocked independent jobs")
	}
	close(release)
	out := <-done
	if peak.Load() > 2 || len(out) != 3 || out[0].Tool != "slow" || out[2].Tool != "third" {
		t.Fatalf("bound/order lost: %+v peak=%d", out, peak.Load())
	}
}

func TestToolQueueCancellationDoesNotStartPendingJobs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	out := RunToolJobs(ctx, []ToolJob{{Tool: "unused", Execute: func() ToolScanResult { called = true; return ToolScanResult{Success: true} }}}, 2, nil)
	if called || len(out) != 1 || out[0].Success || out[0].Error == "" {
		t.Fatalf("cancellation lost: %+v", out)
	}
}

func TestToolQueueJoinsCancelledInflightJob(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	pendingRan := false
	done := make(chan []ToolScanResult, 1)
	go func() {
		done <- RunToolJobs(ctx, []ToolJob{
			{Tool: "active", Execute: func() ToolScanResult {
				close(started)
				<-ctx.Done()
				return ToolScanResult{Tool: "active", Error: ctx.Err().Error(), Findings: []ToolFinding{{RuleID: "partial"}}}
			}},
			{Tool: "pending", Execute: func() ToolScanResult { pendingRan = true; return ToolScanResult{Success: true} }},
		}, 1, nil)
	}()
	<-started
	cancel()
	select {
	case result := <-done:
		if pendingRan || len(result[0].Findings) != 1 || result[1].Error == "" {
			t.Fatal("cancelled work was not safely joined")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker failed to join")
	}
}

func TestToolQueuePreservesPartialFailure(t *testing.T) {
	out := RunToolJobs(context.Background(), []ToolJob{{Tool: "partial", Execute: func() ToolScanResult {
		return ToolScanResult{Tool: "partial", Findings: []ToolFinding{{RuleID: "one"}}, Success: false}
	}}}, 2, nil)
	if out[0].Success || out[0].Error == "" || len(out[0].Findings) != 1 {
		t.Fatal("partial failure discarded or treated as complete")
	}
}
