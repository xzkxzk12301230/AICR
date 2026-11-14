package sandbox

import (
	"context"
	"strings"
	"sync"
	"time"
)

type ToolJob struct {
	Tool string
	// Target identifies the scan target this job was queued for. Together with
	// Tool it forms the resume key of a persisted tool result.
	Target  string
	Execute func() ToolScanResult
}

// A bounded queue: slow tools occupy one lane, not the whole scan. Results
// remain in plan order regardless of completion order. Join before cleanup.
func RunToolJobs(ctx context.Context, jobs []ToolJob, workers int, observer ToolRunObserver) []ToolScanResult {
	results := make([]ToolScanResult, len(jobs))
	var next int
	var mu, observerMu sync.Mutex
	emit := func(e ToolRunEvent) {
		if observer != nil {
			observerMu.Lock()
			defer observerMu.Unlock()
			observer(e)
		}
	}
	var wg sync.WaitGroup
	for w := 0; w < min(max(1, workers), len(jobs)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				i := next
				next++
				mu.Unlock()
				if i >= len(jobs) {
					return
				}
				job := jobs[i]
				if ctx.Err() != nil {
					results[i] = ToolScanResult{Tool: job.Tool, Error: ctx.Err().Error()}
					continue
				}
				emit(ToolRunEvent{Tool: job.Tool, Target: job.Target, Status: "started", Result: ToolScanResult{Tool: job.Tool}})
				started := time.Now()
				r := job.Execute()
				if !r.Success && strings.TrimSpace(r.Error) == "" {
					r.Error = "工具未成功完成，返回的发现仅为部分结果，覆盖范围需要重查"
				}
				r.RawOutput = retainToolOutput(r.RawOutput)
				results[i] = r
				status := "completed"
				if !r.Success || strings.TrimSpace(r.Error) != "" {
					status = "failed"
				}
				emit(ToolRunEvent{Tool: job.Tool, Target: job.Target, Status: status, Result: r, Duration: time.Since(started)})
			}
		}()
	}
	wg.Wait()
	return results
}
