// modelprobe runs a bounded, paired first-response model experiment. Dry-run
// is the default. Credentials come from the environment, never the plan file.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/aicr/platform/internal/services/ai"
)

func main() { os.Exit(run()) }

func run() int {
	planPath := flag.String("plan", "", "frozen probe JSON from scan_audit_workbench.py probe")
	outDir := flag.String("out", "", "new experiment directory; never overwrite an existing run")
	execute := flag.Bool("execute", false, "send the bounded requests to the configured model provider")
	provider := flag.String("provider", "sec_llm", "sec_llm or openai")
	timeout := flag.Int("timeout", 300, "per request timeout seconds")
	ceiling := flag.Int64("max-reserved-tokens", 2000000, "refuse estimated input plus maximum output reservations above this ceiling")
	flag.Parse()
	if *planPath == "" || *outDir == "" || *timeout < 1 || *timeout > ai.MaxLLMRequestTimeoutSeconds {
		fmt.Fprintf(os.Stderr, "-plan, -out and timeout 1..%d required\n", ai.MaxLLMRequestTimeoutSeconds)
		return 2
	}
	raw, err := os.ReadFile(*planPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var plan ai.ModelProbePlan
	if err = json.Unmarshal(raw, &plan); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	prepared, err := ai.PrepareModelProbe(plan)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if prepared.MaxReservedTokens > *ceiling {
		fmt.Fprintf(os.Stderr, "probe reserved estimate %d exceeds ceiling %d; reduce the sample or set an explicit -max-reserved-tokens\n", prepared.MaxReservedTokens, *ceiling)
		return 2
	}
	runtime := ai.RuntimeConfig{Provider: *provider, BaseURL: os.Getenv("AICR_PROBE_BASE_URL"), APIKey: os.Getenv("AICR_PROBE_API_KEY"), Timeout: *timeout}
	if *execute {
		u, e := url.Parse(runtime.BaseURL)
		if e != nil || u == nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") || runtime.APIKey == "" {
			fmt.Fprintln(os.Stderr, "set AICR_PROBE_BASE_URL (HTTP(S), no embedded credentials/query) and AICR_PROBE_API_KEY in the process environment")
			return 2
		}
		if *provider != "sec_llm" && *provider != "openai" {
			fmt.Fprintln(os.Stderr, "unsupported provider")
			return 2
		}
	}
	if err = os.Mkdir(*outDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	write := func(name string, v interface{}) error {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			return e
		}
		return os.WriteFile(filepath.Join(*outDir, name), append(b, '\n'), 0o600)
	}
	executableHash := "unavailable"
	if exe, e := os.Executable(); e == nil {
		if f, e := os.Open(exe); e == nil {
			h := sha256.New()
			if _, e = io.Copy(h, f); e == nil {
				executableHash = fmt.Sprintf("%x", h.Sum(nil))
			}
			f.Close()
		}
	}
	manifest := map[string]interface{}{"policy": "frozen-verification-probe-v2", "status": "prepared_not_executed", "prepared": prepared,
		"binary_sha256": executableHash, "provider": *provider, "endpoint_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(runtime.BaseURL))),
		"runtime": map[string]interface{}{"temperature": 0, "top_p": 1, "concurrency": 1, "timeout_seconds": *timeout, "stream": true, "cache": "host_disabled; provider_cache_uncontrolled", "retry": "disabled", "output_recovery": "disabled"},
		"quality": "not_assessed; response completeness and guarded verdicts are not ground truth or full-scan accuracy"}
	if err = write("manifest.json", manifest); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	// Save exactly the redacted prompts sent to both arms for later inspection.
	if err = write("prompts.json", prepared.Messages); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Printf("cases=%d requests=%d reserved_token_estimate=%d execute=%t\n", len(plan.Cases), prepared.Requests, prepared.MaxReservedTokens, *execute)
	if !*execute {
		return 0
	}
	observations, err := os.OpenFile(filepath.Join(*outDir, "observations.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer observations.Close()
	usage, err := os.OpenFile(filepath.Join(*outDir, "usage.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer usage.Close()
	ai.SetLLMUsageRecorder(func(u ai.LLMTokenUsage) error { return json.NewEncoder(usage).Encode(u) })
	defer ai.SetLLMUsageRecorder(nil)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	started := time.Now().UTC()
	completed := 0
	manifest["status"], manifest["started_at"] = "running", started
	if err = write("manifest.json", manifest); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	err = ai.RunModelProbe(ctx, prepared, runtime, func(o ai.ModelProbeObservation) error {
		if e := json.NewEncoder(observations).Encode(o); e != nil {
			return e
		}
		if e := observations.Sync(); e != nil {
			return e
		}
		completed++
		fmt.Printf("%d/%d stage=%s arm=%s outcome=%s\n", completed, prepared.Requests, o.Stage, o.Arm, o.Outcome)
		return nil
	})
	manifest["status"], manifest["completed_requests"], manifest["completed_at"] = "completed", completed, time.Now().UTC()
	if err != nil {
		manifest["status"] = "interrupted_or_failed"
		fmt.Fprintln(os.Stderr, err)
	}
	if e := write("manifest.json", manifest); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 2
	}
	if err != nil {
		return 1
	}
	return 0
}
