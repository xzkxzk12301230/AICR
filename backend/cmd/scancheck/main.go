// Command scancheck reads scan export bundles offline.
//
//	scancheck health -export <task dir> [-previous <task dir>] [-json]
//	    Builds the scan health report (the same one a scan stores when it
//	    finishes) and compares it with the same project's previous scan.
//
//	scancheck replay -export <task dir> -source <upload root> [-config <json>] [-json]
//	    Replays every lookup the scan's models asked for against the current
//	    resolver over the uploaded source and checks the lookup invariants.
//	    Run it with a new build before deploying: a lookup defect shows up
//	    here instead of in the next scan.
//
// A task dir is one project directory of an export bundle (task_summary.json,
// findings.json, agent_checkpoints.json, agent_events.json).
//
// Exit codes: 0 ok, 1 replay violations (or -fail-on-alerts with alerts at
// that level), 2 input error.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/aicr/platform/internal/services/scan"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: scancheck health|replay [flags]; see -h of each subcommand")
		return 2
	}
	switch args[0] {
	case "health":
		return runHealth(args[1:], stdout, stderr)
	case "replay":
		return runReplay(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown subcommand %q: use health or replay\n", args[0])
	return 2
}

func runHealth(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("health", flag.ContinueOnError)
	flags.SetOutput(stderr)
	exportDir := flags.String("export", "", "task directory of a scan export bundle")
	previousDir := flags.String("previous", "", "the same project's previous task directory (optional)")
	asJSON := flags.Bool("json", false, "print the report as JSON instead of Markdown")
	failOn := flags.String("fail-on-alerts", "", "exit 1 when an alert at this level exists: high | medium | info")
	if err := flags.Parse(args); err != nil || *exportDir == "" {
		if err == nil {
			fmt.Fprintln(stderr, "health: -export is required")
		}
		return 2
	}
	current, err := scan.LoadScanExport(*exportDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var previous *scan.ScanHealthInput
	if *previousDir != "" {
		input, err := scan.LoadScanExport(*previousDir)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		previous = &input
	}
	report := scan.BuildScanHealthReport(current, previous)
	if *asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(report)
	} else {
		fmt.Fprint(stdout, report.Markdown)
	}
	rank := map[string]int{"info": 1, "medium": 2, "high": 3}
	if threshold := rank[*failOn]; threshold > 0 {
		for _, alert := range report.Alerts {
			if rank[alert.Level] >= threshold {
				return 1
			}
		}
	}
	return 0
}

func runReplay(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("replay", flag.ContinueOnError)
	flags.SetOutput(stderr)
	exportDir := flags.String("export", "", "task directory of a scan export bundle")
	sourceDir := flags.String("source", "", "the uploaded source root the scan read (request paths are relative to it)")
	verifySource := flags.Bool("verify-source", false, "require the selected source to match the exported repository fingerprint")
	config := flags.String("config", "", "scan selection config JSON (default: the task's own config)")
	perKind := flags.Int("examples", 10, "examples printed per violation kind")
	asJSON := flags.Bool("json", false, "print violations as JSON")
	if err := flags.Parse(args); err != nil || *exportDir == "" || *sourceDir == "" {
		if err == nil {
			fmt.Fprintln(stderr, "replay: -export and -source are required")
		}
		return 2
	}
	taskConfig, lookups, err := scan.LoadReplayLookups(*exportDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	selection := *config
	if selection == "" {
		selection = taskConfig
	}
	files, err := scan.ReplaySourceFiles(*sourceDir, selection)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *verifySource {
		if err := scan.VerifyReplaySource(*exportDir, *sourceDir, files); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	replay := scan.ReplayLookupSummary(context.Background(), *sourceDir, files, lookups, selection)
	if *asJSON {
		replay.Results = nil
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(replay)
	} else {
		fmt.Fprint(stdout, scan.FormatLookupReplay(replay, *perKind))
	}
	if len(replay.Violations) > 0 {
		return 1
	}
	return 0
}
