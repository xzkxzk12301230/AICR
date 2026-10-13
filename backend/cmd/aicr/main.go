// Command aicr runs an AICR scan from a CI pipeline and applies a quality
// gate.
//
//	aicr scan --server https://aicr.example.com --token $AICR_TOKEN --project <uuid> \
//	    --diff origin/main --fail-on high --baseline latest --new-only \
//	    --sarif-out aicr.sarif --github-pr-comment
//
//	aicr gate --scan <scan-id> --fail-on critical
//
// Exit codes: 0 gate passed, 1 gate failed, 2 usage/server/timeout error.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	exitPassed = 0
	exitFailed = 1
	exitError  = 2
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	server, token, project, scanType, diffBase, scanID string
	timeout, poll                                      time.Duration
	gate                                               gateOptions
	sarifOut, jsonOut                                  string
	githubAnnotations, githubComment, githubSARIF      bool
	gitlabComment                                      bool
	pull, mergeRequest                                 int
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "scan" && args[0] != "gate") {
		fmt.Fprintln(stderr, "usage: aicr scan|gate [flags]  (aicr scan -h for flags)")
		return exitError
	}
	command := args[0]
	flags := flag.NewFlagSet("aicr "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var o options
	flags.StringVar(&o.server, "server", os.Getenv("AICR_SERVER"), "AICR base URL (AICR_SERVER)")
	flags.StringVar(&o.token, "token", os.Getenv("AICR_TOKEN"), "API token with scan:trigger, scan:read and finding:read (AICR_TOKEN)")
	flags.StringVar(&o.project, "project", os.Getenv("AICR_PROJECT"), "project id (AICR_PROJECT)")
	flags.StringVar(&o.scanType, "scan-type", "", "full | quick | agent | incremental (default: incremental with --diff, else full)")
	flags.StringVar(&o.diffBase, "diff", "", "git ref to diff against (e.g. origin/main); sends the changed files for an incremental scan")
	flags.StringVar(&o.scanID, "scan", "", "existing scan id (gate command)")
	flags.DurationVar(&o.timeout, "timeout", 2*time.Hour, "maximum time to wait for the scan")
	flags.DurationVar(&o.poll, "poll", 15*time.Second, "status polling interval")
	flags.StringVar(&o.gate.FailOn, "fail-on", "high", "fail when a finding at or above this severity remains: critical | high | medium | low | none")
	flags.StringVar(&o.gate.Tiers, "tiers", "confirmed,likely", "confidence tiers that count")
	flags.StringVar(&o.gate.Baseline, "baseline", "", "baseline scan: latest (last finished full scan) or a scan id")
	flags.BoolVar(&o.gate.NewOnly, "new-only", false, "only findings absent from the baseline block the gate")
	flags.IntVar(&o.gate.MaxBlocking, "max-blocking", 0, "number of blocking findings tolerated")
	flags.StringVar(&o.sarifOut, "sarif-out", "", "write the SARIF report to this file")
	flags.StringVar(&o.jsonOut, "json-out", "", "write the gate result JSON to this file")
	flags.BoolVar(&o.githubAnnotations, "github-annotations", os.Getenv("GITHUB_ACTIONS") == "true", "print GitHub Actions annotations for blocking findings")
	flags.BoolVar(&o.githubComment, "github-pr-comment", false, "upsert a summary comment and inline review comments on the pull request")
	flags.BoolVar(&o.githubSARIF, "github-upload-sarif", false, "upload the SARIF report to GitHub code scanning")
	flags.BoolVar(&o.gitlabComment, "gitlab-mr-comment", false, "upsert a summary note and inline discussions on the merge request")
	flags.IntVar(&o.pull, "pr", 0, "pull request number (default: from the GitHub event)")
	flags.IntVar(&o.mergeRequest, "mr", 0, "merge request IID (default: CI_MERGE_REQUEST_IID)")
	if err := flags.Parse(args[1:]); err != nil {
		return exitError
	}
	if o.server == "" || o.token == "" {
		fmt.Fprintln(stderr, "aicr: --server and --token (or AICR_SERVER / AICR_TOKEN) are required")
		return exitError
	}
	client := newAICRClient(o.server, o.token)
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	var changed []string
	scanID := o.scanID
	if command == "scan" {
		if o.project == "" {
			fmt.Fprintln(stderr, "aicr: --project (or AICR_PROJECT) is required")
			return exitError
		}
		request := triggerRequest{ProjectID: o.project, ScanType: o.scanType}
		if o.diffBase != "" {
			diff, err := gitDiff(".", o.diffBase)
			if err != nil {
				fmt.Fprintf(stderr, "aicr: %v\n", err)
				return exitError
			}
			changed = diff.files
			request.ChangedFiles, request.BaseRef, request.BaseSHA, request.HeadSHA = diff.files, o.diffBase, diff.base, diff.head
			request.HeadRef = firstNonEmpty(os.Getenv("GITHUB_HEAD_REF"), os.Getenv("CI_COMMIT_REF_NAME"))
			if request.ScanType == "" {
				request.ScanType = "incremental"
			}
			if len(diff.files) == 0 {
				fmt.Fprintf(stdout, "aicr: no files changed against %s; nothing to scan\n", o.diffBase)
				return exitPassed
			}
		}
		if request.ScanType == "" {
			request.ScanType = "full"
		}
		var err error
		scanID, err = client.trigger(ctx, request)
		if err != nil {
			fmt.Fprintf(stderr, "aicr: trigger scan: %v\n", err)
			return exitError
		}
		fmt.Fprintf(stdout, "aicr: scan %s started (%s, %d changed files)\n", scanID, request.ScanType, len(request.ChangedFiles))
	} else if scanID == "" {
		fmt.Fprintln(stderr, "aicr: gate needs --scan")
		return exitError
	}

	last := ""
	status, err := client.wait(ctx, scanID, o.poll, func(s scanStatus) {
		if s.Status != last {
			fmt.Fprintf(stdout, "aicr: scan %s %s\n", short(scanID), s.Status)
			last = s.Status
		}
	})
	if err != nil {
		fmt.Fprintf(stderr, "aicr: %v\n", err)
		return exitError
	}
	if status.Status == "failed" || status.Status == "cancelled" {
		fmt.Fprintf(stderr, "aicr: scan %s %s: %s\n", scanID, status.Status, status.Error)
		return exitError
	}
	gate, err := client.gate(ctx, scanID, o.gate)
	if err != nil {
		fmt.Fprintf(stderr, "aicr: quality gate: %v\n", err)
		return exitError
	}
	summary := renderSummary(scanID, status, gate, o.server)
	fmt.Fprintln(stdout, summary)
	if o.githubAnnotations {
		githubAnnotations(stdout, gate)
	}
	if o.jsonOut != "" {
		raw, _ := json.MarshalIndent(gate, "", "  ")
		if err := os.WriteFile(o.jsonOut, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "aicr: write %s: %v\n", o.jsonOut, err)
			return exitError
		}
	}
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		appendFile(path, summary)
	}
	changedSet := map[string]bool{}
	for _, file := range changed {
		changedSet[filepath.ToSlash(file)] = true
	}
	var sarif []byte
	if o.sarifOut != "" || o.githubSARIF {
		if sarif, err = client.sarif(ctx, scanID); err != nil {
			fmt.Fprintf(stderr, "aicr: download SARIF: %v\n", err)
			return exitError
		}
		if o.sarifOut != "" {
			if err := os.WriteFile(o.sarifOut, sarif, 0o644); err != nil {
				fmt.Fprintf(stderr, "aicr: write %s: %v\n", o.sarifOut, err)
				return exitError
			}
		}
	}
	// Review integrations report problems but never change the gate outcome.
	if o.githubComment || o.githubSARIF {
		github, err := githubFromEnvironment(o.pull)
		if err != nil {
			fmt.Fprintf(stderr, "aicr: GitHub: %v\n", err)
		} else {
			if o.githubComment {
				if err := postGitHubReview(ctx, github, summary, gate, changedSet, stderr); err != nil {
					fmt.Fprintf(stderr, "aicr: GitHub review: %v\n", err)
				}
			}
			if o.githubSARIF {
				if err := uploadGitHubSARIF(ctx, github, sarif); err != nil {
					fmt.Fprintf(stderr, "aicr: GitHub SARIF upload: %v\n", err)
				}
			}
		}
	}
	if o.gitlabComment {
		gitlab, err := gitlabFromEnvironment(o.mergeRequest)
		if err != nil {
			fmt.Fprintf(stderr, "aicr: GitLab: %v\n", err)
		} else if err := postGitLabReview(ctx, gitlab, summary, gate, changedSet, stderr); err != nil {
			fmt.Fprintf(stderr, "aicr: GitLab review: %v\n", err)
		}
	}
	if !gate.Passed {
		return exitFailed
	}
	return exitPassed
}

type diffResult struct {
	base, head string
	files      []string
}

// gitDiff lists files changed on HEAD since its merge base with ref.
func gitDiff(dir, ref string) (diffResult, error) {
	git := func(args ...string) (string, error) {
		command := exec.Command("git", args...)
		command.Dir = dir
		output, err := command.Output()
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(string(exitErr.Stderr)))
			}
			return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(output)), nil
	}
	head, err := git("rev-parse", "HEAD")
	if err != nil {
		return diffResult{}, err
	}
	base, err := git("merge-base", ref, "HEAD")
	if err != nil {
		return diffResult{}, fmt.Errorf("%v (fetch the base branch with enough history, e.g. fetch-depth: 0)", err)
	}
	output, err := git("diff", "--name-only", "--diff-filter=ACMR", base, head)
	if err != nil {
		return diffResult{}, err
	}
	result := diffResult{base: base, head: head}
	for _, line := range strings.Split(output, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			result.files = append(result.files, filepath.ToSlash(line))
		}
	}
	return result, nil
}

func appendFile(path, text string) {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer file.Close()
	_, _ = file.WriteString(text + "\n")
}
