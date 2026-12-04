// Command evalgate evaluates exported scan findings against a labeled corpus
// and fails when recall/precision regress relative to a stored baseline.
//
//	evalgate -labels expectedresults-1.2.csv -findings export/findings.json \
//	         -baseline baseline.json -out current.json
//
// Exit codes: 0 gate passed (or no baseline), 1 regression, 2 input error.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/scan"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("evalgate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	labelsPath := flags.String("labels", "", "labeled corpus: OWASP Benchmark expectedresults CSV, fix-pair JSON or audit labels JSON/CSV")
	labelsFormat := flags.String("labels-format", "auto", "auto | owasp_benchmark_csv | fix_pairs_json | audit_labels")
	findingsPath := flags.String("findings", "", "exported findings.json (JSON array or {\"findings\": [...]})")
	repeatPath := flags.String("repeat-findings", "", "optional second export of the same commit and labels; adds run-to-run stability metrics")
	taskPath := flags.String("task", "", "optional task_summary.json for source-revision applicability")
	revision := flags.String("revision", "", "git revision of the scanned source (when -task is not given)")
	pathPrefix := flags.String("path-prefix", "", "OWASP Benchmark test-code directory override")
	baselinePath := flags.String("baseline", "", "baseline metrics JSON from a previous evalgate run")
	outPath := flags.String("out", "", "write current metrics JSON here (use as the next baseline)")
	defaults := scan.DefaultBenchmarkGateThresholds()
	maxConfirmedDrop := flags.Float64("max-confirmed-recall-drop", defaults.MaxConfirmedRecallDrop, "allowed absolute drop of confirmed recall")
	maxCandidateDrop := flags.Float64("max-candidate-recall-drop", defaults.MaxCandidateRecallDrop, "allowed absolute drop of candidate recall")
	maxPrecisionDrop := flags.Float64("max-precision-drop", defaults.MaxPrecisionDrop, "allowed absolute drop of labeled precision")
	maxTaxonomyDrop := flags.Float64("max-taxonomy-recall-drop", defaults.MaxTaxonomyRecallDrop, "allowed absolute drop of a category's confirmed recall")
	minTaxonomyCases := flags.Int("min-taxonomy-cases", defaults.MinTaxonomyCases, "only gate categories with at least this many positives")
	maxNewNegatives := flags.Int("max-new-confirmed-negatives", defaults.MaxNewConfirmedNegatives, "allowed increase of labeled negatives that are formally reported")
	maxPendingIncrease := flags.Float64("max-pending-rate-increase", defaults.MaxPendingRateIncrease, "allowed increase of positives left pending review")
	allowDatasetChange := flags.Bool("allow-dataset-change", false, "compare even when the labeled dataset fingerprint changed")
	minStability := flags.Float64("min-stability-jaccard", defaults.MinStabilityJaccard, "minimum overlap of confirmed findings between two runs (0 disables; needs -repeat-findings)")
	maxStabilityDrop := flags.Float64("max-stability-drop", defaults.MaxStabilityDrop, "allowed absolute drop of confirmed-finding overlap versus the baseline")
	maxCostIncrease := flags.Float64("max-tokens-per-tp-increase", defaults.MaxTokensPerTPIncrease, "allowed relative increase of tokens per confirmed true positive (0 disables)")
	minChainClosureRate := flags.Float64("min-chain-closure-rate", defaults.MinChainClosureRate, "minimum business chain closure rate when chains exist (0 disables; needs -task with scan_health)")
	maxChainExecFailed := flags.Int("max-chain-execution-failed", defaults.MaxChainExecutionFailed, "maximum allowed business chain execution failures (-1 disables; needs -task with scan_health)")
	maxUnfinishedRecovery := flags.Int("max-unfinished-recovery", defaults.MaxUnfinishedRecovery, "maximum allowed unfinished evidence recovery items (-1 disables; needs -task with scan_health)")
	maxHighHealthAlerts := flags.Int("max-high-health-alerts", defaults.MaxHighHealthAlerts, "maximum allowed high-level scan health alerts (-1 disables; needs -task with scan_health)")
	maxMediumHealthAlerts := flags.Int("max-medium-health-alerts", defaults.MaxMediumHealthAlerts, "maximum allowed medium-level scan health alerts (-1 disables; needs -task with scan_health)")
	maxSecretMisapplications := flags.Int("max-secret-contract-misapplications", defaults.MaxSecretContractMisapplications, "maximum allowed non-secret CWE findings misapplied to hardcoded-secret contract (-1 disables)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *labelsPath == "" || *findingsPath == "" {
		fmt.Fprintln(stderr, "evalgate: -labels and -findings are required")
		flags.Usage()
		return 2
	}
	labelData, err := os.ReadFile(*labelsPath)
	if err != nil {
		fmt.Fprintf(stderr, "evalgate: read labels: %v\n", err)
		return 2
	}
	imported, err := scan.ParseBenchmarkImport(*labelsFormat, labelData, scan.BenchmarkImportOptions{SourceRevision: *revision, PathPrefix: *pathPrefix})
	if err != nil {
		fmt.Fprintf(stderr, "evalgate: parse labels: %v\n", err)
		return 2
	}
	for _, warning := range imported.Warnings {
		fmt.Fprintf(stderr, "evalgate: label warning: %s\n", warning)
	}
	if len(imported.Cases) == 0 {
		fmt.Fprintln(stderr, "evalgate: no usable labels")
		return 2
	}
	findings, err := loadFindings(*findingsPath)
	if err != nil {
		fmt.Fprintf(stderr, "evalgate: read findings: %v\n", err)
		return 2
	}
	task, err := loadTask(*taskPath, *revision)
	if err != nil {
		fmt.Fprintf(stderr, "evalgate: read task: %v\n", err)
		return 2
	}
	metrics := scan.EvaluateBenchmarkOffline(task, imported.Cases, findings)
	if *repeatPath != "" {
		repeat, err := loadFindings(*repeatPath)
		if err != nil {
			fmt.Fprintf(stderr, "evalgate: read repeat findings: %v\n", err)
			return 2
		}
		metrics["stability"] = scan.BenchmarkStabilityOffline(task, imported.Cases, findings, repeat)
	}
	if *outPath != "" {
		raw, _ := json.MarshalIndent(metrics, "", "  ")
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "evalgate: write metrics: %v\n", err)
			return 2
		}
	}
	printSummary(stdout, imported, len(findings), metrics)
	if *baselinePath == "" {
		fmt.Fprintln(stdout, "no baseline given: metrics recorded, gate not evaluated")
		return 0
	}
	baselineRaw, err := os.ReadFile(*baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "evalgate: read baseline: %v\n", err)
		return 2
	}
	var baseline map[string]interface{}
	if err := json.Unmarshal(baselineRaw, &baseline); err != nil {
		fmt.Fprintf(stderr, "evalgate: parse baseline: %v\n", err)
		return 2
	}
	gate := scan.EvaluateBenchmarkGate(metrics, baseline, scan.BenchmarkGateThresholds{
		MaxConfirmedRecallDrop: *maxConfirmedDrop, MaxCandidateRecallDrop: *maxCandidateDrop, MaxPrecisionDrop: *maxPrecisionDrop,
		MaxTaxonomyRecallDrop: *maxTaxonomyDrop, MinTaxonomyCases: *minTaxonomyCases, MaxNewConfirmedNegatives: *maxNewNegatives,
		MaxPendingRateIncrease: *maxPendingIncrease, AllowDatasetChange: *allowDatasetChange,
		MinStabilityJaccard: *minStability, MaxStabilityDrop: *maxStabilityDrop, MaxTokensPerTPIncrease: *maxCostIncrease,
		MinChainClosureRate: *minChainClosureRate, MaxChainExecutionFailed: *maxChainExecFailed, MaxUnfinishedRecovery: *maxUnfinishedRecovery,
		MaxHighHealthAlerts: *maxHighHealthAlerts, MaxMediumHealthAlerts: *maxMediumHealthAlerts, MaxSecretContractMisapplications: *maxSecretMisapplications,
	})
	for _, item := range gate.Improvements {
		fmt.Fprintf(stdout, "improved: %s\n", item)
	}
	for _, item := range gate.Violations {
		fmt.Fprintf(stdout, "REGRESSION: %s\n", item)
	}
	if !gate.Passed {
		fmt.Fprintln(stdout, "gate: FAILED")
		return 1
	}
	fmt.Fprintln(stdout, "gate: passed")
	return 0
}

func printSummary(w io.Writer, imported scan.BenchmarkImportResult, findings int, metrics map[string]interface{}) {
	percent := func(key string, source map[string]interface{}) string {
		if value, ok := source[key].(float64); ok {
			return fmt.Sprintf("%.2f%%", value*100)
		}
		return "n/a"
	}
	fmt.Fprintf(w, "labels=%d (%s) findings=%d\n", imported.Parsed, imported.Format, findings)
	fmt.Fprintf(w, "candidate_recall=%s confirmed_recall=%s labeled_precision=%s confirmed_negative_regressions=%v\n",
		percent("candidate_recall", metrics), percent("confirmed_recall", metrics), percent("labeled_precision", metrics), metrics["confirmed_negative_regressions"])
	if efficiency, ok := metrics["efficiency"].(map[string]interface{}); ok {
		fmt.Fprintf(w, "efficiency: confirmed_true_positives=%v tokens_per_tp=%v seconds_per_tp=%v\n",
			efficiency["confirmed_true_positives"], efficiency["tokens_per_confirmed_true_positive"], efficiency["seconds_per_confirmed_true_positive"])
	}
	if stability, ok := metrics["stability"].(map[string]interface{}); ok {
		fmt.Fprintf(w, "stability: confirmed_jaccard=%v candidate_jaccard=%v case_agreement=%v\n",
			stability["confirmed_jaccard"], stability["candidate_jaccard"], stability["case_agreement"])
	}
	if funnel, ok := metrics["funnel"].(map[string]interface{}); ok {
		fmt.Fprintf(w, "funnel: generation_recall=%s verification_loss=%s pending=%s positive_stages=%v negative_stages=%v\n",
			percent("generation_recall", funnel), percent("verification_loss_rate", funnel), percent("pending_rate", funnel),
			funnel["positive_stages"], funnel["negative_stages"])
	}
	if opHealth, ok := metrics["operational_health"].(map[string]interface{}); ok {
		fmt.Fprintf(w, "operational_health: chain_closure_rate=%s chain_total=%v chain_execution_failed=%v recovery_incomplete=%v high_alerts=%v medium_alerts=%v secret_contract_misapplications=%v\n",
			percent("business_chain_closure_rate", opHealth), opHealth["business_chain_total"],
			opHealth["business_chain_execution_failed"], opHealth["recovery_incomplete_count"],
			opHealth["high_health_alerts"], opHealth["medium_health_alerts"], opHealth["secret_contract_misapplications"])
	}
}

// loadFindings streams a possibly very large export one element at a time.
func loadFindings(path string) ([]models.Finding, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(bufio.NewReaderSize(file, 1<<20))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); ok && delim == '{' {
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			if name, _ := key.(string); name == "findings" {
				if token, err = decoder.Token(); err != nil {
					return nil, err
				}
				break
			}
			var skip json.RawMessage
			if err := decoder.Decode(&skip); err != nil {
				return nil, err
			}
		}
	}
	if delim, ok := token.(json.Delim); !ok || delim != '[' {
		return nil, errors.New("expected a JSON array of findings")
	}
	var findings []models.Finding
	for decoder.More() {
		var finding models.Finding
		if err := decoder.Decode(&finding); err != nil {
			return nil, err
		}
		// Only fields used by matching/taxonomy are needed; drop remediation text.
		finding.FixCode, finding.POC, finding.POCCode, finding.FixDescription = "", "", "", ""
		if len(finding.FunctionCode) > 64<<10 {
			finding.FunctionCode = finding.FunctionCode[:64<<10]
		}
		findings = append(findings, finding)
	}
	return findings, nil
}

func loadTask(path, revision string) (*models.ScanTask, error) {
	task := &models.ScanTask{}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, task); err != nil {
			return nil, err
		}
		return task, nil
	}
	if revision = strings.TrimSpace(revision); revision != "" {
		snapshot, _ := json.Marshal(map[string]interface{}{"source": map[string]interface{}{"repositories": []map[string]string{{"revision": revision}}}})
		task.SnapshotJSON = string(snapshot)
	}
	return task, nil
}
