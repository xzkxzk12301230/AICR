#!/usr/bin/env bash
# Regression gate for prompt/rule/verdict changes.
#
# 1. Scan the labeled corpus (e.g. OWASP Benchmark) with the CURRENT build and
#    export the task (findings.json). To make reruns reproducible and cheap,
#    run the backend with:
#       AICR_LLM_REPLAY_MODE=record_missing AICR_LLM_REPLAY_DIR=/data/llm-replay
#    (use "replay" to forbid any live provider call).
# 2. First run: produce the baseline
#       scripts/eval-gate.sh labels.csv export/findings.json baseline.json
# 3. After a change: compare against it (exit 1 on regression)
#       scripts/eval-gate.sh labels.csv export/findings.json baseline.json --check
set -euo pipefail
if [ "$#" -lt 3 ]; then
  echo "usage: $0 <labels> <findings.json> <baseline.json> [--check] [evalgate flags...]" >&2
  exit 2
fi
labels="$1"; findings="$2"; baseline="$3"; shift 3
cd "$(dirname "$0")/../backend"
if [ "${1:-}" = "--check" ]; then
  shift
  go run ./cmd/evalgate -labels "$labels" -findings "$findings" -baseline "$baseline" -out "${baseline%.json}.current.json" "$@"
else
  go run ./cmd/evalgate -labels "$labels" -findings "$findings" -out "$baseline" "$@"
fi
