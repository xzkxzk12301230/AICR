# Recorded 1021 failures

`failures.json` preserves 24 incomplete business-chain records and three representative candidate records from `scan-tasks-since-1021-1011`. Candidate CWE-798 is identity-only; configuration values are intentionally excluded. No replacement model answers are generated.

Regenerate from the workspace root with `python scripts/build_scan_1021_replay.py scan-tasks-since-1021-1011 backend/internal/services/ai/testdata/scan1021/failures.json`. The export folders and checkpoint IDs are retained for provenance. `payload_sha256` hashes each selected state using UTF-8 JSON with sorted keys, no extra whitespace, and unescaped non-ASCII characters.

Run `go test ./internal/services/ai ./internal/services/scan -run TestScan1021 -count=1` from `backend`. Set `AICR_SCAN1021_REPLAY_REPORT` to an output path to save replay measurements. Online closure, accuracy and latency are deliberately not inferred from offline execution.
