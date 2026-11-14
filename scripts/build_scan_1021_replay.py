"""Select bounded, unchanged failure records from the 1021 export for offline replay.

Only Java/JS/PHP/JSP source packets without credential-shaped literal assignments
are copied. Configuration packets are excluded, never redacted into fake source.
Recorded model outcomes are historical observations, not ground-truth labels.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from analyze_scan_warnings import array_items


def build(root, destination):
    cases = []
    secret = re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|private[_-]?key|access[_-]?token)\s*[:=]\s*['\"][^'\"]+['\"]")
    for folder, count in [("java-1021-10h12", 1), ("idurar-erp-crm-master-1021-10h12", 11), ("jshERP-master-1021-10h12", 12)]:
        latest = {}
        for row in array_items(root / folder / "agent_checkpoints.json"):
            if row.get("phase") != "business_chain_state":
                continue
            state = row["state_json"]
            if isinstance(state, str):
                state = json.loads(state)
            result = state.get("result", {})
            job = result.get("job_id")
            if job and (job not in latest or row["updated_at"] > latest[job]["updated_at"]):
                latest[job] = dict(row, state_json=state)
        eligible = []
        for job, row in latest.items():
            state = row["state_json"]
            result = state["result"]
            if result.get("status") == "completed" or "stage_interrupted" in result.get("gaps", []):
                continue
            refs = state.get("packet", {}).get("source_references", [])
            if not refs or len(json.dumps(state)) > 220000:
                continue
            if any(Path(r.get("file_path", "")).suffix.lower() not in {".java", ".js", ".jsx", ".ts", ".php", ".jsp"} or secret.search(r.get("code", "")) for r in refs):
                continue
            eligible.append((job, row))
        # Keep the actual cancelSerialNumber misclassification in the gate.
        eligible.sort(key=lambda item: (not any("cancelSerialNumber" in gap for gap in item[1]["state_json"]["result"].get("gaps", [])), item[0]))
        selected = eligible[:count]
        if len(selected) != count:
            raise ValueError(f"{folder}: only {len(selected)} eligible failures, expected {count}")
        for job, row in selected:
            state = row["state_json"]
            # Preserve exact source/decisions/budgets; omit unrelated saved navigation history.
            subset = {key: state[key] for key in ("policy", "source_fingerprint", "packet", "working", "result") if key in state}
            digest = hashlib.sha256(json.dumps(subset, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            cases.append({"id": job, "task_id": row["task_id"], "checkpoint_id": row["id"], "export": folder, "updated_at": row["updated_at"], "payload_sha256": digest, "state": subset})
    candidates = []
    wanted = {"2fa68efd-be02-405d-8877-ef63bd688a88": "taint", "0b7779e5-c444-4f88-a18d-f4d029beb848": "taint", "85209f4b-b953-4e0c-8ee7-7c6f5b9b28c5": "intrinsic"}
    for folder in ("java-1021-10h12", "idurar-erp-crm-master-1021-10h12"):
        for row in array_items(root / folder / "findings.json"):
            if row.get("id") not in wanted:
                continue
            identity = {key: row.get(key) for key in ("file_path", "line_number", "cwe", "title", "category", "vulnerability_type", "dimension", "scanner", "tags")}
            item = {"finding_id": row["id"], "task_id": row["scan_task_id"], "expected_contract": wanted[row["id"]], "finding": identity, "original_status": row["verification_status"]}
            # The .env case tests classification only; never copy configuration values.
            if row["cwe"] != "CWE-798":
                item["finding"]["repository_evidence"] = row["finding_metadata"]["repository_semantics"]
                item["original_chain_nodes"] = row["chain_nodes"]
                item["original_recovery"] = row["finding_metadata"].get("evidence_recovery")
            candidates.append(item)
    if len(candidates) != 3:
        raise ValueError("Missing representative candidate records")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps({"version": 1, "source": root.name, "cases": cases, "candidates": candidates}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"cases": len(cases), "bytes": destination.stat().st_size, "output": str(destination)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("export", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.export, args.output)
