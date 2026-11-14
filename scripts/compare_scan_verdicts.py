"""Compare same-source finding fingerprints and prepare bounded manual review.

No model calls, finding mutations, suppression or inferred ground truth.
Example: python scripts/compare_scan_verdicts.py OLD_TASK NEW_TASK --output report.json
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from analyze_scan_warnings import array_items
from scan_experiment_conditions import compare_conditions, factorial_plan

PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TRANSITION_PRIORITY = {"confirmed->rejected": 0, "needs_review->rejected": 1, "rejected->confirmed": 2}
FAILURE_MARKERS = ("evidence_closure_incomplete", "automated_verification_incomplete", "analyzer_output_missing",
                   "analyzer_request_failed", "independent_confirmation_evidence_incomplete", "confirmer_request_failed",
                   "confirmer_invalid_output", "confirmer_parallel_failed", "confirmer_output_missing", "confirmer_budget_deferred")


def decode(value, fallback):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return fallback
    return value if value is not None else fallback


def compact_finding(f):
    metadata = decode(f.get("finding_metadata"), {})
    trace = metadata.get("evidence_recovery") or {}
    steps = trace.get("steps") or []
    last = steps[-1] if steps else {}
    contract = metadata.get("evidence_contract") or {}
    flags = []
    if f.get("verification_status") in {"rejected", "confirmed"} and contract.get("action") == "review":
        flags.append("final_verdict_with_review_contract; inspect later cache/review overrides before accepting this transition")
    missing = decode(f.get("missing_evidence"), [f.get("missing_evidence")] if f.get("missing_evidence") else [])
    marked = any(str(v).lower().replace("-", "_").replace(" ", "_").startswith(FAILURE_MARKERS) for v in missing)
    return dict(id=f.get("id"), fingerprint=f.get("fingerprint"), file_path=f.get("file_path"),
                line=f.get("line_number"), cwe=f.get("cwe"), rule=f.get("matched_rule_code"),
                title=f.get("title"), severity=f.get("severity"), status=f.get("verification_status"),
                finding_status=f.get("status"), verification_method=f.get("verification_method"),
                contract_action=contract.get("action"), contract_reason=contract.get("reason"), consistency_flags=flags,
                verification_reason=str(f.get("verification_reason") or "")[:1800],
                code_snippet=str(f.get("code_snippet") or "")[:2500],
                missing_evidence=missing, stop_reason=trace.get("stop_reason"),
                blocked=bool(trace.get("blocked")), automated_failure=bool(trace.get("blocked") or marked),
                last_round=last.get("round"), last_added=last.get("added_references", 0),
                last_requests=last.get("request_statuses") or [],
                review_status="not_reviewed")


def load_findings(path):
    index = defaultdict(list)
    missing, states = [], Counter()
    for f in array_items(path):
        row = compact_finding(f)
        states[row["status"]] += 1
        key = str(row["fingerprint"] or "").strip()
        if key:
            index[key].append(row)
        else:
            missing.append(row)
    return index, missing, dict(states)


def identity_guard(row):
    # Do not case-fold paths or use fuzzy line/title matching to force a pair.
    return (str(row["file_path"] or "").replace("\\", "/"), row["cwe"], row["rule"])


def compare_findings(before, after, sample_limit=30):
    a, missing_a, states_a = load_findings(before)
    b, missing_b, states_b = load_findings(after)
    transitions, changed, unmatched, ambiguous = Counter(), [], [], []
    pairs = 0
    for fingerprint in sorted(a.keys() | b.keys()):
        left, right = a.get(fingerprint, []), b.get(fingerprint, [])
        if len(left) > 1 or len(right) > 1:
            ambiguous.append(dict(fingerprint=fingerprint, before_ids=[f["id"] for f in left], after_ids=[f["id"] for f in right], reason="duplicate_fingerprint"))
        elif not left or not right:
            unmatched.append(dict(fingerprint=fingerprint, kind="new" if right else "absent", finding=(right or left)[0], interpretation="not a verdict transition or proof of resolution"))
        elif identity_guard(left[0]) != identity_guard(right[0]):
            ambiguous.append(dict(fingerprint=fingerprint, before_ids=[left[0]["id"]], after_ids=[right[0]["id"]], reason="fingerprint_identity_conflict"))
        else:
            pairs += 1
            transition = f"{left[0]['status']}->{right[0]['status']}"
            transitions[transition] += 1
            if left[0]["status"] != right[0]["status"]:
                severity = min((left[0]["severity"], right[0]["severity"]), key=lambda s: PRIORITY.get(s, 2))
                changed.append(dict(fingerprint=fingerprint, transition=transition, severity=severity,
                                    before=left[0], after=right[0], review_status="not_reviewed"))
    changed.sort(key=lambda r: (PRIORITY.get(r["severity"], 2), TRANSITION_PRIORITY.get(r["transition"], 3), r["fingerprint"]))
    # Stratify first so a large high-risk bucket cannot hide reversed confirmations.
    selected = []
    for transition in TRANSITION_PRIORITY:
        selected.extend(next(([r] for r in changed if r["transition"] == transition), []))
    selected = selected[:sample_limit]
    selected_ids = {r["fingerprint"] for r in selected}
    for row in changed:
        if len(selected) >= sample_limit:
            break
        if row["fingerprint"] not in selected_ids:
            selected.append(row)
    return dict(states_before=states_a, states_after=states_b, matched_unique_pairs=pairs,
                transitions=dict(transitions), changed_pairs=changed, review_sample=selected,
                ambiguous=ambiguous, unmatched=unmatched, missing_fingerprint_before=missing_a,
                missing_fingerprint_after=missing_b, quality_assessment="not_assessed; samples require source-backed human review")


def compare_exports(before, after, axis="model", vary=("analyzer_model", "confirmer_model"), sample_limit=30):
    a = json.loads((before / "task_summary.json").read_text(encoding="utf-8-sig"))
    b = json.loads((after / "task_summary.json").read_text(encoding="utf-8-sig"))
    gate = compare_conditions(a, b, axis, vary)
    result = dict(policy="same-source-verdict-review-v1", before_export=str(before), after_export=str(after),
                  before_task=a["id"], after_task=b["id"], conditions=gate, experiment_plan=factorial_plan(a, b, vary))
    if not gate["matching_source"]:
        result["verdict_comparison"] = {"available": False, "reason": "distinct tasks of the same project and exact source fingerprint are required"}
    else:
        result["verdict_comparison"] = dict(available=True, **compare_findings(before / "findings.json", after / "findings.json", sample_limit))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--axis", choices=("model", "engine", "repeat"), default="model")
    parser.add_argument("--vary", nargs="+", default=["analyzer_model", "confirmer_model"])
    parser.add_argument("--sample-limit", type=int, default=30)
    args = parser.parse_args()
    if args.sample_limit < 3:
        parser.error("sample-limit must be at least 3 for transition-stratified review")
    result = compare_exports(args.before, args.after, args.axis, args.vary, args.sample_limit)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "controlled": result["conditions"]["controlled"],
                      "matched_pairs": result["verdict_comparison"].get("matched_unique_pairs", 0)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
