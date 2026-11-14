"""Read-only request/entry comparison. No raw source, models or upload mutations."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from analyze_scan_warnings import array_items


def decode(value):
    return json.loads(value) if isinstance(value, str) else value or {}


def stable_entry(entry):
    if not entry or not all(entry.get(k) for k in ("file_path", "name", "source_hash")):
        return None
    return json.dumps([entry[k] for k in ("file_path", "name", "source_hash")], ensure_ascii=False, separators=(",", ":"))


def navigation_targets(summary):
    targets = {}
    for call in summary.get("calls") or []:
        for target in call.get("targets") or []:
            targets.setdefault(target, None)
            if len(targets) == 65:
                return list(targets)
    return list(targets)


def legacy_entry_ids(summaries, policy, fingerprint):
    """Only a reproduced exact host job hash identifies an old entry safely."""
    identities = {}
    for entry, summary in summaries.items():
        queue, seen, ids = [entry], {entry}, []
        while queue and len(ids) < 64:
            current = queue.pop(0)
            ids.append(current)
            for target in summaries.get(current, {}).get("targets", []):
                if target not in seen and len(seen) < 65:
                    seen.add(target)
                    queue.append(target)
        raw = json.dumps([policy, fingerprint, entry, ids], ensure_ascii=False, separators=(",", ":"))
        # encoding/json HTML escaping is part of the host identity.
        for literal, escape in (("<", r"\u003c"), (">", r"\u003e"), ("&", r"\u0026"), ("\u2028", r"\u2028"), ("\u2029", r"\u2029")):
            raw = raw.replace(literal, escape)
        identities[hashlib.sha256(raw.encode()).hexdigest()] = {k: summary.get(k) for k in ("file_path", "name", "line", "source_hash", "entry_kind")}
    return identities


def diagnose(status):
    if status.get("diagnostic_code"):
        return status["diagnostic_code"]
    request, scope = status.get("request", {}), status.get("source_scope") or {}
    outside = [g.split(":", 1)[1] for g in status.get("missing", []) if g.startswith("outside_scan_selection:")]
    if outside:
        if request.get("file_path") not in outside:
            return "related_target_outside_selection"
        if scope.get("selected"):
            return "selected_path_rejected"
        return {"absent": "requested_path_absent", "present": "uploaded_path_excluded"}.get(scope.get("uploaded_state"), "selection_or_presence_unverified")
    if request.get("kind") == "callers" and status.get("status") == "not_found":
        return "historical_caller_miss_unclassified"
    return status.get("status", "unknown")


def analyze(folder):
    task = decode((folder / "task_summary.json").read_text(encoding="utf-8-sig"))
    snapshot = decode(task.get("snapshot_json"))
    latest, summaries = {}, {}
    policy = fingerprint = ""
    for seq, row in enumerate(array_items(folder / "agent_checkpoints.json")):
        phase = row.get("phase")
        if phase not in {"business_chain_state", "business_function_summaries", "business_chain_plan"}:
            continue
        state = decode(row.get("state_json"))
        if phase == "business_function_summaries":
            for s in state.get("summaries", []):
                summaries[s["id"]] = {**{k: s.get(k) for k in ("file_path", "name", "line", "source_hash", "entry_kind")}, "targets": navigation_targets(s)}
            continue
        if phase == "business_chain_plan":
            policy, fingerprint = state.get("policy"), state.get("source_fingerprint")
            continue
        result = state.get("result") or {}
        job = result.get("job_id")
        stamp = (row.get("updated_at") or row.get("created_at") or "", seq)
        if not job or job in latest and stamp < latest[job][0]:
            continue
        # Retain diagnostic data only; never accumulate packet/source text.
        latest[job] = (stamp, {k: result.get(k) for k in ("status", "entry_identity", "gaps", "source_lookup_reviews")})
    reconstructed = legacy_entry_ids(summaries, policy, fingerprint) if policy and fingerprint else {}
    records, fanout, jobs = [], [], []
    counts = Counter()
    for job, (_, result) in latest.items():
        entry = result.get("entry_identity") or reconstructed.get(job)
        entry_key = stable_entry(entry)
        jobs.append(dict(job_id=job, entry=entry, entry_key=entry_key, status=result["status"], gaps=result.get("gaps")))
        for review in result.get("source_lookup_reviews") or []:
            requests = review.get("requests") or []
            statuses = review.get("request_statuses") or []
            outside = sum(any(g.startswith("outside_scan_selection:") for g in s.get("missing", [])) for s in statuses)
            if len(requests) > 24 or outside > 12:
                fanout.append(dict(job_id=job, entry=entry, round=review.get("round"), requests=len(requests), outside_statuses=outside, host_batches=review.get("lookup_batches", [])))
            for status in statuses:
                code = diagnose(status)
                counts[code] += 1
                records.append(dict(job_id=job, entry_key=entry_key, round=review.get("round"), diagnostic=code,
                                    **{k: status.get(k) for k in ("request", "status", "missing", "source_scope", "actual_targets", "declaration_targets")}))
    return dict(policy="lookup-entry-comparison-v1", task=task.get("id"), project=task.get("project_id"), source=snapshot.get("source"),
                counting_basis="one latest checkpoint per job; all its lookup rounds; request occurrences, not independent tasks; candidate recovery excluded",
                jobs=jobs, entry_identity_available=sum(j["entry_key"] is not None for j in jobs),
                diagnostics=dict(counts), fanout_rounds=fanout, requests=records,
                limitations=["Legacy entries matched only by reproduced job hash; fragmented or incomplete summaries can leave entries unmatched.", "A missing static caller or requested path does not prove absence of runtime behavior or security controls."])


def compare(before, after):
    def keyed(report):
        result = {}
        for r in report["requests"]:
            if r["entry_key"]:
                result[(r["entry_key"], json.dumps(r["request"], sort_keys=True, ensure_ascii=False))] = r
        return result
    left, right = keyed(before), keyed(after)
    changes = []
    for key in sorted(left.keys() & right.keys()):
        a, b = left[key], right[key]
        if (a["status"], a["diagnostic"]) != (b["status"], b["diagnostic"]):
            changes.append(dict(entry_identity=json.loads(key[0]), request=a["request"], before=a, after=b))
    return dict(policy="lookup-entry-comparison-v1", before_task=before["task"], after_task=after["task"],
                same_selected_source=bool(before.get("project")) and before.get("project") == after.get("project") and bool((before.get("source") or {}).get("fingerprint")) and (before.get("source") or {}).get("fingerprint") == (after.get("source") or {}).get("fingerprint"),
                matched_request_targets=len(left.keys() & right.keys()), transitions=changes,
                before_unmatched_targets=len(left.keys()-right.keys()), after_unmatched_targets=len(right.keys()-left.keys()),
                before=before, after=after,
                interpretation="Exact source entry identity and exact request fields; compare last recorded status per target. Policy-dependent job IDs are not alignment keys. Unmatched requests/entries are not regressions.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    report = compare(analyze(args.before), analyze(args.after))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "matched_targets": report["matched_request_targets"], "transitions": len(report["transitions"])}))


if __name__ == "__main__":
    main()
