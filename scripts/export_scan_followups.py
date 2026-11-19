"""Export risk-ranked evidence follow-ups and comparable per-task metrics.

Reads scan exports only. Does not call a model, change findings or infer safety
from absent evidence. Large checkpoint/finding arrays are streamed.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from analyze_scan_warnings import array_items

POLICY = "risk-ranked-evidence-followup-v1"
PRIORITY = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "info": "P3"}


def obj(value):
    return json.loads(value) if isinstance(value, str) and value else value or {}


def category(stop):
    if stop == "chain_external_evidence_required":
        return "external_evidence", "按未知检查的 missing_fact 补充该版本的部署配置、DDL 或业务规则，并核对其适用范围。"
    if any(x in stop for x in ("budget", "round_limit", "window")):
        return "budget_or_window", "检查实际用量、重复检索及未读分页，缩小必需证据范围后重新扫描；高风险候选同步安全复核。"
    if "source_not_in_scan" in stop:
        return "source_input", "核对上传、选择、排除和实际路径；补充确实缺失的必要源码后重新扫描。"
    if any(x in stop for x in ("request_failed", "queue", "truncated", "provider", "gateway")):
        return "execution_failure", "修复执行问题后重新扫描；不能因执行失败降低风险优先级。"
    if any(x in stop for x in ("no_new", "lookup")):
        return "retrieval_stalled", "检查实际声明、导入、注册与调用绑定；跟进未读区间，停止重复请求已读源码。"
    if any(x in stop for x in ("contract", "verification", "invalid_check")):
        return "verification_contract", "逐项检查原始引用、候选类型和缺失证明字段，保持未知结论。"
    return "evidence_review", "确认受影响入口与风险，定位未闭合的本地或外部事实。"


def work_item(task, kind, identity, severity, stop, **detail):
    group, action = category(stop)
    priority = PRIORITY.get(severity, "P2")
    return dict(id=hashlib.sha256(f"{task}:{kind}:{identity}".encode()).hexdigest()[:24],
                task_id=task, kind=kind, subject_id=identity, severity=severity,
                priority=priority, risk_assessment_required=severity == "unknown",
                security_review_required=priority in ("P0", "P1"), category=group,
                stop_reason=stop, action=action, **detail)


def export_task(folder):
    task = obj(json.loads((folder / "task_summary.json").read_text(encoding="utf-8-sig")))
    snapshot = obj(task.get("snapshot_json"))
    latest, items, states = {}, [], Counter()
    for sequence, row in enumerate(array_items(folder / "agent_checkpoints.json")):
        if row.get("phase") != "business_chain_state":
            continue
        state = obj(row.get("state_json"))
        result = state.get("result") or {}
        job = result.get("job_id")
        if not job:
            continue
        stamp = (row.get("updated_at") or row.get("created_at") or "", sequence)
        if job in latest and stamp < latest[job][0]:
            continue
        reviews = result.get("source_lookup_reviews") or []
        last = reviews[-1] if reviews else {}
        severities = [str(f.get("severity", "unknown")).lower() for f in result.get("findings") or []]
        severity = min(severities, key=lambda s: PRIORITY.get(s, "P4"), default="unknown")
        gaps = result.get("gaps") or []
        stop = (result.get("failure") or {}).get("code") or (gaps[-1].split(":", 1)[0] if gaps else "unclosed")
        packet = state.get("packet") or {}
        entry_paths = sorted({s.get("file_path") for s in packet.get("navigation_summaries") or [] if s.get("entry") and s.get("file_path")})
        entry = result.get("entry_identity") or {}
        unknown_checks = [c for c in result.get("checks") or [] if c.get("status") == "unknown"]
        compact = dict(status=result.get("status"), severity=severity, stop=stop, entry_paths=entry_paths,
                       entry=entry, next_action=result.get("next_action"),
                       external_evidence=[dict(dimension=c.get("dimension"), missing_fact=c["missing_fact"])
                                          for c in unknown_checks if c.get("gap_scope") == "external_or_deployment" and c.get("missing_fact")],
                       calls=result.get("calls", 0), provider_calls=result.get("provider_calls", 0),
                       reserved_tokens=result.get("reserved_tokens", 0), gaps=gaps,
                       pending_requests=result.get("remaining_evidence_requests") or [],
                       last_lookup=last.get("request_statuses") or [],
                       unknown_dimensions=[c.get("dimension") for c in unknown_checks])
        latest[job] = stamp, compact
    for job, (_, r) in sorted(latest.items()):
        if r.pop("status") == "completed":
            continue
        severity, stop = r.pop("severity"), r.pop("stop")
        items.append(work_item(task["id"], "business_chain", job, severity, stop, **r))
    for finding in array_items(folder / "findings.json"):
        status = str(finding.get("verification_status") or "").lower()
        states[status] += 1
        if status != "needs_review" or finding.get("status") in ("false_positive", "ignored", "fixed"):
            continue
        metadata = obj(finding.get("finding_metadata"))
        trace = metadata.get("evidence_recovery") or {}
        steps = trace.get("steps") or []
        missing = finding.get("missing_evidence") or []
        if isinstance(missing, str):
            try:
                missing = json.loads(missing)
            except ValueError:
                missing = [missing]
        failed_stages = [stage for stage in ("analyzer", "confirmer") if stage + "_request_failed" in missing]
        stop = trace.get("stop_reason") or ("request_failed" if failed_stages else "evidence_review")
        items.append(work_item(task["id"], "candidate", finding["id"], str(finding.get("severity", "unknown")).lower(),
                               stop, failed_stages=failed_stages,
                               title=finding.get("title"), file_path=finding.get("file_path"), line=finding.get("line_number"),
                               recovery_blocked=bool(trace.get("blocked")), missing=missing,
                               pending_requests=trace.get("pending_requests") or [],
                               last_lookup=(steps[-1].get("request_statuses") or []) if steps else []))
    items.sort(key=lambda x: (x["priority"], x["kind"], x["subject_id"]))
    chains = [i for i in items if i["kind"] == "business_chain"]
    candidates = [i for i in items if i["kind"] == "candidate"]
    return dict(export=folder.name, task_id=task["id"], project_id=task.get("project_id"),
                started_at=task.get("started_at"), source=snapshot.get("source"), llm_conditions=snapshot.get("llm"),
                prompt_version=snapshot.get("prompt_version"), custom_prompts=snapshot.get("custom_prompts"),
                policies=snapshot.get("limits"), task_quality_metrics=obj(task.get("quality_metrics_json")),
                metrics=dict(business_chain_jobs=len(latest), business_chain_incomplete=len(chains),
                             chain_primary_reasons=dict(Counter(i["stop_reason"] for i in chains)),
                             unclosed_candidates=len(candidates), blocked_candidates=sum(i["recovery_blocked"] for i in candidates),
                             high_risk_unclosed_candidates=sum(i["priority"] in ("P0", "P1") for i in candidates),
                             candidate_states=dict(states), by_category=dict(Counter(i["category"] for i in items)),
                             provider_calls=sum(r[1]["provider_calls"] for r in latest.values()),
                             reserved_tokens=sum(r[1]["reserved_tokens"] for r in latest.values())), items=items)


def compare_tasks(current, baseline):
    comparisons = []
    keys = ("business_chain_incomplete", "unclosed_candidates", "blocked_candidates",
            "high_risk_unclosed_candidates", "provider_calls", "reserved_tokens")
    for task in current:
        fingerprint = (task.get("source") or {}).get("fingerprint")
        matches = [old for old in baseline if fingerprint and (old.get("source") or {}).get("fingerprint") == fingerprint
                   and (not task.get("project_id") or old.get("project_id") == task["project_id"])]
        if not matches:
            comparisons.append(dict(task_id=task["task_id"], comparable=False, reason="no baseline with matching project and source fingerprint"))
            continue
        old = max(matches, key=lambda x: (x.get("started_at") or "", x["task_id"]))
        conditions = ("prompt_version", "custom_prompts", "policies", "llm_conditions")
        changed = [key for key in conditions if task.get(key) != old.get(key)]
        comparisons.append(dict(task_id=task["task_id"], baseline_task_id=old["task_id"], comparable=True,
                                same_scan_conditions=not changed, changed_conditions=changed,
                                deltas={key: task["metrics"][key] - old["metrics"][key] for key in keys},
                                interpretation="descriptive counts only; does not establish causality or accuracy; manual source-matched sampling still required"))
    return comparisons


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--baseline", type=Path, help="previous output from this exporter; compare only matching project/source")
    args = parser.parse_args()
    tasks = [export_task(p.parent) for p in sorted(args.source.glob("*/task_summary.json"))]
    comparisons = compare_tasks(tasks, json.loads(args.baseline.read_text(encoding="utf-8"))["tasks"]) if args.baseline else []
    args.output.write_text(json.dumps(dict(policy=POLICY, notes=[
        "每个任务分别统计；相同源码的重复运行不合并为独立项目。",
        "候选待复核数包含非 blocked 的 needs_review，另列 blocked 数以匹配告警口径。",
        "业务链严重性未建立时标 unknown 并要求风险评估；不得因预算/窗口失败就判断低风险。",
        "reserved_tokens 是宿主预算计数，不等同账单或真实 token 用量。",
        "数据只用于处理工单与趋势，不修改任何漏洞结论。"
    ], tasks=tasks, comparisons=comparisons, sample_quality_status="not_assessed; no precision inferred from warning counts"), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
