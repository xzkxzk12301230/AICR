"""Layered completion diagnostics for one backend log, without model calls.

Physical requests, body summaries, recovery events and completed recovery calls
are separate denominators. A complete body is not a verified finding verdict.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

FIELDS = re.compile(r'(\w+)=(\[(?:"(?:\\.|[^"\\])*"\s*)*\]|"(?:\\.|[^"\\])*"|[^\s]+)')


def fields(line):
    result = {}
    for key, raw in FIELDS.findall(line):
        if raw.startswith('['):
            result[key] = [json.loads(s) for s in re.findall(r'"(?:\\.|[^"\\])*"', raw)]
        elif raw.startswith('"'):
            result[key] = json.loads(raw)
        elif raw in {"true", "false"}:
            result[key] = raw == "true"
        elif raw.isdigit():
            result[key] = int(raw)
        else:
            result[key] = raw
    return result


def aggregate_log(path):
    requests, failures, recovery_events = Counter(), Counter(), Counter()
    groups = {}
    outcomes, recovered, final_unresolved = Counter(), Counter(), Counter()
    seen_outcomes = set()
    latest_units, failed_units = {}, set()
    duplicate_outcomes = 0
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            if "[LLM request]" in line:
                f = fields(line)
                key = (f.get("task", "unknown"), f.get("stage", "unknown"), f.get("event", "unknown"))
                requests[key] += 1
                if f.get("event") == "failed":
                    error = str(f.get("error", ""))
                    category = "empty_truncated" if "输出预算耗尽" in error else "empty_content" if "没有返回正文" in error or "empty response" in error else "other_request_failure"
                    failures[(key[0], key[1], category)] += 1
            elif "[LLM SSE summary]" in line or "[LLM body summary]" in line:
                f = fields(line)
                model = f.get("model") or (f.get("provider_model") or ["unknown"])[-1]
                key = (f.get("task", "unknown"), f.get("stage", "unknown"), model)
                if key not in groups:
                    groups[key] = dict(summaries=0, reported_usage_summaries=0, missing_usage_summaries=0,
                                       prompt_tokens=0, completion_tokens=0, reported_reasoning_tokens=0,
                                       completion_tokens_with_reasoning_report=0, reasoning_report_summaries=0,
                                       finishes=Counter(), effective_output_limits=Counter(), empty_length_completion_tokens=Counter(),
                                       empty_length=0, nonempty_length=0)
                g = groups[key]
                g["summaries"] += 1
                g["finishes"][str(f.get("finish_reason", "unknown"))] += 1
                if f.get("usage_present"):
                    g["reported_usage_summaries"] += 1
                    g["prompt_tokens"] += f.get("prompt_tokens", 0)
                    g["completion_tokens"] += f.get("completion_tokens", 0)
                    if f.get("reasoning_tokens_present"):
                        g["reported_reasoning_tokens"] += f.get("reasoning_tokens", 0)
                        g["completion_tokens_with_reasoning_report"] += f.get("completion_tokens", 0)
                        g["reasoning_report_summaries"] += 1
                else:
                    g["missing_usage_summaries"] += 1
                if f.get("effective_output_tokens", 0) > 0:
                    g["effective_output_limits"][str(f["effective_output_tokens"])] += 1
                if f.get("finish_reason") == "length":
                    if f.get("content_chars") == 0:
                        g["empty_length"] += 1
                        budget = str(f["completion_tokens"]) if f.get("usage_present") else "unknown"
                        g["empty_length_completion_tokens"][budget] += 1
                    else:
                        g["nonempty_length"] += 1
            elif "[LLM completion outcome] " in line:
                f = json.loads(line.split("[LLM completion outcome] ", 1)[1])
                identity = (f["task"], f["recovery_id"])
                if identity in seen_outcomes:
                    duplicate_outcomes += 1
                    continue
                seen_outcomes.add(identity)
                key = (f["task"], f["stage"], f["outcome"])
                outcomes[key] += 1
                # One unit can be retried by a later verifier invocation. A
                # failed invocation is not necessarily the unit's last reply.
                if f.get("unit"):
                    unit = (f["task"], f["stage"], f["unit"])
                    latest_units[unit] = f["outcome"]
                    if f["outcome"] != "response_complete":
                        failed_units.add(unit)
                failed_attempt = any(c["outcome"] != "response_complete" for c in f.get("recovery_calls", []))
                if f["outcome"] == "response_complete" and failed_attempt:
                    recovered[(f["task"], f["stage"])] += 1
                elif f["outcome"] != "response_complete":
                    final_unresolved[(f["task"], f["stage"])] += 1
            elif "[LLM completion recovery]" in line:
                f = fields(line)
                recovery_events[(f.get("task", "unknown"), f.get("stage", "unknown"), f.get("event") or f.get("reason", "unknown"))] += 1
    def rows(counter, names):
        return [dict(zip(names, key), count=count) for key, count in sorted(counter.items())]
    summaries = []
    for key, g in sorted(groups.items()):
        denominator = g["completion_tokens_with_reasoning_report"]
        summaries.append(dict(zip(("task", "stage", "model"), key), **g,
                              reasoning_fraction_on_reported_usage=g["reported_reasoning_tokens"] / denominator if denominator else None))
    latest = Counter((task, stage, outcome) for (task, stage, _), outcome in latest_units.items())
    later_recovered = Counter((task, stage) for task, stage, unit in failed_units
                              if latest_units[(task, stage, unit)] == "response_complete")
    return dict(policy="layered-completion-diagnostics-v2-unit-followups", log=str(path),
                notes=["Do not add physical requests, response summaries and recovery events together.",
                       "Reported usage includes retries; it is not a billing statement. Missing usage is unknown, not zero.",
                       "Legacy empty_length_completion_tokens records reported token consumption at truncation, not a known configured limit.",
                       "A complete response is not a valid audit verdict; inspect final findings and checkpoints separately."],
                request_events=rows(requests, ("task", "stage", "event")),
                request_failures=rows(failures, ("task", "stage", "category")),
                response_summaries=summaries, recovery_events=rows(recovery_events, ("task", "stage", "event")),
                recovery_outcomes=dict(available=bool(seen_outcomes), calls=len(seen_outcomes), duplicate_records=duplicate_outcomes,
                                       outcomes=rows(outcomes, ("task", "stage", "outcome")),
                                       recovered_responses=rows(recovered, ("task", "stage")),
                                       unresolved_responses=rows(final_unresolved, ("task", "stage")),
                                       unresolved_responses_basis="recovery invocations, not unique units or final audit failures",
                                       latest_unit_outcomes=rows(latest, ("task", "stage", "outcome")),
                                       later_recovered_units=rows(later_recovered, ("task", "stage")),
                                       latest_unit_basis="last observed invocation per task/stage/unit in log order; response completeness only, not audit validity",
                                       unavailable_reason=None if seen_outcomes else "legacy log has no completion-outcome records; do not infer recovery success from an absence of warnings"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = aggregate_log(args.log)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "response_groups": len(result["response_summaries"]),
                      "recovery_outcomes_available": result["recovery_outcomes"]["available"]}))


if __name__ == "__main__":
    main()
