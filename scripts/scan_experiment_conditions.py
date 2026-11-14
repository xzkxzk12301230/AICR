"""Validate exported experiment conditions; never start scans or change settings."""
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path

POLICY = "scan-experiment-conditions-v3-chain-controls"
RECOVERY_AXES = {
    "initial_output": "limits.recovery_experiments.verification_initial_output_tokens",
    "gateway_split": "limits.recovery_experiments.analyzer_gateway_split_retry",
    "gateway_tail": "limits.recovery_experiments.analyzer_gateway_tail_retry",
}
CHAIN_AXES = {"chain_rounds": "max_rounds", "chain_calls": "max_calls", "chain_provider_calls": "max_provider_calls", "chain_tokens": "max_reserved_tokens"}
CHAIN_CEILINGS = {"max_rounds": 24, "max_calls": 28, "max_provider_calls": 84, "max_reserved_tokens": 2048000}
MODEL_FIELDS = {"model", "scanner_model", "analyzer_model", "confirmer_model"}
CONDITION_FIELDS = ("llm", "limits", "task_config", "scan_type", "app_version", "prompt_version", "custom_prompts")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def differences(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        result = []
        for key in sorted(a.keys() | b.keys()):
            name = f"{path}.{key}" if path else key
            if key not in a or key not in b:
                result.append(name)
            else:
                result.extend(differences(a[key], b[key], name))
        return result
    return [] if type(a) is type(b) and a == b else [path]


def conditions(task):
    snapshot = task.get("snapshot_json") or {}
    if isinstance(snapshot, str):
        snapshot = json.loads(snapshot)
    result = {key: snapshot[key] for key in CONDITION_FIELDS if key in snapshot}
    if "scan_type" not in result and task.get("scan_type"):
        result["scan_type"] = task["scan_type"]
    missing = [key for key in CONDITION_FIELDS if key not in result or result[key] is None]
    for key in ("llm", "limits", "task_config"):
        if not isinstance(result.get(key), dict):
            missing.append(key)
    if not isinstance(result.get("llm"), dict) or not result["llm"].get("model"):
        missing.append("llm.model")
    for key in ("scan_type", "app_version", "prompt_version"):
        if not isinstance(result.get(key), str) or not result[key].strip():
            missing.append(key)
    if not isinstance(result.get("custom_prompts"), str):
        missing.append("custom_prompts")
    # Empty custom_prompts means no custom template. Missing is unknown.
    return result, sorted(set(missing)), snapshot


def engine_field(path):
    return path in {"app_version", "prompt_version"} or (
        path.startswith("limits.") and path.endswith(("_policy", "_contract")))


def compare_conditions(before, after, axis="model", vary=("analyzer_model", "confirmer_model")):
    if axis not in {"model", "engine", "repeat", *RECOVERY_AXES, *CHAIN_AXES} or not set(vary) <= MODEL_FIELDS:
        raise ValueError("invalid experiment axis/model fields")
    a, missing_a, sa = conditions(before)
    b, missing_b, sb = conditions(after)
    same_source = bool((sa.get("source") or {}).get("fingerprint")) and (sa.get("source") or {}).get("fingerprint") == (sb.get("source") or {}).get("fingerprint")
    same_project = bool(before.get("project_id")) and before.get("project_id") == after.get("project_id")
    distinct = bool(before.get("id")) and bool(after.get("id")) and before["id"] != after["id"]
    terminal = all(t.get("status") in {"completed", "completed_with_warnings"} for t in (before, after))
    changed = differences(a, b)
    allowed = [p for p in changed if (axis == "model" and p in {"llm." + k for k in vary}) or (axis == "engine" and engine_field(p)) or p == RECOVERY_AXES.get(axis) or axis in CHAIN_AXES and p in {"limits.business_chain." + CHAIN_AXES[axis], "task_config.business_chain_limits." + CHAIN_AXES[axis], "task_config.business_chain_limits"}]
    if axis in RECOVERY_AXES:
        for fixed, missing in ((a, missing_a), (b, missing_b)):
            knobs = fixed.get("limits", {}).get("recovery_experiments", {})
            for path in RECOVERY_AXES.values():
                name = path.rsplit(".", 1)[1]
                value = knobs.get(name) if isinstance(knobs, dict) else None
                valid = (type(value) is int and value in (0, 8192, 16384, 32768, 49152)) if name.endswith("tokens") else type(value) is bool
                if not valid:
                    missing.append(path)
    if axis in CHAIN_AXES:
        for fixed, missing in ((a, missing_a), (b, missing_b)):
            knobs = fixed.get("limits", {}).get("business_chain", {})
            for name, ceiling in CHAIN_CEILINGS.items():
                value = knobs.get(name) if isinstance(knobs, dict) else None
                if type(value) is not int or not 1 <= value <= ceiling:
                    missing.append("limits.business_chain." + name)
            # An override object may first appear in the treatment. Validate
            # every raw field against its own effective frozen snapshot before
            # allowing that parent-path difference.
            raw = fixed.get("task_config", {}).get("business_chain_limits", {})
            if not isinstance(raw, dict):
                missing.append("task_config.business_chain_limits: expected object")
            else:
                for name, value in raw.items():
                    if name not in CHAIN_CEILINGS or type(value) is not int or not isinstance(knobs, dict) or value != knobs.get(name):
                        missing.append("task_config.business_chain_limits." + name + ": differs from effective snapshot")
        effective_path = "limits.business_chain." + CHAIN_AXES[axis]
        if effective_path not in changed:
            missing_b.append(effective_path + ": effective setting unchanged")
    confounders = [p for p in changed if p not in allowed]
    valid_change = not changed if axis == "repeat" else bool(allowed) and not confounders
    matched_source = same_source and same_project and distinct
    return dict(policy=POLICY, axis=axis, matching_source=matched_source, distinct_tasks=distinct,
                terminal_tasks=terminal, changed_conditions=changed, allowed_changes=allowed,
                confounders=confounders, missing_before=missing_a, missing_after=missing_b,
                controlled=bool(matched_source and terminal and not missing_a and not missing_b and valid_change),
                before_fingerprint=digest(a) if not missing_a else None,
                after_fingerprint=digest(b) if not missing_b else None,
                interpretation="Controlled means exported conditions match the requested axis; it does not establish accuracy or rule out provider/cache/knowledge-state changes.")


def factorial_plan(before, after, vary=("analyzer_model", "confirmer_model")):
    """Four inspectable cells; actual historical builds must be available to run them."""
    a, ma, sa = conditions(before)
    b, mb, sb = conditions(after)
    comparison = compare_conditions(before, after, vary=vary)
    conflicts = [p for p in differences(a, b) if not engine_field(p) and p not in {"llm." + k for k in vary}]
    if ma or mb or not comparison["matching_source"] or conflicts:
        return dict(status="conditions_incomplete_or_confounded", missing=sorted(set(ma + mb)), conflicts=conflicts, cells=[])
    cells = []
    for engine_name, engine, reference in (("baseline", a, before["id"]), ("current", b, after["id"])):
        for model_name, models in (("baseline", a["llm"]), ("current", b["llm"])):
            fixed = deepcopy(engine)
            for key in vary:
                if key in models:
                    fixed["llm"][key] = models[key]
                else:
                    return dict(status="model_selection_missing", missing=["llm." + key], cells=[])
            cells.append(dict(cell=f"{engine_name}_engine_{model_name}_models", engine_reference_task=reference,
                              expected_project_id=before["project_id"],
                              expected_source_fingerprint=sa["source"]["fingerprint"],
                              expected_conditions_fingerprint=digest(fixed),
                              expected_engine_fingerprint=digest({k: fixed[k] for k in ("app_version", "prompt_version", "limits")}),
                              models={k: fixed["llm"].get(k) for k in sorted(MODEL_FIELDS)},
                              execution="not_started", requires="Use the actual referenced engine build and verify the resulting task snapshot; never relabel a current build as a historical version."))
    return dict(status="prepared_not_executed", cells=cells, repeats_per_cell=2,
                pairs=[{"axis": "model", "before": "current_engine_baseline_models", "after": "current_engine_current_models"},
                       {"axis": "engine", "before": "baseline_engine_baseline_models", "after": "current_engine_baseline_models"}],
                runtime_controls=["isolate response/verdict caches and learned review knowledge equally", "same provider route, source, scan selection, limits, concurrency and template", "record actual snapshots, cost and label-based quality; temperature=0 alone does not prove determinism"])


def validate_cell(plan, name, task):
    cell = next((c for c in plan.get("cells", []) if c["cell"] == name), None)
    if cell is None:
        return dict(valid=False, reason="unknown experiment cell")
    fixed, missing, snapshot = conditions(task)
    checks = dict(complete_snapshot=not missing,
                  project=task.get("project_id") == cell.get("expected_project_id"),
                  source=(snapshot.get("source") or {}).get("fingerprint") == cell["expected_source_fingerprint"],
                  conditions=not missing and digest(fixed) == cell["expected_conditions_fingerprint"],
                  terminal=task.get("status") in {"completed", "completed_with_warnings"})
    return dict(valid=all(checks.values()), cell=name, task_id=task.get("id"), checks=checks, missing=missing,
                interpretation="Snapshot validation only; repeated independent runs and source review are still required.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("plan")
    prepare.add_argument("before", type=Path)
    prepare.add_argument("after", type=Path)
    prepare.add_argument("--output", required=True, type=Path)
    check = commands.add_parser("check")
    check.add_argument("plan", type=Path)
    check.add_argument("cell")
    check.add_argument("task", type=Path)
    compare = commands.add_parser("compare")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    compare.add_argument("--axis", choices=["model", "engine", "repeat", *RECOVERY_AXES, *CHAIN_AXES], required=True)
    args = parser.parse_args()
    def load_task(folder):
        return json.loads((folder / "task_summary.json").read_text(encoding="utf-8-sig"))
    if args.command == "plan":
        result = factorial_plan(load_task(args.before), load_task(args.after))
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"status": result["status"], "output": str(args.output)}))
    elif args.command == "compare":
        result = compare_conditions(load_task(args.before), load_task(args.after), axis=args.axis)
        print(json.dumps(result, ensure_ascii=False))
        if not result["controlled"]:
            raise SystemExit(2)
    else:
        plan = json.loads(args.plan.read_text(encoding="utf-8-sig"))
        result = validate_cell(plan.get("experiment_plan", plan), args.cell, load_task(args.task))
        print(json.dumps(result, ensure_ascii=False))
        if not result["valid"]:
            raise SystemExit(2)


if __name__ == "__main__":
    main()
