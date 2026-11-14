"""Read-only input reconciliation and source-backed verdict review packs.

Use --help for commands. Exported inventories are host observations, not a copy
of the original upload. Missing paths beneath skipped trees remain unknown.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import statistics
import stat
import zipfile

from analyze_scan_warnings import array_items
from compare_scan_verdicts import compare_exports, decode
from scan_experiment_conditions import digest


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def normalized(value):
    p = str(value or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if not p or p.startswith("/") or ":" in p or ".." in p.split("/"):
        return ""
    return p.rstrip("/")


def statuses(value):
    if isinstance(value, dict):
        if isinstance(value.get("request"), dict) and "status" in value:
            yield value
        else:
            for v in value.values():
                yield from statuses(v)
    elif isinstance(value, list):
        for v in value:
            yield from statuses(v)


def inventory_state(path, inventory):
    if not path:
        return {"state": "path_not_specified"}
    entries = inventory.get("entries", [])
    exact = next((e for e in entries if e.get("path") == path), None)
    if exact:
        return dict(state="present", selected=exact.get("selected"), reason=exact.get("reason"), bytes=exact.get("bytes"))
    barriers = [e for e in entries if path.startswith(e.get("path", "") + "/") and
                (e.get("excluded_subtree") or e.get("reason") in {"symlink", "enumeration_error", "stat_error"})]
    alternatives = [e["path"] for e in entries if e.get("path", "").lower() == path.lower() or
                    e.get("path", "").endswith("/" + path)]
    if barriers:
        return dict(state="unknown_below_unenumerated_tree", barriers=barriers)
    descendants = [e for e in entries if e.get("path", "").startswith(path + "/")]
    if descendants:
        return dict(state="present_directory", selected_descendant_files=sum(bool(e.get("selected")) for e in descendants),
                    interpretation="Directory existence inferred from recorded descendants; not a readable source file.")
    if alternatives:
        return dict(state="path_mismatch", alternatives=alternatives[:20], selected=False)
    return dict(state="absent_at_exact_path" if inventory.get("enumeration_complete") else "unknown_incomplete_inventory",
                selected=False, interpretation="Exact path absence does not establish absence of a security control or a missing upload.")


def is_link(path):
    # Path.is_junction is only available in Python 3.12+. lstat exposes the
    # Windows reparse attribute on the older Python used by deployment tools.
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def upload_manifest(path):
    """List only: never extract archives or follow directory links."""
    result, incomplete = {}, []
    if path.is_file():
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                name = normalized(entry.filename)
                if entry.is_dir():
                    continue
                if not name or stat.S_ISLNK(entry.external_attr >> 16):
                    incomplete.append("invalid path or archive link: " + entry.filename)
                    continue
                if name in result:
                    incomplete.append("duplicate archive entry: " + name)
                result[name] = entry.file_size
    else:
        import os
        def onerror(err):
            incomplete.append(str(err))
        for directory, dirs, files in os.walk(path, followlinks=False, onerror=onerror):
            for name in list(dirs):
                p = Path(directory) / name
                try:
                    linked = is_link(p)
                except OSError as err:
                    dirs.remove(name)
                    incomplete.append(str(err))
                    continue
                if linked:
                    dirs.remove(name)
                    incomplete.append("unvisited link: " + p.relative_to(path).as_posix())
            for name in files:
                p = Path(directory) / name
                try:
                    if is_link(p):
                        incomplete.append("unvisited link: " + p.relative_to(path).as_posix())
                    else:
                        result[p.relative_to(path).as_posix()] = p.stat().st_size
                except OSError as err:
                    incomplete.append(str(err))
    return result, incomplete


def verify_selected_content(upload, inventory, source, manifest, errors, max_bytes=512 << 20):
    """Match scanner.go sourceTreeFingerprint byte-for-byte, without extraction.

    The snapshot hashes selected files, not the whole upload. An ambiguous
    multi-repository root or incomplete inventory must never produce a match.
    """
    result = dict(status="unverified", content_identity_verified=False, scope="historical selected files only",
                  algorithm="scanner.go/sourceTreeFingerprint", files_verified=0)
    repos = source.get("repositories", [])
    if len(repos) != 1 or repos[0].get("prefix") != "":
        return dict(result, reason="requires one unprefixed repository; multi-repository root mapping is ambiguous")
    repo = repos[0]
    if not isinstance(repo.get("name"), str) or not repo["name"]:
        return dict(result, reason="missing repository identity")
    if errors or not inventory.get("enumeration_complete"):
        return dict(result, reason="incomplete or ambiguous file inventory")
    expected = repo.get("tree_fingerprint", "")
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or not re.fullmatch(r"[0-9a-f]{64}", source.get("fingerprint", "")):
        return dict(result, reason="missing valid historical content fingerprint")
    selected = sorted(e["path"] for e in inventory.get("entries", []) if e.get("selected"))
    if not selected or len(selected) != len(set(selected)) or len(selected) != repo.get("file_count"):
        return dict(result, reason="selected file count does not match snapshot")
    if any(normalized(p) != p or p not in manifest for p in selected):
        return dict(result, status="mismatch", reason="invalid or missing selected path")
    if sum(manifest[p] for p in selected) > max_bytes:
        return dict(result, reason="selected content exceeds hash byte ceiling", max_bytes=max_bytes)
    tree = hashlib.sha256()
    consumed = 0
    archive = zipfile.ZipFile(upload) if upload.is_file() else None
    try:
        members = {normalized(e.filename): e for e in archive.infolist()} if archive else {}
        for p in selected:
            tree.update(p.encode("utf-8") + b"\x00")
            if archive:
                stream = archive.open(members[p])
            else:
                file = upload / p
                if not file.resolve().is_relative_to(upload.resolve()):
                    return dict(result, reason="source path resolves outside upload root")
                current = file
                while current != upload:
                    if is_link(current):
                        return dict(result, reason="source contains a link or junction")
                    current = current.parent
                stream = file.open("rb")
            size = 0
            with stream:
                while chunk := stream.read(min(1 << 20, max_bytes - consumed + 1)):
                    consumed += len(chunk); size += len(chunk)
                    if consumed > max_bytes:
                        return dict(result, reason="content exceeded hash byte ceiling while reading")
                    tree.update(chunk)
            if size != manifest[p]:
                return dict(result, reason="file size changed during reconciliation")
            tree.update(b"\x00")
            result["files_verified"] += 1
    except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile) as error:
        return dict(result, reason="source could not be completely hashed", error_type=type(error).__name__)
    finally:
        if archive:
            archive.close()
    actual = tree.hexdigest()
    combined = hashlib.sha256((repo["name"] + "\x00" + repo["prefix"] + "\x00" + actual + "\n").encode()).hexdigest()
    matched = actual == expected and combined == source["fingerprint"]
    return dict(result, status="matched" if matched else "mismatch", content_identity_verified=matched,
                tree_fingerprint=actual, source_fingerprint=combined, bytes_hashed=consumed)


def audit_input(folder, upload=None):
    task = load(folder / "task_summary.json")
    snapshot = decode(task.get("snapshot_json"), {})
    inventory, inv_stamp, coverage, requests = {}, ("", -1), {}, {}
    for seq, row in enumerate(array_items(folder / "agent_checkpoints.json")):
        state = decode(row.get("state_json"), {})
        stamp = (row.get("updated_at") or row.get("created_at") or "", seq)
        if "selection" in state and stamp > inv_stamp:
            inventory, coverage, inv_stamp = state["selection"], state.get("semantic_read_coverage", {}), stamp
        # Deduplicate observations across checkpoint phases; retain the last
        # request state per chain/candidate, rather than counting retry copies.
        unit = (state.get("result") or {}).get("job_id") or state.get("finding_id")
        if not unit:
            continue
        for status in statuses(state):
            key = digest([unit, status["request"]])
            if key not in requests or stamp >= requests[key][0]:
                requests[key] = stamp, dict(unit=unit, **status)
    manifest, errors = upload_manifest(upload) if upload else ({}, [])
    content_check = verify_selected_content(upload, inventory, snapshot.get("source") or {}, manifest, errors) if upload else None
    selected_paths = {e["path"] for e in inventory.get("entries", []) if e.get("selected")}
    reconciled = []
    for _, status in requests.values():
        request = status["request"]
        raw_path = request.get("file_path", "")
        path = normalized(raw_path)
        entry = dict(request=request, unit=status["unit"], retrieval_status=status["status"],
                     missing=status.get("missing", []), actual_targets=status.get("actual_targets", []),
                     next_action=status.get("next_action"), recorded_scope=status.get("source_scope"),
                     inventory=inventory_state(path, inventory) if path or not raw_path else {"state": "invalid_path"})
        if upload and path:
            entry["provided_upload"] = dict(state="present" if path in manifest else
                                            ("present_directory" if any(p.startswith(path + "/") for p in manifest) else
                                             ("unknown_incomplete_manifest" if errors else "absent_at_exact_path")),
                                            bytes=manifest.get(path), content_identity_verified=bool(content_check["content_identity_verified"] and path in selected_paths))
        reconciled.append(entry)
    reconciled.sort(key=lambda r: (r["request"].get("file_path", ""), r["unit"], digest(r["request"])))
    selected = [e for e in inventory.get("entries", []) if e.get("selected")]
    local_diff = None
    if upload:
        local_diff = dict(path=str(upload.resolve()), files=len(manifest), errors=errors,
                          selected_absent=[e["path"] for e in selected if e["path"] not in manifest],
                          size_changed=[e["path"] for e in selected if e["path"] in manifest and
                                        e.get("bytes", 0) != manifest[e["path"]]],
                          content_identity_verified=content_check["content_identity_verified"], content_check=content_check,
                          note="Content fingerprint covers historical selected files only; additional excluded files do not change it.")
    return dict(policy="input-reconciliation-v1", task_id=task["id"], source=snapshot.get("source"),
                task_config=snapshot.get("task_config"), inventory=inventory,
                semantic_read_coverage=coverage, provided_upload=local_diff,
                original_upload_independently_checked=bool(upload),
                counts=dict(requests=len(reconciled), states=dict(Counter(r["inventory"]["state"] for r in reconciled))),
                requests=reconciled,
                limitations=["selected is eligibility, not successful reading or full page coverage",
                             "host inventory covers extracted workspace; original upload is independently checked only when provided",
                             "unknown/excluded trees and missing symbol queries are not evidence of safety"])


def source_refs(folder, paths):
    refs = {}
    for row in array_items(folder / "agent_checkpoints.json"):
        if row.get("phase") != "business_chain_state":
            continue
        state = decode(row.get("state_json"), {})
        for ref in (state.get("packet") or {}).get("source_references", []):
            if ref.get("file_path") in paths and ref.get("code"):
                key = digest([ref.get("file_path"), ref.get("line"), ref.get("code")])
                if key not in refs:
                    refs[key] = dict(reference=ref, sha256=hashlib.sha256(ref["code"].encode()).hexdigest(),
                                     checkpoint_id=row.get("id"), job_id=(state.get("result") or {}).get("job_id"))
    return sorted(refs.values(), key=lambda r: (r["reference"]["file_path"], r["reference"].get("line", 0), r["sha256"]))


def diverse_windows(available, file_path, line, limit=24):
    """Reserve room for guards/callers instead of filling it with sink pages."""
    ranked = sorted(available, key=lambda r: (
        not (r["reference"]["file_path"] == file_path and r["reference"].get("line", 0) <= (line or 0) <= r["reference"].get("end_line", 0)),
        -len(r["reference"].get("code", ""))))
    selected, seen_paths = [], set()
    for r in ranked:
        path = r["reference"]["file_path"]
        if path not in seen_paths:
            selected.append(r); seen_paths.add(path)
    selected = selected[:limit]
    for r in ranked:
        if len(selected) >= limit:
            break
        if r not in selected:
            selected.append(r)
    return selected


def prepare_review(before, after, limit=12):
    report = compare_exports(before, after, sample_limit=limit)
    comparison = report["verdict_comparison"]
    if not comparison["available"]:
        raise ValueError("Review requires same project and exact source fingerprint")
    paths = {r["after"]["file_path"] for r in comparison["review_sample"]}
    refs, candidate_refs = {}, {}
    for side, folder in (("before", before), ("after", after)):
        ids = {r[side]["id"] for r in comparison["review_sample"]}
        candidate_refs[side] = {}
        for f in array_items(folder / "findings.json"):
            if f.get("id") not in ids:
                continue
            metadata = decode(f.get("finding_metadata"), {})
            # repository_semantics is written by the host resolver. Model
            # chain_nodes and function_code are deliberately not promoted.
            candidate_refs[side][f["id"]] = [dict(reference=r, sha256=hashlib.sha256(r["code"].encode()).hexdigest(),
                                                  finding_id=f["id"], origin="finding_metadata.repository_semantics")
                for r in (metadata.get("repository_semantics") or {}).get("references", []) if r.get("code")]
        refs[side] = source_refs(folder, paths)
    for sample in comparison["review_sample"]:
        sample["source_evidence"] = {}
        for side in ("before", "after"):
            f = sample[side]
            available = candidate_refs[side].get(f["id"], [])
            available += [r for r in refs[side] if r["reference"]["file_path"] == f["file_path"]]
            unique = {}
            for r in available:
                unique.setdefault(digest([r["reference"].get("file_path"), r["reference"].get("line"), r["sha256"]]), r)
            available = list(unique.values())
            sample["source_evidence"][side] = diverse_windows(available, f["file_path"], f["line"])
            sample["source_evidence"][side + "_omitted_windows"] = max(0, len(available) - 24)
        sample["identity_notes"] = []
        if sample["before"]["line"] != sample["after"]["line"]:
            sample["identity_notes"].append("same fingerprint but line changed; verify candidate identity before accepting a transition")
        sample["review"] = dict(status="pending", conclusion="undetermined", reviewer=None, rationale=None, citations=[],
                                checklist=["real entry/caller and attacker control", "sink parameters and guards",
                                           "route/middleware and framework configuration", "same cited source and line mapping",
                                           "missing context must remain undetermined"])
    report["policy"] = "same-source-review-pack-v2"
    report["source"] = decode(load(after / "task_summary.json").get("snapshot_json"), {}).get("source")
    report["review_scope"] = "Host source windows from export; not a full upload, historical prompt, or automatically verified ground truth."
    return report


def prepare_probe(review, limit=3, axis="model", model="agent", baseline_output=32768, treatment_output=49152):
    """Freeze host-owned code, never previous verdicts, into paired cases."""
    if axis not in {"model", "output"}:
        raise ValueError("unknown probe axis")
    if axis == "output" and (not model or baseline_output == treatment_output or not all(type(n) is int and 256 <= n <= 65536 for n in (baseline_output, treatment_output))):
        raise ValueError("output axis requires one model and two distinct bounded output limits")
    cases = []
    for sample in review["verdict_comparison"]["review_sample"][:limit]:
        f = sample["after"]
        refs = [r["reference"] for r in sample["source_evidence"]["after"]]
        if not any(r.get("file_path") == f["file_path"] and r.get("line", 0) <= (f["line"] or 0) <= r.get("end_line", 0) for r in refs):
            continue
        finding = dict(finding_id=sample["fingerprint"], file_path=f["file_path"], line_number=f["line"],
                       cwe=f["cwe"], severity=f["severity"], title=f["cwe"] or "Security review", category=f["cwe"] or "security",
                       repository_evidence=dict(version="exported-host-source-v1", complete=False,
                                                references=refs, gaps=["frozen exported source windows; repository-wide completeness not established"]))
        for stage in ("analyzer", "confirmer"):
            cases.append(dict(id=sample["fingerprint"] + ":" + stage, stage=stage, finding=finding))
    return dict(policy="frozen-verification-probe-v2", axis=axis, source_tasks=[review["before_task"], review["after_task"]],
                source_fingerprints=[review["source"]["fingerprint"]] if review.get("source") else [],
                source_conditions=review["conditions"], cases=cases, baseline_model="fast" if axis == "model" else model, treatment_model="agent" if axis == "model" else model,
                baseline_output_tokens=8192 if axis == "model" else baseline_output, treatment_output_tokens=8192 if axis == "model" else treatment_output,
                max_output_tokens=8192 if axis == "model" else max(baseline_output, treatment_output), context_window=390000, repeats=2, max_requests=len(cases) * 4,
                scope="Paired first-response verification probe, not an end-to-end scan or reproduction of historical prompts.")


def summarize_probe(folder):
    manifest = load(folder / "manifest.json")
    prepared = manifest["prepared"]
    plan = prepared["plan"]
    rows = [json.loads(line) for line in (folder / "observations.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    expected = {(c["id"], repeat, arm): (c["stage"], model, prepared["prompt_sha256"][i], plan.get(arm + "_output_tokens", plan.get("max_output_tokens")))
                for i, c in enumerate(plan["cases"]) for repeat in range(1, plan["repeats"] + 1)
                for arm, model in (("baseline", plan["baseline_model"]), ("treatment", plan["treatment_model"]))}
    seen, invalid = {}, []
    axis = plan.get("axis", "model")
    left, right = plan.get("baseline_output_tokens", plan.get("max_output_tokens")), plan.get("treatment_output_tokens", plan.get("max_output_tokens"))
    valid_axis = (axis == "model" and plan["baseline_model"] != plan["treatment_model"] and left == right) or (axis == "output" and plan["baseline_model"] == plan["treatment_model"] and left != right and all(type(n) is int and 256 <= n <= 65536 for n in (left, right)))
    if not valid_axis:
        invalid.append(dict(reason="experiment changes zero or multiple axes"))
    for r in rows:
        key = (r["case_id"], r["repeat"], r["arm"])
        if key in seen or expected.get(key) != (r["stage"], r["model"], r["prompt_sha256"], r.get("max_output_tokens")):
            invalid.append(dict(key=key, reason="duplicate, unknown or confounded observation"))
        seen[key] = r
    metrics = {}
    for arm in ("baseline", "treatment"):
        subset = [r for r in rows if r["arm"] == arm]
        reported = [r for r in subset if type(r.get("reported_reasoning_tokens")) is int and type(r.get("reported_output_tokens")) is int and 0 <= r["reported_reasoning_tokens"] <= r["reported_output_tokens"] and r["reported_output_tokens"] > 0]
        reasoning = sum(r["reported_reasoning_tokens"] for r in reported)
        completion = sum(r["reported_output_tokens"] for r in reported)
        metrics[arm] = dict(requests=len(subset), reasoning_usage_samples=len(reported), reasoning_usage_missing=len(subset)-len(reported),
                            reported_reasoning_share=reasoning/completion if completion else None, outcomes=dict(Counter(r["outcome"] for r in subset)),
                            guarded_decisions=dict(Counter(r.get("guarded_decision", "unavailable") for r in subset)),
                            median_ms=statistics.median(r["milliseconds"] for r in subset) if subset else None)
    pairs = []
    for case in plan["cases"]:
        for repeat in range(1, plan["repeats"] + 1):
            a, b = seen.get((case["id"], repeat, "baseline")), seen.get((case["id"], repeat, "treatment"))
            if a and b:
                pairs.append(dict(case_id=case["id"], repeat=repeat, baseline=a["outcome"], treatment=b["outcome"],
                                  same_guarded_decision=a.get("guarded_decision") == b.get("guarded_decision")
                                  if a.get("guarded_decision") and b.get("guarded_decision") else None))
    usage_path = folder / "usage.jsonl"
    usage = [json.loads(line) for line in usage_path.read_text(encoding="utf-8").splitlines() if line.strip()] if usage_path.exists() else []
    return dict(policy="paired-verification-probe-summary-v2", axis=axis, status=manifest["status"],
                complete_and_paired=manifest["status"] == "completed" and not invalid and seen.keys() == expected.keys(),
                missing=[list(k) for k in expected.keys() - seen.keys()], invalid=invalid, metrics=metrics, pairs=pairs,
                usage_records=len(usage), usage=usage,
                quality="not_assessed; no accuracy or causal full-scan claim from transport or verdict counts",
                limitations=["first response only, recovery intentionally disabled for fixed output budget", "provider-side caching and routing remain unobserved"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="command", required=True)
    audit = cmds.add_parser("input")
    audit.add_argument("task", type=Path)
    audit.add_argument("--upload", type=Path, help="original ZIP or extracted upload root, preserving repository prefixes")
    audit.add_argument("--output", type=Path, required=True)
    review = cmds.add_parser("review")
    review.add_argument("before", type=Path); review.add_argument("after", type=Path)
    review.add_argument("--limit", type=int, default=12)
    review.add_argument("--output", type=Path, required=True)
    probe = cmds.add_parser("probe")
    probe.add_argument("review", type=Path); probe.add_argument("--limit", type=int, default=3)
    probe.add_argument("--output", type=Path, required=True)
    probe.add_argument("--axis", choices=["model", "output"], default="model")
    probe.add_argument("--model", default="agent", help="fixed model for output axis")
    probe.add_argument("--baseline-output", type=int, default=32768)
    probe.add_argument("--treatment-output", type=int, default=49152)
    summary = cmds.add_parser("probe-summary")
    summary.add_argument("run", type=Path); summary.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "input":
        if args.upload and not args.upload.exists():
            parser.error("upload path does not exist")
        result = audit_input(args.task, args.upload)
    elif args.command == "review":
        if args.limit < 3:
            parser.error("limit must be at least 3")
        result = prepare_review(args.before, args.after, args.limit)
    elif args.command == "probe":
        if args.limit < 1:
            parser.error("limit must be positive")
        result = prepare_probe(load(args.review), args.limit, args.axis, args.model, args.baseline_output, args.treatment_output)
    else:
        result = summarize_probe(args.run)
    write(args.output, result)
    print(json.dumps({"output": str(args.output), "policy": result["policy"]}))


if __name__ == "__main__":
    main()
