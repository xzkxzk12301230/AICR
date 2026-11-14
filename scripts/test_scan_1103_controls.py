from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from compare_lookup_diagnostics import analyze, compare, diagnose, legacy_entry_ids, stable_entry
from scan_audit_workbench import prepare_probe, summarize_probe
from scan_experiment_conditions import compare_conditions
from test_scan_experiments import task


class FollowupControlsTests(unittest.TestCase):
    def test_effective_chain_axis_accepts_new_task_override_without_other_changes(self):
        before, after = task(), task("after")
        limits = dict(max_rounds=12, max_calls=14, max_provider_calls=42, max_reserved_tokens=512000)
        for sample in (before, after):
            sample["snapshot_json"]["limits"]["business_chain"] = dict(limits)
        after["snapshot_json"]["limits"]["business_chain"]["max_calls"] = 20
        after["snapshot_json"]["task_config"]["business_chain_limits"] = dict(max_calls=20)
        self.assertTrue(compare_conditions(before, after, axis="chain_calls")["controlled"])
        after["snapshot_json"]["limits"]["business_chain"]["max_rounds"] = 18
        self.assertFalse(compare_conditions(before, after, axis="chain_calls")["controlled"])
        after["snapshot_json"]["limits"]["business_chain"]["max_rounds"] = 12
        after["snapshot_json"]["task_config"]["business_chain_limits"]["max_calls"] = 19
        self.assertFalse(compare_conditions(before, after, axis="chain_calls")["controlled"])
        after["snapshot_json"]["task_config"]["business_chain_limits"]["max_calls"] = 20
        before["snapshot_json"]["limits"]["business_chain"] = None
        self.assertFalse(compare_conditions(before, after, axis="chain_calls")["controlled"])

    def test_output_probe_is_paired_and_reasoning_absence_stays_unknown(self):
        sample = dict(fingerprint="f", after=dict(file_path="a.java", line=1, cwe="CWE-89", severity="high"),
                      source_evidence=dict(after=[dict(reference=dict(file_path="a.java", line=1, end_line=1, code="query(input);"))]))
        review = dict(verdict_comparison=dict(review_sample=[sample]), before_task="before", after_task="after", source={}, conditions={})
        plan = prepare_probe(review, axis="output", baseline_output=32768, treatment_output=49152)
        self.assertEqual(plan["baseline_model"], plan["treatment_model"])
        self.assertEqual(len(plan["cases"]), 2)
        with self.assertRaises(ValueError):
            prepare_probe(review, axis="output", baseline_output=8192, treatment_output=8192)
        manifest = dict(status="completed", prepared=dict(plan=plan, prompt_sha256=["analyzer", "confirmer"]))
        rows = []
        for case in plan["cases"]:
            for repeat in (1, 2):
                for arm in ("baseline", "treatment"):
                    row = dict(case_id=case["id"], stage=case["stage"], repeat=repeat, arm=arm, model="agent",
                               prompt_sha256=case["stage"], max_output_tokens=plan[arm+"_output_tokens"],
                               milliseconds=1, outcome="response_complete")
                    if arm == "baseline":
                        row.update(reported_reasoning_tokens=150, reported_output_tokens=200)
                    rows.append(row)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "manifest.json").write_text(json.dumps(manifest))
            def report():
                (folder / "observations.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
                return summarize_probe(folder)
            summary = report()
            self.assertTrue(summary["complete_and_paired"])
            self.assertEqual(summary["metrics"]["baseline"]["reported_reasoning_share"], 0.75)
            self.assertIsNone(summary["metrics"]["treatment"]["reported_reasoning_share"])
            self.assertEqual(summary["metrics"]["treatment"]["reasoning_usage_missing"], 4)
            rows[1]["max_output_tokens"] = 8192
            self.assertFalse(report()["complete_and_paired"])

    def test_same_requested_path_required_for_selected_path_rejection(self):
        s = dict(request=dict(kind="source", file_path="a.java"), source_scope=dict(selected=True),
                 missing=["outside_scan_selection:b.java"])
        self.assertEqual(diagnose(s), "related_target_outside_selection")
        s["missing"] = ["outside_scan_selection:a.java"]
        self.assertEqual(diagnose(s), "selected_path_rejected")

    def test_latest_checkpoints_align_by_entry_not_policy_dependent_job(self):
        entry = dict(file_path="a.java", name="run", source_hash="same", line=1)
        request = dict(kind="callers", symbol="A#run")
        before = dict(task="a", project="p", source=dict(fingerprint="src"), requests=[dict(job_id="old-policy", entry_key=stable_entry(entry), request=request, status="supplied", diagnostic="supplied")])
        after = deepcopy(before)
        after["task"] = "b"
        after["requests"][0].update(job_id="new-policy", status="not_found", diagnostic="declared_no_bound_callers")
        comparison = compare(before, after)
        self.assertEqual(comparison["matched_request_targets"], 1)
        self.assertEqual(len(comparison["transitions"]), 1)
        after["requests"][0]["entry_key"] = None
        self.assertEqual(compare(before, after)["matched_request_targets"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "task_summary.json").write_text(json.dumps(dict(id="task", project_id="p", snapshot_json={})))
            rows = []
            for stamp, status in (("3", "not_found"), ("2", "supplied")):
                rows.append(dict(phase="business_chain_state", updated_at=stamp, state_json=dict(result=dict(job_id="job", entry_identity=entry, status="incomplete", source_lookup_reviews=[dict(round=1, requests=[request], request_statuses=[dict(request=request, status=status)])]))))
            (folder / "agent_checkpoints.json").write_text(json.dumps(rows))
            report = analyze(folder)
            self.assertEqual(len(report["jobs"]), 1)
            self.assertEqual(report["requests"][0]["status"], "not_found")
            self.assertNotIn("packet", json.dumps(report))

    def test_legacy_entry_hash_requires_exact_graph_and_policy(self):
        summaries = {"entry": dict(file_path="a.java", name="run", source_hash="hash", targets=["callee"]),
                     "callee": dict(file_path="b.java", name="read", source_hash="h2", targets=[])}
        raw = json.dumps(["policy", "src", "entry", ["entry", "callee"]], separators=(",", ":"))
        job = hashlib.sha256(raw.encode()).hexdigest()
        identities = legacy_entry_ids(summaries, "policy", "src")
        self.assertEqual(identities[job]["name"], "run")
        self.assertNotIn(job, legacy_entry_ids(summaries, "other-policy", "src"))
        del summaries["entry"]["targets"]
        self.assertNotIn(job, legacy_entry_ids(summaries, "policy", "src"))


if __name__ == "__main__":
    unittest.main()
