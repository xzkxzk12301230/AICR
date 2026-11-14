import json
from pathlib import Path
import tempfile
import unittest
from export_scan_followups import export_task, work_item, compare_tasks


class FollowupExportTests(unittest.TestCase):
    def test_latest_job_state_and_unblocked_review_are_not_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def save(name, value):
                (root / name).write_text(json.dumps(value), encoding="utf-8")
            save("task_summary.json", {"id": "task", "snapshot_json": {}})
            rows = []
            for job, status, calls in [("closed", "incomplete", 1), ("closed", "completed", 2), ("pending", "incomplete", 3)]:
                rows.append({"phase": "business_chain_state", "state_json": {"result": {
                    "job_id": job, "status": status, "provider_calls": calls,
                    "gaps": ["chain_token_budget"]}}})
            save("agent_checkpoints.json", rows)
            save("findings.json", [
                {"id": "candidate", "severity": "high", "verification_status": "needs_review", "finding_metadata": {"evidence_recovery": {"blocked": False, "stop_reason": "source_not_in_scan"}}},
                {"id": "resolved", "severity": "critical", "verification_status": "rejected"}])
            result = export_task(root)
            self.assertEqual(result["metrics"]["business_chain_incomplete"], 1)
            self.assertEqual(result["metrics"]["provider_calls"], 5)
            self.assertEqual(result["metrics"]["unclosed_candidates"], 1)
            self.assertEqual(result["metrics"]["blocked_candidates"], 0)
            self.assertEqual(result["metrics"]["high_risk_unclosed_candidates"], 1)
            self.assertEqual(result["items"][0]["priority"], "P1")
            self.assertTrue(result["items"][1]["risk_assessment_required"])

    def test_execution_cause_never_downgrades_high_risk(self):
        for stop in ("request_budget_exhausted", "lookup_reference_window", "request_failed", "no_new_evidence"):
            item = work_item("task", "candidate", "id", "high", stop)
            self.assertEqual(item["priority"], "P1")
            self.assertTrue(item["security_review_required"])
        self.assertNotEqual(work_item("run1", "candidate", "id", "high", "budget")["id"],
                            work_item("run2", "candidate", "id", "high", "budget")["id"])

    def test_trends_require_same_source_and_disclose_policy_changes(self):
        metrics = dict.fromkeys(("business_chain_incomplete", "unclosed_candidates", "blocked_candidates", "high_risk_unclosed_candidates", "provider_calls", "reserved_tokens"), 1)
        old = dict(task_id="old", project_id="project", source={"fingerprint": "source"}, metrics=metrics, policies={"version": "v1"})
        new = dict(old, task_id="new", policies={"version": "v2"})
        comparison = compare_tasks([new], [old])[0]
        self.assertTrue(comparison["comparable"])
        self.assertFalse(comparison["same_scan_conditions"])
        self.assertEqual(comparison["changed_conditions"], ["policies"])
        new["source"] = {"fingerprint": "different"}
        self.assertFalse(compare_tasks([new], [old])[0]["comparable"])


if __name__ == "__main__":
    unittest.main()
