from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from analyze_completion_usage import aggregate_log, fields
from compare_scan_verdicts import compare_findings, compare_exports, compact_finding
from scan_experiment_conditions import compare_conditions, factorial_plan, validate_cell


def task(identity="before"):
    return dict(id=identity, project_id="project", status="completed", scan_type="agent", snapshot_json=dict(
        source={"fingerprint": "source"}, llm=dict(model="fast", scanner_model="fast", analyzer_model="fast", confirmer_model="fast", max_output_tokens=8192, temperature=0),
        limits={"audit_policy": "v1", "concurrency": 12}, task_config={}, scan_type="agent",
        app_version="build1", prompt_version="prompt1", custom_prompts=""))


class ExperimentConditionsTests(unittest.TestCase):
    def test_recovery_controls_change_one_knob_and_require_complete_settings(self):
        before, after = task(), task("after")
        for sample in (before, after):
            sample["snapshot_json"]["limits"]["recovery_experiments"] = dict(
                verification_initial_output_tokens=0, analyzer_gateway_split_retry=False, analyzer_gateway_tail_retry=False)
        knobs = after["snapshot_json"]["limits"]["recovery_experiments"]
        knobs["verification_initial_output_tokens"] = 16384
        self.assertTrue(compare_conditions(before, after, axis="initial_output")["controlled"])
        self.assertFalse(compare_conditions(before, after, axis="model")["controlled"])
        knobs["analyzer_gateway_tail_retry"] = True
        self.assertFalse(compare_conditions(before, after, axis="initial_output")["controlled"])
        knobs["verification_initial_output_tokens"] = 0
        self.assertTrue(compare_conditions(before, after, axis="gateway_tail")["controlled"])
        del before["snapshot_json"]["limits"]["recovery_experiments"]["analyzer_gateway_split_retry"]
        self.assertFalse(compare_conditions(before, after, axis="gateway_tail")["controlled"])

    def test_49k_initial_output_is_one_independent_axis(self):
        before, after = task(), task("after")
        for sample in (before, after):
            sample["snapshot_json"]["limits"]["recovery_experiments"] = dict(
                verification_initial_output_tokens=32768, analyzer_gateway_split_retry=False, analyzer_gateway_tail_retry=False)
        after["snapshot_json"]["limits"]["recovery_experiments"]["verification_initial_output_tokens"] = 49152
        self.assertTrue(compare_conditions(before, after, axis="initial_output")["controlled"])
        after["snapshot_json"]["llm"]["temperature"] = 0.6
        self.assertFalse(compare_conditions(before, after, axis="initial_output")["controlled"])

    def test_only_selected_models_can_change(self):
        before, after = task(), task("after")
        after["snapshot_json"]["llm"]["confirmer_model"] = "agent"
        self.assertTrue(compare_conditions(before, after)["controlled"])
        after["snapshot_json"]["prompt_version"] = "prompt2"
        result = compare_conditions(before, after)
        self.assertFalse(result["controlled"])
        self.assertIn("prompt_version", result["confounders"])
        self.assertFalse(compare_conditions(before, after, axis="engine")["controlled"])

    def test_missing_prompts_same_task_and_changed_source_are_not_controls(self):
        before, after = task(), task("after")
        self.assertTrue(compare_conditions(before, after, axis="repeat")["controlled"])
        self.assertFalse(compare_conditions(before, before, axis="repeat")["controlled"])
        del after["snapshot_json"]["custom_prompts"]
        self.assertFalse(compare_conditions(before, after, axis="repeat")["controlled"])
        after = task("after")
        after["snapshot_json"]["source"]["fingerprint"] = "changed"
        self.assertFalse(compare_conditions(before, after, axis="repeat")["matching_source"])

    def test_engine_axis_keeps_configuration_fixed(self):
        before, after = task(), task("after")
        after["snapshot_json"]["limits"]["audit_policy"] = "v2"
        self.assertTrue(compare_conditions(before, after, axis="engine")["controlled"])
        after["snapshot_json"]["limits"]["concurrency"] = 20
        self.assertFalse(compare_conditions(before, after, axis="engine")["controlled"])

    def test_factorial_cells_validate_actual_snapshots(self):
        before, after = task(), task("after")
        after["snapshot_json"]["limits"]["audit_policy"] = "v2"
        after["snapshot_json"]["llm"]["analyzer_model"] = "agent"
        after["snapshot_json"]["llm"]["confirmer_model"] = "agent"
        plan = factorial_plan(before, after)
        self.assertEqual(len(plan["cells"]), 4)
        self.assertTrue(validate_cell(plan, "current_engine_current_models", after)["valid"])
        self.assertFalse(validate_cell(plan, "current_engine_baseline_models", after)["valid"])
        mixed = deepcopy(after)
        mixed["snapshot_json"]["llm"]["analyzer_model"] = "fast"
        mixed["snapshot_json"]["llm"]["confirmer_model"] = "fast"
        self.assertTrue(validate_cell(plan, "current_engine_baseline_models", mixed)["valid"])
        self.assertFalse(validate_cell(plan, "missing", after)["valid"])


class VerdictComparisonTests(unittest.TestCase):
    def test_stale_review_contract_is_flagged_not_used_to_change_a_verdict(self):
        result = compact_finding(dict(verification_status="rejected", finding_metadata={"evidence_contract": {"action": "review"}}))
        self.assertEqual(result["status"], "rejected")
        self.assertTrue(result["consistency_flags"])

    def test_duplicates_new_absent_and_missing_are_not_flips(self):
        def finding(fp, status, identity, path="A.java"):
            return dict(id=identity, fingerprint=fp, verification_status=status, file_path=path, cwe="CWE-89", severity="high")
        left = [finding("flip", "confirmed", "one"), finding("dupe", "confirmed", "d1"), finding("dupe", "rejected", "d2"),
                finding("gone", "confirmed", "g"), finding(None, "confirmed", "m"), finding("collision", "confirmed", "c")]
        right = [finding("flip", "rejected", "two"), finding("dupe", "rejected", "d3"), finding("new", "confirmed", "n"), finding("collision", "rejected", "c2", "B.java")]
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a.json", Path(tmp) / "b.json"
            a.write_text(json.dumps(left), encoding="utf-8"); b.write_text(json.dumps(right), encoding="utf-8")
            result = compare_findings(a, b)
        self.assertEqual(result["transitions"], {"confirmed->rejected": 1})
        self.assertEqual(len(result["ambiguous"]), 2)
        self.assertEqual(len(result["unmatched"]), 2)
        self.assertEqual(len(result["missing_fingerprint_before"]), 1)
        self.assertEqual(result["review_sample"][0]["review_status"], "not_reviewed")

    def test_source_mismatch_prevents_finding_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            a.mkdir(); b.mkdir()
            before, after = task(), task("after")
            after["snapshot_json"]["source"]["fingerprint"] = "different"
            (a / "task_summary.json").write_text(json.dumps(before), encoding="utf-8")
            (b / "task_summary.json").write_text(json.dumps(after), encoding="utf-8")
            result = compare_exports(a, b)  # deliberately no findings files
        self.assertFalse(result["verdict_comparison"]["available"])


class CompletionAnalysisTests(unittest.TestCase):
    def test_later_unit_response_is_not_counted_as_final_failure(self):
        records = [dict(task="t", stage="analyzer", unit="same", recovery_id="first", outcome="empty_truncated"),
                   dict(task="t", stage="analyzer", unit="same", recovery_id="second", outcome="response_complete"),
                   dict(task="other", stage="analyzer", unit="same", recovery_id="third", outcome="empty_truncated")]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "log.txt"
            p.write_text("\n".join('[LLM completion outcome] ' + json.dumps(r) for r in records), encoding="utf-8")
            report = aggregate_log(p)["recovery_outcomes"]
        self.assertEqual(report["later_recovered_units"], [dict(task="t", stage="analyzer", count=1)])
        self.assertEqual(report["latest_unit_outcomes"], [dict(task="other", stage="analyzer", outcome="empty_truncated", count=1),
                                                         dict(task="t", stage="analyzer", outcome="response_complete", count=1)])
        self.assertEqual(sum(r["count"] for r in report["unresolved_responses"]), 2)

    def test_layers_usage_and_recovered_body_are_not_double_counted(self):
        events = [
            '[LLM request] event=failed task=t stage=analyzer unit=u error="LLM 输出预算耗尽，未产生正文"',
            '[LLM SSE summary] task="t" provider_model=["sec_llm" "agent"] stage="analyzer" unit="u" finish_reason="length" content_chars=0 usage_present=true prompt_tokens=10 completion_tokens=32768 reasoning_tokens_present=true reasoning_tokens=32768 effective_output_tokens=32768',
            '[LLM completion recovery] task=t stage=analyzer unit=u reason=observed_truncation',
            '[LLM body summary] task="t" provider="sec_llm" model="agent" stage="analyzer" unit="u" finish_reason="stop" content_chars=5 usage_present=false prompt_tokens=0 completion_tokens=0 reasoning_tokens_present=false reasoning_tokens=0',
            '[LLM completion outcome] ' + json.dumps(dict(task="t", stage="analyzer", recovery_id="id", outcome="response_complete", recovery_calls=[dict(outcome="empty_truncated"), dict(outcome="response_complete")]))]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "log.txt"; p.write_text("\n".join(events + events[-1:]), encoding="utf-8")
            report = aggregate_log(p)
        self.assertEqual(report["request_failures"][0]["count"], 1)
        summary = report["response_summaries"][0]
        self.assertEqual(summary["empty_length_completion_tokens"], {"32768": 1})
        self.assertEqual(summary["missing_usage_summaries"], 1)
        self.assertEqual(summary["reasoning_fraction_on_reported_usage"], 1)
        self.assertEqual(report["recovery_outcomes"]["calls"], 1)
        self.assertEqual(report["recovery_outcomes"]["duplicate_records"], 1)
        self.assertEqual(report["recovery_outcomes"]["recovered_responses"][0]["count"], 1)

    def test_legacy_log_does_not_invent_final_success_or_limits(self):
        line = '[LLM SSE summary] task="t" provider_model=["sec_llm" "fast"] stage="business_chain_audit" finish_reason="stop" content_chars=10 usage_present=true prompt_tokens=10 completion_tokens=20 reasoning_tokens_present=false reasoning_tokens=0'
        self.assertEqual(fields(line)["provider_model"], ["sec_llm", "fast"])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "log.txt"; p.write_text(line, encoding="utf-8")
            report = aggregate_log(p)
        self.assertFalse(report["recovery_outcomes"]["available"])
        self.assertEqual(report["response_summaries"][0]["effective_output_limits"], {})
        self.assertIsNone(report["response_summaries"][0]["reasoning_fraction_on_reported_usage"])


if __name__ == "__main__":
    unittest.main()
