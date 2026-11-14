import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from scan_audit_workbench import inventory_state, upload_manifest, audit_input, prepare_probe, normalized, summarize_probe, verify_selected_content


class InputAuditTests(unittest.TestCase):
    def test_content_fingerprint_matches_go_golden_and_detects_same_size_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / "repo").mkdir()
            (root / "repo/a.txt").write_bytes(b"line\r\n")
            (root / "repo/z.bin").write_bytes(b"\x00\xff")
            inventory = dict(enumeration_complete=True, entries=[dict(path=p, selected=True) for p in ("repo/a.txt", "repo/z.bin")])
            source = dict(fingerprint="272e8724e719c9890852e4f3b5a1a219b4db2b4d24439bc7459d26b6ec802e09", repositories=[dict(
                name="repo", prefix="", file_count=2, tree_fingerprint="2acc77aebe3d08264614f59194203925b439b8e6bc67b0e955699cd32d79cba3")])
            manifest, errors = upload_manifest(root)
            self.assertTrue(verify_selected_content(root, inventory, source, manifest, errors)["content_identity_verified"])
            # Same names and sizes do not establish same source.
            (root / "repo/a.txt").write_bytes(b"edit\r\n")
            self.assertEqual(verify_selected_content(root, inventory, source, manifest, errors)["status"], "mismatch")
            self.assertEqual(verify_selected_content(root, inventory, source, manifest, errors, max_bytes=1)["status"], "unverified")
            inventory["enumeration_complete"] = False
            self.assertEqual(verify_selected_content(root, inventory, source, manifest, errors)["status"], "unverified")

    def test_zip_fingerprint_streams_exact_bytes_and_excludes_unselected_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "source.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("repo/a.txt", b"line\r\n"); z.writestr("repo/z.bin", b"\x00\xff"); z.writestr("vendor/unused", "extra")
            inventory = dict(enumeration_complete=True, entries=[dict(path=k, selected=True) for k in ("repo/z.bin", "repo/a.txt")])
            source = dict(fingerprint="272e8724e719c9890852e4f3b5a1a219b4db2b4d24439bc7459d26b6ec802e09", repositories=[dict(
                name="repo", prefix="", file_count=2, tree_fingerprint="2acc77aebe3d08264614f59194203925b439b8e6bc67b0e955699cd32d79cba3")])
            manifest, errors = upload_manifest(p)
            self.assertTrue(verify_selected_content(p, inventory, source, manifest, errors)["content_identity_verified"])
            self.assertFalse((Path(tmp) / "repo").exists())
            source["repositories"].append(dict(source["repositories"][0]))
            self.assertEqual(verify_selected_content(p, inventory, source, manifest, errors)["status"], "unverified")

    def test_absence_is_scoped_and_excluded_subtree_remains_unknown(self):
        inv = dict(enumeration_complete=True, entries=[dict(path="repo/vendor", excluded_subtree=True),
                                                     dict(path="repo/app/Kernel.php", selected=True)])
        self.assertEqual(inventory_state("repo/vendor/A.php", inv)["state"], "unknown_below_unenumerated_tree")
        self.assertEqual(inventory_state("repo/app/kernel.php", inv)["state"], "path_mismatch")
        self.assertEqual(inventory_state("app/Kernel.php", inv)["state"], "path_mismatch")
        self.assertEqual(inventory_state("repo/app", inv)["state"], "present_directory")
        self.assertEqual(inventory_state("repo/Missing.php", inv)["state"], "absent_at_exact_path")
        inv["enumeration_complete"] = False
        self.assertEqual(inventory_state("repo/Missing.php", inv)["state"], "unknown_incomplete_inventory")
        self.assertEqual(normalized("../secrets"), "")

    def test_zip_is_listed_not_extracted_and_duplicate_is_ambiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "upload.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("repo/a.php", "abc"); z.writestr("../escape.php", "ignored")
            manifest, errors = upload_manifest(p)
            self.assertEqual(manifest, {"repo/a.php": 3}); self.assertTrue(errors)
            self.assertFalse((Path(tmp) / "repo").exists())

    def test_latest_inventory_and_request_read_state_are_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / "task_summary.json").write_text(json.dumps(dict(id="t", snapshot_json={})))
            rows = [dict(phase="preparation", updated_at="1", state_json={"selection": {"enumeration_complete": True,
                "entries": [dict(path="a.php", selected=True, reason="selected_not_yet_read", bytes=3)]}})]
            for time, status in (("2", "partial"), ("3", "supplied")):
                rows.append(dict(updated_at=time, state_json=dict(finding_id="f", trace={"request_statuses": [
                    dict(request=dict(file_path="a.php", kind="source"), status=status)]})))
            (p / "agent_checkpoints.json").write_text(json.dumps(rows))
            report = audit_input(p)
            self.assertFalse(report["original_upload_independently_checked"])
            self.assertEqual(len(report["requests"]), 1)
            self.assertEqual(report["requests"][0]["retrieval_status"], "supplied")
            self.assertEqual(report["requests"][0]["inventory"]["reason"], "selected_not_yet_read")


class ProbePreparationTests(unittest.TestCase):
    def test_duplicate_or_changed_prompt_run_is_not_a_completed_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            manifest = dict(status="completed", prepared=dict(plan=dict(cases=[dict(id="f", stage="analyzer")],
                repeats=2, baseline_model="fast", treatment_model="agent"), prompt_sha256=["frozen"]))
            (p / "manifest.json").write_text(json.dumps(manifest))
            rows = [dict(case_id="f", stage="analyzer", repeat=n, arm=arm, model=model, prompt_sha256="frozen",
                         outcome="response_complete", guarded_decision="needs_review", milliseconds=1)
                    for n in (1, 2) for arm, model in (("baseline", "fast"), ("treatment", "agent"))]
            def save():
                (p / "observations.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
            save(); self.assertTrue(summarize_probe(p)["complete_and_paired"])
            rows[-1]["prompt_sha256"] = "changed"
            save(); self.assertFalse(summarize_probe(p)["complete_and_paired"])
            rows[-1]["prompt_sha256"] = "frozen"; rows.append(rows[-1])
            save(); self.assertFalse(summarize_probe(p)["complete_and_paired"])

    def test_previous_verdict_never_enters_probe_and_missing_host_source_skips(self):
        sample = dict(fingerprint="f", after=dict(file_path="a.php", line=2, severity="high", cwe="CWE-89", status="confirmed", code_snippet="invented"),
                      source_evidence={"after": [{"reference": dict(file_path="a.php", line=1, end_line=3, code="real source")} ]})
        report = dict(before_task="a", after_task="b", conditions={}, verdict_comparison={"review_sample": [sample]})
        probe = prepare_probe(report)
        self.assertEqual(len(probe["cases"]), 2)
        self.assertNotIn("confirmed", json.dumps(probe)); self.assertNotIn("invented", json.dumps(probe))
        sample["after"]["line"] = 10
        self.assertEqual(prepare_probe(report)["cases"], [])


if __name__ == "__main__":
    unittest.main()
