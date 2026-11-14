import unittest

from summarize_business_chain_gaps import summarize


class GapSummaryTests(unittest.TestCase):
    def test_latest_job_deduplicates_reasons_and_excludes_completed(self):
        def row(job, stamp, status, gaps, **extra):
            return {"phase": "business_chain_state", "updated_at": stamp,
                    "state_json": {"result": {"job_id": job, "status": status, "gaps": gaps, **extra}}}
        result = summarize([
            row("a", "1", "incomplete", ["provider_error"]),
            row("a", "2", "incomplete", ["no_new_chain_source", "local_lookup_unresolved:x", "local_lookup_unresolved:y"],
                source_lookup_reviews=[{"missing": ["outside_scan_selection:z"], "request_statuses": [{"missing": ["source_not_in_scan:z"]}]}]),
            row("b", "1", "incomplete", ["unsupported_request:x"]),
            row("b", "2", "completed", []),
            row("a", "0", "incomplete", ["inventory_not_found:obsolete"]),
        ])
        self.assertEqual(result["jobs"], 2)
        self.assertEqual(result["incomplete"], 1)
        self.assertEqual(result["gap_job_counts"], {"local_lookup_unresolved": 1, "no_new_chain_source": 1, "outside_scan_selection": 1, "source_not_in_scan": 1})
        self.assertEqual(result["gap_job_counts"], result["no_new_gap_job_counts"])

    def test_persisted_review_takes_precedence_over_legacy_and_step_fallbacks(self):
        result = summarize([{"phase": "business_chain_state", "state_json": {"result": {
            "job_id": "a", "status": "incomplete", "gaps": ["no_new_chain_source"],
            "source_lookup_reviews": [{"missing": ["lookup_reference_window:x"]}],
            "lookup_reviews": [{"missing": ["obsolete_review:x"]}],
            "recovery_steps": [{"missing": ["obsolete_step:x"], "input_gaps": ["local_lookup_unresolved:y"]}],
        }}}])
        self.assertEqual(result["gap_job_counts"], {
            "local_lookup_unresolved": 1, "no_new_chain_source": 1, "lookup_reference_window": 1,
        })


if __name__ == "__main__":
    unittest.main()
