"""Finite integration negatives for the first positive gate; all data synthetic."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

SOURCE = Path(__file__).absolute().parents[2] / "tools/d6_advisory/src"
sys.path.insert(0, str(SOURCE))
from d6_advisory.runner import decide_oracle, input_profile, main


class InitialGateTests(unittest.TestCase):
    def setUp(self):
        self.component = {"name": "example", "version": "1.2"}
        self.oracle = {"expected_advisory_id": "SYNTH-TEST", "advisory_substitution_allowed": False,
                       "alias_substitution_allowed": False, "must_be_not_withdrawn": True}
        self.advisory = {"id": "SYNTH-TEST", "affected": [{"package": {"ecosystem": "PyPI", "name": "Example"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1"}, {"fixed": "2"}]}]}]}

    def query(self, value=None):
        return {"complete": True, "advisories": {"SYNTH-TEST": value or self.advisory}}

    def test_exact_active_query_and_detail_match_establish_gate(self):
        result = decide_oracle(self.component, self.query(), self.advisory, self.oracle)
        self.assertTrue(result["positive_established"])

    def test_withdrawn_original_id_never_rescued_by_matching_alias(self):
        withdrawn = self.advisory | {"withdrawn": "2026-01-01T00:00:00Z", "aliases": ["SYNTH-ALIAS"]}
        query = {"complete": True, "advisories": {"SYNTH-ALIAS": self.advisory | {"id": "SYNTH-ALIAS"}}}
        result = decide_oracle(self.component, query, withdrawn, self.oracle)
        self.assertFalse(result["positive_established"])
        self.assertEqual(result["detail_evaluation"]["status"], "withdrawn")
        self.assertFalse(result["real_project_analysis_permitted"])

    def test_detail_match_without_original_id_in_query_does_not_establish_gate(self):
        result = decide_oracle(self.component, {"complete": True, "advisories": {}}, self.advisory, self.oracle)
        self.assertFalse(result["positive_established"])
        self.assertIn("EXPECTED_ID_NOT_RETURNED_BY_QUERY", result["reasons"])

    def test_incomplete_query_does_not_establish_gate(self):
        query = self.query() | {"complete": False}
        self.assertFalse(decide_oracle(self.component, query, self.advisory, self.oracle)["positive_established"])

    def test_default_entry_has_no_task_io_or_network(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([]), 0)
        facts = json.loads(output.getvalue())
        self.assertEqual(facts["task_io"], 0)
        self.assertEqual(facts["network_calls"], 0)

    def test_actual_fixture_producer_and_consumer_bind_same_source_fields(self):
        workspace = SOURCE.parents[2]
        oracle = json.loads((workspace / "tools/d6_advisory/oracles/django-initial-v1.json").read_text(encoding="utf-8"))
        component, raw = input_profile(workspace / oracle["input_ref"], oracle)
        self.assertEqual(component["name"], oracle["package"]["name"])
        self.assertEqual(component["version"], oracle["package"]["version"])
        self.assertEqual(set(raw), {"startup.yaml", "business_rules.yaml", "identity_data.yaml", "source_binding.json", "requirements.txt"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
