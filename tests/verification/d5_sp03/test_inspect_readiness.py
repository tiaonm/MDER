"""Pure checks for the fixed readiness reviewer, not SP03 target experiments."""
from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from verification.d5_sp03 import inspect_readiness as gate


class ReadinessTests(unittest.TestCase):
    def test_prepare_default_never_calls_review_or_task_reads(self):
        with patch.object(gate, "review", side_effect=AssertionError("unexpected review")), \
                patch.object(gate, "read", side_effect=AssertionError("unexpected file read")), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gate.main([]), 0)
        result = json.loads(out.getvalue())
        self.assertEqual((result["task_reads"], result["task_writes"], result["target_experiments_executed"]), (0, 0, 0))

    def test_route_inventory_uses_ast_not_comments_or_strings(self):
        raw = b'''# @app.post("/fake")\ns = '@app.post("/string")'\n@app.post("/actual")\nasync def actual(request):\n return None\n'''
        self.assertEqual([r["path"] for r in gate.registered_routes(raw)], ["/actual"])

    def test_cas_predicate_is_not_runtime_fencing_or_falsification(self):
        raw = b'''class D3Repository:\n def update(self):\n  sql = "UPDATE d2.entities SET body=%s,version=%s WHERE kind=%s AND id=%s AND version=%s"\n'''
        value = gate.cas_review(raw)
        self.assertTrue(value["has_row_version_predicate"])
        self.assertFalse(value["generation_predicate_present"])
        self.assertIsNone(value["runtime_fencing_proven"])

    def test_current_approval_and_original_spec_are_bound_without_runtime_profile(self):
        parent = gate.ROOT / "runtime/d5/approvals/sp03-v1"
        value = gate.validate_approval((parent / "confirmation.json").read_bytes(), (parent / "specification-proposed.md").read_bytes())
        self.assertTrue(value["oracle_design_confirmed"])
        self.assertFalse(value["runtime_profile_materialized"])
        self.assertIsNone(value["actual_ids_actions_budget_values"])

    def test_mutated_approval_or_proposal_is_rejected(self):
        parent = gate.ROOT / "runtime/d5/approvals/sp03-v1"
        approval = (parent / "confirmation.json").read_bytes()
        proposal = (parent / "specification-proposed.md").read_bytes()
        for a, p in ((approval + b" ", proposal), (approval, proposal + b" ")):
            with self.assertRaisesRegex(gate.ReviewError, "REVIEW_APPROVAL_BYTES_CHANGED"):
                gate.validate_approval(a, p)

    def test_duplicate_and_nonfinite_json_are_rejected(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}'):
            with self.assertRaises(gate.ReviewError):
                gate.decode(raw)

    def test_complete_file_map_detects_extra_file_and_original_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / "one.py").write_bytes(b"one")
            before = gate.release_map(root)
            (root / "extra.py").write_bytes(b"extra")
            self.assertNotEqual(gate.release_map(root), before)
            (root / "extra.py").unlink(); (root / "one.py").write_bytes(b"changed")
            self.assertNotEqual(gate.release_map(root), before)

    def test_oversize_read_is_rejected_and_result_write_never_replaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"; source.write_bytes(b"12345")
            with self.assertRaisesRegex(gate.ReviewError, "REVIEW_INPUT_TOO_LARGE"):
                gate.read(source, maximum=4)
            output = Path(tmp) / "result.json"
            gate.write_new(output, {"first": True}); original = output.read_bytes()
            with self.assertRaises(FileExistsError):
                gate.write_new(output, {"first": False})
            self.assertEqual(output.read_bytes(), original)

    def test_actual_frozen_source_review_stays_blocked_and_metrics_are_null(self):
        result = gate.review(gate.ROOT)
        self.assertEqual(result["result"], "blocked")
        self.assertEqual(result["method"], "source_and_profile_readiness_review")
        self.assertFalse(result["dynamic_falsification"])
        self.assertFalse(result["parent_av03_pass"])
        self.assertEqual(result["target_experiments_executed"], 0)
        self.assertTrue(all(value is None for value in result["actual_metrics"].values()))
        self.assertEqual(result["summary"]["readiness_blockers"], 6)
        self.assertEqual(result["execution_platform"]["files"], 46)
        self.assertEqual(result["checks"][4]["detail"]["archived_generation"], 1)
        self.assertIsNone(result["checks"][4]["detail"]["live_database_generation"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
