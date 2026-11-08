"""Analysis contract tests, including an original OSV-payload offline replay."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT / "tools/d6_advisory/src"))
from d6_advisory import __version__
from d6_advisory.analysis import (PILOT_NAMES, VALUES, analyze_component, package_summary,
                                 validated_limits, result_kind, persist_and_finalize)
from d6_advisory.osv import digest, encoded, json_value, write_new
from d6_advisory.reporting import finalize_bundle

ORIGINAL = ROOT / "runtime/d6/positive/2026-10-24T150951.765315_0000-d8e1dad5"


class OriginalResponseReplay:
    """Offline original-body producer; never opens a socket or executes a target."""
    def __init__(self, root):
        self.root = root
        root.mkdir()
        self.deadline = time.monotonic() + 90
        self.exchanges = []

    def query(self, name, version):
        folder = self.root / "query-page-01"
        folder.mkdir()
        original = ORIGINAL / "queries/query-page-01"
        raw = (original / "response.raw").read_bytes()
        if digest(raw) != "11626fec30db4a2d8f7419a3afd7ea67bde4e41c92abba9e38f2b92cc55da48d":
            raise ValueError("ORIGINAL_REPLAY_BYTES_CHANGED")
        for filename in ("request.json", "response.raw", "response.json"):
            write_new(folder / filename, (original / filename).read_bytes())
        meta = json_value((folder / "response.json").read_bytes())
        self.exchanges.append({"label": "query-page-01", **meta})
        value = json_value(raw)
        return {"complete": True, "advisories": {item["id"]: item for item in value["vulns"]},
                "pages": [{"label": "query-page-01", "advisory_ids": [item["id"] for item in value["vulns"]]}]}


class AnalysisContractTests(unittest.TestCase):
    def test_report_failure_retains_completed_analysis_facts_without_fake_delivery(self):
        sandbox = ROOT / "runtime/d6/component-sandboxes"
        sandbox.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=sandbox) as location:
            folder = Path(location)
            self.assertTrue(folder.resolve().is_relative_to(sandbox.resolve()))
            def failed_exporter(*args):
                raise ValueError("PRESENTATION_FAILED")
            facts = {"schema": "test-completed-analysis", "kind": result_kind("analyze"), "source_complete": True}
            with self.assertRaisesRegex(ValueError, "PRESENTATION_FAILED"):
                persist_and_finalize(folder, facts, b"{}", failed_exporter)
            self.assertEqual(json.loads((folder / "analysis-observation.json").read_text()), facts)
            self.assertFalse((folder / "result.json").exists())
    def test_all_actual_mode_values_are_consumed_as_report_schema_kinds(self):
        self.assertEqual(result_kind("calibrate"), "calibration")
        self.assertEqual(result_kind("analyze"), "analysis")
        self.assertEqual(result_kind("boundary"), "boundary")
        with self.assertRaisesRegex(ValueError, "D6_MODE_UNSUPPORTED"):
            result_kind("analysis")
    def test_source_partial_match_does_not_turn_unknown_candidate_into_no_hit(self):
        self.assertEqual(package_summary([{"evaluation": {"status": "undetermined"}}], True)[0], "无法判定")
        self.assertEqual(package_summary([{"evaluation": {"status": "excluded"}}], False)[0], "无法判定")
        self.assertEqual(package_summary([{"evaluation": {"status": "withdrawn"}}], True)[0], "未命中")
        self.assertEqual(package_summary([{"evaluation": {"status": "match"}},
                                         {"evaluation": {"status": "undetermined"}}], False)[0], "命中")

    def test_calibration_producer_contract_and_consumer_bind_original_bytes(self):
        sandbox = ROOT / "runtime/d6/component-sandboxes"
        sandbox.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=sandbox) as location:
            root = Path(location)
            self.assertTrue(root.resolve().is_relative_to(sandbox.resolve()))
            (root / "runtime/d6/calibration").mkdir(parents=True)
            output = root / "runtime/d6/analyses/pilot"
            output.mkdir(parents=True)
            inventory = {"raw_files": {"requirements.txt": b"example==1\n"}, "components": [{}] * 165}
            positive_raw = b"original-positive-fact"
            calibration = {"kind": "calibration", "batch_state": "completed", "tool_version": __version__,
                "source_failures": [], "coverage": {"selected_components": 10},
                "components": [{"name": name, "query_complete": True, "queried": True} for name in PILOT_NAMES]}
            raw = encoded(calibration)
            write_new(output / "result.json", raw)
            limits = {"schema": "d6-calibrated-batch-limits/v1", "tool_version": __version__,
                "positive_result_sha256": digest(positive_raw), "source_files": {"requirements.txt": digest(b"example==1\n")},
                "calibration_result_ref": "runtime/d6/analyses/pilot/result.json", "calibration_result_sha256": digest(raw),
                "component_limit": 165, "total_seconds": 600}
            path = root / "runtime/d6/calibration/limits.json"
            write_new(path, encoded(limits))
            self.assertEqual(validated_limits(root, path, inventory, positive_raw)[0]["component_limit"], 165)
            with self.assertRaisesRegex(ValueError, "CALIBRATED_INPUT_CHANGED"):
                validated_limits(root, path, inventory | {"raw_files": {"requirements.txt": b"other==2\n"}}, positive_raw)

    def test_real_osv_payload_extract_match_report_zip_producer_consumer(self):
        sandbox = ROOT / "runtime/d6/component-sandboxes"
        sandbox.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=sandbox) as location:
            root = Path(location)
            self.assertTrue(root.resolve().is_relative_to(sandbox.resolve()))
            folder = root / "original-replay"
            for name in ("input", "queries", "advisories"):
                (folder / name).mkdir(parents=True)
            input_raw = b"Django==4.2.2\n"
            write_new(folder / "input/requirements.txt", input_raw)
            write_new(folder / "approval.json", encoded({"scope": "offline component replay; no new live observation"}))
            row = {"component_id": "component-original-replay", "name": "django", "original_name": "Django",
                   "version": "4.2.2", "source_refs": [{"path": "input/requirements.txt", "line": 1, "sha256": digest(input_raw)}]}
            with patch("d6_advisory.analysis.OSV", OriginalResponseReplay):
                exchanges, _expected = analyze_component(folder, row, time.monotonic() + 90)
            self.assertEqual(row["conclusion"], "命中")
            original_id = next(item for item in row["advisories"] if item["id"] == "PYSEC-2023-100")
            self.assertEqual(original_id["evaluation"]["status"], "match")
            self.assertTrue(all(item["source_refs"][0]["pointer"].startswith("/vulns/") for item in row["advisories"]))
            result = {"schema": "d6-advisory-analysis/v1", "analysis_id": folder.name, "kind": result_kind("analyze"),
                "tool_version": __version__, "started_at": "2026-10-24T00:00:00Z", "finished_at": "2026-10-24T00:00:01Z",
                "elapsed_seconds": 1, "project_ref": "test:original-response-replay", "snapshot_ref": "local:component-replay",
                "native_platform_run": False, "independently_reviewed": False, "target_access_count": 0,
                "responsibility_retained": False, "batch_state": "completed", "source_failures": [],
                "components": [row], "network_exchanges": exchanges, "limits": {},
                "coverage": {"inventory_components": 1, "N": 1, "selected_components": 1, "unselected_components": 0,
                    "executed_components": 1, "conclusion_counts": {value: int(value == "命中") for value in VALUES}}}
            export = finalize_bundle(folder, result, encoded({"scope": "offline test baseline"}))
            self.assertTrue(export["delivery_complete"])
            self.assertTrue((root / export["path"]).is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
