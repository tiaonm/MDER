"""Sixteen B1 producer, grant, cancellation and no-side-effect methods. Not run."""

import importlib
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

import engine_protocol as ep
import security_engine
from security_engine.boundary import admit, require_public_identity
from security_engine.limits import Budget
from security_engine.worker import Events
from . import support as h


class BoundaryTests(unittest.TestCase):
    def test_b01_exact_package(self):
        require_public_identity()
        want = h.expectation("B01")
        self.assertEqual((ep.PACKAGE_VERSION, ep.PROTOCOL_VERSION), (want["package"], want["wire"]))
        with mock.patch.object(ep, "PACKAGE_VERSION", "other"):
            with self.assertRaises(ep.ProtocolError):
                require_public_identity()

    def test_b02_job_identity(self):
        c = h.engineering("B02")
        c.values["job"]["manifest_sha256"] = "f" * 64
        with self.assertRaises(ep.ProtocolError) as caught:
            admit(c.raw(), c.launch())
        self.assertEqual(caught.exception.code.value, h.expectation("B02")["error"])
        self.assertEqual(c.reads, [])

    def test_b03_task_gate(self):
        c = h.engineering("B03")
        c.values["job"]["task_kind"] = "analyze"
        with self.assertRaises(ep.ProtocolError) as caught:
            admit(c.raw(), c.launch())
        self.assertEqual(caught.exception.code.value, h.expectation("B03")["error"])

    def test_b04_read_grant(self):
        c = h.engineering("B04")
        c.values["job"]["read_grants"][0]["source_refs"] = []
        c.reseal()
        with self.assertRaises(ep.ProtocolError) as caught:
            c.run()
        self.assertEqual(caught.exception.code.value, h.expectation("B04")["error"])
        self.assertEqual(len(c.reads), h.expectation("B04")["source_reads"])

    def test_b05_production_gate(self):
        c = h.engineering("B05")
        c.values["policy"]["mode"] = "production"
        c.reseal()  # Keep exact input hashes: reject real missing production acceptance.
        with self.assertRaises(ep.ProtocolError) as caught:
            c.run()
        self.assertEqual(caught.exception.code.value, h.expectation("B05")["error"])

    def test_b06_public_projection(self):
        c = h.engineering("B06")
        result, stage, _ = c.run()
        want = h.expectation("B06")
        nodes = h.rows(stage, "node")
        self.assertTrue(nodes)
        for node in nodes:
            self.assertEqual(sorted(node), want["node_fields"])
            self.assertIn(node["origin"]["kind"], ("source_span", "source_file"))
        self.assertEqual(result.envelope.as_dict()["observations"], want["observations"])
        self.assertNotIn("committed", result.envelope.payload)
        h.full_verify(c, result, stage)

    def test_b07_actual_pages(self):
        c = h.engineering("B07")
        result, stage, _ = c.run()
        receipt = h.full_verify(c, result, stage)
        actual = sum(len(h.rows(stage, kind)) for kind in ("node", "edge", "index", "diagnostic"))
        self.assertGreaterEqual(actual, h.expectation("B07")["minimum_records"])
        self.assertEqual(receipt.observed_records, actual)
        self.assertIn("not_runtime_commit", receipt.stage)

    def test_b08_truncated_member(self):
        c = h.engineering("B08")
        result, stage, _ = c.run()
        path = next(p for p in stage.data if p.endswith(".jsonl"))
        original = stage.data[path]
        with self.assertRaises(ep.ProtocolError) as caught:
            h.full_verify(c, result, stage, {path: original[:-1]})
        self.assertEqual(caught.exception.code.value, h.expectation("B08")["error"])
        self.assertEqual(stage.data[path], original)

    def test_b09_coverage_population(self):
        c = h.Engineering({})
        result, stage, _ = c.run()
        plan = ep.index_coverage_plan(c.values["job"], c.values["manifest"], c.values["inventory"], c.values["capability"])
        coverage = json.loads(stage.data[result.envelope["coverage_ref"]["relative_path"]])
        counts = ep.counts(coverage, plan)
        self.assertEqual(counts["files"].completion_fraction, h.expectation("B09")["empty_completion_fraction"])
        self.assertEqual(counts["files"].total, 0)
        self.assertEqual(len(coverage["populations"]), 5)

    def test_b10_event_stream(self):
        c = h.engineering("B10")
        result, _, lines = c.run()
        actual = [json.loads(line) for line in lines]
        want = h.expectation("B10")
        self.assertEqual((actual[0]["event"], actual[-1]["event"]), (want["first"], want["last"]))
        self.assertEqual([x["seq"] for x in actual], list(range(1, len(actual) + 1)))
        self.assertTrue(all(x["stream_id"] == c.launch().stream_id for x in actual))
        self.assertTrue(all(line.endswith(b"\n") and not line.endswith(b"\r\n") and len(line) <= 65_536 for line in lines))
        self.assertNotIn("exit_code", result.envelope.payload)

    def test_b11_cancel_latch(self):
        c = h.engineering("B11")
        request = ep.make_cancel_request(c.values["job"], "cancel.fixture", "2026-11-01T00:00:00.000Z")
        controls = iter([h.literal(request)])
        def control():
            return next(controls, None), h.NOW
        result, stage, lines = c.run(control=control, clock=lambda: 0.0)
        want = h.expectation("B11")
        self.assertEqual((result.envelope["processing_state"], result.envelope["termination_reason"]),
                         (want["state"], want["reason"]))
        self.assertEqual(len(c.reads), want["source_reads"])
        checkpoints = [json.loads(v) for p, v in stage.data.items() if "checkpoint." in p]
        self.assertTrue(all(x["cancel_request_ref"] is not None for x in checkpoints))
        self.assertEqual(json.loads(lines[-1])["payload"]["termination_reason"], "cancel")

    def test_b12_cancel_then_success(self):
        c = h.engineering("B12")
        normal, _, _ = c.run()
        accepted = admit(c.raw(), c.launch())
        plan = ep.index_coverage_plan(c.values["job"], c.values["manifest"], c.values["inventory"], c.values["capability"])
        events = Events(accepted, plan, Budget(), lambda _line: None)
        events.emit("started", {"engine_id": c.launch().artifacts.producer_id, "engine_version": c.launch().artifacts.producer_version,
                              "task_kind": "index"}, [])
        events.stream.note_cancel(ep.make_cancel_request(c.values["job"], "cancel.fixture", "2026-11-01T00:00:00.000Z"))
        with self.assertRaises(ep.ProtocolError) as caught:
            events.finish(normal.envelope.as_dict(), normal.envelope_artifact.as_dict())
        self.assertEqual(caught.exception.code.value, h.expectation("B12")["error"])

    def test_b13_terminal_partial(self):
        c = h.engineering("B13")
        result, stage, _ = c.run()
        want = h.expectation("B13")
        self.assertEqual((result.envelope["processing_state"], result.envelope["termination_reason"]), (want["state"], want["reason"]))
        self.assertEqual(result.envelope.as_dict()["observations"], want["observations"])
        coverage = json.loads(stage.data[result.envelope["coverage_ref"]["relative_path"]])
        self.assertTrue(coverage["gaps"])
        self.assertTrue(h.rows(stage, "diagnostic"))
        h.full_verify(c, result, stage)

    def test_b14_staging_ownership(self):
        c = h.engineering("B14")
        stage = h.MemoryStage()
        path = c.launch().artifacts.output_prefix + "coverage.json"
        stage.data[path] = b"retained-original"
        with self.assertRaises(FileExistsError):
            c.run(stage=stage)
        self.assertEqual(stage.data[path], b"retained-original")
        c.values["job"]["committed"] = True
        with self.assertRaises(ep.ProtocolError):
            admit(c.raw(), c.launch())

    def test_b15_no_side_effect_import(self):
        before = {x for x in sys.modules if x.startswith(("tree_sitter", "product_console"))}
        with mock.patch("security_engine.frontends.javascript.load_language", side_effect=AssertionError("native load")), \
             mock.patch.object(Path, "read_bytes", side_effect=AssertionError("target/schema read")), \
             mock.patch.object(Path, "open", side_effect=AssertionError("target open")):
            importlib.reload(security_engine)
        self.assertEqual({x for x in sys.modules if x.startswith(("tree_sitter", "product_console"))}, before)
        self.assertEqual(security_engine.__version__, "0.1.0-rc1")

    def test_b16_no_future_capability(self):
        for task in h.expectation("B16")["disabled"]:
            with self.subTest(task=task):
                c = h.engineering("B16")
                c.values["job"]["task_kind"] = task
                with self.assertRaises(ep.ProtocolError) as caught:
                    c.run()
                self.assertEqual(caught.exception.code.value, "TASK_NOT_ENABLED")
                self.assertEqual(c.reads, [])
