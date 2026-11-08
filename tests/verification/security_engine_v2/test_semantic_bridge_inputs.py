"""BE013-018: run only in separately accepted D58 native environment; no skips."""

from dataclasses import replace
from hashlib import sha256
import sys
import unittest

import engine_protocol.semantic_revision1 as ep
from security_engine.semantics.boundary import admit, read_source
from security_engine.semantics.worker import run
from .support_semantic_bridge import bootstrap, snippets, expected


class SourceBridgeTests(unittest.TestCase):
    def test_be013_raw_source_digest_and_view(self):
        f = bootstrap(snippets("py02", "js02"))
        admitted = admit(f.inputs)
        for entry in admitted.source_entries:
            source = read_source(admitted, entry)
            self.assertEqual(source.sha256, sha256(entry.raw_bytes).hexdigest())
            self.assertEqual(source.view.raw_sha256, source.sha256)
        outcome = run(f.inputs)
        self.assertIsNone(outcome.original_error)
        self.assertIsNotNone(outcome.private_result)
        self.assertIsNotNone(outcome.bundle)

    def test_be014_unicode_bom_crlf_origin(self):
        f = bootstrap(snippets("py05", "js05"))
        outcome = run(f.inputs)
        self.assertIsNone(outcome.original_error)
        self.assertIsNotNone(outcome.bundle)
        spans = [r.as_dict()["origin"]["value"]["span"] for r in outcome.bundle.records
                 if r.schema_id == "se.semantic_operation_record/1" and r["origin"]["kind"] == "source_span"]
        oracle = expected("BE014")
        for path, interval in oracle["literal_spans"].items():
            self.assertTrue(any(s["path"] == path and [s["start_byte"], s["end_byte"]] == interval for s in spans))
        self.assertTrue(all(s["start_byte"] < s["end_byte"] for s in spans))

    def test_be015_cross_snapshot_same_path(self):
        first, second = (bootstrap(snippets("py02"), snapshot=s) for s in ("snapshot.first", "snapshot.second"))
        a, b = run(first.inputs), run(second.inputs)
        self.assertIsNone(a.original_error)
        self.assertIsNone(b.original_error)
        self.assertNotEqual(a.bundle.header["factset_id"], b.bundle.header["factset_id"])
        self.assertEqual(first.inputs.source_entries[0].raw_bytes, second.inputs.source_entries[0].raw_bytes)
        first.contexts[0] = second.contexts[0]
        with self.assertRaises(ep.SemanticProtocolError):
            admit(first.inputs)

    def test_be016_missing_original_no_fabricated_position(self):
        f = bootstrap(snippets("py02"))
        def absent(_ref, _limit):
            raise FileNotFoundError("explicit original unavailable")
        entry = replace(f.inputs.source_entries[0], raw_bytes=None)
        outcome = run(replace(f.inputs, source_entries=(entry,), reader=absent))
        self.assertIsNotNone(outcome.original_error)
        self.assertIsNone(outcome.bundle)
        self.assertNotEqual(outcome.result["processing_state"], "complete")
        functions = next(d for d in outcome.coverage.as_dict()["dimensions"] if d["kind"] == "functions")
        self.assertIsNone(functions["known_total"])

    def test_be017_no_fake_index_job_or_disk_search(self):
        f = bootstrap(snippets("py02", "js02"))
        # A test-only audit observer rejects target-code execution; compile-to-AST
        # and implementation imports are not target execution.
        target_names = {e.path for e in f.inputs.source_entries}
        def observer(event, args):
            if event == "exec" and getattr(args[0], "co_filename", None) in target_names:
                raise AssertionError("source program executed")
        sys.addaudithook(observer)
        entries = tuple(replace(e, raw_bytes=None) for e in f.inputs.source_entries)
        raw_by_ref = {ep.ref_key(e.content_ref): e.raw_bytes for e in f.inputs.source_entries}
        original = f.inputs.reader
        def explicit(ref, limit):
            if ep.ref_key(ref) in raw_by_ref:
                raw = raw_by_ref[ep.ref_key(ref)]
                self.assertLessEqual(len(raw), limit)
                return raw
            return original(ref, limit)
        outcome = run(replace(f.inputs, source_entries=entries, reader=explicit))
        self.assertIsNone(outcome.original_error)
        self.assertIsNotNone(outcome.bundle)
        self.assertEqual({u.key for u in outcome.population.units if u.dimension == "files"}, target_names)

    def test_be018_unsupported_source_preserves_population(self):
        f = bootstrap(snippets("py06", "js06", "py07"))
        outcome = run(f.inputs)
        self.assertIsNone(outcome.original_error)
        self.assertIsNotNone(outcome.bundle)
        dims = {d["kind"]: d for d in outcome.coverage.as_dict()["dimensions"]}
        self.assertEqual(dims["files"]["known_total"], 3)
        self.assertEqual(dims["files"]["failed"], 2)
        self.assertIsNone(dims["functions"]["known_total"])
        self.assertEqual(outcome.result["processing_state"], "partial")
