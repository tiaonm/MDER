"""Twenty real index/incremental/transport methods. Authoring is not execution."""

import unittest
import json

import engine_protocol as ep
from security_engine.index.dependencies import invalidate
from . import support as h


def cache_pair(case_id, *, after=None, engine_label="fixture.e1.engine", workspace="w.fixture"):
    first = h.engineering(case_id)
    old, old_stage, _ = first.run()
    second = h.Engineering(after if after is not None else h.source_files(case_id),
                           snapshot="s.next", workspace=workspace, engine_label=engine_label)
    reader = second.allow_cache(first, old, old_stage)
    return first, old, old_stage, second, reader


class IndexTests(unittest.TestCase):
    def test_i01_module_keys(self):
        project, _ = h.project("I01")
        nodes = [x.id for u in project.units for x in u.items if x.kind == "Module"]
        self.assertEqual(len(nodes), h.expectation("I01")["modules"])
        self.assertEqual(len(set(nodes)), len(nodes))

    def test_i02_lexical_names(self):
        project, _ = h.project("I02")
        scopes = {x.scope for u in project.units for x in u.bindings if x.name == "value"}
        self.assertEqual(len(scopes), h.expectation("I02")["distinct_value_scopes"])

    def test_i03_relative_python(self):
        project, _ = h.project("I03")
        want = h.expectation("I03")
        self.assertIn(want["dependency"], project.dependencies[want["from"]])
        items = {x.id: x for u in project.units for x in u.items}
        call = next(x for x in project.relations if x.relation == "calls" and x.path == want["from"])
        self.assertEqual(call.certainty, want["certainty"])
        self.assertEqual([items[x].name for x in call.targets], [want["target"]])

    def test_i04_relative_js(self):
        project, _ = h.project("I04")
        want = h.expectation("I04")
        self.assertIn(want["dependency"], project.dependencies[want["from"]])
        call = next(x for x in project.relations if x.relation == "calls" and x.path == want["from"])
        names = {x.id: x.name for u in project.units for x in u.items}
        self.assertEqual((call.certainty, [names[x] for x in call.targets]), (want["certainty"], [want["target"]]))

    def test_i05_direct_call(self):
        project, _ = h.project("I05")
        call = next(x for x in project.relations if x.relation == "calls")
        items = {x.id: x for u in project.units for x in u.items}
        want = h.expectation("I05")
        self.assertEqual(call.certainty, want["certainty"])
        self.assertEqual([items[x].name for x in call.targets], [want["target"]])

    def test_i06_namespace_call(self):
        project, _ = h.project("I06")
        call = next(x for x in project.relations if x.relation == "calls")
        names = {x.id: x.name for u in project.units for x in u.items}
        want = h.expectation("I06")
        self.assertEqual(call.certainty, want["certainty"])
        self.assertEqual([names[x] for x in call.targets], [want["target"]])

    def test_i07_unknown_receiver(self):
        project, _ = h.project("I07")
        call = next(x for x in project.relations if x.relation == "calls")
        want = h.expectation("I07")
        self.assertEqual((call.certainty, call.reason, call.targets), (want["certainty"], want["reason"], ()))

    def test_i08_ambiguous_targets(self):
        project, _ = h.project("I08")
        call = next(x for x in project.relations if x.relation == "calls")
        want = h.expectation("I08")
        self.assertEqual(call.certainty, want["certainty"])
        self.assertEqual(len(call.targets), want["targets"])
        self.assertTrue(call.reason)

    def test_i09_missing_module(self):
        project, _ = h.project("I09")
        want = h.expectation("I09")
        self.assertIn(want["reason"], project.reasons["main.py"])
        self.assertEqual(project.states["main.py"], want["index_state"])
        self.assertFalse(project.dependencies["main.py"])

    def test_i10_star_import(self):
        project, _ = h.project("I10")
        self.assertIn(h.expectation("I10")["reason"], project.reasons["main.py"])
        self.assertFalse(next(x for x in project.relations if x.relation == "calls").targets)

    def test_i11_import_cycle(self):
        project, _ = h.project("I11")
        self.assertEqual({p: list(v) for p, v in project.dependencies.items()}, h.expectation("I11")["dependencies"])
        self.assertEqual(len([x for x in project.relations if x.relation == "imports"]), 2)

    def test_i12_cache_same(self):
        first, old, old_stage, second, reader = cache_pair("I12")
        result, new_stage, _ = second.run(previous_cache=old.private_cache, artifact_reader=reader)
        self.assertEqual(list(result.reused_files), h.expectation("I12")["reused"])
        self.assertEqual(result.invalidated_files, ())
        self.assertEqual(h.full_verify(second, result, new_stage).processing_state, "complete")

    def test_i13_cache_changed_file(self):
        data = h.case("I13")
        first, old, old_stage, second, reader = cache_pair("I13", after=data["options"]["after_files"])
        original = dict(old_stage.data)
        result, _, _ = second.run(previous_cache=old.private_cache, artifact_reader=reader)
        want = h.expectation("I13")
        self.assertEqual(list(result.reused_files), want["reused"])
        self.assertEqual(list(result.invalidated_files), want["invalidated"])
        self.assertEqual(old_stage.data, original)

    def test_i14_cache_removed_file(self):
        first, old, _, second, reader = cache_pair("I14", after=h.case("I14")["options"]["after_files"])
        result, stage, _ = second.run(previous_cache=old.private_cache, artifact_reader=reader)
        want = h.expectation("I14")
        self.assertEqual(list(result.reused_files), want["reused"])
        self.assertEqual(sorted({x["origin"]["path"] for x in h.rows(stage, "node") if x["kind"] == "SourceFile"}),
                         want["new_files"])
        self.assertNotEqual(result.envelope["processing_state"], "complete")  # missing a is still a gap

    def test_i15_cache_frontend_revision(self):
        first, old, _, second, reader = cache_pair("I15", engine_label="fixture.e1.engine.revision2")
        result, _, _ = second.run(previous_cache=old.private_cache, artifact_reader=reader)
        self.assertEqual(list(result.reused_files), h.expectation("I15")["reused"])
        self.assertEqual(set(result.invalidated_files), set(first.files))

    def test_i16_cache_missing_dependency(self):
        first, old, _, second, reader = cache_pair("I16")
        j = second.values["job"]
        missing = next(x for x in j["input_artifacts"] if x["kind"] == "node_page")
        retained = [x for x in j["input_artifacts"] if x != missing]
        j["input_artifacts"] = retained
        next(g for g in j["read_grants"] if g["purpose"] == "incremental_cache")["artifact_refs"] = retained
        second.reseal()
        result, _, _ = second.run(previous_cache=old.private_cache, artifact_reader=reader)
        self.assertEqual(result.envelope["processing_state"], h.expectation("I16")["state"])
        self.assertEqual(len(second.reads), h.expectation("I16")["source_reads"])

    def test_i17_cache_cross_scope(self):
        first, old, _, second, reader = cache_pair("I17", workspace="w.other")
        with self.assertRaises(ep.ProtocolError) as caught:
            second.run(previous_cache=old.private_cache, artifact_reader=reader)
        self.assertEqual(caught.exception.code.value, h.expectation("I17")["error"])
        self.assertEqual(second.reads, [])

    def test_i18_cache_remap(self):
        first, old, _, second, reader = cache_pair("I18")
        result, stage, _ = second.run(previous_cache=old.private_cache, artifact_reader=reader)
        want = h.expectation("I18")
        self.assertTrue(result.reused_files)
        spans = [x["origin"]["span"] for x in h.rows(stage, "node") if x["origin"]["kind"] == "source_span"]
        self.assertTrue(spans)
        self.assertEqual({x["snapshot_id"] for x in spans}, {want["snapshot"]})
        self.assertEqual({u.source.prepared.binding["snapshot_id"] for u in old.private_cache.units}, {want["old_snapshot"]})
        h.full_verify(second, result, stage)

    def test_i19_ordering_paging(self):
        # Functional pagination/order, NOT a wall-clock performance benchmark.
        first = h.engineering("I19")
        second = h.engineering("I19")
        a, stage_a, _ = first.run(clock=lambda: 0.0)
        b, stage_b, _ = second.run(clock=lambda: 0.0)
        self.assertEqual(stage_a.data, stage_b.data)
        pages = [data for path, data in stage_a.data.items() if path.rsplit("/", 1)[-1].startswith("node.") and path.endswith(".jsonl")]
        want = h.expectation("I19")
        self.assertGreaterEqual(len(pages), want["minimum_node_pages"])
        for page in pages:
            self.assertLessEqual(len(page), want["every_page_max_bytes"])
            self.assertLessEqual(len(page.splitlines()), want["every_page_max_records"])
        h.full_verify(first, a, stage_a)

    def test_i20_bounded_graph(self):
        c = h.engineering("I20")
        result, _, events = c.run()
        want = h.expectation("I20")
        self.assertEqual(result.envelope["processing_state"], want["state"])
        self.assertEqual(json.loads(events[-1])["payload"]["error_code"], want["error"])
        self.assertIsNone(result.envelope["factset_ref"])
