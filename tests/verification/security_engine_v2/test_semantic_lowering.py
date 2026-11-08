"""Six D62 named author tests. Native adapters require separate M execution."""

from dataclasses import replace
import unittest

from security_engine.semantics.ir import SemanticError, Program
from security_engine.semantics.lowering.common import require_source, private_origin_valid
from .support_semantics import (
    cases, expected, lower_case, analyze_case, root_result, expressions, source_units, constants,
)


class SemanticLoweringTests(unittest.TestCase):
    def test_sd12(self):
        oracle = expected("SD12")
        for case in cases("SD12"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                function = session.function()
                cell = session.resolver.cell(function.id, "x")
                initial = dict(session.resolver.initialization(function.id))[cell]
                kind = oracle["python_init"] if case["language"] == "python" else oracle["javascript_init"]
                self.assertIn(kind, initial.init)
                result = root_result(session, engine)
                self.assertTrue(result.thrown.reachable)
                self.assertFalse(result.returned.reachable)
                if case["language"] == "javascript":
                    prior = root_result(session, engine, "prior")
                    self.assertEqual({a.kind for a in prior.return_value.constants or ()},
                                     {oracle["var_constant_kind"]})
                else:
                    write = session.function("write")
                    outer = session.function("outer")
                    global_write = session.function("global_write")
                    self.assertEqual(session.resolver.cell(write.id, "y"),
                                     session.resolver.cell(outer.id, "y"))
                    self.assertEqual(session.resolver.cell(global_write.id, "x"),
                                     session.resolver.module(global_write.id) + "#x")

    def test_sd23(self):
        oracle = expected("SD23")
        for case in cases("SD23"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                self.assertEqual(session.function("delayed").kind, "generator")
                value = root_result(session, engine).return_value
                self.assertIn(oracle["result_type"], value.types)
                self.assertNotEqual(constants(value), {7})
                self.assertIn("suspended_body_not_executed", value.unknowns)
                cfg = session.cfg("delayed")
                self.assertTrue(any(e.kind == "suspend_resume" for e in cfg.expression_edges))

    def test_sd24(self):
        self.assertTrue(expected("SD24")["partial"])
        for case in cases("SD24"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                self.assertEqual(session.function().kind, "async")
                result = root_result(session, engine)
                self.assertEqual(result.processing_state, "partial")
                self.assertTrue(result.return_value.unknowns or result.reasons)
                self.assertTrue(any(e.kind == "await" for e in expressions(session.function())))
                self.assertFalse(result.return_value.guarantees)

    def test_sd25(self):
        self.assertTrue(expected("SD25")["partial"])
        for case in cases("SD25"):
            with self.subTest(case=case["id"]):
                session, engine, result = analyze_case(case)
                self.assertEqual(result.processing_state, "partial")
                unit = session.program.units[0]
                function_result = root_result(session, engine)
                self.assertTrue(unit.diagnostics or function_result.reasons or function_result.return_value.unknowns)
                self.assertFalse(function_result.return_value.guarantees)

    def test_sd26(self):
        oracle = expected("SD26")
        for case in cases("SD26"):
            with self.subTest(case=case["id"]):
                session = lower_case(case)
                unit = session.program.units[0]
                self.assertEqual(len(unit.source.raw), oracle["raw_bytes"])
                if case["language"] == "python":
                    module = session.program.function(unit.module_id)
                    literal = next(e for e in expressions(module) if e.kind == "literal" and e.atom == ("str", "界"))
                    point = dict(literal.origin.coordinates)
                    self.assertEqual((point["start_byte"], point["end_byte"]),
                                     (oracle["literal_start"], oracle["literal_end"]))
                    self.assertEqual(unit.source.raw[7:12], b'"\xe7\x95\x8c"')
                    self.assertTrue(private_origin_valid(literal.origin, unit.source))
                    self.assertEqual(module.origin.kind, "file")
                else:
                    self.assertNotEqual(unit.processing_state, "complete")
                    anchor = unit.source.anchor(len(unit.source.data))
                    self.assertEqual(anchor["offset"], oracle["eof_offset"])
                    self.assertNotIn("start_byte", anchor)
                    for diagnostic in unit.diagnostics:
                        if diagnostic.origin.kind == "span":
                            p = dict(diagnostic.origin.coordinates)
                            self.assertLess(p["start_byte"], p["end_byte"])

    def test_sd36(self):
        self.assertFalse(expected("SD36")["function_population_known"])
        for case in cases("SD36"):
            with self.subTest(case=case["id"]):
                sources, permit = source_units(case)
                with self.assertRaises(SemanticError):
                    require_source({"nodes": [], "analysis_stage": "index"}, permit, case["language"])
                session, _, result = analyze_case(case)
                unit = session.program.units[0]
                self.assertIn(unit.processing_state, ("partial", "failed", "not_run"))
                if unit.processing_state in ("failed", "not_run"):
                    self.assertIn(unit.source.path, result.unknown_function_files)
                    self.assertTrue(all(r.cfg is None for r in result.functions))
                else:
                    self.assertEqual(result.processing_state, "partial")
                other = replace(unit.source.prepared, binding={**dict(unit.binding), "workspace_id": "w.other"})
                with self.assertRaises(SemanticError):
                    Program((unit, replace(unit, source=replace(unit.source, prepared=other))))
