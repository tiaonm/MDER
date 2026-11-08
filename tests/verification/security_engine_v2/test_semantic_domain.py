"""Eight D62 named author tests. Written only; no discovery/execution receipt."""

from dataclasses import replace
import unittest

from security_engine.semantics.domain import Value, State, HeapObject, Atom
from security_engine.semantics.models import Registry
from security_engine.semantics.transfer import Evaluator
from .support_semantics import (
    cases, expected, analyze_case, root_result, constants, sources, lower_case, expressions,
)


class SemanticDomainTests(unittest.TestCase):
    def test_sd01(self):
        oracle = expected("SD01")
        for case in cases("SD01"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                self.assertEqual(constants(value), {oracle["constant"]})
                self.assertEqual(sources(value), set(oracle["sources"]))

    def test_sd02(self):
        oracle = expected("SD02")
        for case in cases("SD02"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                self.assertTrue(set(oracle["sources"]) <= sources(root_result(session, engine).return_value))
        a, b = Value.parameter("a"), Value.parameter("b")
        joined = a.join(b)
        self.assertEqual(joined.sources, frozenset(("a", "b")))
        self.assertTrue(a.leq(joined))
        self.assertFalse(joined.leq(a))
        ga = replace(a, guarantees=frozenset(("benign-format",)))
        self.assertEqual(ga.join(b).guarantees, frozenset())

    def test_sd03(self):
        oracle = expected("SD03")
        for case in cases("SD03"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                if ".full." in case["id"]:
                    self.assertEqual(constants(value), {oracle["full_constant"]})
                    self.assertEqual(sources(value), set(oracle["full_sources"]))
                else:
                    self.assertTrue(set(oracle["one_sources"]) <= sources(value))

    def test_sd07(self):
        oracle = expected("SD07")
        for case in cases("SD07"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                self.assertTrue(set(oracle["sources"]) <= sources(root_result(session, engine).return_value))
        from security_engine.semantics.limits import Bounds
        bounds = Bounds()
        obj = HeapObject((("v", Value.literal("int", 1)),))
        dynamic = obj.write(None, Value.parameter("a"), bounds)
        value = dynamic.read("v", bounds)
        self.assertIn("a", value.sources)
        # Unknown parameter constants widen to Top: do not invent a finite list.
        self.assertIsNone(value.constants)
        self.assertIn("a", dynamic.read(None, bounds).sources)

    def test_sd08(self):
        oracle = expected("SD08")
        for case in cases("SD08"):
            with self.subTest(case=case["id"]):
                session = lower_case(case)
                function = session.function()
                allocation = next(x for x in expressions(function) if x.kind == "object")
                evaluator = Evaluator(function, session.resolver, Registry(), session.budget,
                                      State(True), function.id, ("direct",), None, {})
                first = evaluator.eval(allocation)
                address = next(iter(first.points))
                self.assertEqual(dict(evaluator.state.heap)[address].singleton, oracle["fresh_singleton"])
                second = evaluator.eval(allocation)
                self.assertEqual(second.points, first.points)
                self.assertEqual(dict(evaluator.state.heap)[address].singleton, oracle["revisited_singleton"])
                obj = dict(evaluator.state.heap)[address]
                updated = obj.write("v", Value.parameter("a"), session.budget.bounds, strong=False)
                self.assertIn("a", updated.read("v", session.budget.bounds).sources)
                self.assertIsNone(updated.read("v", session.budget.bounds).constants)

    def test_sd09(self):
        oracle = expected("SD09")
        for case in cases("SD09"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                self.assertEqual(constants(value), {oracle["constant"]})
                self.assertEqual(sources(value), set(oracle["sources"]))
        unknown = Value.unknown("receiver_unknown")
        self.assertIn("*", unknown.points)
        self.assertFalse(unknown.guarantees)

    def test_sd10(self):
        oracle = expected("SD10")
        for case in cases("SD10"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                result = root_result(session, engine)
                if ".pure." in case["id"]:
                    self.assertEqual(constants(result.return_value), {oracle["pure_constant"]})
                else:
                    self.assertTrue(result.thrown.reachable)
                    self.assertTrue(result.return_value.unknowns)
                    self.assertEqual(result.processing_state, "partial")
                    self.assertFalse(result.return_value.guarantees)

    def test_sd11(self):
        oracle = expected("SD11")
        for case in cases("SD11"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                if ".shadow." in case["id"]:
                    self.assertEqual(constants(value), {oracle["shadow_constant"]})
                    self.assertNotIn("a", sources(value))
                else:
                    self.assertTrue(set(oracle["captured_sources"]) <= sources(value))
                outer, inner = session.function(), session.function("inner")
                outer_cell = session.resolver.cell(outer.id, "x")
                inner_cell = session.resolver.cell(inner.id, "x")
                self.assertEqual(outer_cell == inner_cell, ".shadow." not in case["id"])
