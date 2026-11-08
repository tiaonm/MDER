"""Two D62 named budget/cancellation author tests. No OS-resource claims."""

from dataclasses import replace
import unittest

from security_engine.semantics.limits import Budget, Bounds, BudgetStop
from security_engine.semantics.domain import Value, State, HeapObject
from security_engine.semantics.ir import EvidenceStep
from security_engine.semantics.witness import explain
from .support_semantics import cases, expected, lower_case, analyze_case


class SemanticSolverTests(unittest.TestCase):
    def test_sd29(self):
        oracle = expected("SD29")
        budget = Budget(clock=lambda: 0.0)
        for slot in range(64):
            self.assertTrue(budget.publication("one-function", slot, slot + 1))
        self.assertEqual(budget.publications["one-function"], oracle["publications"])
        self.assertFalse(budget.publication("one-function", 64, 64))
        with self.assertRaises(BudgetStop):
            budget.publication("one-function", 64, 65)
        self.assertEqual(budget.publications["one-function"], 64)
        self.assertEqual(budget.sealed["one-function"], "state_publication_limit")
        state = State(True).put("cell", Value.literal("int", 1), "old-display")
        same = replace(state, definitions=(("cell", frozenset(("new-display",))),))
        self.assertFalse(budget.publication("display-only", state, same))
        self.assertEqual(budget.publications["display-only"], 0)
        # First start is interrupted. Graph split/remerge does not refund it.
        budget.start_round(("left", "right"))
        for _ in range(7):
            reservation = budget.start_round(("left", "right"))
            budget.complete_round(reservation)
        with self.assertRaises(BudgetStop):
            budget.start_round(("right", "third"))
        self.assertEqual(budget.started_rounds["right"], oracle["started_rounds"])
        self.assertEqual(budget.completed_rounds["right"], 7)
        self.assertEqual(budget.started_rounds["third"], 0)
        self.assertEqual(Bounds().explanation_depth, oracle["explanation_depth"])
        value = Value.literal("int", 0)
        for i in range(1, 9):
            value = value.join(Value.literal("int", i))
        self.assertIsNone(value.constants)
        points = Value(points=frozenset(str(i) for i in range(16))).join(Value(points=frozenset(("extra",))))
        self.assertEqual(points.points, frozenset(("*",)))
        many_sources = Value(sources=frozenset(str(i) for i in range(64))).join(Value.parameter("extra"))
        self.assertEqual(many_sources.sources, frozenset(("*",)))
        obj = HeapObject()
        for i in range(33):
            obj = obj.write(str(i), Value.literal("int", i), Bounds(), strong=True)
        self.assertEqual(len(obj.fields), oracle["fields"])
        self.assertIsNotNone(obj.unknown_field)
        session = lower_case(cases("SD29")[0])
        engine = session.engine()
        fid = session.function().id
        for i in range(10):
            engine.context(fid, (Value.parameter("a"), Value.parameter("flag")), State(True), ("site" + str(i),))
        contexts = [key for f, key in engine.contexts if f == fid]
        self.assertEqual(len(contexts), oracle["contexts"])
        self.assertIn(("overflow",), contexts)
        self.assertTrue(all(len(key) <= 3 for key in contexts))
        # Explanation depth is separate from solver depth and uses original origins.
        session, _, result = analyze_case(cases("SD27")[0])
        function = session.function()
        origin = function.parameters[0].origin
        token = "authored-source"
        steps = [EvidenceStep("p", function.id, "parameter", origin, (), frozenset((token,)))]
        for i in range(7):
            steps.append(EvidenceStep("s" + str(i), function.id, "return" if i == 6 else "call",
                                      origin, ("p" if i == 0 else "s" + str(i - 1),),
                                      frozenset((token,)), summary_refs=("closed-summary",)))
        explanation = explain(replace(result, evidence=tuple(steps)), session.program, session.permit,
                              Budget(), source_token=token, function_id=function.id)
        self.assertTrue(explanation.truncated)
        self.assertFalse(any(p.complete_source_support for p in explanation.paths))

    def test_sd30(self):
        oracle = expected("SD30")
        flag = [False]
        budget = Budget(clock=lambda: 0.0, cancelled=lambda: flag[0])
        budget.poll(force=True)
        flag[0] = True
        with self.assertRaises(BudgetStop) as caught:
            budget.poll(force=True)
        self.assertEqual(caught.exception.reason, oracle["reason"])
        flag[0] = False
        with self.assertRaises(BudgetStop):
            budget.transfer()
        self.assertEqual(budget.transfer_count, 0)
        time = [0.0]
        timed = Budget(clock=lambda: time[0])
        time[0] = 1200.001
        with self.assertRaises(BudgetStop) as deadline:
            timed.poll(force=True)
        self.assertEqual(deadline.exception.reason, "job_deadline")
        # These callbacks cannot assert ACK, OS exit, stage commit or host memory/CPU.
