"""Eight D62 named author tests for call identity, summaries and static proof."""

from dataclasses import replace
import unittest

from security_engine.semantics.calls import target_set, CallGraph, CallRequest
from security_engine.semantics.domain import Value, State
from security_engine.semantics.ir import SemanticError
from security_engine.semantics.limits import Budget, Bounds
from security_engine.semantics.models import Model, ModelPermit, Registry, Guarantee
from security_engine.semantics.summaries import bind_arguments, bind_argument_steps
from security_engine.semantics.witness import explain
from .support_semantics import cases, expected, analyze_case, lower_case, root_result, sources, constants


class SemanticCallsTests(unittest.TestCase):
    def test_sd13(self):
        self.assertTrue(expected("SD13")["unresolved"])
        for case in cases("SD13"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                chosen, work = session.function(), session.function("work")
                self.assertNotIn(work.id, engine.graph.edges[chosen.id])
                self.assertTrue(any(caller == chosen.id for caller, _ in engine.graph.unresolved_sites))
                self.assertTrue(root_result(session, engine).return_value.unknowns)
                self.assertTrue(root_result(session, engine).thrown.reachable)

    def test_sd14(self):
        oracle = expected("SD14")
        for case in cases("SD14"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                chosen, identity = session.function(), session.function("identity")
                self.assertIn(identity.id, engine.graph.edges[chosen.id])
                self.assertTrue(set(oracle["sources"]) <= sources(root_result(session, engine).return_value))
                # Missing module remains unresolved, not host import/path search.
                app = next(u for u in session.program.units if u.source.path.startswith("app."))
                from security_engine.semantics.ir import Program
                from security_engine.semantics.bindings import Resolver
                resolver = Resolver(Program((app,)), Budget())
                imported = resolver.import_value(app.module_id, "same")
                self.assertIsNotNone(imported)
                self.assertTrue(imported.unknowns)

    def test_sd15(self):
        oracle = expected("SD15")
        for case in cases("SD15"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                pick = session.function("pick")
                if case["language"] == "python":
                    self.assertTrue(set(oracle["python_sources"]) <= sources(value))
                    args, mismatch = bind_arguments(pick, (Value.parameter("a"), Value.literal("int", 1)),
                                                    ("second", "first"), Bounds())
                    self.assertFalse(mismatch)
                    self.assertEqual(args[0].constants, Value.literal("int", 1).constants)
                    self.assertEqual(args[1].sources, frozenset(("a",)))
                    self.assertEqual(bind_argument_steps(pick, ("second", "first"), ("s.a", "s.one")),
                                     (("s.one",), ("s.a",)))
                    expanded, partial = bind_arguments(pick, (Value.parameter("items"),), ("*",), Bounds())
                    self.assertTrue(partial)
                    self.assertTrue(all(v.unknowns for v in expanded))
                else:
                    self.assertEqual(constants(value), {oracle["javascript_constant"]})
                    args, mismatch = bind_arguments(pick, (Value.literal("undefined", None),), ("",), Bounds())
                    self.assertFalse(mismatch)
                    self.assertEqual(constants(args[0]), {5})
                    _, mismatch = bind_arguments(pick, (Value.literal("int", 1), Value.literal("int", 2)), ("", ""), Bounds())
                    self.assertFalse(mismatch)

    def test_sd16(self):
        oracle = expected("SD16")
        for case in cases("SD16"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                function = session.function()
                targets = engine.graph.edges[function.id]
                self.assertEqual(targets, {session.function("first").id, session.function("second").id})
                self.assertEqual(len(targets), oracle["known_targets"])
                self.assertIn("a", sources(root_result(session, engine).return_value))
        known = frozenset("target." + str(i) for i in range(128))
        targets, unknown = target_set(Value(functions=known | {"*"}), 128)
        self.assertTrue(unknown)
        self.assertEqual(len(targets) + int(unknown), oracle["target_cap"])
        self.assertEqual(len(targets), 127)
        joined = Value(functions=frozenset(("one",))).join(Value.unknown("another_candidate"))
        _, unknown = target_set(joined, 128)
        self.assertTrue(unknown)

    def test_sd17(self):
        oracle = expected("SD17")
        for case in cases("SD17"):
            with self.subTest(case=case["id"]):
                session, engine, result = analyze_case(case)
                chosen, left, right = (session.function(n).id for n in ("chosen", "left", "right"))
                groups = engine.graph.sccs()
                self.assertTrue(any(chosen in g and engine.graph.recursive(g) for g in groups))
                self.assertIn({left, right}, [set(g) for g in groups])
                self.assertTrue(any(v > 0 for v in session.budget.started_rounds.values()))
                self.assertTrue(all(v <= oracle["max_started_rounds"] for v in session.budget.started_rounds.values()))
                for fid, reason in session.budget.sealed.items():
                    self.assertIn(reason, ("recursive_round_limit", "state_publication_limit"))
                    self.assertTrue(all(r.processing_state == "partial" for r in result.functions if r.function_id == fid))
                for summary in result.summaries:
                    if summary.function_id in (left, right):
                        self.assertFalse(summary.processing_state == "complete" and not summary.returns_normally
                                         and not summary.may_throw and not summary.value.sources
                                         and not summary.value.unknowns)

    def test_sd18(self):
        oracle = expected("SD18")
        for case in cases("SD18"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                self.assertTrue(all(not engine.graph.recursive(group) for group in engine.graph.sccs()))
                self.assertFalse(oracle["import_only_recursive"])
                self.assertTrue(all(n == 0 for n in session.budget.started_rounds.values()))
        graph = CallGraph(("left", "right"), Budget())
        graph.record("left", "site.l", ("right",), False)
        graph.record("right", "site.r", ("left",), False)
        self.assertEqual([set(x) for x in graph.sccs()], [{"left", "right"}])
        self.assertEqual(graph.recursive(("left", "right")), oracle["call_cycle_recursive"])
        # Rebuilding SCCs never changes the shared budget ledger.
        graph.budget.start_round(("left", "right"))
        graph.sccs()
        self.assertEqual(graph.budget.started_rounds["left"], 1)

    def test_sd27(self):
        oracle = expected("SD27")
        for case in cases("SD27"):
            with self.subTest(case=case["id"]):
                session, _, result = analyze_case(case)
                function = session.function()
                token = "param:" + function.id + ":a"
                clean = explain(result, session.program, session.permit, Budget(),
                                source_token=token, function_id=function.id)
                self.assertEqual(clean.runtime_trace, oracle["runtime_trace"])
                self.assertEqual(clean.security_confirmation, oracle["security_confirmation"])
                self.assertTrue(any(p.complete_source_support for p in clean.paths))
                root = next(s for s in result.evidence if s.function_id == function.id and s.operation == "return")
                for parents, gap in ((("absent-parent",), "missing_evidence_parent"), ((root.id,), "cycle_requires_summary")):
                    changed = tuple(replace(s, parents=parents) if s.id == root.id else s for s in result.evidence)
                    proof = explain(replace(result, evidence=changed), session.program, session.permit, Budget(),
                                    source_token=token, function_id=function.id)
                    self.assertTrue(proof.unknown_relation)
                    self.assertTrue(any(gap in p.gaps for p in proof.paths))
                    self.assertFalse(any(p.complete_source_support for p in proof.paths))
                bad_origin = replace(root.origin, file_sha256="0" * 64)
                bad = tuple(replace(s, origin=bad_origin) if s.id == root.id else s for s in result.evidence)
                with self.assertRaises(SemanticError):
                    explain(replace(result, evidence=bad), session.program, session.permit, Budget(),
                            source_token=token, function_id=function.id)
                with self.assertRaises(SemanticError):
                    explain(result, session.program, replace(session.permit, binding=(("workspace_id", "w.other"),)),
                            Budget(), source_token=token, function_id=function.id)
                absent = explain(result, session.program, session.permit, Budget(),
                                 source_token="not-a-source", function_id=function.id)
                self.assertFalse(absent.security_confirmation)
                self.assertEqual(absent.paths, ())

    def test_sd28(self):
        oracle = expected("SD28")
        for case in cases("SD28"):
            with self.subTest(case=case["id"]):
                session = lower_case(case)
                function = session.function()
                model = Model("fixture.neutral", oracle["revision"], case["language"],
                              "test-only exact external identity; benign text values",
                              "original-example:CC0-1.0", returns_from=(0,),
                              guarantees=(Guarantee(oracle["guarantee"], 0, "str"),))
                registry = Registry((model,), ModelPermit(frozenset((model.revision,))),
                                    ((function.id, "neutral", model.target),))
                engine = session.engine(registry)
                engine.run()
                self.assertIn("a", sources(root_result(session, engine).return_value))
                self.assertFalse(root_result(session, engine).return_value.guarantees)
                request = CallRequest(function.id, (), "direct", function.origin,
                                      Value(functions=frozenset((model.target,))),
                                      (Value.literal("str", "ordinary title"),), ("",), State(True))
                typed = engine.model(request, model)
                self.assertIn(oracle["guarantee"], typed.value.guarantees)
                self.assertEqual(typed.model_refs, (oracle["revision"],))
                _, unknown_engine, _ = analyze_case(case)
                unregistered = root_result(session, unknown_engine)
                self.assertTrue(unregistered.return_value.unknowns or unregistered.thrown.reachable)
                self.assertFalse(unregistered.return_value.guarantees)
                with self.assertRaises(SemanticError):
                    Registry((model,), ModelPermit(frozenset((model.revision,)), frozenset((model.revision,))))
