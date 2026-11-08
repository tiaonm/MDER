"""Seven D62 named author tests for control/completion; not executed."""

import unittest
from .support_semantics import (
    cases, expected, lower_case, analyze_case, root_result, constants, sources, statements,
)


def normal_reachable(cfg, start, goal):
    pending, seen = [start], set()
    while pending:
        current = pending.pop()
        if current == goal:
            return True
        if current in seen:
            continue
        seen.add(current)
        pending.extend(e.target for e in cfg.edges if e.source == current and e.kind != "exception")
    return False


class SemanticCFGTests(unittest.TestCase):
    def test_sd04(self):
        oracle = expected("SD04")
        for case in cases("SD04"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                if ".unknown." in case["id"]:
                    self.assertTrue(set(oracle["unknown_sources"]) <= sources(value))
                else:
                    self.assertEqual(constants(value), {oracle["constant"]})
                    self.assertNotIn("a", sources(value))
                cfg = session.cfg()
                self.assertTrue({"true", "false"} <= {e.kind for e in cfg.edges})

    def test_sd05(self):
        oracle = expected("SD05")
        for case in cases("SD05"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                if ".back." in case["id"]:
                    self.assertTrue(set(oracle["back_sources"]) <= sources(value) or "*" in value.sources)
                else:
                    key = "python_constant" if case["language"] == "python" else "javascript_constant"
                    self.assertEqual(constants(value), {oracle[key]})
                cfg = session.cfg()
                condition = next(b for b in cfg.blocks if b.role == "condition" and b.operation.kind in ("while", "do"))
                body = next(e.target for e in cfg.edges if e.source == condition.id and e.kind == "true")
                self.assertTrue(normal_reachable(cfg, body, condition.id))

    def test_sd06(self):
        oracle = expected("SD06")
        for case in cases("SD06"):
            with self.subTest(case=case["id"]):
                session = lower_case(case)
                cfg = session.cfg()
                if case["language"] == "javascript":
                    edge = next(e for e in cfg.edges if e.kind == "continue")
                    self.assertEqual(cfg.block(edge.target).role, oracle["continue_target_role"])
                else:
                    loop = next(s for s in statements(session.function()) if s.kind == "for_each")
                    alternate = {s.id for s in loop.alternate}
                    else_blocks = [b.id for b in cfg.blocks if b.operation and b.operation.id in alternate]
                    edge = next(e for e in cfg.edges if e.kind == "break")
                    self.assertTrue(else_blocks)
                    self.assertTrue(all(not normal_reachable(cfg, edge.target, b) for b in else_blocks))
                    engine = session.engine()
                    engine.run()
                    self.assertEqual(constants(root_result(session, engine).return_value),
                                     set(oracle["python_constants"]))

    def test_sd19(self):
        oracle = expected("SD19")
        for case in cases("SD19"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                result = root_result(session, engine)
                self.assertEqual(constants(result.return_value), set(oracle["constants"]))
                cfg = session.cfg()
                dispatch = next(b for b in cfg.blocks if b.role == "exception_dispatch")
                handlers = [e.target for e in cfg.edges if e.source == dispatch.id and e.kind == "handler"]
                self.assertTrue(handlers)
                self.assertTrue(any(e.kind == "exception" for e in cfg.edges))
                if case["language"] == "python":
                    branch = next(s for s in statements(session.function()) if s.kind == "try")
                    else_ids = {s.id for s in branch.alternate}
                    else_blocks = [b.id for b in cfg.blocks if b.operation and b.operation.id in else_ids]
                    self.assertTrue(all(not normal_reachable(cfg, h, b) for h in handlers for b in else_blocks))

    def test_sd20(self):
        oracle = expected("SD20")
        for case in cases("SD20"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                self.assertEqual(constants(root_result(session, engine).return_value), {oracle["constant"]})
                cfg = session.cfg()
                pending = [b for b in cfg.blocks if b.operation and b.operation.kind == "return"
                           and b.operation.expressions[0].atom == ("int", 1)]
                cleanup = [b.id for b in cfg.blocks if b.operation and b.operation.kind == "return"
                           and b.operation.expressions[0].atom == ("int", 2)]
                self.assertTrue(pending and cleanup)
                for block in pending:
                    edge = next(e for e in cfg.edges if e.source == block.id and e.kind == "return")
                    self.assertNotEqual(edge.target, cfg.return_exit)
                    self.assertTrue(any(normal_reachable(cfg, edge.target, b) for b in cleanup))

    def test_sd21(self):
        oracle = expected("SD21")
        for case in cases("SD21"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                value = root_result(session, engine).return_value
                if ".effect." in case["id"]:
                    self.assertTrue(set(oracle["effect_sources"]) <= sources(value))
                else:
                    self.assertEqual(constants(value), {oracle["constant"]})
                    self.assertFalse(any(caller == session.function().id
                                         for caller, _ in engine.graph.unresolved_sites))
                    if case["language"] == "javascript":
                        self.assertEqual(constants(root_result(session, engine, "fallback").return_value),
                                         {oracle["fallback_constant"]})
                        optional_id = session.function("optional").id
                        self.assertFalse(any(c == optional_id for c, _ in engine.graph.unresolved_sites))
                self.assertTrue(any(e.kind.startswith("short_circuit_") for e in session.cfg().expression_edges))

    def test_sd22(self):
        oracle = expected("SD22")
        for case in cases("SD22"):
            with self.subTest(case=case["id"]):
                session, engine, _ = analyze_case(case)
                self.assertEqual(constants(root_result(session, engine).return_value), {oracle["constant"]})
                cfg = session.cfg("labels")
                exits = [b for b in cfg.blocks if b.operation and b.operation.kind == "break"
                         and b.operation.name == oracle["label_exit"]]
                self.assertTrue(exits)
                for block in exits:
                    target = next(e.target for e in cfg.edges if e.source == block.id and e.kind == "break")
                    self.assertEqual(cfg.block(target).operation.kind, "return")
