"""Five D62 named author tests. Memory reuse is not a production cache receipt."""

from dataclasses import replace
import unittest

import engine_protocol as ep
from security_engine.semantics.ir import SemanticError, Program
from security_engine.semantics.limits import Budget
from security_engine.semantics.models import Registry
from security_engine.semantics.invalidation import (
    Dependency, Stamp, make_stamp, invalidate, Cache, CachePermit, eligible,
)
from security_engine.semantics.lowering.common import require_source
from .support_semantics import cases, expected, lower_case, source_units


class SemanticIncrementalTests(unittest.TestCase):
    def test_sd31(self):
        oracle = expected("SD31")
        callee = Dependency("callee", "callee.py", "1" * 64, (), ("neutral/1",))
        caller = Dependency("caller", "caller.py", "2" * 64, ("callee",))
        old = Stamp("impl.1", (("callee.py", "1" * 64, "python"), ("caller.py", "2" * 64, "python")),
                    ("neutral/1",), "bounded-config", "entry-conditions", (callee, caller))
        new = replace(old, sources=(("callee.py", "3" * 64, "python"), old.sources[1]),
                      dependencies=(replace(callee, source_sha="3" * 64), caller))
        decision = invalidate(old, new, Budget())
        self.assertEqual(set(decision.invalidated_functions), set(oracle["invalidated"]))
        model_changed = replace(old, models=("neutral/2",),
                                dependencies=(replace(callee, models=("neutral/2",)), caller))
        self.assertEqual(set(invalidate(old, model_changed, Budget()).invalidated_functions), {"callee", "caller"})
        for field in ("implementation", "configuration", "entry_conditions"):
            self.assertEqual(set(invalidate(old, replace(old, **{field: "changed"}), Budget()).invalidated_functions),
                             {"callee", "caller"})
        # Capture/default edits change their containing source SHA, not only a name.
        self.assertNotIn("caller.py", decision.reusable_paths)

    def test_sd32(self):
        oracle = expected("SD32")
        dependency = Dependency("caller", "sd32.py", "1" * 64, unresolved_imports=True)
        old = Stamp("impl", (("sd32.py", "1" * 64, "python"),), (), "config", "entry", (dependency,))
        for population in (
            (*old.sources, ("later.py", "2" * 64, "python")),
            (),
            (("renamed.py", "1" * 64, "python"),),
        ):
            with self.subTest(sources=population):
                decision = invalidate(old, replace(old, sources=population), Budget())
                self.assertEqual(decision.reason, oracle["reason"])
                self.assertIn("caller", decision.invalidated_functions)
                self.assertEqual(decision.reusable_paths, ())

    def test_sd33(self):
        oracle = expected("SD33")
        case = cases("SD33")[0]
        session = lower_case(case)
        unit = session.program.units[0]
        dependencies = tuple(Dependency(f.id, unit.source.path, unit.source.sha256) for f in unit.functions)
        stamp = make_stamp(session.program, Registry(), Budget(), implementation_digest="test-only-impl",
                           entry_conditions="synthetic-explicit-entry", dependencies=dependencies)
        # Synthetic provenance allowlist is NOT a worker commit/grant.
        cache = Cache(session.permit.binding, stamp, session.program.units, (), "c" * 64)
        identity = cache.identity(Budget())
        other_sources, other_permit = source_units(case, workspace="w.other")
        other_grant = CachePermit(other_permit, frozenset((identity,)), frozenset(("c" * 64,)),
                                 frozenset((session.permit.binding,)), "test-only-cache/1")
        with self.assertRaises(SemanticError) as scope:
            eligible(cache, stamp, other_grant, other_sources, Budget())
        self.assertEqual(scope.exception.reason, oracle["cross_workspace"])
        new_sources, new_permit = source_units(case, snapshot="s.semantic.next")
        grant = CachePermit(new_permit, frozenset((identity,)), frozenset(("c" * 64,)),
                            frozenset((session.permit.binding,)), "test-only-cache/1")
        reuse = eligible(cache, stamp, grant, iter(new_sources), Budget())
        self.assertTrue(reuse.reused_not_executed)
        self.assertEqual(len(reuse.units), 1)
        new_unit = reuse.units[0]
        origin = next(f for f in new_unit.functions if f.name == "chosen").origin
        self.assertEqual(dict(origin.coordinates)["snapshot_id"], "s.semantic.next")
        old_origin = next(f for f in unit.functions if f.name == "chosen").origin
        self.assertEqual(dict(old_origin.coordinates)["snapshot_id"], "s.semantic.fixture")
        self.assertEqual(new_unit.source.sha256, unit.source.sha256)
        denied = replace(grant, allowed_ancestor_bindings=frozenset())
        with self.assertRaises(SemanticError):
            eligible(cache, stamp, denied, new_sources, Budget())
        with self.assertRaises(SemanticError):
            eligible(cache, stamp, replace(grant, allowed_private_digests=frozenset()), new_sources, Budget())

    def test_sd34(self):
        self.assertFalse(expected("SD34")["cold_hit"])
        case = cases("SD34")[0]
        sources, permit = source_units(case)
        budget = Budget()
        session = lower_case(case, budget=budget)
        self.assertEqual(budget.parse_bytes, sum(len(s.raw) for s in sources))
        self.assertTrue(any(f.name == "chosen" for f in session.program.functions))
        with self.assertRaises(SemanticError):
            require_source([{"kind": "Return", "layer": "syntax"}], permit, "python")
        with self.assertRaises(SemanticError):
            eligible(None, None, None, sources, Budget())
        self.assertFalse(hasattr(session.program, "public_cache_hit"))
        # A new parse in the same job is charged again, not deduplicated work.
        lower_case(case, budget=budget)
        self.assertEqual(budget.parse_bytes, 2 * len(sources[0].raw))
        self.assertEqual(len(budget.inventory), 1)

    def test_sd35(self):
        self.assertTrue(expected("SD35")["b1_extra_rejected"])
        sources, _ = source_units(cases("SD35")[0])
        row = {"id": "node.semantic.fixture", "kind": "SourceFile", "layer": "syntax",
               "origin": sources[0].file_origin(), "scope_id": None, "name": "ordinary example"}
        # Positive complete row first: refusal cannot be credited to missing fields.
        validated = ep.validate("se.node_record/1", row)
        self.assertEqual(validated.as_dict(), row)
        with self.assertRaises(ep.ProtocolError) as extra:
            ep.validate("se.node_record/1", {**row, "semantic_state": "must-not-enter-B1"})
        self.assertEqual(extra.exception.code, ep.ErrorCode.SCHEMA_INVALID)
        with self.assertRaises(ep.ProtocolError) as task:
            ep.validate("se.engine_job_semantic/1", {})
        self.assertEqual(task.exception.code, ep.ErrorCode.VERSION_UNSUPPORTED)
        # No alternate B2 validator, mock acceptance or public worker is created.
