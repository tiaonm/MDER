# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""BE001-006 author source; exactly two explicitly approved probe calls in BE002."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import unittest

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from security_engine.semantics.identity_bridge import typed, typed_key, record_id
from security_engine.semantics.domain import Value, Atom
from security_engine.semantics.limits import Bounds
from security_engine.semantics.ir import SemanticError
from security_engine.semantics.bridge_versions import CACHE_ENABLED
from verification.security_engine_v2.support_semantic_bridge import probe, expected


class IdentityBridgeTests(unittest.TestCase):
    def test_be001_public_id_not_private_repr(self):
        row = probe()
        self.assertTrue(row["public_id"].startswith(expected("BE001")["record_prefix"]))
        self.assertNotEqual(row["public_id"], row["key"])
        self.assertNotIn("frozenset", row["public_id"])
        self.assertNotEqual(row["key"], row["reordered"])

    def test_be002_independent_process_solve_key(self):
        root = Path(__file__).resolve().parents[3]
        calls = ((working_path(root, 'verification/security_engine_v2/support_semantic_bridge.py'), "forward"),
                 (Path(__file__).resolve(), "reverse"))
        observations = []
        for script, mode in calls:
            run = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(script),
                                  "--identity-probe", mode], cwd=root, capture_output=True,
                                 timeout=10, check=False)
            self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace"))
            self.assertLessEqual(len(run.stdout), 65536)
            self.assertEqual(run.stderr, b"")
            observations.append(json.loads(run.stdout))
        self.assertEqual(observations[0], observations[1])
        self.assertNotEqual(observations[0]["key"], observations[0]["reordered"])
        # No PYTHONHASHSEED setting: -I ignores PYTHON* environment variables.

    def test_be003_ordered_vs_set_values(self):
        self.assertEqual(typed_key(frozenset(("a", "b"))), typed_key(frozenset(("b", "a"))))
        self.assertNotEqual(typed_key(("a", "b")), typed_key(("b", "a")))
        self.assertNotEqual(typed_key(("site.a", "site.b")), typed_key(("site.b", "site.a")))

    def test_be004_scope_model_budget_identity_change(self):
        base = (Value.parameter("a"), "snapshot.1", "source-sha.1", "model.1", Bounds(), "impl.1")
        original = typed_key(base)
        for index, new in ((1, "snapshot.2"), (2, "source-sha.2"), (3, "model.2"),
                           (4, Bounds(constants=7)), (5, "impl.2")):
            with self.subTest(index=index):
                changed = list(base)
                changed[index] = new
                self.assertNotEqual(original, typed_key(tuple(changed)))
        self.assertFalse(CACHE_ENABLED)

    def test_be005_typed_atoms_preserve_kind(self):
        atoms = (Atom("bool", True), Atom("int", 1), Atom("str", "1"),
                 Atom("null", None), Atom("float", 0.0), Atom("float", -0.0))
        self.assertEqual(len({typed_key(atom) for atom in atoms}), 6)
        self.assertNotEqual(typed_key(Value(constants=None)), typed_key(Value(constants=frozenset())))
        self.assertEqual(typed(Atom("float", -0.0))[-1][-1], "8000000000000000")

    def test_be006_unknown_key_type_rejected(self):
        class Forbidden:
            def __str__(self):
                raise AssertionError("str fallback invoked")
            def __repr__(self):
                raise AssertionError("repr fallback invoked")
        for value in (Forbidden(), {"unknown": 1}, [1, 2], float("inf"), float("nan")):
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(SemanticError):
                    typed_key(value)


if __name__ == "__main__":
    if sys.argv[1:] != ["--identity-probe", "reverse"]:
        raise SystemExit("only separately approved second fixed identity probe")
    print(json.dumps(probe(True), sort_keys=True, separators=(",", ":")))
