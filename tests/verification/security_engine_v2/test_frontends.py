"""Twelve Python and twelve JavaScript methods, authored but not imported/run."""

import unittest
from unittest import mock
from types import SimpleNamespace

import engine_protocol as ep
from security_engine.frontends.base import Options
from security_engine.frontends.javascript import load_language
from security_engine.index.project import index_project
from security_engine.limits import Budget
from . import support as h


class PythonTests(unittest.TestCase):
    def test_fp01_definitions(self):
        unit = h.parse("FP01")
        want = h.expectation("FP01")
        self.assertEqual(unit.parse_state, want["parse_state"])
        self.assertTrue(set(want["bindings"]) <= {x.name for x in unit.bindings})
        self.assertTrue(any(x.kind == "class" for x in unit.scopes))

    def test_fp02_scopes(self):
        unit = h.parse("FP02")
        want = h.expectation("FP02")
        self.assertTrue(any(want["global"] in x.globals for x in unit.scopes))
        self.assertTrue(any(want["nonlocal"] in x.nonlocals for x in unit.scopes))
        self.assertEqual(sum(x.kind == "function" for x in unit.scopes), 2)

    def test_fp03_imports(self):
        unit = h.parse("FP03")
        self.assertEqual([[x.module, x.imported, x.alias, x.level] for x in unit.imports],
                         h.expectation("FP03")["imports"])

    def test_fp04_async_comprehension(self):
        unit = h.parse("FP04")
        self.assertTrue(set(h.expectation("FP04")["scope_kinds"]) <= {x.kind for x in unit.scopes})
        self.assertEqual(len([x for x in unit.bindings if x.name == "items"]), 1)

    def test_fp05_syntax_versions(self):
        unit = h.parse("FP05")
        self.assertEqual(unit.syntax, h.expectation("FP05")["syntax"])
        self.assertEqual(unit.parse_state, "complete")

    def test_fp06_declaration_files(self):
        on = h.parse("FP06", options=Options(include_declarations=True))
        off = h.parse("FP06", options=Options(include_declarations=False))
        want = h.expectation("FP06")
        self.assertTrue(on.declaration and off.declaration)
        self.assertEqual(on.parse_state, want["included_parse_state"])
        self.assertEqual(off.parse_state, want["excluded_parse_state"])
        self.assertFalse(off.calls)

    def test_fp07_future_syntax(self):
        unit = h.parse("FP07")
        self.assertEqual(unit.parse_state, h.expectation("FP07")["parse_state"])
        self.assertTrue(unit.issues)

    def test_fp08_syntax_error(self):
        unit = h.parse("FP08")
        self.assertEqual(unit.parse_state, h.expectation("FP08")["parse_state"])
        self.assertTrue(any(x.phase == "parse" and x.severity == "error" for x in unit.issues))

    def test_fp09_ast_positions(self):
        unit = h.parse("FP09")
        want = h.expectation("FP09")
        for name, key in [("名", "name_raw"), ("x", "x_raw")]:
            item = next(x for x in unit.items if x.kind == "Symbol" and x.name == name)
            span = unit.source.span(item.start, item.end)
            self.assertEqual([span["start_byte"], span["end_byte"]], want[key])

    def test_fp10_decorators_dynamic(self):
        unit = h.parse("FP10")
        project = index_project((unit,), Budget())
        calls = [x for x in project.relations if x.relation == "calls"]
        self.assertEqual(len(calls), 1)
        want = h.expectation("FP10")
        self.assertEqual((calls[0].certainty, calls[0].reason), (want["certainty"], want["reason"]))

    def test_fp11_reassignment(self):
        unit = h.parse("FP11")
        project = index_project((unit,), Budget())
        call = next(x for x in project.relations if x.relation == "calls")
        self.assertEqual(call.certainty, h.expectation("FP11")["certainty"])
        self.assertEqual(call.reason, h.expectation("FP11")["reason"])
        self.assertEqual(len([x for x in unit.bindings if x.name == "f"]), 2)

    def test_fp12_nested_budget(self):
        unit = h.parse("FP12")
        self.assertEqual(unit.parse_state, h.expectation("FP12")["parse_state"])
        self.assertTrue(any(x.code == "BUDGET_LIMIT" for x in unit.issues))


class JavaScriptTests(unittest.TestCase):
    def test_fj01_esm(self):
        unit = h.parse("FJ01")
        want = h.expectation("FJ01")
        imp = next(x for x in unit.imports if x.alias == want["binding"])
        self.assertEqual((imp.module, imp.imported), (want["module"], want["imported"]))
        self.assertTrue(any(x.name == want["export"] for x in unit.exports))

    def test_fj02_commonjs(self):
        unit = h.parse("FJ02")
        want = h.expectation("FJ02")
        self.assertTrue(any(x.alias == want["binding"] and x.module == want["module"] for x in unit.imports))
        self.assertTrue(any(x.name == want["export"] and x.local == want["export"] for x in unit.exports))

    def test_fj03_jsx(self):
        unit = h.parse("FJ03")
        want = h.expectation("FJ03")
        self.assertEqual(unit.parse_state, want["parse_state"])
        self.assertTrue(set(want["bindings"]) <= {x.name for x in unit.bindings})

    def test_fj04_lexical_scope(self):
        unit = h.parse("FJ04")
        root = next(x.id for x in unit.scopes if x.parent is None)
        want = h.expectation("FJ04")
        for name in want["root_names"]:
            self.assertTrue(any(x.name == name and x.scope == root for x in unit.bindings))
        for name in want["block_names"]:
            self.assertTrue(any(x.name == name and x.scope != root for x in unit.bindings))

    def test_fj05_destructuring(self):
        unit = h.parse("FJ05")
        self.assertTrue(set(h.expectation("FJ05")["bindings"]) <= {x.name for x in unit.bindings})
        self.assertEqual(unit.parse_state, "complete")

    def test_fj06_unicode_crlf(self):
        unit = h.parse("FJ06")
        item = next(x for x in unit.items if x.kind == "Symbol" and x.name == "名")
        span = unit.source.span(item.start, item.end)
        self.assertEqual([span["start_byte"], span["end_byte"]], h.expectation("FJ06")["name_raw"])

    def test_fj07_error_node(self):
        unit = h.parse("FJ07")
        self.assertEqual(unit.parse_state, h.expectation("FJ07")["parse_state"])
        self.assertTrue(unit.issues)
        self.assertFalse(unit.calls)

    def test_fj08_missing_node(self):
        unit = h.parse("FJ08")
        self.assertEqual(unit.parse_state, h.expectation("FJ08")["parse_state"])
        missing = [x for x in unit.issues if x.code == "PARSE_MISSING"]
        self.assertTrue(missing)
        self.assertTrue(any(x.anchor in h.expectation("FJ08")["missing_at_end"] for x in missing))
        for issue in missing:
            self.assertIsNotNone(unit.source.anchor(issue.anchor))
            self.assertIsNone(issue.start)

    def test_fj09_dynamic_import(self):
        unit = h.parse("FJ09")
        project = index_project((unit,), Budget())
        want = h.expectation("FJ09")
        self.assertEqual(project.states[unit.source.path], want["index_state"])
        self.assertTrue(set(want["reasons"]) <= set(project.reasons[unit.source.path]))

    def test_fj10_typescript(self):
        with self.assertRaises(ep.ProtocolError) as caught:
            h.parse("FJ10")
        self.assertEqual(caught.exception.code.value, h.expectation("FJ10")["error"])

    def test_fj11_abi_mismatch(self):
        # Deliberate ABI rejection is isolated; normal JS methods use the real native parser.
        import tree_sitter
        with mock.patch.object(tree_sitter, "Language", return_value=SimpleNamespace(abi_version=14)):
            with self.assertRaises(ep.ProtocolError) as caught:
                load_language()
        self.assertEqual(caught.exception.code.value, h.expectation("FJ11")["error"])

    def test_fj12_native_dependency_absent(self):
        from importlib import metadata
        with mock.patch.object(metadata, "version", side_effect=metadata.PackageNotFoundError("fixture absent")):
            with self.assertRaises(ep.ProtocolError) as caught:
                load_language()
        self.assertEqual(caught.exception.code.value, h.expectation("FJ12")["error"])
