"""User-run contract/extension/source regression checks; never run by the agent.

These engineering cases do not run an engine, target or database, and cannot
stand in for the two real-project browser acceptance procedures.
"""
import tempfile
import unittest
from pathlib import Path

from product_console.store import StoreError
from product_console.security import contracts as c
from product_console.security.catalog import default_registry
from product_console.security.evidence import SourceFiles
from product_console.security.inventory import analyze
from product_console.security.planning import build
from product_console.security.runtime import admit


def entry(path, raw):
    return {"path": path, "bytes": len(raw), "sha256": c.digest(raw)}


class SecurityContractTests(unittest.TestCase):
    def payload(self, files=None):
        return {"schema": "security-upload-request/v1", "name": "Source A", "version_label": "revision-a",
                "files": files if files is not None else [entry("app.py", b"x = 1\n")], "excluded": []}

    def test_two_sources_do_not_inherit_identity(self):
        left = c.manifest(self.payload())
        right = c.manifest(self.payload([entry("other.js", b"const x = 2;\n")]))
        self.assertNotEqual(left["source_sha256"], right["source_sha256"])

    def test_unknown_schema_is_rejected(self):
        payload = self.payload(); payload["schema"] = "security-upload-request/v2"
        with self.assertRaises(StoreError): c.manifest(payload)

    def test_unknown_fields_are_rejected(self):
        payload = self.payload(); payload["command"] = "not-allowed"
        with self.assertRaises(StoreError): c.manifest(payload)

    def test_boolean_file_size_is_not_an_integer(self):
        payload = self.payload(); payload["files"][0]["bytes"] = True
        with self.assertRaises(StoreError): c.manifest(payload)

    def test_path_and_case_collisions_are_rejected(self):
        for files in ([entry("../outside.py", b"x")], [entry("A.py", b"x"), entry("a.py", b"y")],
                      [entry("app", b"x"), entry("app/module.py", b"y")]):
            with self.subTest(files=files), self.assertRaises(StoreError): c.manifest(self.payload(files))

    def test_secret_files_are_rejected_even_if_client_submits_them(self):
        with self.assertRaises(StoreError): c.manifest(self.payload([entry(".env", b"sample")]))

    def test_selection_digest_includes_exclusions(self):
        payload = self.payload(); original = c.manifest(payload)
        payload["excluded"] = [{"path": "image.png", "reason": "binary asset"}]
        changed = c.manifest(payload)
        self.assertEqual(original["source_sha256"], changed["source_sha256"])
        self.assertNotEqual(original["selection_sha256"], changed["selection_sha256"])

    def test_extension_registration_keeps_multiple_candidates(self):
        registry = default_registry()
        registry.register(c.EngineDescriptor("third-engine", "audit", "Extension", "1", "adapter/v1", None, "json/v1"),
                          lambda inventory: {"applicable": True, "reason": "fixture", "sources": [], "conditions": [], "gaps": []})
        inventory = {"languages": [{"id": "python", "sources": []}], "dependency_files": []}
        methods = registry.candidates(inventory)
        self.assertEqual([row["id"] for row in methods], ["osv-scanner", "semgrep-ce", "third-engine"])
        self.assertTrue(all(row["ready"] is False for row in methods))

    def test_duplicate_engine_registration_is_rejected(self):
        registry = default_registry(); descriptor, matcher, _ = registry.get("osv-scanner")
        with self.assertRaises(ValueError): registry.register(descriptor, matcher)

    def test_non_python_languages_remain_identification_only(self):
        raw = b"class A {}"
        inventory = analyze([entry("A.java", raw)], lambda _: raw)
        self.assertEqual(inventory["languages"][0]["detection_scope"], "仅识别，未接入检测")
        self.assertFalse(any(row["applicable"] for row in default_registry().candidates(inventory)))

    def test_changed_source_cannot_pass_immutable_read(self):
        with tempfile.TemporaryDirectory() as folder:
            files = SourceFiles(Path(folder), "a" * 64)
            source = entry("app.py", b"print('sample')\n")
            upload_id = "su-" + "b" * 32
            files.write(upload_id, source, b"print('sample')\n")
            files.path(upload_id, "app.py").write_bytes(b"changed")
            with self.assertRaises(StoreError): files.read(upload_id, source)

    def test_unregistered_engine_is_rejected(self):
        with self.assertRaises(StoreError): default_registry().get("not-registered")

    def test_registration_and_source_hints_cannot_activate_execution(self):
        registry = default_registry()
        snapshot = {"id": "ss-" + "c" * 32, "workspace": "a" * 64,
                    "source_sha256": "d" * 64, "selection_sha256": "e" * 64}
        inventory = {"languages": [{"id": "python", "sources": []}], "dependency_files": []}
        plan = build(snapshot, inventory, registry)
        with self.assertRaises(StoreError) as result:
            admit({"schema": "security-run-request/v1", "snapshot_id": snapshot["id"],
                   "expected_plan_sha256": plan["sha256"], "engines": ["semgrep-ce"]}, snapshot, plan, registry)
        self.assertEqual(result.exception.code, "SECURITY_EXECUTION_NOT_IMPLEMENTED")
        self.assertIsNone(plan["findings"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
