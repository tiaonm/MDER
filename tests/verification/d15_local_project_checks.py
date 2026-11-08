# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Small offline checks for folder import; no service, target or network use."""
from copy import deepcopy
import base64
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import local_projects as lp
from product_console.store import StoreError, canonical


def payload(files=None, name="本地项目"):
    files = files or {"tests/test_example.py": b"def test_example():\n    assert 1 == 1\n", "pyproject.toml": b"[tool.pytest.ini_options]\ntestpaths=['tests']\n"}
    return {"name": name, "files": [{"path": path, "content_base64": base64.b64encode(raw).decode("ascii")} for path, raw in files.items()]}


class FakeStore:
    workspace = "offline-workspace"
    def __init__(self):
        self.rows, self.commands, self.fail_commit = [], {}, False

    def subjects(self):
        return deepcopy(self.rows)

    def command(self, key, action, body, operation):
        fingerprint = canonical([action, body])
        if key in self.commands:
            prior, result = self.commands[key]
            if prior != fingerprint:
                raise StoreError("IDEMPOTENCY_CONFLICT", "conflict", 409)
            return deepcopy(result)
        before = deepcopy(self.rows)
        try:
            result = operation(self)
            if self.fail_commit:
                raise RuntimeError("offline_commit_failure")
            self.commands[key] = (fingerprint, deepcopy(result))
            return result
        except BaseException:
            self.rows = before
            raise

    def execute(self, statement, values):
        assert statement.startswith("INSERT INTO subjects")
        keys = ("id", "workspace", "kind", "name", "revision", "target", "profile", "identity_ref", "notes", "created_at", "updated_at")
        self.rows.append(dict(zip(keys, values), row_version=1))


class LocalProjectChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="d15-folder-checks-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = FakeStore()
        self.repository = lp.LocalProjectRepository(self.root, self.store)

    def reject(self, code, callback):
        with self.assertRaises(StoreError) as error:
            callback()
        self.assertEqual(code, error.exception.code)

    def test_real_bytes_registration_list_and_restart(self):
        result = self.repository.create(payload(), "offline-import-1")
        self.assertEqual(["Python"], result["technologies"])
        self.assertEqual("needs_environment", result["test_configuration"]["status"])
        self.assertEqual("pytest", result["test_configuration"]["method"])
        self.assertFalse(result["source_execution"])
        self.assertEqual(1, len(self.store.rows))
        self.assertEqual("local-import:" + result["id"], self.store.rows[0]["target"])
        folder = self.repository.base / result["id"]
        self.assertEqual(b"def test_example():\n    assert 1 == 1\n", (folder / "source/tests/test_example.py").read_bytes())
        restored = lp.LocalProjectRepository(self.root, self.store)
        self.assertEqual([result], restored.items())
        self.assertNotIn(str(self.root), json.dumps(result))

    def test_idempotent_replay_and_conflict(self):
        first = self.repository.create(payload(), "offline-import-1")
        second = self.repository.create(payload(), "offline-import-1")
        self.assertEqual(first, second)
        self.assertEqual(1, len(self.store.rows))
        self.assertEqual(1, len(list(self.repository.base.iterdir())))
        self.reject("IDEMPOTENCY_CONFLICT", lambda: self.repository.create(payload(name="另一个项目"), "offline-import-1"))

    def test_database_failure_keeps_unregistered_snapshot_and_same_key_resumes(self):
        self.store.fail_commit = True
        with self.assertRaisesRegex(RuntimeError, "offline_commit_failure"):
            self.repository.create(payload(), "offline-import-1")
        folder = next(self.repository.base.iterdir())
        self.assertTrue((folder / "record.json").is_file())
        self.assertTrue(list(folder.glob("failure-*.json")))
        self.assertEqual([], self.repository.items())
        self.assertEqual([], self.store.rows)
        self.store.fail_commit = False
        result = self.repository.create(payload(), "offline-import-1")
        self.assertEqual(folder.name, result["id"])
        self.assertEqual(1, len(self.store.rows))

    def test_paths_and_windows_aliases(self):
        for path in ("../escape.py", "/absolute.py", "C:/Users/a.py", "a\\b.py", "a//b.py", "a/./b.py", "nul.txt", "CON/a.py", "com1.txt", "a./test.py", "test.py ", "a:b.py", "a\x00b"):
            with self.subTest(path=path):
                self.reject("LOCAL_PROJECT_PATH", lambda: lp.validate(payload({path: b"x"})))

    def test_case_collision_and_file_parent_collision(self):
        self.reject("LOCAL_PROJECT_DUPLICATE_PATH", lambda: lp.validate(payload({"Test.py": b"a", "test.py": b"b"})))
        self.reject("LOCAL_PROJECT_PATH_COLLISION", lambda: lp.validate(payload({"app": b"a", "app/test.py": b"b"})))

    def test_sensitive_and_dependency_files_refused_before_store(self):
        for path in (".git/config", ".git", "node_modules/x.js", "app/.env", ".env.local", "keys/id_rsa", "secret.pem", ".aws/config", "secrets.json"):
            with self.subTest(path=path):
                self.reject("LOCAL_PROJECT_EXCLUDED_FILE", lambda: self.repository.create(payload({path: b"x"}), "offline-import-1"))
        self.assertEqual([], self.store.rows)
        self.assertFalse(self.repository.base.exists())

    def test_limits_and_canonical_base64(self):
        invalid = payload()
        invalid["files"][0]["content_base64"] = "!!!!"
        self.reject("LOCAL_PROJECT_FILE_ENCODING", lambda: lp.validate(invalid))
        self.reject("LOCAL_PROJECT_FILE_SIZE", lambda: lp.validate(payload({"a.py": b"x" * (lp.LIMITS["file_bytes"] + 1)})))
        self.reject("LOCAL_PROJECT_TOTAL_SIZE", lambda: lp.validate(payload({f"a{i}.py": b"x" * lp.LIMITS["file_bytes"] for i in range(11)})))
        self.reject("LOCAL_PROJECT_FILE_LIMIT", lambda: lp.validate({"name": "项目", "files": []}))

    def test_source_changes_and_added_files_block_replay_and_list(self):
        result = self.repository.create(payload(), "offline-import-1")
        source = self.repository.base / result["id"] / "source"
        (source / "new.py").write_bytes(b"new")
        self.reject("LOCAL_PROJECT_SOURCE_CHANGED", lambda: self.repository.items())
        self.reject("LOCAL_PROJECT_SOURCE_CHANGED", lambda: self.repository.create(payload(), "offline-import-1"))
        self.assertEqual(1, len(self.store.rows))

    def test_discovery_does_not_load_source_or_execute_package_script(self):
        marker = self.root / "must-not-exist"
        content = {"setup.py": f"from pathlib import Path\nPath({str(marker)!r}).touch()\n".encode(),
                   "package.json": b'{"scripts":{"test":"untrusted script is only data"}}'}
        result = self.repository.create(payload(content), "offline-import-1")
        self.assertFalse(marker.exists())
        self.assertEqual("package-test-script", result["test_configuration"]["method"])
        self.assertFalse(result["source_execution"])
        self.assertNotIn("untrusted script", json.dumps(result))

    def test_invalid_configuration_and_missing_tests_are_not_success(self):
        result = self.repository.create(payload({"pyproject.toml": b"[invalid", "package.json": b"not-json", "readme.md": b"hello"}), "offline-import-1")
        self.assertEqual("not_detected", result["test_configuration"]["status"])
        self.assertIsNone(result["test_configuration"]["method"])
        self.assertEqual(2, len(result["configuration_warnings"]))
        self.assertFalse(result["security_executed"])

    def test_policy_and_request_fields_are_bounded(self):
        self.assertEqual(16 * 1024 * 1024, lp.POLICY["limits"]["body_bytes"])
        value = payload()
        value["command"] = "not accepted"
        self.reject("LOCAL_PROJECT_FIELDS", lambda: self.repository.create(value, "offline-import-1"))
        self.reject("IDEMPOTENCY_REQUIRED", lambda: self.repository.create(payload(), "short"))

    def test_shutdown_guard_blocks_import_before_files_or_registration(self):
        sent = []
        handler = SimpleNamespace(command="POST", headers={"Idempotency-Key": "offline-import-1"},
            server=SimpleNamespace(root=self.root, store=self.store, stopping=True,
                                   execution_admission_lock=threading.Lock()),
            read_body=lambda maximum: payload(), send_json=lambda *args: sent.append(args))
        self.reject("STOPPING", lambda: lp.local_project_routes(handler, "/api/local-projects", {}))
        self.assertEqual([], self.store.rows)
        self.assertFalse(self.repository.base.exists())
        self.assertEqual([], sent)


if __name__ == "__main__":
    unittest.main(verbosity=2)
