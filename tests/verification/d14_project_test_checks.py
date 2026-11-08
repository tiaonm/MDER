# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline D14 admission, responsibility and customer-download checks.

No listener, service, Docker or advisory request is started. Preserved D13
originals are reused only as package fixtures, never as a new execution result.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
from io import BytesIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import project_tests as pt
from product_console.store import StoreError

ORIGINAL = ROOT / "runtime/d13/runs/d13-20261026T123827Z-1c9c9b4e"


class FakeDatabase:
    def __init__(self, store):
        self.store = store
        self.row = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, statement, values):
        self.row = self.store.row if values == (self.store.row["id"], self.store.workspace) else None
        return self

    def fetchone(self):
        return deepcopy(self.row)


class FakeStore:
    def __init__(self, root):
        self.workspace = hashlib.sha256(str(root.resolve()).casefold().encode("utf-8")).hexdigest()
        self.row = {"id": pt.PROJECT_ID, "workspace": self.workspace, "kind": "project", "name": pt.PROJECT_NAME,
                    "revision": pt.REVISION, "target": pt.REPOSITORY, "profile": pt.PROFILE_ID, "row_version": 1}

    def subjects(self):
        return [deepcopy(self.row)]

    def connect(self):
        return FakeDatabase(self)


def fixture_root(root):
    for relative in (pt.BASELINE, pt.BASELINE + ".sha256", pt.PREPARED,
                     "releases/d13-project-checks-0.1.0rc2.zip",
                     "releases/platform-0.4.0rc7/src/quality_platform/d4_junit.py"):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    for relative in (pt.RELEASE, "tools/d13_project_checks", "project-configs/d13-flaskr",
                     "runtime/d13/preparation/20261026T123227Z-f4fe6ba7/context/source"):
        shutil.copytree(ROOT / relative, root / relative)


def payload():
    return {"project_id": pt.PROJECT_ID, "expected_project_version": 1}


class D14Checks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="d14-offline-")
        self.root = Path(self.temporary.name).resolve()
        fixture_root(self.root)
        self.store = FakeStore(self.root)
        self.manager = pt.ProjectTestManager(self.root, self.store)
        self.patches = [patch.object(subprocess, "run", side_effect=AssertionError("EXTERNAL_PROCESS_FORBIDDEN")),
                        patch.object(subprocess, "Popen", side_effect=AssertionError("EXTERNAL_PROCESS_FORBIDDEN")),
                        patch.object(pt, "probe_image", return_value=None)]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for thread in self.manager.threads.values():
            if thread.ident is not None:
                thread.join(10)
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def reject(self, code, action):
        with self.assertRaises(StoreError) as raised:
            action()
        self.assertEqual(code, raised.exception.code)

    def admit_without_worker(self, key="offline-request-1"):
        with patch.object(threading.Thread, "start", return_value=None):
            return self.manager.admit(payload(), key)[0]

    def test_real_frozen_source_and_complete_release_bytes_verify_offline(self):
        here, profile, prepared, source = pt.frozen_inputs(ROOT)
        self.assertEqual(22, len(prepared["source_files"]))
        self.assertEqual(pt.SOURCE_SHA, prepared["source_sha256"])

    def test_added_executor_file_blocks_before_any_module_load(self):
        (self.root / pt.RELEASE / "unfrozen.py").write_bytes(b"# offline fixture\n")
        with self.assertRaisesRegex(ValueError, "COMPLETE_RELEASE_CHANGED"):
            pt.load_runner(self.root)

    def test_prepared_binding_cannot_be_repaired_by_changing_its_claims(self):
        path = self.root / pt.PREPARED
        value = pt.read_json(path)
        value["image_id"] = "sha256:" + "0" * 64
        path.write_bytes(pt.encoded(value))
        with self.assertRaisesRegex(ValueError, "PREPARATION_BINDING_CHANGED"):
            pt.load_runner(self.root)

    def test_source_change_blocks_even_if_prepared_still_claims_original(self):
        source = self.root / "runtime/d13/preparation/20261026T123227Z-f4fe6ba7/context/source/tests/test_factory.py"
        with source.open("ab") as stream:
            stream.write(b"\n# offline fixture\n")
        with self.assertRaisesRegex(ValueError, "FIXED_SOURCE_CHANGED"):
            pt.load_runner(self.root)

    def test_arbitrary_fields_and_boolean_version_rejected(self):
        for value in ({**payload(), "url": "https://example.invalid"}, {**payload(), "path": "relative"},
                      {**payload(), "command": "unused"}, {**payload(), "expected_project_version": True}):
            self.reject("PROJECT_TEST_FIELDS", lambda: self.manager.admit(value, "offline-request-1"))
        self.assertFalse(self.manager.jobs)

    def test_real_project_identity_and_version_are_required(self):
        original = deepcopy(self.store.row)
        for key, value in (("kind", "asset_group"), ("name", "other project"), ("revision", "other-revision"),
                           ("target", "https://example.invalid"), ("profile", "other-profile"), ("workspace", "other-workspace")):
            self.store.row = {**original, key: value}
            self.reject("PROJECT_TEST_UNSUPPORTED", lambda: self.manager.admit(payload(), "offline-request-1"))
        self.store.row = {**original, "row_version": 2}
        self.reject("PROJECT_VERSION_CONFLICT", lambda: self.manager.admit(payload(), "offline-request-1"))

    def test_matching_new_project_cannot_impersonate_original_registration(self):
        new_id = "00000000-0000-4000-8000-000000000000"
        self.store.row["id"] = new_id
        self.reject("PROJECT_TEST_UNSUPPORTED", lambda: self.manager.admit({**payload(), "project_id": new_id}, "offline-request-1"))

    def test_key_required_and_same_key_replays_without_starting_again(self):
        self.reject("IDEMPOTENCY_REQUIRED", lambda: self.manager.admit(payload(), None))
        first = self.admit_without_worker()
        with patch.object(threading.Thread, "start", side_effect=AssertionError("REPLAY_MUST_NOT_START")):
            second, created = self.manager.admit(payload(), "offline-request-1")
        self.assertFalse(created)
        self.assertEqual(first, second)
        self.reject("IDEMPOTENCY_CONFLICT", lambda: self.manager.admit({**payload(), "expected_project_version": 2}, "offline-request-1"))
        self.reject("PROJECT_TEST_ACTIVE", lambda: self.manager.admit(payload(), "offline-request-2"))

    def test_restart_marks_queued_unknown_retains_immutable_event_chain_and_blocks(self):
        job = self.admit_without_worker()
        original_event = (self.manager.base / job["id"] / "events/00000000.json").read_bytes()
        replacement = pt.ProjectTestManager(self.root, self.store)
        self.assertEqual("execution_unknown", replacement.detail(job["id"])["status"])
        self.assertTrue(replacement.has_active())
        self.assertTrue(pt.has_retained_responsibility(self.root))
        self.assertEqual(original_event, (self.manager.base / job["id"] / "events/00000000.json").read_bytes())
        self.reject("PROJECT_TEST_ACTIVE", lambda: replacement.admit(payload(), "offline-request-2"))

    def test_corrupt_journal_fails_closed_even_with_http_absent(self):
        job = self.admit_without_worker()
        event = self.manager.base / job["id"] / "events/00000000.json"
        event.write_bytes(b"{}")
        self.assertTrue(pt.has_retained_responsibility(self.root))
        replacement = pt.ProjectTestManager(self.root, self.store)
        self.assertTrue(replacement.has_active())

    def runner_fixture(self, mode="passed"):
        runner, profile, prepared, source = pt.load_runner(self.root)
        quality = deepcopy(pt.read_json(ORIGINAL / "delivery.json")["quality"])
        calls = []
        def tests(root, folder, value, profile_value):
            calls.append(folder.name)
            if mode == "unknown":
                pt.save_new(folder / "original/tests/lifecycle/intent.json", {"fixture": True, "cleanup_state": "unknown"})
                raise RuntimeError("offline fixture unconfirmed execution")
            for name in ("junit.xml", *pt.LOG_NAMES, "observation.json", "container-receipt.json"):
                destination = folder / "original/tests" / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ORIGINAL / "original/tests" / name, destination)
            if mode == "failed":
                xml = b'<testsuites><testsuite tests="1" failures="1"><testcase name="offline_fixture"><failure message="fixture"/></testcase></testsuite></testsuites>'
                (folder / "original/tests/junit.xml").write_bytes(xml)
                observed = runner.junit_observer(root).observe_pytest(1, xml, exit_reason="exited")
                (folder / "original/tests/observation.json").write_bytes(pt.encoded(observed))
                quality.update(status="failed", exit_code=1, counts={"passed": 0, "failed": 1, "errors": 0, "skipped": 0, "total": 1})
            elif mode == "zero":
                xml = b'<testsuites><testsuite tests="0"/></testsuites>'
                (folder / "original/tests/junit.xml").write_bytes(xml)
                observed = runner.junit_observer(root).observe_pytest(5, xml, exit_reason="exited")
                (folder / "original/tests/observation.json").write_bytes(pt.encoded(observed))
                quality.update(status="not_executed", exit_code=5, counts={"passed": 0, "failed": 0, "errors": 0, "skipped": 0, "total": 0})
            return quality, {}
        runner.tests = tests
        return (runner, profile, prepared, source), calls

    def execute_fixture(self, mode="passed", publisher=None):
        frozen, calls = self.runner_fixture(mode)
        contexts = [patch.object(pt, "load_runner", return_value=frozen)]
        if publisher:
            contexts.append(patch.object(pt, "publish_quality", side_effect=publisher))
        for context in contexts:
            context.start()
        try:
            job, created = self.manager.admit(payload(), "offline-request-1")
            self.manager.threads[job["id"]].join(10)
            self.assertFalse(self.manager.threads[job["id"]].is_alive())
            self.assertEqual(1, len(calls))
            return self.manager.detail(job["id"])
        finally:
            for context in reversed(contexts):
                context.stop()

    def test_quality_only_customer_package_and_current_download_gate(self):
        job = self.execute_fixture()
        self.assertEqual("completed", job["status"])
        self.assertEqual(24, job["summary"]["passed"])
        raw = self.manager.download(job["id"], "package")
        self.assertTrue(pt.scan_archive_bytes(raw)["portability_passed"])
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            self.assertEqual(self.manager.download(job["id"], "report"), archive.read("report.md"))
            self.assertEqual(self.manager.download(job["id"], "logs"), archive.read("logs.txt"))
            self.assertIn("安全检查本次未执行", archive.read("report.md").decode())
            self.assertFalse(any("security/" in name or "container-" in name or "install" in name for name in archive.namelist()))
        public = pt.encoded(job)
        self.assertNotIn(str(self.root).encode("utf-8"), public)
        self.assertNotIn(b"key_sha256", public)
        archive_path = self.manager.base / job["id"] / "customer.zip"
        with zipfile.ZipFile(archive_path, "a") as archive:
            archive.writestr("extra.json", b"{}")
        self.reject("PROJECT_TEST_PACKAGE_CHANGED", lambda: self.manager.download(job["id"], "package"))

    def test_test_failure_is_failed_and_zero_tests_never_complete(self):
        failed = self.execute_fixture("failed")
        self.assertEqual("failed", failed["status"])
        self.assertEqual(1, failed["summary"]["failed"])
        # A fresh key creates an independent task after known cleanup.
        frozen, _ = self.runner_fixture("zero")
        with patch.object(pt, "load_runner", return_value=frozen):
            zero, _ = self.manager.admit(payload(), "offline-zero-request")
            self.manager.threads[zero["id"]].join(10)
        zero = self.manager.detail(zero["id"])
        self.assertEqual("error", zero["status"])
        self.assertEqual(0, zero["summary"]["total"])

    def test_report_failure_preserves_executed_summary_and_originals(self):
        job = self.execute_fixture(publisher=ValueError("offline fixture report failure"))
        self.assertEqual("error", job["status"])
        self.assertEqual("report_error", job["phase"])
        self.assertEqual(24, job["summary"]["passed"])
        self.assertIsNone(job["package_url"])
        self.assertTrue((self.manager.base / job["id"] / "quality-result.json").is_file())
        self.assertTrue((self.manager.base / job["id"] / "original/tests/junit.xml").is_file())

    def test_unconfirmed_execution_keeps_responsibility_and_no_retry(self):
        job = self.execute_fixture("unknown")
        self.assertEqual("execution_unknown", job["status"])
        self.assertTrue(self.manager.has_active())
        self.assertTrue(pt.has_retained_responsibility(self.root))
        self.reject("PROJECT_TEST_ACTIVE", lambda: self.manager.admit(payload(), "offline-request-2"))
        self.assertIsNone(job["package_url"])

    def test_worker_start_failure_is_recorded_as_not_started(self):
        with patch.object(threading.Thread, "start", side_effect=RuntimeError("offline fixture thread unavailable")):
            self.reject("PROJECT_TEST_WORKER_UNAVAILABLE", lambda: self.manager.admit(payload(), "offline-request-1"))
        job = self.manager.list()[0]
        self.assertEqual("worker_not_started", job["phase"])
        self.assertEqual("error", job["status"])

    def test_authentication_csrf_and_shutdown_guard_remain_effective(self):
        from product_console.server import Handler
        handler = SimpleNamespace(server=SimpleNamespace(session="offline-session", csrf="offline-csrf", origin="http://127.0.0.1:1"),
                                  command="POST", headers={})
        self.reject("SESSION_REQUIRED", lambda: Handler.authenticate(handler))
        handler.headers = {"Cookie": "d9_session=offline-session"}
        self.reject("CSRF_REQUIRED", lambda: Handler.authenticate(handler))
        handler.headers["X-Console-CSRF"] = "offline-csrf"
        Handler.authenticate(handler)
        handler.server.store = self.store
        handler.server.execution_admission_lock = threading.Lock()
        handler.headers["Idempotency-Key"] = "offline-shutdown"
        handler.read_body = lambda: {}
        with patch("product_console.server.project_tests_for", return_value=SimpleNamespace(has_active=lambda: True)), \
                patch("product_console.server.manager_for", side_effect=AssertionError("D14_MUST_BLOCK_BEFORE_D12")):
            self.reject("PROJECT_TEST_ACTIVE", lambda: Handler.route(handler, "/api/local/shutdown", {}))

    def test_cli_database_stop_blocked_by_d14_when_http_is_absent(self):
        from product_console.__main__ import ConsoleLifecycle, ConsoleError
        self.admit_without_worker()
        lifecycle = object.__new__(ConsoleLifecycle)
        lifecycle.root = self.root
        calls = []
        lifecycle.environment = SimpleNamespace(validate_tools=lambda: None,
                                                stop=lambda: calls.append("database stop"))
        lifecycle.read_owner = lambda: None
        lifecycle.http_status = lambda **kwargs: {"state": "stopped"}
        lifecycle.free_port = lambda: None
        with self.assertRaisesRegex(ConsoleError, "D14_TEST_RESPONSIBILITY_REMAINS_DATABASE_STOP_DENIED"):
            lifecycle.stop()
        self.assertEqual([], calls)

    def test_catalog_does_not_echo_host_paths_in_unsupported_registration(self):
        self.store.row.update(name="C:/Users/offline-fixture/project", revision="/home/offline-fixture/revision")
        value = self.manager.catalog()["items"][0]
        self.assertFalse(value["ready"])
        self.assertEqual("内部路径已隐藏", value["project_name"])
        self.assertEqual("内部路径已隐藏", value["revision"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
