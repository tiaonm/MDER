# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline D12 adapter checks. No source request, target startup or DB access.

The production child-to-parent pipeline is exercised with source admission denied;
separate private sleep processes test real handle cleanup, never advisory results.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import time
import unittest
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from product_console.execution_adapter import (TARGET_KEY, catalog, child_environment, clean_manifest, evidence_metadata,
    frozen_modules, process_identity, run_worker, supervise_owned)
from product_console.execution_evidence import (digest, encoded, file_identity, operation_folder,
    read_file, relative, scan, seal, verify_evidence, write_json, write_new)

BATCH = ROOT / "runtime/d12/components" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-adapter-" + uuid4().hex[:8])


def manifest(operation_id=None):
    return {"workspace_id": "component-workspace", "scope_id": "component-scope",
            "run_id": "component-run-" + uuid4().hex, "task_id": "component-task",
            "attempt_id": "component-attempt", "operation_id": operation_id or "component-" + uuid4().hex,
            "target_snapshot_id": "component-snapshot", "generation": 1,
            "holder_ref": "component-holder", "lease_ref": "component-lease",
            "target_key": TARGET_KEY,
            "deadline_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()}


class AdapterChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        BATCH.mkdir(parents=True, exist_ok=False)

    def case_root(self):
        folder = BATCH / uuid4().hex
        folder.mkdir()
        return folder

    def test_01_catalog_is_complete_frozen_manifest(self):
        item = catalog(ROOT)[0]
        self.assertEqual(item["target_key"], TARGET_KEY)
        self.assertEqual(item["component_count"], 165)
        self.assertEqual(item["eligible_component_count"], 150)
        self.assertEqual(item["unknown_component_count"], 15)
        self.assertEqual(item["input_sha256"], "95687aa18c7bdb11c0b5b7990d4d3f34a1f13a7462a8ea5cbf2721109e7f55f5")
        self.assertEqual(item["limits"]["formal_seconds"], 840)
        self.assertEqual(item["limits"]["source_requests"], 1024)
        self.assertFalse(item["target_access"])

    def test_02_arbitrary_target_denied(self):
        value = manifest()
        value["target_key"] = "https://example.invalid/requirements.txt"
        with self.assertRaisesRegex(ValueError, "FIXED_DEPENDENCY_TARGET_REQUIRED"):
            clean_manifest(ROOT, value)

    def test_03_child_manifest_drops_private_fields(self):
        value = manifest()
        value.update(password="DO-NOT-FORWARD", command="bad", path="bad", db={"secret": "bad"})
        cleaned = clean_manifest(ROOT, value)
        self.assertNotIn("DO-NOT-FORWARD", json.dumps(cleaned))
        self.assertNotIn("db", cleaned)
        self.assertNotIn("command", cleaned)

    def test_04_child_environment_has_no_database_or_proxy_secrets(self):
        prior = os.environ.get("D12_PRIVATE_TEST")
        os.environ["D12_PRIVATE_TEST"] = "private"
        try:
            self.assertNotIn("D12_PRIVATE_TEST", child_environment())
            self.assertNotIn("HTTP_PROXY", child_environment())
            self.assertNotIn("PGPASSWORD", child_environment())
        finally:
            if prior is None:
                del os.environ["D12_PRIVATE_TEST"]
            else:
                os.environ["D12_PRIVATE_TEST"] = prior

    def test_05_raw_evidence_write_is_append_only_and_bounded(self):
        folder = self.case_root()
        write_new(folder, "raw/source.raw", b"\x00\xfforiginal")
        with self.assertRaises(FileExistsError):
            write_new(folder, "raw/source.raw", b"replacement")
        with self.assertRaisesRegex(ValueError, "EVIDENCE_MEMBER_LIMIT"):
            write_new(folder, "large.raw", b"x" * (16 * 1024 * 1024 + 1))
        self.assertEqual((folder / "raw/source.raw").read_bytes(), b"\x00\xfforiginal")

    def test_06_escape_paths_are_denied(self):
        for name in ("../escape", "a/../b", "/absolute", "C:/absolute", "a\\b", "a//b", "./a"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                relative(name)

    def test_07_atomic_evidence_producer_consumer(self):
        root = self.case_root()
        value = manifest()
        staging = operation_folder(root, value["operation_id"]) / "staging"
        staging.mkdir(parents=True)
        write_new(staging, "report.md", "真实本地证据\n".encode())
        write_json(staging, "result.json", {"fixture": True, "source_calls": 0})
        receipt = seal(root, value, staging)
        self.assertFalse(staging.exists())
        verify_evidence(root, value, receipt)
        entry = next(item for item in receipt["files"] if item["id"] == file_identity("report.md"))
        raw = read_file(root, value["run_id"], {**entry, "_evidence_root": receipt["relative_root"]})
        self.assertEqual(raw, "真实本地证据\n".encode())
        with self.assertRaisesRegex(ValueError, "EVIDENCE_RUN_BINDING_INVALID"):
            read_file(root, "other-run", {**entry, "_evidence_root": receipt["relative_root"]})

    def test_08_original_tamper_not_replaced_by_manifest(self):
        root = self.case_root()
        value = manifest()
        staging = operation_folder(root, value["operation_id"]) / "staging"
        staging.mkdir(parents=True)
        write_new(staging, "response.raw", b"original")
        receipt = seal(root, value, staging)
        final = root / receipt["relative_root"]
        (final / "response.raw").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "EVIDENCE_PAYLOAD_CHANGED"):
            verify_evidence(root, value, receipt)
        entry = receipt["files"][0]
        with self.assertRaisesRegex(ValueError, "EVIDENCE_FILE_DIGEST_CHANGED"):
            read_file(root, value["run_id"], {**entry, "_evidence_root": receipt["relative_root"]})

    def test_09_real_normal_owned_process_exit(self):
        folder = self.case_root()
        with (folder / "stdout.raw").open("xb") as out, (folder / "stderr.raw").open("xb") as err:
            process = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", "print('private normal helper')"],
                        stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=child_environment())
            identity = process_identity(process)
            fact = supervise_owned(process, time.monotonic() + 3, lambda: False)
        self.assertTrue(identity["handle_owned"])
        self.assertTrue(fact["exit_confirmed"])
        self.assertEqual(fact["exit_code"], 0)
        self.assertEqual(fact["termination_attempts"], [])
        write_json(folder, "process-fact.json", {**identity, **fact, "private_component_helper": True})

    def test_10_real_timeout_confirms_sleep_helper_disappearance(self):
        folder = self.case_root()
        with (folder / "stdout.raw").open("xb") as out, (folder / "stderr.raw").open("xb") as err:
            process = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c",
                        "import sys,time;sys.stdout.buffer.write(b'captured-prefix');sys.stdout.buffer.flush();time.sleep(20)"],
                        stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=child_environment())
            fact = supervise_owned(process, time.monotonic() + .3, lambda: False, cleanup_seconds=2)
        self.assertTrue(fact["timed_out"])
        self.assertTrue(fact["exit_confirmed"])
        self.assertIsNotNone(process.poll())
        self.assertEqual((folder / "stdout.raw").read_bytes(), b"captured-prefix")
        write_json(folder, "process-fact.json", {**fact, "private_component_helper": True})

    def test_11_real_cancel_is_request_then_confirmed_owned_exit(self):
        folder = self.case_root()
        with (folder / "stdout.raw").open("xb") as out, (folder / "stderr.raw").open("xb") as err:
            process = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", "import time;time.sleep(20)"],
                        stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=child_environment())
            fact = supervise_owned(process, time.monotonic() + 3, lambda: True, cleanup_seconds=2)
        self.assertTrue(fact["cancel_requested"])
        self.assertTrue(fact["exit_confirmed"])
        self.assertIsNotNone(process.poll())
        self.assertTrue(fact["termination_attempts"])
        write_json(folder, "process-fact.json", {**fact, "private_component_helper": True})

    def test_12_unconfirmed_handle_unit_keeps_unknown(self):
        class UnconfirmedHandle:
            pid = 0  # A pure unit double, not a process claim.
            def poll(self): return None
            def terminate(self): pass
            def kill(self): pass
            def wait(self, timeout): raise subprocess.TimeoutExpired("unit-double", timeout)
        fact = supervise_owned(UnconfirmedHandle(), time.monotonic(), lambda: True, cleanup_seconds=.01)
        self.assertFalse(fact["exit_confirmed"])
        self.assertIsNone(fact["exit_code"])
        self.assertEqual([item["action"] for item in fact["termination_attempts"]], ["terminate", "kill"])

    def test_13_frozen_source_denies_arbitrary_url_and_identity(self):
        osv = frozen_modules(ROOT)["osv"]
        for path, payload in (("https://example.invalid/v1/query", {}), ("/v1/query", {"package": {"ecosystem": "PyPI", "name": "private/path"}, "version": "1.0"}),
                              ("/v1/vulns/../escape", None), ("/v1/query", {"package": {"ecosystem": "PyPI", "name": "django"}, "version": "4.2rc1"})):
            with self.subTest(path=path), self.assertRaises(ValueError):
                osv._validate_call(path, payload)

    def test_14_real_worker_denied_source_never_opens_formal_stage(self):
        value, calls = manifest(), []
        def admission(action):
            calls.append(action)
            return {"execute": action["kind"] == "tool_start", "action_id": "component-denied-source"}
        receipt = run_worker(ROOT, value, admission, lambda event: None, lambda: False)
        self.assertEqual(receipt["execution_state"], "failed")
        self.assertFalse(receipt["responsibility_retained"])
        self.assertTrue(receipt["parent_observation"]["exit_confirmed"])
        self.assertTrue(receipt["parent_observation"]["no_live_children"])
        self.assertEqual(receipt["parent_observation"]["source_requests"], 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(receipt["result"]["formal"]["counts"]["未执行"], 165)
        self.assertEqual(receipt["result"]["formal"]["queried_components"], 0)
        self.assertEqual(receipt["result"]["stages"][0]["reason"], "SOURCE_ACTION_NOT_ADMITTED")
        self.assertIsNone(receipt["result"]["formal_verdict"])
        self.assertFalse(receipt["result"]["history_replay"])
        verify_evidence(ROOT, value, receipt["evidence"])
        self.assertFalse(any("response.raw" in item["path"] for item in receipt["evidence"]["files"]))
        self.assertEqual(receipt["report_file_id"], file_identity("report.md"))
        write_json(BATCH, "denied-source-receipt.json", receipt)

    def test_15_real_worker_cooperative_cancel_before_source(self):
        value, flag, actions = manifest(), {"cancel": False}, []
        def progress(event):
            if event.get("stage") == "positive":
                flag["cancel"] = True
        def admission(action):
            actions.append(action)
            return {"execute": True, "action_id": "private-cancel-action"}
        receipt = run_worker(ROOT, value, admission, progress, lambda: flag["cancel"])
        self.assertEqual(receipt["execution_state"], "cancelled")
        self.assertTrue(receipt["parent_observation"]["exit_confirmed"])
        self.assertTrue(receipt["parent_observation"]["no_live_children"])
        self.assertEqual(receipt["parent_observation"]["source_requests"], 0)
        self.assertEqual(len(actions), 1)
        self.assertEqual(receipt["result"]["formal"]["counts"]["未执行"], 165)
        self.assertEqual(receipt["result"]["execution_state"], "cancelled")
        verify_evidence(ROOT, value, receipt["evidence"])
        write_json(BATCH, "cancel-before-source-receipt.json", receipt)

    def test_16_expired_total_deadline_never_starts_a_worker(self):
        value = manifest()
        value["deadline_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        receipt = run_worker(ROOT, value, lambda action: {"execute": True, "action_id": "expired-action"},
                             lambda event: None, lambda: False)
        self.assertEqual(receipt["execution_state"], "timed_out")
        self.assertIsNone(receipt["parent_observation"]["pid"])
        self.assertEqual(receipt["parent_observation"]["source_requests"], 0)
        self.assertFalse(receipt["responsibility_retained"])
        verify_evidence(ROOT, value, receipt["evidence"])

    def test_17_complete_dependency_map_checks_unimported_files_too(self):
        root = self.case_root()
        release = root / "releases/d6-advisory-0.1.0rc4"
        shutil.copytree(ROOT / "releases/d6-advisory-0.1.0rc4", release)
        base = root / "runtime/d6/baselines"
        base.mkdir(parents=True)
        shutil.copy2(ROOT / "runtime/d6/baselines/d6-advisory-0.1.0rc4.json", base)
        with (release / "README.md").open("ab") as stream:
            stream.write(b"\nPRIVATE NEGATIVE TEST MUTATION\n")
        with self.assertRaisesRegex(ValueError, "D6_FROZEN_RELEASE_CHANGED"):
            frozen_modules(root)

    def test_18_evidence_budget_reservations_are_enforced(self):
        root = self.case_root()
        write_new(root, "one.raw", b"one")
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BUDGET_EXHAUSTED"):
            scan(root, reserve_files=8192)
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BUDGET_EXHAUSTED"):
            scan(root, reserve_bytes=256 * 1024 * 1024)

    def test_19_closed_portable_versions_and_plan_binding_preserved(self):
        from product_console import __version__
        from product_console.core_contract import load
        value = manifest()
        prepared = catalog(ROOT)[0]
        metadata = {"execution_platform_version": __version__, "tool_version": prepared["matcher_version"],
                    "tool_baseline_sha256": prepared["matcher_baseline_sha256"],
                    "adapter_version": prepared["adapter_version"],
                    "adapter_source_sha256": digest((working_path(ROOT, 'product_console/execution_adapter.py')).read_bytes()),
                    "core_contract_sha256": load(ROOT)[3],
                    "product_binding": {"subject_id": str(uuid4()), "expected_subject_version": 3,
                        "plan_id": str(uuid4()), "plan_revision": 2, "plan_body_sha256": "a" * 64,
                        "check_id": str(uuid4()), "target_key": TARGET_KEY}}
        value.update(metadata, database_password="PRIVATE-NEVER-FORWARD", dsn="PRIVATE-DSN")
        cleaned = clean_manifest(ROOT, value)
        self.assertEqual({name: cleaned[name] for name in metadata}, metadata)
        self.assertNotIn("PRIVATE-", json.dumps(cleaned))
        self.assertNotIn("dsn", cleaned)

    def test_20_provenance_digest_and_plan_target_must_match(self):
        for name, invalid in (("tool_baseline_sha256", "0" * 64), ("adapter_source_sha256", "not-a-digest"),
                              ("execution_baseline_sha256", "secret-or-path")):
            value = manifest()
            value[name] = invalid
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "EXECUTION_DIGEST_METADATA_MISMATCH"):
                clean_manifest(ROOT, value)
        value = manifest()
        value["product_binding"] = {"subject_id": "subject", "expected_subject_version": 1,
            "plan_id": "plan", "plan_revision": 1, "plan_body_sha256": "a" * 64,
            "check_id": "check", "target_key": "other-target"}
        with self.assertRaisesRegex(ValueError, "EXECUTION_PRODUCT_BINDING_INVALID"):
            clean_manifest(ROOT, value)
        value["product_binding"]["target_key"] = TARGET_KEY
        value["product_binding"]["private_password"] = "not-forwarded"
        with self.assertRaisesRegex(ValueError, "EXECUTION_PRODUCT_BINDING_FIELDS"):
            clean_manifest(ROOT, value)

    def test_21_whole_execution_baseline_is_preserved_and_byte_bound(self):
        from product_console import __version__
        root = self.case_root()
        source = working_path(root, 'product_console')
        source.mkdir()
        files = {}
        for name in ("execution_adapter.py", "execution_worker.py", "execution_evidence.py"):
            shutil.copy2(working_path(ROOT, 'product_console') / name, source / name)
            files["product_console/" + name] = digest((source / name).read_bytes())
        base = root / "runtime/d12/baselines"
        base.mkdir(parents=True)
        baseline = encoded({"version": __version__, "files": files, "private_component_fixture": True})
        (base / ("product-console-" + __version__ + ".json")).write_bytes(baseline)
        value = {"execution_platform_version": __version__, "execution_baseline_sha256": digest(baseline)}
        self.assertEqual(evidence_metadata(root, value, catalog(ROOT)[0]), value)
        value["execution_baseline_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "EXECUTION_DIGEST_METADATA_MISMATCH"):
            evidence_metadata(root, value, catalog(ROOT)[0])


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(AdapterChecks)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    summary = {"schema": "d12-offline-adapter-checks/v1", "passed": result.wasSuccessful(),
               "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
               "scope": "offline components and private process cleanup; not live OSV or native admission acceptance",
               "source_requests": 0, "target_access_count": 0, "created_at": datetime.now(timezone.utc).isoformat()}
    write_json(BATCH, "result.json", summary)
    print(json.dumps({**summary, "result_ref": str((BATCH / "result.json").relative_to(ROOT))}, ensure_ascii=False))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
