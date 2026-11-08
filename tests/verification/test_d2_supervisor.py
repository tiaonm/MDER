# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D2 provider boundary regressions; no real processes, sockets or database."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform import d2_supervisor as supervisor


class SupervisorBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.script = self.root / "target" / "server.py"
        self.script.parent.mkdir()
        self.script.write_text("pass\n", encoding="utf-8")
        self.release = self.root / "release"
        self.release.mkdir()
        self.settings = {"runtime_root": str(self.root / "runtime"), "platform_root": str(self.release),
            "grant_public_key": str(self.root / "grant.pub"), "receipt_private_key": str(self.root / "receipt.key"),
            "cert": str(self.root / "service.pem"), "key": str(self.root / "service.key"),
            "ca": str(self.root / "ca.pem"), "control_url": "https://127.0.0.1:19443",
            "baseline_path": str(self.root / "baseline.json")}
        self.manifest = {name: str(uuid4()) for name in ("workspace_id", "scope_id", "run_id", "task_id",
            "attempt_id", "operation_id", "target_snapshot_id", "instance_id")}
        self.manifest.update(profile="d2-local-windows-v1", generation=1, driver_revision="driver/v1",
            provenance_ref="provider-v1", source_assurance_ref="signed-provider-v1", identity_ref="anonymous-v1",
            recipe={"interpreter": getattr(sys, "_base_executable", None) or sys.executable, "script_path": str(self.script),
                "script_sha256": hashlib.sha256(self.script.read_bytes()).hexdigest(),
                "cwd": str(self.script.parent), "host": "127.0.0.1", "port": 18761,
                "target_ref": str(uuid4())})

    def token_body(self):
        body = {name: self.manifest[name] for name in ("workspace_id", "scope_id", "run_id", "attempt_id", "operation_id", "generation")}
        body.update(manifest_digest=hashlib.sha256(supervisor.canonical(self.manifest)).hexdigest(),
            audience="d2-supervisor", holder_fingerprint="a" * 64,
            expires_at=(datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat())
        return body

    def test_manifest_rejects_remote_host_extra_recipe_and_changed_source(self):
        self.assertEqual(supervisor.validate_manifest(self.manifest)["host"], "127.0.0.1")
        self.manifest["recipe"]["host"] = "example.com"
        with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_TARGET_DENIED"):
            supervisor.validate_manifest(self.manifest)
        self.manifest["recipe"]["host"] = "127.0.0.1"
        self.manifest["recipe"]["shell"] = "unsafe"
        with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_RECIPE_INVALID"):
            supervisor.validate_manifest(self.manifest)
        del self.manifest["recipe"]["shell"]
        self.script.write_text("changed\n", encoding="utf-8")
        with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_TARGET_CHANGED"):
            supervisor.validate_manifest(self.manifest)

    def test_only_base_interpreter_is_allowed_for_the_fixed_stdlib_target(self):
        base = getattr(sys, "_base_executable", None) or sys.executable
        self.manifest["recipe"]["interpreter"] = base
        supervisor.validate_manifest(self.manifest)
        if not supervisor.same_path(base, sys.executable):
            self.manifest["recipe"]["interpreter"] = sys.executable
            with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_COMMAND_DENIED"):
                supervisor.validate_manifest(self.manifest)

    def test_all_service_entrypoints_reject_control_credentials(self):
        for key in ("db_file", "db", "database", "db_password", "grant_private_key"):
            with self.subTest(key=key):
                with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_FORBIDDEN_CREDENTIAL_CONFIGURATION"):
                    supervisor.Supervisor({**self.settings, key: "must-not-be-received"})

    def test_token_binding_expiry_and_holder_are_not_caller_claims(self):
        body = self.token_body()
        with patch.object(supervisor, "verify", return_value=body), patch.object(supervisor, "certificate_fingerprint", return_value="a" * 64):
            self.assertEqual(supervisor.validate_token({}, self.manifest, self.settings), body)
            body["holder_fingerprint"] = "b" * 64
            with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_TOKEN_BINDING_DENIED"):
                supervisor.validate_token({}, self.manifest, self.settings)
            body["holder_fingerprint"] = "a" * 64
            body["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_TOKEN_EXPIRED"):
                supervisor.validate_token({}, self.manifest, self.settings)

    def test_replayed_action_debit_does_not_authorize_another_send(self):
        provider = supervisor.Supervisor(self.settings)
        provider.control = Mock(return_value={"allowed": True, "execute": False, "action_id": "already-used"})
        folder = provider.runtime / self.manifest["operation_id"]
        folder.mkdir()
        journal = {"actions": []}
        with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_ACTION_NOT_EXECUTABLE"):
            provider.action(self.manifest, {}, journal, folder, "check", 1)
        self.assertFalse(journal["actions"][0]["execute"])
        self.assertEqual(provider.control.call_args.args[1]["action_key"], self.manifest["operation_id"] + ":check:1")

    def test_recorded_receipt_is_reused_without_second_execution(self):
        provider = supervisor.Supervisor(self.settings)
        folder = provider.runtime / self.manifest["operation_id"]
        folder.mkdir()
        digest = hashlib.sha256(supervisor.canonical(self.manifest)).hexdigest()
        supervisor.write_json(folder / "journal.json", {"manifest_digest": digest, "phase": "receipted"})
        envelope = {"body": {"status": "finished"}, "signature": "kept"}
        supervisor.write_json(folder / "receipt.json", envelope)
        provider.control = Mock(return_value={"accepted": True})
        with patch.object(supervisor, "validate_token"), patch.object(supervisor, "verify_release"), patch.object(provider, "execute") as execute:
            response = provider.dispatch(self.manifest, {})
        self.assertEqual(response["envelope"], envelope)
        execute.assert_not_called()
        self.assertEqual(provider.control.call_args.args[0], "/supervisor/receipt")

    def test_claimed_unknown_operation_is_not_reexecuted(self):
        provider = supervisor.Supervisor(self.settings)
        folder = provider.runtime / self.manifest["operation_id"]
        folder.mkdir()
        supervisor.write_json(folder / "journal.json", {
            "manifest_digest": hashlib.sha256(supervisor.canonical(self.manifest)).hexdigest(),
            "phase": "start_claimed"})
        provider.control = Mock()
        with patch.object(supervisor, "validate_token"), patch.object(supervisor, "verify_release"), patch.object(provider, "execute") as execute:
            response = provider.dispatch(self.manifest, {})
        self.assertEqual(response["status"], "unknown")
        execute.assert_not_called()
        provider.control.assert_not_called()

    def test_expired_old_receipt_is_reposted_without_any_action(self):
        provider = supervisor.Supervisor(self.settings)
        folder = provider.runtime / self.manifest["operation_id"]
        folder.mkdir()
        digest = hashlib.sha256(supervisor.canonical(self.manifest)).hexdigest()
        supervisor.write_json(folder / "journal.json", {"manifest_digest": digest, "phase": "receipted"})
        envelope = {"body": {"status": "finished"}, "signature": "old-immutable-signature"}
        supervisor.write_json(folder / "receipt.json", envelope)
        token = self.token_body()
        token["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
        provider.control = Mock(return_value={"accepted": True})
        self.script.write_text("changed after original collection\n", encoding="utf-8")
        with patch.object(supervisor, "verify", return_value=token), \
                patch.object(supervisor, "certificate_fingerprint", return_value="a" * 64), \
                patch.object(provider, "execute") as execute, patch.object(supervisor, "verify_release") as release:
            result = provider.dispatch(self.manifest, {})
        self.assertEqual(result["envelope"], envelope)
        provider.control.assert_called_once_with("/supervisor/receipt", {"envelope": envelope})
        execute.assert_not_called()
        release.assert_not_called()

    def test_expired_new_operation_cannot_claim_or_execute(self):
        provider = supervisor.Supervisor(self.settings)
        token = self.token_body()
        token["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
        provider.control = Mock()
        with patch.object(supervisor, "verify", return_value=token), \
                patch.object(supervisor, "certificate_fingerprint", return_value="a" * 64), \
                patch.object(provider, "execute") as execute:
            with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_TOKEN_EXPIRED"):
                provider.dispatch(self.manifest, {})
        execute.assert_not_called()
        provider.control.assert_not_called()
        self.assertFalse((provider.runtime / self.manifest["operation_id"]).exists())

    def test_foreign_current_pid_cannot_authorize_cleanup(self):
        foreign = Mock()
        expected = {"pid": 123, "create_time": 100, "port": 18761}
        with patch.object(supervisor, "observe_process", return_value=(foreign, False, {"pid": 123})):
            result = supervisor.cleanup_owned(expected)
        foreign.terminate.assert_not_called()
        self.assertFalse(result["confirmed"])
        self.assertEqual(result["attempts"][0]["observation"]["error"], "SUPERVISOR_PROCESS_OWNERSHIP_MISMATCH")

    def test_failed_connect_is_not_a_successful_empty_response(self):
        connection = Mock()
        connection.connect.side_effect = ConnectionRefusedError()
        with patch.object(supervisor.http.client, "HTTPConnection", return_value=connection):
            result = supervisor.read_health(self.manifest["recipe"])
        connection.request.assert_not_called()
        self.assertFalse(result["request"]["actually_sent"])
        self.assertFalse(result["response"]["received"])
        self.assertIsNone(result["response"]["body_sha256"])
        self.assertIsNone(result["response_body_b64"])

    def test_true_zero_length_body_has_hash_and_cannot_be_health_success(self):
        connection = Mock()
        response = Mock(status=200)
        response.getheaders.return_value = [("Content-Length", "0"), ("Set-Cookie", "secret")]
        response.read.return_value = b""
        connection.getresponse.return_value = response
        with patch.object(supervisor.http.client, "HTTPConnection", return_value=connection):
            result = supervisor.read_health(self.manifest["recipe"])
        self.assertTrue(result["request"]["actually_sent"])
        self.assertTrue(result["response"]["body_available"])
        self.assertEqual(result["response"]["body_sha256"], hashlib.sha256(b"").hexdigest())
        self.assertNotIn("set-cookie", result["response"]["headers"])
        with self.assertRaisesRegex(supervisor.SupervisorError, "SUPERVISOR_HEALTH_BINDING_MISMATCH"):
            supervisor.require_health(result, {"instance_id": str(uuid4()), "target_ref": str(uuid4()), "pid": 123})

    def test_complete_capture_uses_preallocated_instance_and_service_receipt_time(self):
        provider = supervisor.Supervisor(self.settings)
        provider.control = Mock(return_value={"allowed": True, "execute": True, "action_id": str(uuid4()), "accepted": True})
        folder = provider.runtime / self.manifest["operation_id"]
        folder.mkdir()
        journal = {"manifest_digest": hashlib.sha256(supervisor.canonical(self.manifest)).hexdigest(), "actions": []}
        child = Mock(pid=123)
        child.poll.side_effect = [None, 0]
        raw = supervisor.canonical({"status": "ready", "instance_id": self.manifest["instance_id"],
            "target_ref": self.manifest["recipe"]["target_ref"], "pid": 123, "initialized": True})
        capture = {"request": {"method": "GET", "url": "http://127.0.0.1:18761/health", "headers": {}, "body": None, "actually_sent": True},
            "response": {"received": True, "status": 200, "headers": {}, "body_sha256": hashlib.sha256(raw).hexdigest(),
                "captured_bytes": len(raw), "body_complete": True, "body_available": True},
            "response_body_b64": base64.b64encode(raw).decode("ascii"), "received_at": "2000-01-01T00:00:00+00:00"}
        cleanup = {"attempts": [{"resource": "target", "confirmed": True}], "confirmed": True}
        with patch.object(supervisor.subprocess, "Popen", return_value=child), \
                patch.object(supervisor.psutil, "Process", return_value=Mock(create_time=Mock(return_value=100.0))), \
                patch.object(supervisor, "tcp_listeners", side_effect=[[], [{"pid": 123, "host": "127.0.0.1", "port": 18761}]]), \
                patch.object(supervisor, "observe_process", return_value=(Mock(), True, {"parent_pid": os.getpid(), "pid": 123})), \
                patch.object(supervisor, "read_health", return_value=capture) as requests, \
                patch.object(supervisor, "cleanup_owned", return_value=cleanup), \
                patch.object(supervisor, "sign", side_effect=lambda body, _key: {"body": body, "signature": "test-only"}):
            result = provider.execute(self.manifest, {}, self.manifest["recipe"], journal, folder)
        self.assertEqual(result["status"], "finished")
        self.assertEqual(result["envelope"]["body"]["instance_id"], self.manifest["instance_id"])
        self.assertNotEqual(result["envelope"]["body"]["received_at"], capture["received_at"])
        self.assertEqual((result["envelope"]["body"]["probe_count"], result["envelope"]["body"]["check_count"]), (1, 1))
        self.assertEqual(requests.call_count, 2)
        self.assertTrue((folder / "receipt.json").exists())


if __name__ == "__main__":
    unittest.main()
