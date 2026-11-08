# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Supervisor/Worker boundary fixtures; no daemon, target, socket or VM is used."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform import __version__
from quality_platform.d2_common import canonical, sign, verify, write_json
from quality_platform.d4_control import BINDINGS, build_actions
from quality_platform.d4_project import validate_project
from quality_platform.d4_supervisor import (LinuxProof, Operation, Supervisor, SupervisorError,
    digest, validate_environment, validate_token)
from quality_platform.d4_docker import DockerBackendError
from quality_platform import d4_worker as worker
from quality_platform.release import release_files
from verification.test_d4_project import declarations, SCRIPT, FIXTURE


def temporary_directory():
    # Windows managed temp can deny atomic replace. Keep fixture writes within
    # the explicitly writable workspace; this is unrelated to a project Run.
    root = Path(__file__).resolve().parents[2] / "runtime/d4/component-tests"
    root.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=root)


def environment():
    return {"schema": "d4-docker-environment/v1", "image_digest": "sha256:" + "a" * 64,
        "python": "/usr/local/bin/python", "port": 18786,
        "base_env": {"TMPDIR": "/run-work/tmp", "HOME": "/run-work/home", "PYTHONDONTWRITEBYTECODE": "1"},
        "role_env": {role: {} for role in ("initialize", "sut", "helper", "pytest")},
        "credential_env": {role: {} for role in ("initialize", "sut", "helper", "pytest")},
        "limits": {"memory_bytes": 128 * 1024 ** 2, "cpus": "0.5", "pids_limit": 32},
        "poll_interval_seconds": .02, "cli_timeout_seconds": 1, "cleanup_timeout_seconds": 1, "cleanup_total_seconds": 180}


class FakeControl:
    def __init__(self):
        self.calls, self.responses = [], {}

    def __call__(self, path, payload):
        self.calls.append((path, deepcopy(payload)))
        if path in self.responses:
            value = self.responses[path]
            if isinstance(value, BaseException):
                raise value
            return deepcopy(value)
        if path == "/supervisor/register":
            return {"operation_id": payload["manifest"]["operation_id"], "claim": True}
        if path == "/supervisor/action":
            return {"allowed": True, "execute": True, "action_id": str(uuid4())}
        if path == "/supervisor/poll":
            return {"stop": False, "cancel_id": None, "cancellation_seq": None}
        return {"ok": True}


class FakeBackend:
    def __init__(self, **kwargs):
        self.configuration, self.events = kwargs, []

    def stop_owned(self, handle):
        self.events.append(("stop", handle["container_id"]))
        return {"container_stop_confirmed": True, "facts": {"running": False, "pid": 0, "exit_code": 0}}

    def set_cleanup_deadline(self, deadline):
        self.cleanup_deadline = deadline

    def remove_owned(self, handle):
        self.events.append(("remove", handle["container_id"]))
        return {"removed": True}

    def preflight_image(self, image_digest, env):
        self.events.append(("preflight", image_digest))
        return image_digest


class FakeProof:
    def cgroup_identities(self, _cgroup, *, deadline=None):
        return []

    def ended(self, proof, *, deadline=None):
        return [{**item, "end": "gone", "active": False} for item in proof["processes"]]


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = temporary_directory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.platform, self.source = working_path(self.root, 'platform'), self.root / "source"
        self.platform.mkdir()
        (self.source / "src").mkdir(parents=True)
        (self.source / "fixtures").mkdir()
        (self.source / "src/manage.py").write_bytes(SCRIPT)
        (self.source / "fixtures/items.json").write_bytes(FIXTURE)
        self.secrets = self.root / "secrets"
        self.secrets.mkdir()
        self.credential_path = self.secrets / "credentials.json"
        write_json(self.credential_path, {"schema": "d4-credentials/v1", "credentials": {
            "credential:unit-operator": {"token": "private-not-exported"}}})
        key = Ed25519PrivateKey.generate()
        self.key, self.public = self.secrets / "signing.pem", self.secrets / "public.pem"
        self.key.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.settings = {"profile": "d4-linux-private-v1", "platform_root": str(self.platform),
            "source_root": str(self.source), "baseline_path": str(self.root / "baseline.json"),
            "workspace_id": str(uuid4()), "scope_id": str(uuid4()), "project_ref": "project:unit",
            "runs_root": str(self.root / "runs"), "journal_root": str(self.root / "journals"),
            "intake_root": str(self.root / "intake"), "docker_config_dir": str(self.root / "docker-config"),
            "credential_registry_path": str(self.credential_path), "cert": "unused-unit-cert",
            "grant_public_key": str(self.public), "receipt_private_key": str(self.key)}
        self.control = FakeControl()
        self.supervisor = Supervisor(self.settings, control=self.control, backend_factory=FakeBackend,
            proof=FakeProof(), release_verifier=lambda *_: {"baseline_sha256": "b" * 64})
        project = validate_project(*declarations())
        project["input_sha256"] = {name: "c" * 64 for name in ("startup.yaml", "business_rules.yaml", "identity_data.yaml")}
        self.manifest = {key: str(uuid4()) for key in BINDINGS}
        self.manifest.update(workspace_id=self.settings["workspace_id"], scope_id=self.settings["scope_id"],
            generation=1, target_ref=project["startup"]["target_ref"], instance_id=project["startup"]["instance_ref"],
            profile="d4-linux-private-v1", project_ref="project:unit", entry="pytest",
            deadline_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            execution_platform_version=__version__, execution_baseline_sha256="b" * 64, project=project,
            environment=environment(), source_root=str(self.source), source_tree_sha256=digest(release_files(self.source)),
            config_digests=project["input_sha256"], actions=build_actions(project, "pytest"), baseline_run_id=None,
            compiled_plan_ref="plan:unit", binding_set_ref="binding:unit", backend_binding_ref="backend:unit")

    def operation(self):
        folder = self.root / ("operation-" + uuid4().hex)
        folder.mkdir()
        journal = {"schema": "d4-supervisor-journal/v1", "operation_id": self.manifest["operation_id"],
            "manifest_digest": digest(self.manifest), "phase": "claimed", "actions": [], "resources": [],
            "dispatches": [], "started_at": None, "sequence": 0, "stop": None}
        return Operation(self.supervisor, deepcopy(self.manifest), {}, folder, journal)

    def resource(self, key="pytest", *, proof=True):
        action_id = str(uuid4())
        return {"action_key": key, "action_id": action_id,
            "handle": {"container_id": hashlib.sha256(key.encode()).hexdigest(), "created_at": "2026-10-22T00:00:00Z", "binding": {"image_id": "sha256:" + "a" * 64}},
            "initial": {"host_pid": 15, "processes": [{"pid": 15, "starttime": 1234}], "listener": None},
            "proof": {"host_pid": 15, "processes": [{"pid": 15, "starttime": 1234}], "cgroup": "fixture"} if proof else None,
            "final": None, "output": str(self.root / "output"), "nonce": "a" * 64}


class SupervisorBoundaryTests(Fixture):
    def test_reserved_image_preflight_failure_has_no_create_dispatch_and_resolved_failure_receipt(self):
        operation = self.operation()
        def rejected_image(*_args):
            raise DockerBackendError("DOCKER_IMAGE_EXECUTION_LABELS_RESERVED")
        operation.backend.preflight_image = rejected_image
        token_body = {key: self.manifest[key] for key in ("workspace_id", "scope_id", "run_id", "attempt_id", "operation_id", "generation")}
        token_body.update(audience="d4-supervisor", holder_fingerprint="9" * 64, manifest_digest=digest(self.manifest),
            expires_at=(datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat())
        operation.token = sign(token_body, self.key)
        # As in the token-specific fixture below, use a certificate fingerprint
        # fixture while preserving real signature/bindings/active-time checks.
        with patch("quality_platform.d4_supervisor.fingerprint", return_value="9" * 64):
            operation.run()
        envelope = json.loads((operation.folder / "receipt.json").read_bytes())
        body = verify(envelope, self.public)
        self.assertEqual(body["status"], "failed")
        self.assertEqual(body["error"], "DOCKER_IMAGE_EXECUTION_LABELS_RESERVED")
        self.assertTrue(body["cleanup"]["confirmed"])
        self.assertEqual(operation.journal["dispatches"], [])
        self.assertEqual(operation.resources, [])
        self.assertEqual(body["started_at"], None)
        self.assertEqual(body["cleanup"]["attempts"][-1]["observation"], {"process_created": False})
        self.assertEqual([item[0] for item in operation.backend.events], [])

    def test_manifest_full_source_binding_does_not_execute_source(self):
        with patch("subprocess.Popen", side_effect=AssertionError("must not execute")), patch("socket.socket", side_effect=AssertionError("must not connect")):
            self.supervisor._validate_manifest(self.manifest)
        (self.source / "unregistered-extra.py").write_text("raise RuntimeError('never execute')", encoding="utf-8")
        with self.assertRaisesRegex(SupervisorError, "SOURCE_TREE_CHANGED"):
            self.supervisor._validate_manifest(self.manifest)

    def test_cross_scope_and_different_target_instance_are_denied(self):
        for field, value in (("scope_id", str(uuid4())), ("instance_id", str(uuid4())), ("project_ref", "project:other")):
            changed = deepcopy(self.manifest)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(SupervisorError):
                self.supervisor._validate_manifest(changed)

    def test_control_database_and_grant_signing_secret_configuration_are_denied(self):
        for key in ("db_file", "database", "grant_private_key"):
            with self.subTest(key=key), self.assertRaisesRegex(SupervisorError, "FORBIDDEN_CONFIGURATION"):
                Supervisor(self.settings | {key: "private"}, control=self.control)

    def test_secrets_may_not_be_mounted_in_source_or_run_tree(self):
        for folder in (self.source, self.platform, self.root / "runs"):
            folder.mkdir(exist_ok=True)
            path = folder / "credentials.json"
            path.write_text("{}", encoding="utf-8")
            with self.subTest(folder=folder.name), self.assertRaisesRegex(SupervisorError, "CREDENTIAL_LOCATION_DENIED"):
                Supervisor(self.settings | {"credential_registry_path": str(path)}, control=self.control)

    def test_quick_ack_is_durable_and_duplicate_dispatch_never_starts_twice(self):
        entered, release = threading.Event(), threading.Event()
        def controlled_run(operation):
            self.assertTrue((operation.folder / "journal.json").exists())
            self.assertEqual(json.loads((operation.folder / "journal.json").read_text())["phase"], "claimed")
            entered.set()
            release.wait(2)
        with patch("quality_platform.d4_supervisor.validate_token"), patch.object(Operation, "run", controlled_run):
            try:
                result = self.supervisor.dispatch(self.manifest, {})
                self.assertTrue(entered.wait(1))
                self.assertEqual(result["status"], "accepted")
                self.assertTrue(result["pending"])
                self.assertNotIn("envelope", result)
                repeat = self.supervisor.dispatch(self.manifest, {})
                self.assertEqual(repeat["status"], "accepted")
                self.assertEqual(sum(path == "/supervisor/register" for path, _ in self.control.calls), 1)
            finally:
                release.set()
                for thread in self.supervisor.threads.values():
                    thread.join(2)
        self.assertEqual(self.supervisor.inspect(self.manifest["operation_id"])["status"], "unknown")

    def test_restart_with_journal_without_receipt_is_unknown_and_no_new_claim(self):
        folder = self.root / "journals" / self.manifest["operation_id"]
        folder.mkdir()
        write_json(folder / "journal.json", {"manifest_digest": digest(self.manifest), "phase": "start_dispatched"})
        with patch("quality_platform.d4_supervisor.validate_token"), patch.object(Operation, "run", side_effect=AssertionError("never restart")):
            result = self.supervisor.dispatch(self.manifest, {})
        self.assertEqual(result["status"], "unknown")
        self.assertFalse(self.control.calls)

    def test_same_operation_changed_manifest_cannot_replace_original_journal(self):
        folder = self.root / "journals" / self.manifest["operation_id"]
        folder.mkdir()
        write_json(folder / "journal.json", {"manifest_digest": "0" * 64, "phase": "claimed"})
        before = (folder / "journal.json").read_bytes()
        with patch("quality_platform.d4_supervisor.validate_token"), self.assertRaisesRegex(SupervisorError, "PAYLOAD_CONFLICT"):
            self.supervisor.dispatch(self.manifest, {})
        self.assertEqual((folder / "journal.json").read_bytes(), before)
        self.assertFalse(self.control.calls)

    def test_action_requires_real_execute_and_never_replays_budget_debit(self):
        operation = self.operation()
        with patch.object(operation, "check_live"):
            action = operation.action("pytest")
            self.assertEqual(action["kind"], "pytest")
            with self.assertRaisesRegex(SupervisorError, "REDISPATCH_DENIED"):
                operation.action("pytest")
        self.assertEqual(sum(path == "/supervisor/action" for path, _ in self.control.calls), 1)
        self.assertEqual(operation.journal["actions"], [action])

    def test_gate_revalidation_requires_same_action_uuid_without_another_debit(self):
        operation = self.operation()
        action = {"key": "pytest", "kind": "pytest", "action_id": str(uuid4())}
        self.control.responses["/supervisor/action"] = {"allowed": True, "execute": False, "action_id": action["action_id"]}
        with patch.object(operation, "check_live"):
            operation.revalidate_action(action)
            for result in ({"allowed": True, "execute": True, "action_id": action["action_id"]},
                           {"allowed": True, "execute": False, "action_id": str(uuid4())}):
                self.control.responses["/supervisor/action"] = result
                with self.assertRaisesRegex(SupervisorError, "ACTION_REVALIDATION_FAILED"):
                    operation.revalidate_action(action)
        self.assertFalse(operation.journal["actions"])
        self.assertFalse(operation.backend.events)

    def test_replayed_authorization_cannot_start_business(self):
        operation = self.operation()
        self.control.responses["/supervisor/action"] = {"allowed": True, "execute": False, "action_id": str(uuid4())}
        with patch.object(operation, "check_live"), self.assertRaisesRegex(SupervisorError, "NOT_EXECUTABLE"):
            operation.action("pytest")
        self.assertFalse(operation.journal["actions"])
        self.assertFalse(operation.backend.events)

    def test_latched_cancel_denies_next_action_and_cleanup_needs_no_grant(self):
        operation = self.operation()
        resource = self.resource()
        operation.resources.append(resource)
        cancel = str(uuid4())
        self.control.responses["/supervisor/poll"] = {"stop": True, "reason": "cancelled", "cancel_id": cancel, "cancellation_seq": 7}
        operation.poll_once()
        with self.assertRaisesRegex(SupervisorError, "CANCELLED"):
            operation.action("pytest")
        with patch("quality_platform.d4_supervisor.validate_token", side_effect=AssertionError("management stop must not need active Grant")):
            cleanup = operation.cleanup()
        self.assertTrue(cleanup["confirmed"])
        self.assertEqual(operation.cancel_id, cancel)
        self.assertEqual([event[0] for event in operation.backend.events], ["stop", "remove"])

    def test_missing_initial_pid_still_stops_container_but_cannot_confirm_cleanup(self):
        operation = self.operation()
        resource = self.resource(proof=False)
        operation.resources.append(resource)
        cleanup = operation.cleanup()
        self.assertFalse(cleanup["confirmed"])
        self.assertIsNone(resource["final"])
        self.assertEqual([event[0] for event in operation.backend.events], ["stop"])
        self.assertIn("stop_without_initial_proof", resource)

    def test_docker_ack_cannot_override_original_live_process_fact(self):
        operation = self.operation()
        resource = self.resource()
        operation.resources.append(resource)
        self.supervisor.proof.ended = Mock(side_effect=SupervisorError("SUPERVISOR_ORIGINAL_PROCESS_ACTIVE"))
        cleanup = operation.cleanup()
        self.assertFalse(cleanup["confirmed"])
        self.assertIsNone(resource["final"])
        self.assertEqual([event[0] for event in operation.backend.events], ["stop"])

    def test_remove_failure_preserves_already_observed_process_stop_fact(self):
        operation = self.operation()
        resource = self.resource()
        operation.resources.append(resource)
        operation.backend.remove_owned = Mock(side_effect=SupervisorError("SUPERVISOR_TEST_REMOVE_UNKNOWN"))
        cleanup = operation.cleanup()
        self.assertFalse(cleanup["confirmed"])
        self.assertEqual(resource["final"]["status"], "exited")
        self.assertFalse(resource["final"]["running"])
        self.assertEqual(resource["final"]["original_processes"][0]["end"], "gone")
        stored = json.loads((operation.folder / "journal.json").read_bytes())
        self.assertEqual(stored["resources"][0]["final"]["status"], "exited")
        self.assertTrue(all(item["resource"] and item["action"] for item in cleanup["attempts"]))

    def test_sut_is_removed_only_after_original_netns_probe_and_helper_stop(self):
        operation = self.operation()
        operation.sut, operation.helper = self.resource("start-sut"), self.resource("start-driver")
        operation.resources = [operation.sut, operation.helper]
        def probe():
            self.assertEqual(operation.backend.events, [("stop", operation.sut["handle"]["container_id"])])
            return {"port": 18786, "listener_absent": True, "listeners": []}
        operation.listener_probe = probe
        cleanup = operation.cleanup()
        self.assertTrue(cleanup["confirmed"])
        self.assertEqual(operation.backend.events, [("stop", operation.sut["handle"]["container_id"]),
            ("stop", operation.helper["handle"]["container_id"]), ("remove", operation.helper["handle"]["container_id"]),
            ("remove", operation.sut["handle"]["container_id"])])
        self.assertTrue(operation.sut["final"]["listener_absent"])

    def test_listener_present_keeps_cleanup_unconfirmed_even_when_docker_stopped(self):
        operation = self.operation()
        operation.sut, operation.helper = self.resource("start-sut"), self.resource("start-driver")
        operation.resources = [operation.sut, operation.helper]
        operation.listener_probe = lambda: {"port": 18786, "listener_absent": False, "listeners": [{"port": 18786}]}
        cleanup = operation.cleanup()
        self.assertFalse(cleanup["confirmed"])
        self.assertFalse(operation.sut["final"]["listener_absent"])

    def test_partial_pytest_files_are_preserved_without_fabricating_xml(self):
        operation = self.operation()
        folder = self.root / "partial-pytest"
        folder.mkdir()
        (folder / "stdout.log").write_bytes(b"real partial stdout\x00\xff")
        operation.pytest_resource = self.resource()
        operation.pytest_resource["output"] = str(folder)
        operation.collect_pytest_files()
        intake = operation.intake("SUPERVISOR_OUTPUT_WAIT_TIMEOUT")
        entries = {item["path"]: item for item in intake["files"]}
        prefix = self.manifest["task_id"] + "/pytest/"
        self.assertEqual(entries[prefix + "stdout.log"]["sha256"], hashlib.sha256(b"real partial stdout\x00\xff").hexdigest())
        self.assertNotIn(prefix + "junit.xml", entries)
        root = self.root / "intake" / self.manifest["scope_id"] / self.manifest["run_id"] / self.manifest["operation_id"]
        execution = json.loads((root / (prefix + "execution.json")).read_bytes())
        self.assertTrue(execution["stdout_available"])
        self.assertFalse(execution["stderr_available"])
        self.assertFalse(execution["stdout_complete"])
        self.assertEqual(execution["exit_reason"], "worker_result_unavailable")

    def test_authorization_debit_is_not_formal_http_execution_coverage(self):
        self.manifest["entry"] = "openapi"
        operation = self.operation()
        operation.journal["actions"].append({"key": "contract", "kind": "contract", "action_id": str(uuid4())})
        intake = operation.intake("SUPERVISOR_CANCELLED")
        relative = next(item["path"] for item in intake["files"] if item["path"].endswith("observation.json"))
        root = self.root / "intake" / self.manifest["scope_id"] / self.manifest["run_id"] / self.manifest["operation_id"]
        self.assertEqual(json.loads((root / relative).read_bytes())["coverage"]["oas"]["executed"], 0)

    def test_complete_original_http_files_are_preserved_even_without_done_marker(self):
        operation = self.operation()
        folder = self.root / "partial-http"
        folder.mkdir()
        action = str(uuid4())
        write_json(folder / "meta.json", {"operation_id": self.manifest["operation_id"], "action_id": action, "sequence": 1})
        for name in ("request.json", "response.json"):
            write_json(folder / name, {})
        (folder / "body.sha256").write_bytes(b"")
        operation.collect_http_files(folder, "contract", action, 1)
        self.assertEqual(len(operation.intake_files), 4)
        self.assertFalse((folder / "done.json").exists())
        with self.assertRaisesRegex(SupervisorError, "CAPTURE_BINDING_MISMATCH"):
            operation.collect_http_files(folder, "other", str(uuid4()), 1)

    def test_supervisor_accepts_only_parser_json_bound_to_original_raw_xml(self):
        operation = self.operation()
        folder = self.root / "pytest-output"
        folder.mkdir()
        xml = b'<testsuite tests="1"><testcase name="original"/></testsuite>'
        execution = {"exit_code": 0, "exit_reason": "exited"}
        write_json(folder / "execution.json", execution)
        (folder / "junit.xml").write_bytes(xml)
        fact = worker.parse_pytest(folder)
        resource = self.resource()
        resource["output"] = str(folder)
        def run_original(*_args, **_kwargs):
            operation.pytest_resource = resource
            return resource, execution
        with patch.object(operation, "action", return_value={"key": "pytest", "kind": "pytest", "action_id": str(uuid4())}), \
                patch.object(operation, "run_original", side_effect=run_original), \
                patch("xml.parsers.expat.ParserCreate", side_effect=AssertionError("trusted Supervisor must never parse XML")):
            operation.pytest()
        self.assertEqual(operation.pytest_observed["tool_status"], "observed_consistent")
        self.assertEqual(fact["junit_sha256"], hashlib.sha256(xml).hexdigest())
        (folder / "junit.xml").write_bytes(xml + b"\n")
        with patch.object(operation, "action", return_value={"key": "pytest", "kind": "pytest", "action_id": str(uuid4())}), \
                patch.object(operation, "run_original", side_effect=run_original), self.assertRaisesRegex(SupervisorError, "JUNIT_PARSER_BINDING_MISMATCH"):
            operation.pytest()

    def test_worker_completed_label_cannot_override_live_resource_or_create_core_state(self):
        operation = self.operation()
        resource = self.resource()
        self.supervisor.proof.ended = Mock(side_effect=SupervisorError("SUPERVISOR_ORIGINAL_PROCESS_ACTIVE"))
        def fixture_execution():
            operation.resources.append(resource)
            operation.journal["started_at"] = datetime.now(timezone.utc).isoformat()
            # Deliberately hostile output from a simulated bounded tool. The
            # trusted operation has no authority to project this field to core.
            operation.pytest_observed = {"execution_state": "completed", "junit": None}
        with patch.object(operation, "pytest", side_effect=fixture_execution):
            operation.run()
        envelope = json.loads((operation.folder / "receipt.json").read_bytes())
        body = verify(envelope, self.public)
        self.assertEqual(body["status"], "unknown")
        self.assertFalse(body["cleanup"]["confirmed"])
        self.assertIsNone(body["resources"][0]["final"])
        self.assertNotIn("execution_state", body)
        self.assertEqual(sum(path == "/supervisor/receipt" for path, _ in self.control.calls), 1)
        self.assertNotIn("private-not-exported", canonical(envelope).decode())


class EnvironmentAndTokenTests(Fixture):
    def test_environment_is_pure_and_prohibits_arbitrary_credential_roles(self):
        original = environment()
        result = validate_environment(original)
        result["base_env"]["HOME"] = "changed"
        self.assertEqual(original["base_env"]["HOME"], "/run-work/home")
        for role in ("sut", "helper", "pytest"):
            changed = environment()
            changed["credential_env"][role]["PASSWORD"] = {"credential_ref": "credential:unit", "field": "password"}
            with self.subTest(role=role), self.assertRaisesRegex(SupervisorError, "CREDENTIAL_ROLE_DENIED"):
                validate_environment(changed)

    def test_local_build_metadata_is_record_only_and_closed(self):
        original = environment()
        metadata = {"name": "bounded-package", "version": "1.0", "source": "locally-built from sdist",
            "builder_image_digest": "sha256:" + "d" * 64, "sdist_sha256": "e" * 64,
            "wheel_sha256": "f" * 64, "source_date_epoch": 1700000000}
        original["locally_built"] = [metadata]
        self.assertEqual(validate_environment(original)["locally_built"], [metadata])
        for field, value in (("command", "execute"), ("source_date_epoch", True), ("builder_image_digest", "python:latest")):
            changed = deepcopy(original)
            changed["locally_built"][0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(SupervisorError, "BUILD_SOURCE_METADATA"):
                validate_environment(changed)

    def test_environment_security_and_resource_bounds_cannot_be_bool_or_unbounded(self):
        for key, value in (("memory_bytes", True), ("pids_limit", 0), ("cpus", "nan")):
            changed = environment()
            changed["limits"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(SupervisorError, "RESOURCE_PROFILE"):
                validate_environment(changed)
        for name in ("LD_PRELOAD", "PYTEST_ADDOPTS", "DOCKER_HOST"):
            changed = environment()
            changed["base_env"][name] = "denied"
            with self.subTest(name=name), self.assertRaisesRegex(SupervisorError, "VARIABLE_INVALID"):
                validate_environment(changed)

    def test_expired_signed_token_may_inspect_original_but_cannot_authorize_start(self):
        body = {key: self.manifest[key] for key in ("workspace_id", "scope_id", "run_id", "attempt_id", "operation_id", "generation")}
        body.update(audience="d4-supervisor", holder_fingerprint="9" * 64, manifest_digest=digest(self.manifest),
            expires_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat())
        token = sign(body, self.key)
        with patch("quality_platform.d4_supervisor.fingerprint", return_value="9" * 64):
            self.assertEqual(validate_token(token, self.manifest, self.settings, active=False), body)
            with self.assertRaisesRegex(SupervisorError, "TOKEN_EXPIRED"):
                validate_token(token, self.manifest, self.settings, active=True)
            changed = deepcopy(self.manifest)
            changed["scope_id"] = str(uuid4())
            with self.assertRaisesRegex(SupervisorError, "TOKEN_BINDING_DENIED"):
                validate_token(token, changed, self.settings, active=False)


class LinuxProofTests(unittest.TestCase):
    def setUp(self):
        temporary = temporary_directory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.proc, self.cgroups = self.root / "proc", self.root / "cgroups"
        self.proc.mkdir()
        self.cgroups.mkdir()
        self.proof = LinuxProof(self.proc, self.cgroups)

    def process(self, pid, starttime, state="S", cgroup="/domain"):
        path = self.proc / str(pid)
        path.mkdir(exist_ok=True)
        fields = [state] + ["0"] * 18 + [str(starttime)] + ["0"] * 8
        (path / "stat").write_text(f"{pid} (name with ) spaces) " + " ".join(fields), encoding="ascii")
        (path / "cgroup").write_text("0::" + cgroup + "\n", encoding="ascii")

    def test_starttime_is_original_clock_ticks_and_comm_parentheses_do_not_shift_it(self):
        self.process(15, 4567)
        self.assertEqual(self.proof.identity(15), {"pid": 15, "starttime": 4567, "state": "S"})
        self.assertEqual(worker.process_starttime(15, proc_root=self.proc), 4567)

    def test_reused_pid_is_ended_but_same_active_pid_is_never_confirmed(self):
        original = {"processes": [{"pid": 15, "starttime": 123}], "cgroup": str(self.cgroups / "old")}
        self.process(15, 456)
        self.assertEqual(self.proof.ended(original)[0]["end"], "reused")
        self.process(15, 123)
        with self.assertRaisesRegex(SupervisorError, "ORIGINAL_PROCESS_ACTIVE"):
            self.proof.ended(original)

    def test_active_descendant_in_original_cgroup_blocks_closeout(self):
        group = self.cgroups / "domain"
        group.mkdir()
        (group / "cgroup.procs").write_text("99\n", encoding="ascii")
        self.process(99, 200)
        with self.assertRaisesRegex(SupervisorError, "CGROUP_ACTIVE"):
            self.proof.ended({"processes": [{"pid": 15, "starttime": 123}], "cgroup": str(group)})

    def test_snapshot_binds_container_identity_to_original_cgroup(self):
        container = "a" * 64
        group = self.cgroups / ("docker-" + container + ".scope")
        group.mkdir()
        (group / "cgroup.procs").write_text("15\n", encoding="ascii")
        self.process(15, 123, cgroup="/" + group.name)
        result = self.proof.snapshot({"container_id": container}, {"running": True, "pid": 15})
        self.assertEqual(result["processes"], [{"pid": 15, "starttime": 123}])
        with self.assertRaisesRegex(SupervisorError, "CGROUP_IDENTITY_UNKNOWN"):
            self.proof.snapshot({"container_id": "b" * 64}, {"running": True, "pid": 15})


class WorkerCaptureTests(unittest.TestCase):
    def setUp(self):
        temporary = temporary_directory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.command = {"schema": "d4-http-command/v1", "operation_id": str(uuid4()), "action_id": str(uuid4()),
            "sequence": 1, "kind": "http", "port": 18786, "method": "POST", "path": "/api/items/",
            "query": {}, "json_body": {"name": "item", "password": "private-body"}, "identity_ref": "operator",
            "credential": {"scheme": "basic", "username": "operator", "password": "private-credential"},
            "headers": {"Accept": "application/json"}, "timeout_seconds": 1}

    def connector(self, *, body=b'{"id":1}', status=200, error=None):
        response = Mock(status=status)
        response.getheaders.return_value = [("Content-Type", "application/json"), ("Set-Cookie", "must-not-export")]
        response.read.side_effect = error if error else None
        response.read.return_value = body
        connection = Mock()
        connection.getresponse.return_value = response
        return Mock(return_value=connection), connection

    def test_exact_single_loopback_request_keeps_credentials_out_of_evidence(self):
        connector, connection = self.connector()
        worker.capture_http(self.command, self.root, connector=connector)
        connector.assert_called_once_with("127.0.0.1", 18786, timeout=1)
        connection.request.assert_called_once()
        public = b"".join((self.root / name).read_bytes() for name in ("request.json", "response.json", "body.sha256", "meta.json"))
        for secret in (b"private-credential", b"private-body", b"must-not-export", b"Authorization"):
            self.assertNotIn(secret, public)
        self.assertEqual(json.loads((self.root / "request.json").read_bytes())["body"]["password"], "[redacted]")
        self.assertEqual((self.root / "body.sha256").read_text().strip(), hashlib.sha256(b'{"id":1}').hexdigest())

    def test_connect_failure_has_no_invented_empty_response_digest(self):
        connector, connection = self.connector()
        connection.connect.side_effect = ConnectionRefusedError()
        result = worker.capture_http(self.command, self.root, connector=connector)
        self.assertEqual(result["error"], "WORKER_CONNECT_FAILED")
        self.assertFalse(result["body_available"])
        self.assertIsNone(result["body_sha256"])
        self.assertEqual((self.root / "body.sha256").read_bytes(), b"")
        connection.request.assert_not_called()
        self.assertFalse((self.root / "wire.body").exists())

    def test_incomplete_and_truncated_body_are_explicitly_not_complete(self):
        for name, body, error, expected in (("partial", b"", http.client.IncompleteRead(b"partial"), "WORKER_HTTP_BODY_INCOMPLETE"),
                ("limit", b"x" * (worker.MAX_BYTES + 1), None, "WORKER_HTTP_BODY_TRUNCATED")):
            connector, _ = self.connector(body=body, error=error)
            result = worker.capture_http(self.command, self.root / name, connector=connector)
            self.assertEqual(result["error"], expected)
            self.assertTrue(result["body_available"])
            self.assertFalse(result["body_complete"])

    def test_redirect_is_a_single_observation_and_is_never_followed(self):
        connector, connection = self.connector(status=302)
        worker.capture_http(self.command, self.root, connector=connector)
        self.assertEqual(json.loads((self.root / "response.json").read_bytes())["status"], 302)
        connection.request.assert_called_once()
        connector.assert_called_once()

    def test_external_and_encoded_path_escape_are_rejected_before_connection(self):
        for path in ("http://example.invalid/", "//example.invalid/", "/x/%2fetc", "/x/%252e%252e", "/../x", "/x?next=y"):
            connector = Mock(side_effect=AssertionError("must not connect"))
            with self.subTest(path=path), self.assertRaises(worker.WorkerError):
                worker.capture_http(self.command | {"path": path}, self.root / uuid4().hex, connector=connector)
            connector.assert_not_called()

    def test_original_exit_and_raw_logs_are_captured_without_judging_test_success(self):
        process = Mock(pid=123, stdout=io.BytesIO(b"stdout\x00\xff"), stderr=io.BytesIO(b"stderr"))
        process.wait.return_value = 4
        popen = Mock(return_value=process)
        argv = [sys.executable, "-B", "-m", "pytest", "tests/test_unit.py::test_original"]
        result = worker.execute_original(argv, self.root, timeout_seconds=1, popen=popen)
        self.assertEqual(result["exit_code"], 4)
        self.assertEqual(result["exit_reason"], "exited")
        self.assertEqual((self.root / "stdout.log").read_bytes(), b"stdout\x00\xff")
        self.assertEqual((self.root / "stderr.log").read_bytes(), b"stderr")
        self.assertFalse(popen.call_args.kwargs["shell"])
        self.assertEqual(result["argv_sha256"], hashlib.sha256(worker.encoded(argv)).hexdigest())
        self.assertNotIn("success", result)

    def test_inline_code_and_other_modules_never_reach_subprocess(self):
        for argv in ([sys.executable, "-c", "print('forbidden')"], [sys.executable, "-m", "pip", "install", "x"], [sys.executable, "/run-work/generated.py"]):
            popen = Mock(side_effect=AssertionError("must not execute"))
            with self.subTest(argv=argv), self.assertRaises(worker.WorkerError):
                worker.execute_original(argv, self.root / uuid4().hex, timeout_seconds=1, popen=popen)
            popen.assert_not_called()

    def test_listener_absence_is_read_from_frozen_port_in_original_proc_namespace(self):
        (self.root / "tcp").write_text("header\n0: 0100007F:4962 00000000:0000 0A 0 0 0 0 0 54321\n", encoding="ascii")
        fact = worker.listener_snapshot(18786, proc_root=self.root)
        self.assertFalse(fact["listener_absent"])
        self.assertEqual(fact["listeners"][0]["address_hex"], "0100007F")
        self.assertTrue(worker.listener_snapshot(18787, proc_root=self.root)["listener_absent"])

    def test_isolated_junit_parser_binds_raw_bytes_and_keeps_abnormal_tool_exit(self):
        raw = b'<testsuite tests="1"><testcase name="reported-pass"/></testsuite>'
        (self.root / "junit.xml").write_bytes(raw)
        write_json(self.root / "execution.json", {"exit_code": 3, "exit_reason": "exited"})
        result = worker.parse_pytest(self.root)
        self.assertEqual(result["junit_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["execution_sha256"], hashlib.sha256((self.root / "execution.json").read_bytes()).hexdigest())
        self.assertEqual(result["observation"]["tool_status"], "internal_error")
        self.assertEqual(result["observation"]["observation"], "错误")
        self.assertEqual((self.root / "junit.xml").read_bytes(), raw)

    def test_isolated_junit_parser_preserves_malformed_xml_and_error(self):
        raw = b'<!DOCTYPE x [<!ENTITY external SYSTEM "file:///private">]><testsuite>&external;</testsuite>'
        (self.root / "junit.xml").write_bytes(raw)
        write_json(self.root / "execution.json", {"exit_code": 0, "exit_reason": "exited"})
        result = worker.parse_pytest(self.root)
        self.assertEqual(result["observation"]["tool_status"], "collection_error")
        self.assertIsNotNone(result["observation"]["collection_error"])
        self.assertEqual((self.root / "junit.xml").read_bytes(), raw)

    def parser_input(self, sequence, raw, status=200):
        folder = self.root / "responses" / f"{sequence:04d}"
        folder.mkdir(parents=True)
        (folder / "wire.body").write_bytes(raw)
        write_json(folder / "response.json", {"status": status, "headers": {"content-type": "application/json"}})

    def parser_base(self, kind, sequence):
        return {"kind": kind, "operation_id": self.command["operation_id"], "action_id": self.command["action_id"], "port": 18786, "sequence": sequence}

    def test_isolated_openapi_keeps_frozen_expected_status_distinct_from_contract_allowed_status(self):
        document = {"openapi": "3.0.3", "info": {"title": "fixture", "version": "1"}, "paths": {"/items/": {"get": {"responses": {
            "200": {"description": "ok", "content": {"application/json": {"schema": {"type": "string"}}}},
            "404": {"description": "absent", "content": {"application/json": {"schema": {"type": "string"}}}}}}}}}
        raw = canonical(document)
        self.parser_input(1, raw)
        self.parser_input(3, b'"absent"', 404)
        cache = {}
        compiled = worker.parser_command(self.parser_base("contract_compile", 2) | {"source_sequence": 1, "media_type": "application/json", "method": "GET", "path_template": "/items/"}, self.root, cache)
        self.assertIsNone(compiled["error"])
        self.assertEqual(compiled["inputs"], [{"sequence": 1, "body_sha256": hashlib.sha256(raw).hexdigest()}])
        observed = worker.parser_command(self.parser_base("contract_compare", 4) | {"response_sequence": 3, "expected_status": 200}, self.root, cache)
        self.assertEqual(observed["result"]["observation"], "观察不一致")
        self.assertEqual(observed["result"]["issues"][-1]["code"], "FROZEN_EXPECTED_STATUS_MISMATCH")

    def test_isolated_openapi_unsupported_native_feature_is_not_silently_accepted(self):
        document = {"openapi": "3.0.3", "info": {"title": "fixture", "version": "1"}, "paths": {"/items/": {"get": {"responses": {
            "200": {"description": "ok", "content": {"application/json": {"schema": {"type": "string", "format": "uuid"}}}}}}}}}
        self.parser_input(1, canonical(document))
        cache = {}
        observed = worker.parser_command(self.parser_base("contract_compile", 2) | {"source_sequence": 1, "media_type": "application/json", "method": "GET", "path_template": "/items/"}, self.root, cache)
        self.assertEqual(observed["error"]["code"], "SCHEMA_KEYWORD_UNSUPPORTED")
        self.assertIsNone(observed["result"])
        self.assertFalse(cache)

    def test_isolated_flow_json_precision_loss_cannot_seed_later_mutation(self):
        self.parser_input(1, b'{"value":0.10000000000000001}')
        observed = worker.parser_command(self.parser_base("flow_observe", 2) | {"response_sequence": 1,
            "expectation": {"status": 200, "json": [{"pointer": "/value", "equals": .1}]}, "data": {}}, self.root, {})
        self.assertIsNotNone(observed["error"])
        self.assertIsNone(observed["result"])

    def test_parser_never_loads_arbitrary_component_or_future_response_sequence(self):
        with self.assertRaisesRegex(worker.WorkerError, "COMPONENT_DENIED"):
            worker._component("project_adapter")
        command = self.parser_base("flow_observe", 1) | {"response_sequence": 2, "expectation": {"status": 200}, "data": {}}
        observed = worker.parser_command(command, self.root, {})
        self.assertIsNotNone(observed["error"])
        self.assertIsNone(observed["result"])


if __name__ == "__main__":
    unittest.main()
