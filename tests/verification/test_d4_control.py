# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Real pure D4 input/receipt component checks, not a simulated PG acceptance.

The tests exercise the actual frozen core factory, signature implementation,
registration loader and byte/OS-proof guards. Report regressions use explicit
read-only row/receipt fixtures to exercise the real report/comparison renderer;
they do not prove PostgreSQL, authentication or evidence commit. None of these
checks proves transactions, TLS sockets, concurrent claims, five-level debits
or final closeout. Those require root's real VM/PG integration run.
"""
from __future__ import annotations

from copy import deepcopy
from contextlib import nullcontext
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d2_common import D2Error, sign, verify
from quality_platform.d2_contract import core, validate
from quality_platform.d4_control import (BINDINGS, FROZEN, PROFILE, D4Repository, build_actions,
    budget_accounts, check_reservations, compare_observations, digest, evidence_subject, frozen_platform_binding,
    load_registry, report_projection, report_runtime_facts, require_platform_binding, revision_definition, strict_json,
    validate_cancellation_ack, validate_resources)
from quality_platform.release import ReleaseError, release_files


REAL_INTEGRATION_REQUIRED = (
    "pg_scope_certificates_and_foreign_scope_denial",
    "mtls_peer_identity_cannot_be_replaced_by_header",
    "pg_same_command_replay_and_different_payload_denial",
    "pg_one_operation_claim_and_stable_action_replay",
    "pg_five_account_budget_debits_once_and_settles_once",
    "pg_grant_lease_scope_identity_generation_revocation_gates",
    "pg_target_alias_conflict_and_unknown_lock_retention",
    "pg_deadline_cancel_and_service_event_order_g12",
    "signed_running_final_original_process_and_listener_facts",
    "same_volume_placement_followed_by_pg_commit_or_orphan",
    "concurrent_commit_replays_same_observation",
    "report_resolves_scope_parents_verified_bytes_and_retest",
)


def identifier():
    return str(uuid4())


def project():
    return {"startup": {"initialize": [{"script": "manage.py"}, {"script": "manage.py"}],
                        "readiness": {"attempts": 3}},
            "compiled_flow": {"steps": [{"step_id": "create"}, {"step_id": "read"}, {"step_id": "delete"}]}}


def manifest():
    body = {key: identifier() for key in BINDINGS}
    body.update(generation=1, target_ref="registered-target", profile=PROFILE, project_ref="project-a", entry="pytest",
        deadline_at="2026-10-23T02:00:00+00:00", execution_platform_version="0.4.0rc1", execution_baseline_sha256="a" * 64,
        environment={"image_digest": "sha256:" + "b" * 64, "port": 18786}, actions=build_actions(project(), "pytest"))
    return body


def actions_and_resource(m):
    action = {"key": "pytest", "kind": "pytest", "action_id": identifier()}
    resource = {"action_key": "pytest", "action_id": action["action_id"], "container_id": "c" * 64,
        "created_at": "2026-10-23T01:00:00Z", "image_id": m["environment"]["image_digest"],
        "initial": {"host_pid": 123, "processes": [{"pid": 123, "starttime": 456}, {"pid": 124, "starttime": 457}], "listener": None},
        "final": {"running": False, "pid": 0, "status": "exited", "exit_code": 0,
            "original_processes": [{"pid": 123, "starttime": 456, "end": "gone", "active": False},
                                   {"pid": 124, "starttime": 457, "end": "zombie", "active": False}],
            "listener_absent": True, "observed_at": "2026-10-23T01:00:01Z"}}
    return action, resource


class D4ControlComponentTests(unittest.TestCase):
    def assert_denied(self, call, code):
        with self.assertRaises(D2Error) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_pytest_has_one_start_and_no_sut_initialization_or_http_budget(self):
        actions = build_actions(project(), "pytest")
        self.assertEqual(actions, [{"key": "pytest", "kind": "pytest", "unit": "start_unit", "ordinal": 1, "requires": []}])

    def test_http_plan_charges_each_native_launch_readiness_and_formal_action(self):
        actions = build_actions(project(), "openapi")
        self.assertEqual(sum(action["unit"] == "start_unit" for action in actions), 4)
        self.assertEqual(sum(action["unit"] == "http_request_unit" for action in actions), 5)
        by_key = {item["key"]: item for item in actions}
        self.assertEqual(by_key["start-sut"]["requires"], ["init-02"])
        self.assertEqual(by_key["start-driver"]["requires"], ["start-sut"])
        self.assertEqual(by_key["contract"]["requires"], ["schema"])
        self.assertIn("readiness-01", by_key["schema"]["requires"])
        self.assertNotIn("readiness-03", by_key["schema"]["requires"])

    def test_flow_step_keys_are_unique_and_dependencies_do_not_make_a_dag_scheduler(self):
        actions = build_actions(project(), "flow")
        selected = [item for item in actions if item["kind"] == "step"]
        self.assertEqual([item["key"] for item in selected], ["step-create", "step-read", "step-delete"])
        self.assertEqual(selected[2]["requires"], ["step-read"])
        self.assertEqual(len({item["key"] for item in actions}), len(actions))
        self.assert_denied(lambda: build_actions(project(), "security"), "D4_ENTRY_DENIED")

    def test_duplicate_keys_nonfinite_and_overlarge_json_are_rejected(self):
        for raw in (b'{"key":1,"key":2}', b'{"number":NaN}', b'{"number":1e309}', b'[]', b'{bad'):
            with self.subTest(raw=raw):
                self.assert_denied(lambda: strict_json(raw), "D4_JSON_INVALID")
        self.assert_denied(lambda: strict_json(b" " * 17, maximum=16), "D4_JSON_LIMIT")

    def test_platform_binding_requires_the_actual_frozen_complete_file_collection(self):
        with tempfile.TemporaryDirectory(prefix="d4-control-release-") as folder:
            root = Path(folder) / "platform"; (root / "src").mkdir(parents=True)
            (root / "src/driver.py").write_bytes(b"original controlled driver\n")
            (root / "contracts.json").write_bytes(b"{}\n")
            baseline = Path(folder) / "baseline.json"
            raw = json.dumps({"schema": "project-portability-baseline/v1", "files": release_files(root)}).encode()
            baseline.write_bytes(raw)
            repository = D4Repository.__new__(D4Repository)
            repository.settings = {"platform_root": str(root), "baseline_path": str(baseline)}
            binding = repository.platform_binding()
            self.assertEqual(binding["execution_baseline_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertTrue(binding["execution_platform_version"])
            (root / "src/driver.py").write_bytes(b"changed driver\n")
            with self.assertRaises(ReleaseError) as caught:
                repository.platform_binding()
            self.assertEqual(caught.exception.code, "PLATFORM_RELEASE_CHANGED")

    def test_revisions_and_foundation_cannot_relabel_a_changed_release_as_the_old_driver(self):
        binding = frozen_platform_binding({"baseline_sha256": "a" * 64}, "0.4.0rc1")
        foundation = {"platform_binding": binding}
        require_platform_binding(foundation, binding)
        self.assert_denied(lambda: require_platform_binding({}, binding), "D4_FOUNDATION_RELEASE_CHANGED_NEW_FOUNDATION_REQUIRED")
        for changed in ({**binding, "execution_baseline_sha256": "b" * 64},
                        {**binding, "execution_platform_version": "0.4.0rc2"}):
            self.assert_denied(lambda: require_platform_binding(foundation, changed), "D4_FOUNDATION_RELEASE_CHANGED_NEW_FOUNDATION_REQUIRED")
            self.assertNotEqual(digest(revision_definition("driver", binding)), digest(revision_definition("driver", changed)))
        for kind in ("policy", "driver", "check", "observation_schema", "retention"):
            self.assertEqual(revision_definition(kind, binding)["execution_baseline_sha256"], "a" * 64)
        self.assert_denied(lambda: frozen_platform_binding({"baseline_sha256": "placeholder"}, "0.4.0rc1"), "D4_PLATFORM_BINDING_INVALID")

    def test_report_projection_preserves_actual_gaps_and_distinguishes_body_from_file_digest(self):
        observation = {"gaps": ["真实未覆盖字段", "没有独立复核"],
            "checks": [{"name": "after-create", "started": False, "observation": "未执行", "actual": "前置观察未一致"}],
            "response_bodies": [{"step_id": "step-create", "body_sha256": "a" * 64, "body_complete": True}]}
        original = deepcopy(observation)
        projected = report_projection(observation)
        self.assertEqual(observation, original)
        self.assertEqual(projected["gaps"]["not_covered"], original["gaps"])
        self.assertIn("after-create：前置观察未一致", projected["gaps"]["unexecuted"])
        self.assertEqual(projected["response_bodies"], [{"check_ref": "step-create", "sha256": "a" * 64, "body_complete": True}])
        self.assertEqual(digest(observation), digest(original))

    def test_unrenderable_gap_shapes_are_rejected_before_commit_not_silently_discarded(self):
        for gaps in ("uncovered", [None], {"not_covered": "wrong"}, {"invented": []}):
            with self.subTest(gaps=gaps):
                self.assert_denied(lambda: report_projection({"gaps": gaps}), "D4_REPORT_GAPS_INVALID")
        empty = report_projection({"checks": []})
        self.assertEqual(empty["gaps"]["unexecuted"], [])
        self.assertEqual(report_projection({"checks": [{"started": True}]} )["gaps"]["unexecuted"],
                         ["已展开检查明细中无标为未执行的条目；未展开记录及覆盖边界仍以原始证据为准"])

    def test_original_unknown_runtime_facts_remain_visible_without_claiming_committed_observation(self):
        original = {"started_at": "2026-10-23T01:00:00Z", "finished_at": "2026-10-23T01:00:01Z",
            "error": "SUPERVISOR_STOP_UNKNOWN", "cleanup": {"confirmed": False, "attempts": [
                {"at": "2026-10-23T01:00:01Z", "source": "supervisor_os_observation", "confirmed": True,
                 "observation": {"running": False, "original_processes": [{"pid": 123, "end": "zombie", "active": False}]}},
                {"at": "2026-10-23T01:00:01Z", "source": "supervisor_original_netns", "confirmed": False,
                 "error": "SUPERVISOR_LISTENER_UNKNOWN"}]}}
        before = deepcopy(original)
        projected = report_runtime_facts(original, receipt_fact_source="d4_unknowns")
        self.assertTrue(projected["responsibility_retained"])
        self.assertEqual(projected["execution_error"], original["error"])
        self.assertEqual(projected["cleanup"], original["cleanup"])
        self.assertEqual(projected["finished_at"], original["finished_at"])
        for forbidden in ("verified", "observation_id", "committed_at", "reference", "evidence", "links"):
            self.assertNotIn(forbidden, projected)
        projected["cleanup"]["attempts"][0]["confirmed"] = False
        self.assertEqual(original, before)
        # Partial successful cleanup cannot erase the original unknown liability.
        original["cleanup"]["confirmed"] = True
        self.assertTrue(report_runtime_facts(original, receipt_fact_source="d4_unknowns")["responsibility_retained"])
        self.assertFalse(report_runtime_facts(original, receipt_fact_source="receipts")["responsibility_retained"])
        self.assert_denied(lambda: report_runtime_facts(original), "D4_REPORT_RUNTIME_SOURCE_INVALID")

    def test_cancellation_between_last_poll_and_receipt_does_not_discard_real_stop_proof(self):
        m = manifest(); action, resource = actions_and_resource(m)
        original = {"cancel_id": None, "cancellation_seq": None}
        cancellation = {"cancel_id": identifier(), "seq": 3, "completion_first": False}
        before = deepcopy(original)
        self.assertFalse(validate_cancellation_ack(original, cancellation))
        self.assertEqual(validate_resources([resource], [action], m, resolved=True), {"pytest"})
        self.assertEqual(original, before)  # Never backfill an ACK into the original receipt.
        resource["final"]["listener_absent"] = False
        with self.assertRaises(D2Error):
            validate_resources([resource], [action], m, resolved=True)

    def test_explicit_cancellation_ack_cannot_name_another_command_or_erase_unknown_stop(self):
        cancellation = {"cancel_id": identifier(), "seq": 3, "completion_first": False}
        body = {"cancel_id": cancellation["cancel_id"], "cancellation_seq": 3}
        self.assertTrue(validate_cancellation_ack(body, cancellation))
        for changed in ({**body, "cancel_id": identifier()}, {**body, "cancel_id": None},
                        {**body, "cancellation_seq": None}, {**body, "cancellation_seq": 4},
                        {**body, "cancellation_seq": True}):
            self.assert_denied(lambda: validate_cancellation_ack(changed, cancellation), "D4_RECEIPT_CANCEL_BINDING_INVALID")
        self.assert_denied(lambda: validate_cancellation_ack(body, None), "D4_RECEIPT_CANCEL_BINDING_INVALID")
        self.assert_denied(lambda: validate_cancellation_ack(body, {**cancellation, "completion_first": True}), "D4_RECEIPT_CANCEL_BINDING_INVALID")
        m = manifest(); action, resource = actions_and_resource(m); resource["final"] = None
        self.assertEqual(validate_resources([resource], [action], m, resolved=False), {"pytest"})
        with self.assertRaises(D2Error):
            validate_resources([resource], [action], m, resolved=True)

    def test_registry_is_digest_bound_exact_and_can_record_unprepared_environment(self):
        with tempfile.TemporaryDirectory(prefix="d4-control-registry-") as folder:
            path = Path(folder) / "registry.json"
            registry = {"schema": "d4-registry/v1", "generation": 1, "projects": {"project-a": {
                "config_dir": str(Path(folder).resolve() / "config"), "config_sha256": {name: "a" * 64 for name in ("startup.yaml", "business_rules.yaml", "identity_data.yaml")},
                "source_root": str(Path(folder).resolve() / "source"), "source_tree_sha256": "b" * 64, "snapshot_at": "2026-10-23T01:00:00Z",
                "environment": {}, "prepared": False}}}
            raw = json.dumps(registry).encode()
            path.write_bytes(raw)
            settings = {"profile": PROFILE, "registry_path": str(path), "registry_sha256": hashlib.sha256(raw).hexdigest()}
            self.assertFalse(load_registry(settings)["projects"]["project-a"]["prepared"])
            path.write_bytes(raw + b" ")
            self.assert_denied(lambda: load_registry(settings), "D4_REGISTRY_CHANGED")
            registry["projects"]["project-a"]["config_sha256"].pop("identity_data.yaml")
            raw = json.dumps(registry).encode(); path.write_bytes(raw)
            settings["registry_sha256"] = hashlib.sha256(raw).hexdigest()
            self.assert_denied(lambda: load_registry(settings), "D4_CONFIG_DIGEST_SET_INVALID")

    def test_unprepared_environment_blocks_before_any_source_access_or_execution(self):
        repository = D4Repository.__new__(D4Repository)
        repository.config = lambda: {"projects": {"project-a": {"prepared": False}}}
        self.assert_denied(lambda: repository.project_input("project-a"), "D4_PREPARED_ENVIRONMENT_REQUIRED")

    def test_signed_receipt_is_cryptographic_and_modified_scope_cannot_verify(self):
        with tempfile.TemporaryDirectory(prefix="d4-control-signature-") as folder:
            private, public = Path(folder) / "private.pem", Path(folder) / "public.pem"
            key = Ed25519PrivateKey.generate()
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            envelope = sign({"scope_id": identifier(), "operation_id": identifier()}, private)
            self.assertEqual(verify(envelope, public), envelope["body"])
            envelope["body"]["scope_id"] = identifier()
            self.assert_denied(lambda: verify(envelope, public), "SIGNATURE_INVALID")

    def test_all_manifest_scope_source_and_release_bindings_are_required(self):
        m = manifest()
        body = {key: m[key] for key in BINDINGS + FROZEN}
        body["manifest_digest"] = digest(m)
        repository = D4Repository.__new__(D4Repository)
        repository.bound_body(body, m)
        for name in BINDINGS + FROZEN + ("manifest_digest",):
            with self.subTest(name=name):
                changed = dict(body); changed[name] = "different"
                self.assert_denied(lambda: repository.bound_body(changed, m), "RECEIPT_PARENT_OR_SOURCE_MISMATCH")

    def test_evidence_subject_contains_only_expected_identifiers_and_service_time(self):
        m = manifest()
        body = {**m, "received_at": "2026-10-23T01:00:01Z", "untrusted_path": "/private/anything"}
        selected = evidence_subject(body)
        self.assertNotIn("untrusted_path", selected)
        self.assertNotIn("source_root", selected)
        self.assertNotIn("target_ref", selected)
        self.assertEqual(selected["operation_id"], m["operation_id"])

    def test_actual_stop_proof_preserves_inactive_zombie_without_calling_it_gone(self):
        m = manifest(); action, resource = actions_and_resource(m)
        self.assertEqual(validate_resources([resource], [action], m, resolved=True), {"pytest"})
        self.assertEqual(resource["final"]["original_processes"][1]["end"], "zombie")

    def test_ack_running_pid_or_missing_original_child_cannot_confirm_cleanup(self):
        m = manifest(); action, original = actions_and_resource(m)
        for mutation in (lambda item: item["final"].update(running=True),
                         lambda item: item["final"].update(pid=123),
                         lambda item: item["final"]["original_processes"].pop(),
                         lambda item: item["final"].update(listener_absent=False),
                         lambda item: item["initial"].update(host_pid=0, processes=[])):
            with self.subTest(mutation=mutation):
                resource = deepcopy(original); mutation(resource)
                with self.assertRaises(D2Error):
                    validate_resources([resource], [action], m, resolved=True)

    def test_resource_cannot_cross_action_image_or_original_starttime(self):
        m = manifest(); action, original = actions_and_resource(m)
        for mutation in (lambda item: item.update(action_id=identifier()),
                         lambda item: item.update(image_id="sha256:" + "d" * 64),
                         lambda item: item["final"]["original_processes"][0].update(starttime=999),
                         lambda item: item["final"]["original_processes"][0].update(active=True)):
            with self.subTest(mutation=mutation):
                resource = deepcopy(original); mutation(resource)
                with self.assertRaises(D2Error):
                    validate_resources([resource], [action], m, resolved=True)

    def test_unknown_keeps_real_missing_stop_fact_instead_of_inventing_cleanup(self):
        m = manifest(); action, resource = actions_and_resource(m)
        resource["final"] = None
        self.assertEqual(validate_resources([resource], [action], m, resolved=False), {"pytest"})
        with self.assertRaises(D2Error):
            validate_resources([resource], [action], m, resolved=True)

    def test_original_pid_and_starttime_are_positive_integer_clock_ticks(self):
        m = manifest(); action, original = actions_and_resource(m)
        for value in (0, -1, 123.5, True, "123"):
            with self.subTest(value=value):
                resource = deepcopy(original); resource["initial"]["processes"][0]["starttime"] = value
                self.assert_denied(lambda: validate_resources([resource], [action], m, resolved=True), "D4_ORIGINAL_PROCESS_FACT_INVALID")

    def test_retest_compares_record_multisets_without_collapsing_same_case_phases(self):
        source = {"ref": "original-test", "sha256": "a" * 64, "locator": "test_same"}
        failed = {"name": "test_same", "unit": "JUnit记录", "source": source, "observation": "观察不一致"}
        errored = {**failed, "observation": "错误"}
        baseline = {"checks": [failed, errored, failed]}
        current = {"checks": [errored, failed]}
        result = compare_observations(baseline, current)
        self.assertEqual(result["baseline_records"], 3)
        self.assertEqual(result["current_records"], 2)
        self.assertEqual(result["unchanged_observation_records"], 2)
        self.assertEqual(result["removed_or_changed_observation_records"], 1)
        self.assertEqual(result["added_or_changed_observation_records"], 0)

    def retest_report_fixture(self, *, committed):
        """Already trusted rows isolate report lifecycle; no DB/OS proof is faked as acceptance."""
        repository = D4Repository.__new__(D4Repository)
        current = manifest()
        current.update(entry="flow", project={"input": "fixed-three-yaml"}, source_tree_sha256="d" * 64)
        baseline = {**deepcopy(current), **{field: identifier() for field in ("run_id", "task_id", "attempt_id", "operation_id")},
                    "baseline_run_id": None}
        current["baseline_run_id"] = baseline["run_id"]
        now = datetime.now(timezone.utc).isoformat()
        source = {"ref": "original:flow-rule", "sha256": "f" * 64, "locator": "frozen-source:rule"}
        old = {"checks": [{"unit": "流程步骤", "name": "read", "source": source, "started": True,
                           "observation": "观察一致", "target": "GET /objects/1/", "expected": {"status": 200}, "actual": {"status": 200}}],
               "gaps": ["不覆盖其他流程"], "coverage": {}}
        new = deepcopy(old)
        new["checks"][0].update(observation="观察不一致", actual={"status": 404})
        schema_id, artifact_id = identifier(), identifier()
        f = {"snapshot_at": now, "revisions": {"driver": {"id": current["driver_revision"]}, "observation_schema": {"id": schema_id}}}
        manifests = {m["run_id"]: m for m in (baseline, current)}
        indices, receipts, observations = {}, {}, {}
        for m, payload in ((baseline, old), (current, new)):
            if m is current and not committed:
                continue
            ref = {"manifest_ref": "evidence/" + m["run_id"] + "/manifest.json", "manifest_sha256": "a" * 64}
            observation_id = identifier()
            # psycopg returns UUID values for table columns, JSON identifiers remain strings.
            indices[m["run_id"]] = {"observation_id": UUID(observation_id), "reference": ref}
            body = {**m, "manifest_digest": digest(m), "started_at": now, "finished_at": now, "received_at": now,
                    "error": None, "cleanup": {"attempts": [{"confirmed": True}], "confirmed": True}}
            envelope = {"body": body}
            receipts[m["operation_id"]] = {"envelope": envelope, "digest": digest(envelope)}
            observations[observation_id] = {"observation_id": observation_id,
                **{field: m[field] for field in ("attempt_id", "target_snapshot_id", "provenance_ref", "source_assurance_ref")},
                "related_task_id": m["task_id"], "observation_schema_ref": schema_id, "artifact_set_ref": artifact_id,
                "committed_at": now, "payload": {"report": payload}}

        def query(statement, params):
            if "d2.observation_index" in statement:
                value = indices.get(str(params[0]))
            elif "d2.receipts" in statement:
                value = receipts.get(str(params[0]))
            elif "d2.d4_unknowns" in statement:
                value = None
            else:
                raise AssertionError("unexpected report query: " + statement)
            return SimpleNamespace(fetchone=lambda: deepcopy(value))

        cursor = SimpleNamespace(execute=query)
        repository.connect = lambda: nullcontext(cursor)
        repository.principal = lambda c, fp, role: (current["workspace_id"], current["scope_id"])

        def locked(c, run_id, ws, scope):
            self.assertEqual((ws, scope), (current["workspace_id"], current["scope_id"]))
            return {}, manifests[run_id]

        def get(c, kind, reference, ws, scope):
            self.assertEqual((ws, scope), (current["workspace_id"], current["scope_id"]))
            if kind == "Run":
                return {"run_id": reference, "execution_state": "completed" if committed else "running"}
            if kind == "Observation":
                return deepcopy(observations[reference])
            if kind == "TargetSnapshot":
                return {"snapshot_body": {"project": current["project"], "source_tree_sha256": current["source_tree_sha256"]}}
            if kind == "ArtifactSetKey":
                return {"artifact_ids": [], "reference": indices[current["run_id"]]["reference"]}
            raise AssertionError("unexpected report entity: " + kind)

        repository.locked_run, repository.get = locked, get
        repository.registered = lambda *args: f
        repository.validate_plans = Mock()
        repository.validate_final = Mock(return_value=True)
        repository.settings = {"receipt_public_key": "fixture-only"}
        repository.store = SimpleNamespace(final=Path("/fixture-only"), verify=Mock(return_value={"available": True, "files": []}))
        return repository, current, old, new

    def test_pending_retest_report_is_readable_without_inventing_current_observation(self):
        repository, m, baseline, current = self.retest_report_fixture(committed=False)
        with patch("quality_platform.d4_control.verify", side_effect=lambda envelope, key: envelope["body"]), \
                patch("quality_platform.d4_control.compare_observations", wraps=compare_observations) as comparison:
            report = repository.report("fixture-operator", m["run_id"])
        self.assertEqual(report["run"]["execution_state"], "running")
        self.assertIsNone(report["observation"])
        self.assertFalse(report["context"]["observation"]["verified"])
        self.assertEqual(report["context"]["retest"]["baseline_run_id"], m["baseline_run_id"])
        self.assertIsNone(report["context"]["retest"]["comparison"])
        comparison.assert_not_called()
        self.assertEqual(report["context"]["evidence"], {})
        self.assertIn("## 6 复测对比", report["markdown"])

    def test_committed_retest_report_still_compares_actual_baseline_and_current_records(self):
        repository, m, baseline, current = self.retest_report_fixture(committed=True)
        with patch("quality_platform.d4_control.verify", side_effect=lambda envelope, key: envelope["body"]), \
                patch("quality_platform.d4_control._read", return_value=b"fixture manifest only"), \
                patch("quality_platform.d4_control.compare_observations", wraps=compare_observations) as comparison:
            report = repository.report("fixture-operator", m["run_id"])
        comparison.assert_called_once_with(baseline, current)
        result = json.loads(report["context"]["retest"]["comparison"])
        self.assertEqual(result["baseline_records"], 1)
        self.assertEqual(result["current_records"], 1)
        self.assertEqual(result["unchanged_observation_records"], 0)
        self.assertEqual(result["removed_or_changed_observation_records"], 1)
        self.assertEqual(result["added_or_changed_observation_records"], 1)
        self.assertEqual(report["observation"]["payload"]["report"], current)

    def test_frozen_core_factory_accepts_d4_plan_and_rejects_invented_core_fields(self):
        ws, scope = identifier(), identifier()
        body = core("CheckSpec", "plan_service", ws, scope, plan_spec_id=identifier(), check_key="d4-pytest",
            check_definition_ref=identifier(), evidence_profile_ref=identifier(), expected_source_ref=identifier(),
            driver_revision_ref=identifier(), check_body={"entry": "pytest", "project_digest": "a" * 64})
        validate("CheckSpec", body, "plan_service")
        self.assertEqual(body["check_body"]["entry"], "pytest")
        self.assert_denied(lambda: core("CheckSpec", "plan_service", ws, scope, result="passed"), "CORE_FIELDS_INVALID")

    def test_five_rows_with_wrong_parent_or_level_cannot_spend_a_budget(self):
        m = manifest(); run = {"assessment_id": identifier()}
        rows = [{"level": level, "unit": "start_unit", "account_id": account, "workspace_id": m["workspace_id"],
                 "scope_id": m["scope_id"], "run_id": m["run_id"], "settled": False, "amount": 1, "used": 0}
                for level, account in budget_accounts(m, run).items()]
        check_reservations(rows, m, run, unit="start_unit")
        for mutation in (lambda changed: changed[0].update(account_id=identifier()),
                         lambda changed: changed[0].update(level="Other"),
                         lambda changed: changed[0].update(scope_id=identifier()),
                         lambda changed: changed[0].update(settled=True),
                         lambda changed: changed[0].update(amount=2),
                         lambda changed: changed.pop()):
            with self.subTest(mutation=mutation):
                changed = deepcopy(rows); mutation(changed)
                self.assert_denied(lambda: check_reservations(changed, m, run, unit="start_unit"), "D4_FIVE_LEVEL_RESERVATION_BINDING_INVALID")

    def test_control_reads_only_digest_bound_registered_intake_bytes(self):
        m = manifest()
        with tempfile.TemporaryDirectory(prefix="d4-control-intake-") as folder:
            repository = D4Repository.__new__(D4Repository)
            repository.intake_root = Path(folder)
            directory = Path(folder) / m["scope_id"] / m["run_id"] / m["operation_id"]
            observation = {"schema": "d4-observation/v1", "operation_id": m["operation_id"], "entry": "pytest"}
            files = {m["task_id"] + "/observation.json": json.dumps(observation).encode(),
                     m["task_id"] + "/pytest/stdout.log": b"original stdout",
                     m["task_id"] + "/pytest/stderr.log": b"original stderr",
                     m["task_id"] + "/pytest/execution.json": b'{"exit_code":3}'}
            for path, raw in files.items():
                target = directory / path; target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(raw)
            body = {**m, "received_at": "2026-10-23T01:00:01Z", "intake": {"files": [
                {"path": path, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for path, raw in files.items()]}}
            actual, collected = repository.intake_bytes(body, m)
            self.assertEqual(actual, files)
            self.assertEqual(collected, observation)
            (directory / (m["task_id"] + "/pytest/stdout.log")).write_bytes(b"changed after seal")
            self.assert_denied(lambda: repository.intake_bytes(body, m), "D4_INTAKE_BYTES_CHANGED")

    def test_intake_cannot_redirect_control_to_an_absolute_or_foreign_file(self):
        m = manifest()
        with tempfile.TemporaryDirectory(prefix="d4-control-intake-") as folder:
            repository = D4Repository.__new__(D4Repository)
            repository.intake_root = Path(folder)
            directory = Path(folder) / m["scope_id"] / m["run_id"] / m["operation_id"]
            directory.mkdir(parents=True)
            outside = Path(folder) / "private-file"
            outside.write_bytes(b"must remain outside intake")
            body = {**m, "received_at": "2026-10-23T01:00:01Z", "intake": {"files": [
                {"path": str(outside), "size_bytes": outside.stat().st_size, "sha256": hashlib.sha256(outside.read_bytes()).hexdigest()}]}}
            self.assert_denied(lambda: repository.intake_bytes(body, m), "D4_INTAKE_FILE_SET_MISMATCH")
            self.assertEqual(outside.read_bytes(), b"must remain outside intake")


if __name__ == "__main__":
    unittest.main(verbosity=2)
