# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Management components, real signatures/files/core CAS; no PG/VM acceptance.

The phase regression uses an explicit transactional row fixture at the database
boundary. It exercises the real manager, intent/proof bytes, evidence placement,
cancellation rebase and core UPDATE CAS. It does not prove real SQL isolation,
TLS, daemon removal or the complete persisted parent chain; Linux integration
must independently verify those before the original case can be closed.
"""
from contextlib import contextmanager
import base64
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d2_common import D2Error, canonical, sign
from quality_platform.d2_contract import core
from quality_platform.d4_control import BINDINGS, PROFILE, budget_accounts, digest
from quality_platform.d4_evidence import D4EvidenceStore
from quality_platform.d4_recovery_control import (D4RecoveryRepository, MODE, PROOF_FILES,
    STOPPED_MODE, STOPPED_PROOF_FILES, STOPPED_REMOVED, closeout_edge, load_case,
    stopped_original, validate_cancel_rebase, validate_listener, validate_request)


def uid():
    return str(uuid4())


def temporary():
    # Windows sandbox package temp folders may prohibit directory rename.
    # Keep this test's real same-volume placement inside its owned workspace.
    root = Path(__file__).resolve().parents[2] / "runtime/d4/component-temp"
    root.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="recovery-control-", dir=root)


def cancellation(m):
    return {"run_id": m["run_id"], "operation_id": m["operation_id"], "cancel_id": uid(), "seq": 10,
            "completion_first": False, "reason": "deadline_exceeded", "expected_version": 5}


def cancel_events(cancel, deadline):
    return [{"version": 6, "edge": "DL_mark", "fact": {"time_source": "control_service_utc", "deadline_at": deadline}},
            {"version": 7, "edge": "EX_cancel_request", "fact": {"cancel_id": cancel["cancel_id"], "cancellation_seq": cancel["seq"]}}]


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        private = Ed25519PrivateKey.generate()
        self.key = self.root / "key.pem"
        self.pub = self.root / "pub.pem"
        self.key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.pub.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.m = {key: uid() for key in BINDINGS}
        self.m.update(generation=1, target_ref="target:component", entry="pytest", profile=PROFILE, project_ref="generic",
            deadline_at="2020-01-02T00:00:00+00:00", execution_platform_version="0.4.0rc2", execution_baseline_sha256="a" * 64,
            actions=[{"key": "pytest", "kind": "pytest", "unit": "start_unit", "requires": [], "ordinal": 1}],
            environment={"image_digest": "sha256:" + "c" * 64})
        self.action = uid()
        self.case = {"bindings": {key: self.m[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")},
            "approval": {"sha256": "d" * 64}, "original": {"journal": {"sha256": "e" * 64}},
            "container": {"container_id": "f" * 64, "name": "d4-component", "created_at": "2020-01-01T00:00:00Z", "image_id": self.m["environment"]["image_digest"]}}
        self.case["bindings"]["action_id"] = self.action
        self.original = {**self.m, "received_at": "2020-01-01T00:00:01+00:00", "cleanup": {"attempts": [], "confirmed": False}, "error": "DOCKER_OWNERSHIP_CONFLICT"}
        self.unknown = {"digest": "1" * 64}
        self.case["original"]["unknown"] = {"digest": self.unknown["digest"]}
        self.payload = {"run_id": self.m["run_id"], "unknown_digest": self.unknown["digest"], "expected_version": 5, "idempotency_key": "management-once"}
        self.source = {"execution_platform_version": "0.4.0rc2", "execution_baseline_sha256": "a" * 64}
        self.management = {"management_platform_version": "0.4.0rc3", "management_baseline_sha256": "b" * 64}
        self.repo = D4RecoveryRepository.__new__(D4RecoveryRepository)
        self.repo.case = self.case
        self.repo.case_sha256 = "2" * 64
        self.repo.projection_context = threading.local()
        self.repo.settings = {"receipt_public_key": str(self.pub), "management_supervisor_url": "https://127.0.0.1:18556", "cert": "unused", "key": "unused", "ca": "unused"}
        self.repo.release_bindings = lambda: (deepcopy(self.source), deepcopy(self.management))
        self.repo.management_root = self.root / "control-proof"
        self.repo.supervisor_proof_root = self.root / "supervisor-proof"
        self.repo.management_root.mkdir()
        self.repo.supervisor_proof_root.mkdir()
        self.repo.store = D4EvidenceStore(self.root / "store")
        self.repo.intake_root = self.root / "intake"
        self.directory = self.repo.supervisor_proof_root / self.m["operation_id"]
        self.directory.mkdir()
        self.files = {}
        for name in sorted(PROOF_FILES):
            raw = canonical({"original_component_file": name}) + b"\n"
            (self.directory / name).write_bytes(raw)
            self.files[name] = raw
        self.body = {"schema": "d4-created-never-started-proof/v1", "proof_kind": "created_never_started", "subject": {key: self.m[key] for key in BINDINGS},
            **{key: self.case["bindings"][key] for key in ("run_id", "operation_id", "action_id")},
            "unknown_digest": self.unknown["digest"], "manifest_digest": digest(self.m), "request_digest": digest(self.payload),
            "source_execution_platform_version": self.source["execution_platform_version"], "source_execution_baseline_sha256": self.source["execution_baseline_sha256"],
            **self.management, "approval_sha256": self.case["approval"]["sha256"], "case_sha256": self.repo.case_sha256,
            "original_received_at": self.original["received_at"], "observed_at": datetime.now(timezone.utc).isoformat(), "new_business_actions": 0,
            "container": self.case["container"], "status": "resolved", "error": None,
            "never_started": {"journal_sha256": self.case["original"]["journal"]["sha256"], "create_attempted": True, "start_attempted": False},
            "cleanup": {"attempts": [{"action": "exact_own_created_container_removed_and_absent", "confirmed": True}], "confirmed": True},
            "files": [{"path": k, "size_bytes": len(v), "sha256": hashlib.sha256(v).hexdigest()} for k, v in sorted(self.files.items())]}

    def envelope(self, body=None):
        return sign(deepcopy(self.body if body is None else body), self.key)


class RowFixture:
    """Explicit component adapter; SQL itself is not emulated or accepted here."""
    def __init__(self, fixture):
        self.f = fixture
        m = fixture.m
        run = core("Run", "orchestrator", m["workspace_id"], m["scope_id"], run_id=m["run_id"], assessment_id=uid(), plan_spec_id=uid(), compiled_plan_ref=uid(), binding_set_ref=uid(), idempotency_key="original", deadline_at=m["deadline_at"])
        run.update(row_version=5, execution_state="execution_unknown", cleanup_state="cleanup_failed")
        self.state = {"run": run, "cancel": None, "events": [], "intake": None, "resolution": None, "settled": False, "lock": True}
        self.writes = []
        self.one = None
        self.many = []
        self.rowcount = 0

    @contextmanager
    def connect(self):
        before = deepcopy(self.state)
        try:
            yield self
        except BaseException:
            self.state = before
            raise

    def execute(self, query, args=()):
        self.one, self.many, self.rowcount = None, [], 0
        if query.startswith("SELECT * FROM d2.d4_resolutions"):
            self.one = self.state["resolution"]
        elif query.startswith("SELECT * FROM d2.d3_cancellations"):
            self.one = self.state["cancel"]
        elif query.startswith("SELECT version,edge,fact FROM d2.events"):
            self.many = [x for x in self.state["events"] if x["version"] > args[1]]
        elif query.startswith("SELECT * FROM d2.intakes"):
            self.one = self.state["intake"]
        elif query.startswith("SELECT 1 FROM d2.observation_index"):
            self.one = None
        elif query.startswith("INSERT INTO d2.intakes"):
            self.writes.append(query)
            self.state["intake"] = {"receipt_digest": args[1], "reference": deepcopy(args[2].obj)}
        elif query.startswith("INSERT INTO d2.d4_resolutions"):
            self.writes.append(query)
            self.state["resolution"] = self.one = {"operation_id": args[0], "run_id": args[1], "unknown_digest": args[2], "manifest_digest": args[3], "actor_fingerprint": args[4], "idempotency_key": args[5], "request_digest": args[6], "envelope": deepcopy(args[7].obj), "digest": args[8], "proof_reference": deepcopy(args[9].obj), "seq": 11}
        elif query.startswith("UPDATE d2.entities"):
            self.writes.append(query)
            if self.state["run"]["row_version"] == args[4]:
                self.state["run"] = deepcopy(args[0].obj)
                self.rowcount = 1
        elif query.startswith("INSERT INTO d2.events"):
            self.writes.append(query)
            self.state["events"].append({"version": args[3], "edge": args[4], "fact": deepcopy(args[5].obj)})
        elif query.startswith("UPDATE d2.accounts"):
            self.writes.append(query)
        elif query.startswith("UPDATE d2.reservations"):
            self.writes.append(query); self.state["settled"] = True
        elif query.startswith("DELETE FROM d2.target_locks"):
            self.writes.append(query); self.state["lock"] = False
        else:
            raise AssertionError("unexpected component-boundary SQL: " + query)
        return self

    def fetchone(self):
        return deepcopy(self.one)

    def fetchall(self):
        return deepcopy(self.many)


class D4RecoveryControlTests(unittest.TestCase):
    def assert_denied(self, fn, code):
        with self.assertRaises(D2Error) as caught:
            fn()
        self.assertEqual(caught.exception.code, code)

    def test_command_cannot_supply_path_scope_spec_or_boolean_cas(self):
        with temporary() as folder:
            f = Fixture(folder)
            validate_request(f.payload, f.case)
            for key, value in (("path", "/arbitrary"), ("scope_id", uid()), ("spec", {})):
                self.assert_denied(lambda: validate_request({**f.payload, key: value}, f.case), "D4_FIELDS_INVALID")
            self.assert_denied(lambda: validate_request({**f.payload, "expected_version": True}, f.case), "D4_MANAGEMENT_COMMAND_INVALID")
            self.assert_denied(lambda: validate_request({**f.payload, "run_id": uid()}, f.case), "D4_MANAGEMENT_CASE_DENIED")

    def test_case_loader_binds_original_bytes_nested_dispatch_and_confirmation_json(self):
        with temporary() as folder:
            f = Fixture(folder)
            approval = {"schema": "d4-created-never-started-user-approval/v1", "run_id": f.m["run_id"], "operation_id": f.m["operation_id"], "proposal_original_sha256": "4" * 64}
            journal = {"operation_id": f.m["operation_id"], "manifest_digest": digest(f.m), "dispatches": [{"action_id": f.action, "create_attempted": True, "start_attempted": False}], "resources": [], "started_at": None}
            def bound(name, value, with_digest=False):
                raw = canonical(value) + b"\n"; path = f.root / name; path.write_bytes(raw)
                return {"path": str(path), "sha256": hashlib.sha256(raw).hexdigest(), **({"digest": digest(value)} if with_digest else {})}
            source = {"platform_root": str(f.root / "old-platform"), "baseline_path": str(f.root / "old-baseline.json"), "baseline_sha256": "a" * 64, "version": "0.4.0rc2"}
            case = {"schema": "d4-created-never-started-case/v1", "approval": bound("approval.json", approval), "source_release": source,
                    "original": {"manifest": bound("manifest-input.json", f.m, True), "unknown": bound("unknown-input.json", f.envelope(), True), "journal": bound("journal-input.json", journal)},
                    "original_supervisor": {"runs_root": str(f.root / "runs"), "source_root": str(f.root / "source")}, "bindings": f.case["bindings"], "container": f.case["container"]}
            raw = canonical(case) + b"\n"; path = f.root / "case.json"; path.write_bytes(raw)
            settings = {"mode": MODE, "profile": PROFILE, "case_path": str(path), "case_sha256": hashlib.sha256(raw).hexdigest(), "source_platform_root": source["platform_root"], "source_baseline_path": source["baseline_path"]}
            self.assertEqual(load_case(settings), case)
            Path(case["original"]["journal"]["path"]).write_bytes(b"changed")
            self.assert_denied(lambda: load_case(settings), "D4_MANAGEMENT_SOURCE_CHANGED")
            bound("journal-input.json", journal)
            approval["run_id"] = uid()
            case["approval"] = bound("approval.json", approval)
            raw = canonical(case) + b"\n"; path.write_bytes(raw); settings["case_sha256"] = hashlib.sha256(raw).hexdigest()
            self.assert_denied(lambda: load_case(settings), "D4_MANAGEMENT_APPROVAL_BINDING_INVALID")

    def test_signed_proof_binds_approval_original_manifest_request_and_both_releases(self):
        with temporary() as folder:
            f = Fixture(folder)
            self.assertEqual(f.repo.validate_proof(f.envelope(), f.m, f.original, f.payload), f.body)
            for field in ("unknown_digest", "manifest_digest", "request_digest", "case_sha256", "approval_sha256"):
                b = deepcopy(f.body); b[field] = "0" * 64
                self.assert_denied(lambda: f.repo.validate_proof(f.envelope(b), f.m, f.original, f.payload), "D4_MANAGEMENT_PROOF_BINDING_INVALID")
            for field in ("source_execution_baseline_sha256", "management_baseline_sha256"):
                b = deepcopy(f.body); b[field] = "0" * 64
                self.assert_denied(lambda: f.repo.validate_proof(f.envelope(b), f.m, f.original, f.payload), "D4_MANAGEMENT_PROOF_RELEASE_MISMATCH")

    def test_signature_tamper_never_reaches_a_cleanup_boolean(self):
        with temporary() as folder:
            f = Fixture(folder); envelope = f.envelope(); envelope["body"]["cleanup"]["confirmed"] = False
            self.assert_denied(lambda: f.repo.validate_proof(envelope, f.m, f.original, f.payload), "SIGNATURE_INVALID")

    def test_no_new_business_action_or_original_started_resource_can_be_resolved(self):
        with temporary() as folder:
            f = Fixture(folder)
            b = deepcopy(f.body); b["new_business_actions"] = 1
            self.assert_denied(lambda: f.repo.validate_proof(f.envelope(b), f.m, f.original, f.payload), "D4_MANAGEMENT_PROOF_BINDING_INVALID")
            b = deepcopy(f.body); b["never_started"]["start_attempted"] = True
            self.assert_denied(lambda: f.repo.validate_proof(f.envelope(b), f.m, f.original, f.payload), "D4_MANAGEMENT_NEVER_STARTED_REQUIRED")
            b = deepcopy(f.body); b.update(status="unknown", error="REMOVE_DISPATCH_UNCONFIRMED")
            self.assert_denied(lambda: f.repo.validate_proof(f.envelope(b), f.m, f.original, f.payload), "D4_MANAGEMENT_PROOF_UNRESOLVED")

    def test_resolved_proof_has_exact_sixteen_files_without_absolute_or_escape_links(self):
        with temporary() as folder:
            f = Fixture(folder)
            for path in ("/etc/passwd", "../other.json", "C:/secret", "proof-envelope.json"):
                b = deepcopy(f.body); b["files"][0]["path"] = path
                self.assert_denied(lambda: f.repo.validate_proof(f.envelope(b), f.m, f.original, f.payload), "D4_MANAGEMENT_PROOF_FILES_INVALID")
            b = deepcopy(f.body); b["files"].pop()
            self.assert_denied(lambda: f.repo.validate_proof(f.envelope(b), f.m, f.original, f.payload), "D4_MANAGEMENT_PROOF_FILE_SET_INVALID")

    def test_management_bundle_preserves_original_bytes_and_detects_storage_tamper(self):
        with temporary() as folder:
            f = Fixture(folder); envelope = f.envelope()
            ref = f.repo.persist_proof(envelope, f.body)
            self.assertTrue(f.repo.verify_proof_reference(ref, envelope))
            for name, raw in f.files.items():
                self.assertEqual((f.repo.management_root / f.m["operation_id"] / "proof" / name).read_bytes(), raw)
            p = f.repo.management_root / f.m["operation_id"] / "proof" / "unknown.json"
            p.write_bytes(b"changed")
            self.assert_denied(lambda: f.repo.verify_proof_reference(ref, envelope), "D4_MANAGEMENT_PROOF_BYTES_CHANGED")
            self.assert_denied(lambda: f.repo.persist_proof(envelope, f.body), "D4_MANAGEMENT_IMMUTABLE_FILE_CHANGED")

    def test_proof_file_source_tamper_is_rejected_before_bundle_authority(self):
        with temporary() as folder:
            f = Fixture(folder)
            (f.directory / "container-after-id.json").write_bytes(b"wrong")
            self.assert_denied(lambda: f.repo.persist_proof(f.envelope(), f.body), "D4_MANAGEMENT_PROOF_BYTES_CHANGED")
            self.assertFalse((f.repo.management_root / f.m["operation_id"] / "proof-manifest.json").exists())

    def test_durable_intent_is_immutable_and_cannot_change_expected_version_for_retry(self):
        with temporary() as folder:
            f = Fixture(folder)
            self.assertFalse(f.repo.intent("3" * 64, f.payload))
            f.repo.intent("3" * 64, f.payload, create=True)
            self.assertTrue(f.repo.intent("3" * 64, f.payload))
            self.assert_denied(lambda: f.repo.intent("3" * 64, {**f.payload, "expected_version": 7}), "D4_MANAGEMENT_INTENT_REPLAY_CONFLICT")

    def test_only_verified_cancel_version_edges_can_rebase_original_command(self):
        m = {"run_id": uid(), "operation_id": uid()}; c = cancellation(m); events = cancel_events(c, "2020-01-02T00:00:00Z")
        self.assertEqual(validate_cancel_rebase(7, 5, events, c), {"initial_expected_version": 5, "commit_expected_version": 7, "cancel_event_versions": [6, 7]})
        self.assert_denied(lambda: validate_cancel_rebase(7, 5, events, None), "D4_MANAGEMENT_CANCEL_REBASE_REQUIRED")
        self.assert_denied(lambda: validate_cancel_rebase(7, 5, events[1:], c), "D4_MANAGEMENT_REBASE_EVENTS_INVALID")
        wrong = deepcopy(events); wrong[1]["fact"]["cancel_id"] = uid()
        self.assert_denied(lambda: validate_cancel_rebase(7, 5, wrong, c), "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
        wrong = deepcopy(events); wrong[1]["edge"] = "CL_done"
        self.assert_denied(lambda: validate_cancel_rebase(7, 5, wrong, c), "D4_MANAGEMENT_NON_CANCEL_CAS_CHANGE")

    def test_existing_cancel_ack_requires_signed_progress_reference(self):
        c = cancellation({"run_id": uid(), "operation_id": uid()}); events = cancel_events(c, "2020-01-02T00:00:00Z")
        events.append({"version": 8, "edge": "EX_cancel_sent", "fact": {"cancel_id": c["cancel_id"], "progress_seq": 11, "progress_digest": "c" * 64, "source": "signed_registered_supervisor"}})
        self.assertEqual(validate_cancel_rebase(8, 5, events, c)["cancel_event_versions"], [6, 7, 8])
        events[-1]["fact"].pop("progress_digest")
        self.assert_denied(lambda: validate_cancel_rebase(8, 5, events, c), "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")

    def test_error_and_cancel_use_distinct_existing_legal_state_origins(self):
        c = cancellation({"run_id": uid(), "operation_id": uid()})
        self.assertEqual(closeout_edge("execution_unknown", None, 11), ("error", "EXU_error"))
        self.assertEqual(closeout_edge("execution_unknown", c, 11), ("cancelled", "EXU_cancelled"))
        self.assertEqual(closeout_edge("cancel_requested", c, 11), ("cancelled", "EX_cancel_stopped"))
        self.assertEqual(closeout_edge("cancel_pending", c, 11), ("cancelled", "EX_cancel_stopped"))
        self.assert_denied(lambda: closeout_edge("cancel_requested", None, 11), "D4_MANAGEMENT_CLOSEOUT_STATE_INVALID")
        self.assert_denied(lambda: closeout_edge("execution_unknown", c, 9), "D4_MANAGEMENT_CANCEL_ORDER_INVALID")

    def setup_phases(self, f):
        db = RowFixture(f)
        repo, m = f.repo, f.m
        repo.connect = db.connect
        repo.principal = Mock(return_value=(m["workspace_id"], m["scope_id"]))
        repo.bound_original = Mock(side_effect=lambda c, fp: (deepcopy(m), deepcopy(f.original), deepcopy(f.unknown), {}, deepcopy(f.source), deepcopy(f.management)))
        repo.get = Mock(side_effect=lambda c, kind, identifier, ws, scope, **kw: deepcopy(db.state["run"]))
        rows = [{"run_id": m["run_id"], "workspace_id": m["workspace_id"], "scope_id": m["scope_id"], "level": level, "account_id": account, "unit": unit, "amount": int(unit == "start_unit"), "used": int(unit == "start_unit"), "settled": False} for level, account in budget_accounts(m, db.state["run"]).items() for unit in ("start_unit", "http_request_unit")]
        repo.require_liability = Mock(return_value=rows)
        observation = {"schema": "d4-observation/v1", "operation_id": m["operation_id"], "entry": "pytest", "checks": [], "coverage": {"nodes": {"started": 0}}, "gaps": ["unexecuted preparation failure"], "response_bodies": [], "error": "DOCKER_OWNERSHIP_CONFLICT"}
        prefix = m["task_id"]
        files = {prefix + "/observation.json": canonical(observation) + b"\n", prefix + "/pytest/execution.json": canonical({"exit_code": None, "exit_reason": "worker_result_unavailable"}), prefix + "/pytest/stdout.log": b"", prefix + "/pytest/stderr.log": b""}
        f.original["intake"] = {"files": [{"path": k, "size_bytes": len(v), "sha256": hashlib.sha256(v).hexdigest()} for k, v in sorted(files.items())]}
        intake = repo.intake_root / m["scope_id"] / m["run_id"] / m["operation_id"]
        for name, raw in files.items():
            p = intake / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(raw)
        def core_boundary(c, m, original, unknown, foundation, data, reference, verification, resolution, proof, proof_ref, outcome, edge, cancel, rebase):
            self.assertEqual(rebase["commit_expected_version"], db.state["run"]["row_version"])
            self.assertEqual(rebase["initial_expected_version"], 5)
            self.assertEqual(outcome, "cancelled")
            self.assertEqual(edge, "EX_cancel_stopped")
            # Exercise the actual frozen transition validator and UPDATE CAS.
            return repo.update(c, "Run", deepcopy(db.state["run"]), edge, rebase, execution_state=outcome, ended_at=proof["observed_at"])
        repo.commit_core = Mock(side_effect=core_boundary)
        repo.report = Mock(side_effect=lambda fp, run_id: {"run_id": run_id, "responsibility_retained": not (db.state["resolution"] and db.state["settled"] and not db.state["lock"]), "execution_outcome": db.state["run"]["execution_state"]})
        return db, files

    def test_initial_stale_cas_without_durable_intent_cannot_call_supervisor(self):
        with temporary() as folder:
            f = Fixture(folder); db, files = self.setup_phases(f)
            db.state["run"]["row_version"] = 7
            with patch("quality_platform.d4_recovery_control.mtls_post") as post:
                self.assert_denied(lambda: f.repo._resolve_locked("3" * 64, f.payload), "CAS_MISMATCH")
            post.assert_not_called()
            self.assertIsNone(db.state["resolution"])

    def test_busy_commit_lock_is_one_bounded_try_before_intent_or_supervisor(self):
        with temporary() as folder:
            f = Fixture(folder); queries = []
            class BusyCursor:
                def execute(cur, query, args=()):queries.append(query);return cur
                def fetchone(cur):return {"locked":False}
            @contextmanager
            def connect():yield BusyCursor()
            f.repo.connect = connect
            f.repo.principal = Mock(return_value=(f.m["workspace_id"],f.m["scope_id"]))
            f.repo.get = Mock(return_value={"row_version":5})
            f.repo._resolve_locked = Mock()
            with patch("quality_platform.d4_recovery_control.mtls_post") as post:
                self.assert_denied(lambda:f.repo.resolve("3"*64,f.payload),"D4_MANAGEMENT_COMMIT_BUSY")
            post.assert_not_called()
            f.repo._resolve_locked.assert_not_called()
            self.assertEqual(len(queries),1)
            self.assertIn("pg_try_advisory_lock",queries[0])
            self.assertFalse((f.repo.management_root/f.m["operation_id"]/"request.json").exists())

    def test_cas5_proof_then_deadline7_stage_failure_replay_uses_latest_cas_and_one_physical_claim(self):
        with temporary() as folder:
            f = Fixture(folder); db, original_files = self.setup_phases(f)
            signed = f.envelope(); physical_claims = []
            def supervisor(url, route, payload, *tls):
                self.assertEqual(payload, f.payload)
                if not physical_claims:
                    physical_claims.append(digest(payload))
                    cancel = cancellation(f.m)
                    db.state["cancel"] = cancel
                    db.state["events"] = cancel_events(cancel, f.m["deadline_at"])
                    db.state["run"].update(row_version=7, execution_state="cancel_requested")
                return {"envelope": signed}
            finish = f.repo.store.finish
            first = True
            def fail_placement_once(staged):
                nonlocal first
                if first:
                    first = False
                    raise RuntimeError("injected placement interruption")
                return finish(staged)
            with patch("quality_platform.d4_recovery_control.mtls_post", side_effect=supervisor) as post, patch.object(f.repo.store, "finish", side_effect=fail_placement_once):
                with self.assertRaisesRegex(RuntimeError, "placement interruption"):
                    f.repo._resolve_locked("3" * 64, f.payload)
                self.assertIsNone(db.state["resolution"])
                self.assertTrue(db.state["lock"])
                self.assertFalse(db.state["settled"])
                result = f.repo._resolve_locked("3" * 64, f.payload)
                self.assertFalse(result["responsibility_retained"])
                self.assertEqual(db.state["run"]["row_version"], 8)
                self.assertEqual(db.state["run"]["execution_state"], "cancelled")
                replay = f.repo._resolve_locked("3" * 64, f.payload)
                self.assertTrue(replay["replayed"])
                self.assertEqual(post.call_count, 2)  # second is the same signed proof replay, not a new physical claim.
            self.assertEqual(len(physical_claims), 1)
            self.assertEqual(f.repo.commit_core.call_count, 1)
            self.assertEqual(sum(q.startswith("INSERT INTO d2.d4_resolutions") for q in db.writes), 1)
            self.assertFalse(any("INSERT INTO d2.d3_progress" in q or "INSERT INTO d2.receipts" in q or "UPDATE d2.d4_unknowns" in q or "INSERT INTO d2.d4_actions" in q for q in db.writes))
            for name, raw in original_files.items():
                self.assertEqual((f.repo.store.final / f.m["run_id"] / name).read_bytes(), raw)

    def test_unknown_management_proof_cannot_place_or_commit_original_intake(self):
        with temporary() as folder:
            f = Fixture(folder); db, files = self.setup_phases(f)
            body = deepcopy(f.body); body.update(status="unknown", error="REMOVE_DISPATCH_UNCONFIRMED")
            f.repo.place_original = Mock()
            with patch("quality_platform.d4_recovery_control.mtls_post", return_value={"envelope": f.envelope(body)}):
                self.assert_denied(lambda: f.repo._resolve_locked("3" * 64, f.payload), "D4_MANAGEMENT_PROOF_UNRESOLVED")
            f.repo.place_original.assert_not_called()
            self.assertIsNone(db.state["resolution"])
            self.assertTrue(db.state["lock"])

    def test_normal_and_management_routes_do_not_share_execution_entry_points(self):
        with patch("quality_platform.d4_recovery_control.D4RecoveryRepository", return_value=Mock()):
            from quality_platform.d4_recovery_control import create_app
            app = create_app({})
        self.assertEqual({route.path for route in app.routes}, {"/management/resolve", "/management/report", "/shutdown"})
        self.assertFalse(hasattr(app.state, "deadline_stop"))

    def test_pending_report_exposes_current_cas_without_claiming_signature_evidence_or_closeout(self):
        with temporary() as folder:
            f = Fixture(folder); repo, m = f.repo, f.m
            db = RowFixture(f)
            queries = []
            class ReadCursor:
                def execute(cur, query, args=()):
                    queries.append(query); cur.one = None; cur.many = []
                    if query.startswith("SET TRANSACTION"):
                        pass
                    elif query.startswith("SELECT * FROM d2.d4_resolutions") or query.startswith("SELECT * FROM d2.observation_index"):
                        pass
                    elif query.startswith("SELECT * FROM d2.target_locks"):
                        cur.one = {"run_id":m["run_id"],"quarantined":True}
                    elif query.startswith("SELECT * FROM d2.reservations"):
                        cur.many = [{"settled":False} for _ in range(10)]
                    else:
                        raise AssertionError(query)
                    return cur
                def fetchone(cur):return cur.one
                def fetchall(cur):return cur.many
            @contextmanager
            def connect():yield ReadCursor()
            repo.connect = connect
            repo.readonly_original = Mock(return_value=(m,f.original,f.unknown,{},f.source,f.management))
            repo.get = Mock(return_value=db.state["run"])
            with patch.object(repo.store,"verify") as evidence:
                status = repo.report("3"*64,m["run_id"])
            evidence.assert_not_called()
            self.assertEqual(status["row_version"],5)
            self.assertEqual(status["execution_state"],"execution_unknown")
            self.assertEqual(status["cleanup_state"],"cleanup_failed")
            self.assertTrue(status["responsibility_retained"])
            self.assertFalse(status["cleanup_confirmed"])
            self.assertFalse(status["resolution_signature_verified"])
            self.assertFalse(status["original_evidence_verified"])
            self.assertFalse(status["management_proof_verified"])
            self.assertIsNone(status["observation_id"])
            self.assertIsNone(status["resolution_digest"])
            self.assertIsNone(status["pending_management_request"])
            self.assertTrue(all(q.startswith(("SET TRANSACTION", "SELECT ")) and "FOR UPDATE" not in q for q in queries))

    def test_commit_core_uses_real_factories_and_legal_three_children_then_operation_mirror(self):
        with temporary() as folder:
            f = getattr(self, "factory_fixture", Fixture)(folder); repo, m = f.repo, f.m
            ws, scope = m["workspace_id"], m["scope_id"]
            run = core("Run", "orchestrator", ws, scope, run_id=m["run_id"], assessment_id=uid(), plan_spec_id=uid(), compiled_plan_ref=uid(), binding_set_ref=uid(), idempotency_key="original", deadline_at=m["deadline_at"])
            task = core("Task", "orchestrator", ws, scope, task_id=m["task_id"], run_id=m["run_id"], plan_spec_id=run["plan_spec_id"], check_spec_id=uid(), graph_node_key="pytest", deadline_at=m["deadline_at"])
            task["active_attempt_id"] = m["attempt_id"]
            attempt = core("Attempt", "orchestrator", ws, scope, attempt_id=m["attempt_id"], task_id=m["task_id"], attempt_no=1, operation_id=m["operation_id"], deadline_at=m["deadline_at"])
            operation = core("ExecutionOperation", "supervisor", ws, scope, operation_id=m["operation_id"], attempt_id=m["attempt_id"], backend_binding_ref=uid(), manifest_ref=uid(), manifest_digest=digest(m), execution_state="execution_unknown")
            for body in (run, task, attempt):
                body.update(execution_state="execution_unknown", cleanup_state="pending" if f.case.get("proof_kind") == STOPPED_REMOVED else "cleanup_failed", row_version=5)
            operation["row_version"] = 3
            records = {("Run", m["run_id"]):run, ("Task", m["task_id"]):task, ("Attempt", m["attempt_id"]):attempt, ("ExecutionOperation", m["operation_id"]):operation}
            events = []; links = []; observation_ids = []
            class Cursor:
                rowcount = 0
                many = []
                def execute(cur, query, args=()):
                    cur.rowcount = 0; cur.many = []
                    if query.startswith("UPDATE d2.entities"):
                        if records[(args[2],args[3])]["row_version"] == args[4]:
                            records[(args[2],args[3])] = deepcopy(args[0].obj); cur.rowcount = 1
                    elif query.startswith("INSERT INTO d2.events"):
                        events.append((args[1],args[3],args[4]))
                    elif query.startswith("SELECT body FROM d2.entities WHERE kind='Task'"):
                        cur.many = [{"body": deepcopy(records[("Task",m["task_id"])])}]
                    elif query.startswith("SELECT body FROM d2.entities WHERE kind='Attempt'"):
                        cur.many = [{"body": deepcopy(records[("Attempt",m["attempt_id"])])}]
                    elif query.startswith("INSERT INTO d2.observation_index"):
                        observation_ids.append(args[1])
                    elif query.startswith("INSERT INTO d2.entity_links"):
                        links.append(args)
                    else:
                        raise AssertionError(query)
                    return cur
                def fetchall(cur):return cur.many
            cursor = Cursor()
            repo.get = lambda c, kind, identifier, *scope_args, **kw: deepcopy(records[(kind,identifier)])
            def support(c, kind, ws, scope, body, **kw):
                identifier = uid(); records[(kind,identifier)] = {"workspace_id":ws,"scope_id":scope,"id":identifier,**deepcopy(body)};return identifier
            def insert(c, kind, owner, ws, scope, **values):
                body = core(kind,owner,ws,scope,**values)
                from quality_platform.d2_contract import OBJECTS
                records[(kind,body[OBJECTS[kind]["primary_key"][0]])] = deepcopy(body)
                return body
            repo.support, repo.insert = support, insert
            fnd = {"supervisor_id":uid(), "revisions":{name:{"id":uid()} for name in ("retention","observation_schema")}}
            proofref = {"schema":"d4-management-proof-reference/v1","manifest_ref":m["operation_id"]+"/proof-manifest.json","manifest_sha256":"7"*64}
            proof = deepcopy(f.body)
            resolution = {"digest":digest(f.envelope()),"seq":11}
            stopped = f.case.get("proof_kind") == STOPPED_REMOVED
            files = deepcopy(f.original["intake"]["files"]) if stopped else [{"path":m["task_id"]+"/observation.json","size_bytes":2,"sha256":"8"*64}]
            report = json.loads(f.raws["intake/observation.json"]) if stopped else {"checks":[],"coverage":{"nodes":{"started":0}}}
            original_before = deepcopy(f.original)
            result = repo.commit_core(cursor,m,f.original,f.unknown,fnd,report,{"manifest_ref":"evidence/"+m["run_id"]+"/manifest.json","manifest_sha256":"9"*64},{"files":files},resolution,proof,proofref,"error","EXU_error",None,{"initial_expected_version":5,"commit_expected_version":5,"cancel_event_versions":[]})
            self.assertEqual(result["payload"]["report"],report)
            self.assertEqual(result["payload"]["cleanup"],original_before["cleanup"])
            self.assertEqual(result["occurred_at"],original_before["received_at"])
            self.assertEqual(f.original,original_before)
            for kind,key in (("Run","run_id"),("Task","task_id"),("Attempt","attempt_id"),("ExecutionOperation","operation_id")):
                self.assertEqual(records[(kind,m[key])]["execution_state"],"error")
                if kind!="ExecutionOperation":self.assertEqual(records[(kind,m[key])]["cleanup_state"],"cleaned")
            self.assertEqual(len(observation_ids),1)
            self.assertEqual(len(links),1)
            self.assertEqual([kind for kind,ver,edge in events if edge=="EXU_error"],["Attempt","Task","Run"])
            completion = records[("CompletionManifestKey", records[("Attempt",m["attempt_id"])]["completion_manifest_ref"])]
            self.assertEqual(completion["original_cleanup"],original_before["cleanup"])
            self.assertEqual(completion["cleanup"],proof["cleanup"])
            self.assertEqual(completion["management_resolution"]["proof_reference"],proofref)
            self.assertIsNone(result["payload"]["formal_verdict"])
            if stopped:
                self.assertEqual(report["checks"], [])
                self.assertEqual(report["coverage"]["nodes"]["started"], 1)
                self.assertEqual(len(completion["required_artifact_ids"]), 5)
                xml = next(identifier for identifier in completion["required_artifact_ids"]
                           if records[("ObjectVersionKey", records[("Artifact",identifier)]["object_version_ref"])]["relative_path"].endswith("/junit.xml"))
                self.assertEqual(records[("Artifact",xml)]["media_type"], "application/xml")


def stopped_fixture_bytes():
    path = Path(__file__).resolve().parent / "fixtures/d4_stopped_control.json"
    fixture = json.loads(path.read_bytes())
    if fixture["schema"] != "d4-stopped-original-component-fixture/v1":
        raise AssertionError("the source-identified original fixture is required")
    result = {}
    for name, row in fixture["files"].items():
        raw = base64.b64decode(row["bytes_base64"], validate=True)
        if len(raw) != row["size_bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise AssertionError("original component fixture bytes changed")
        result[name] = raw
    return result


class StoppedFixture(Fixture):
    """Actual original bytes, with a separate generated NEW proof signing key.

    This fixture never pretends the test key signed the original unknown, and
    the DB adapter is a component boundary rather than a PostgreSQL emulator.
    """
    def __init__(self, root):
        super().__init__(root)
        self.raws = stopped_fixture_bytes()
        self.m = json.loads(self.raws["manifest.json"])
        self.original_envelope = json.loads(self.raws["unknown.json"])
        self.original = deepcopy(self.original_envelope["body"])
        self.journal = json.loads(self.raws["journal.json"])
        registered = self.journal["resources"][0]
        self.action = self.original["actions"][0]["action_id"]
        self.source = {"execution_platform_version": self.m["execution_platform_version"], "execution_baseline_sha256": self.m["execution_baseline_sha256"]}
        self.management = {"management_platform_version": "0.4.0rc5", "management_baseline_sha256": "b" * 64}
        self.unknown = {"envelope": deepcopy(self.original_envelope), "digest": digest(self.original_envelope)}
        self.payload = {"run_id": self.m["run_id"], "unknown_digest": self.unknown["digest"], "expected_version": 5, "idempotency_key": "stopped-component-once"}
        def bound(name, with_digest=False):
            raw = self.raws[name]; p = self.root / ("source-" + name); p.write_bytes(raw)
            return {"path": str(p), "sha256": hashlib.sha256(raw).hexdigest(), **({"digest": digest(json.loads(raw))} if with_digest else {})}
        original_platform = next(item["source"] for item in registered["handle"]["binding"]["mounts"] if item["target"] == "/platform")
        self.case = {"schema": "d4-stopped-removed-case/v1", "proof_kind": STOPPED_REMOVED, "approval": bound("approval.json"),
            "source_release": {"platform_root": original_platform, "baseline_path": str(self.root / "original-baseline.json"),
                               "baseline_sha256": self.source["execution_baseline_sha256"], "version": self.source["execution_platform_version"]},
            "original": {"manifest": bound("manifest.json", True), "unknown": bound("unknown.json", True), "journal": bound("journal.json")},
            "original_supervisor": {"runs_root": str(PurePosixPath(registered["output"]).parents[4]), "source_root": self.m["source_root"]},
            "bindings": {key: self.m[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")},
            "container": {key: registered["handle"][key] for key in ("container_id", "name", "created_at")},
            "original_intake_root": str(self.repo.intake_root / self.m["scope_id"] / self.m["run_id"] / self.m["operation_id"])}
        self.case["bindings"]["action_id"] = self.action
        self.case["container"]["image_id"] = self.m["environment"]["image_digest"]
        self.repo.case = self.case
        self.repo.settings["mode"] = STOPPED_MODE
        self.directory = self.repo.supervisor_proof_root / self.m["operation_id"]
        self.directory.mkdir()
        self.files = {}
        for name in sorted(STOPPED_PROOF_FILES):
            raw = self.raws[name] if name in self.raws else canonical({"component_current_fact": name}) + b"\n"
            (self.directory / name).write_bytes(raw); self.files[name] = raw
        now = datetime.now(timezone.utc).isoformat()
        resource = self.original["resources"][0]
        current = {"container_id_absent": True, "container_name_absent": True,
            "original_processes": deepcopy(resource["final"]["original_processes"]),
            "cgroup": {"path": registered["proof"]["cgroup"], "exists": False, "populated": None, "active_processes": []},
            "listener": {"applicable": False, "original": None, "original_cleanup_listener_absent": True, "current_probe": "not_applicable_none_pytest"},
            "observed_at": now}
        proof_resource = {key: deepcopy(resource[key]) for key in ("action_key", "action_id", "container_id", "created_at", "image_id", "initial")}
        proof_resource.update(original_final=deepcopy(resource["final"]), current=current)
        self.body = {"schema": "d4-stopped-removed-proof/v1", "proof_kind": STOPPED_REMOVED, "subject": {key: self.m[key] for key in BINDINGS},
            **{key: self.case["bindings"][key] for key in ("run_id", "operation_id", "action_id")},
            "unknown_digest": self.unknown["digest"], "manifest_digest": digest(self.m), "request_digest": digest(self.payload),
            "source_execution_platform_version": self.source["execution_platform_version"], "source_execution_baseline_sha256": self.source["execution_baseline_sha256"],
            **self.management, "approval_sha256": self.case["approval"]["sha256"], "case_sha256": self.repo.case_sha256,
            "original_received_at": self.original["received_at"], "observed_at": now, "new_business_actions": 0,
            "container": deepcopy(self.case["container"]), "status": "resolved", "error": None,
            "stopped_removed": {"journal_sha256": self.case["original"]["journal"]["sha256"], "original_receipt_sha256": self.case["original"]["unknown"]["sha256"],
                "original_cleanup_confirmed": True, "initial_proof_sha256": digest(registered["proof"]), "first_stop_diagnostics": "not_recorded_in_original",
                "resources": [proof_resource], "intake_files": deepcopy(self.original["intake"]["files"])},
            "cleanup": {"attempts": [{"action": "component_read_only_original_identities_absent", "confirmed": True}], "confirmed": True},
            "files": [{"path": name, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in sorted(self.files.items())]}


class D4StoppedRecoveryControlTests(unittest.TestCase):
    assert_denied = D4RecoveryControlTests.assert_denied

    def test_each_management_mode_has_only_its_fixed_private_listener(self):
        validate_listener({"mode": MODE, "host": "127.0.0.1", "port": 18555})
        validate_listener({"mode": STOPPED_MODE, "host": "127.0.0.1", "port": 18557})
        for mode, host, port in ((MODE, "127.0.0.1", 18557), (STOPPED_MODE, "127.0.0.1", 18555),
                                 (STOPPED_MODE, "0.0.0.0", 18557), (STOPPED_MODE, "127.0.0.1", 18553),
                                 (STOPPED_MODE, "127.0.0.1", True), ("other", "127.0.0.1", 18557)):
            self.assert_denied(lambda: validate_listener({"mode": mode, "host": host, "port": port}), "D4_MANAGEMENT_LISTENER_DENIED")

    def test_started_case_uses_real_core_factories_for_five_artifacts_without_filling_observation_checks(self):
        self.factory_fixture = StoppedFixture
        D4RecoveryControlTests.test_commit_core_uses_real_factories_and_legal_three_children_then_operation_mirror(self)

    def test_actual_signed_original_case_accepts_started_removed_but_never_started_profile_rejects_it(self):
        with temporary() as folder:
            f = StoppedFixture(folder)
            public = f.root / "original-public.pem"; public.write_bytes(f.raws["receipt-public.pem"])
            path = f.root / "stopped-case.json"; raw = canonical(f.case) + b"\n"; path.write_bytes(raw)
            settings = {"mode": STOPPED_MODE, "profile": PROFILE, "case_path": str(path), "case_sha256": hashlib.sha256(raw).hexdigest(),
                "source_platform_root": f.case["source_release"]["platform_root"], "source_baseline_path": f.case["source_release"]["baseline_path"], "receipt_public_key": str(public)}
            self.assertEqual(load_case(settings), f.case)
            self.assert_denied(lambda: load_case({**settings, "mode": MODE}), "D4_MANAGEMENT_CASE_INVALID")
            changed = deepcopy(f.case); changed.pop("proof_kind"); changed["schema"] = "d4-created-never-started-case/v1"; changed.pop("original_intake_root")
            raw = canonical(changed); path.write_bytes(raw)
            self.assert_denied(lambda: load_case({**settings, "mode": MODE, "case_sha256": hashlib.sha256(raw).hexdigest()}), "D4_MANAGEMENT_NEVER_STARTED_JOURNAL_REQUIRED")

    def test_original_full_command_binding_and_initial_os_proof_cannot_be_replaced_by_removed_boolean(self):
        with temporary() as folder:
            f = StoppedFixture(folder)
            self.assertEqual(stopped_original(f.case, f.m, f.original, f.journal), f.journal["resources"][0])
            for mutate in (lambda j: j["resources"][0].update(proof=None), lambda j: j["dispatches"][0].update(start_attempted=False),
                           lambda j: j["resources"].append(deepcopy(j["resources"][0])),
                           lambda j: j["resources"][0]["handle"]["binding"].update(command_sha256="0" * 64)):
                journal = deepcopy(f.journal); mutate(journal)
                with self.subTest(mutate=mutate), self.assertRaises(D2Error):stopped_original(f.case, f.m, f.original, journal)
            body = deepcopy(f.original); body["cleanup"]["confirmed"] = False
            self.assert_denied(lambda: stopped_original(f.case, f.m, body, f.journal), "D4_MANAGEMENT_ORIGINAL_CLEANUP_REQUIRED")

    def test_new_signed_proof_has_twelve_read_only_files_and_preserves_original_diagnostic_gap(self):
        with temporary() as folder:
            f = StoppedFixture(folder)
            self.assertEqual(f.repo.validate_proof(f.envelope(), f.m, f.original, f.payload), f.body)
            self.assertEqual({x["path"] for x in f.body["files"]}, STOPPED_PROOF_FILES)
            self.assertFalse(any("remove" in name or "dispatch" in name for name in STOPPED_PROOF_FILES))
            body = deepcopy(f.body); body["stopped_removed"]["first_stop_diagnostics"] = "reconstructed_success"
            self.assert_denied(lambda: f.repo.validate_proof(f.envelope(body), f.m, f.original, f.payload), "D4_MANAGEMENT_STOPPED_PROOF_BINDING_INVALID")
            body = deepcopy(f.body); body["files"][0]["sha256"] = "0" * 64
            self.assert_denied(lambda: f.repo.validate_proof(f.envelope(body), f.m, f.original, f.payload), "D4_MANAGEMENT_PROOF_ORIGINAL_BYTES_INVALID")

    def test_reused_pid_live_cgroup_changed_original_and_fabricated_listener_probe_are_rejected(self):
        with temporary() as folder:
            f = StoppedFixture(folder)
            for mutate in (lambda c: c.update(container_name_absent=False),
                           lambda c: c["original_processes"][0].update(end="reused"),
                           lambda c: c["original_processes"][0].update(starttime=1),
                           lambda c: c["cgroup"].update(exists=True, populated=1),
                           lambda c: c["cgroup"].update(active_processes=[{"pid": 2}]),
                           lambda c: c["listener"].update(current_probe="fabricated_current_netns_query")):
                body = deepcopy(f.body); mutate(body["stopped_removed"]["resources"][0]["current"])
                with self.subTest(mutate=mutate), self.assertRaises(D2Error):f.repo.validate_proof(f.envelope(body), f.m, f.original, f.payload)
            body = deepcopy(f.body); body["stopped_removed"]["resources"][0]["original_final"]["exit_code"] = 0
            self.assert_denied(lambda: f.repo.validate_proof(f.envelope(body), f.m, f.original, f.payload), "D4_MANAGEMENT_STOPPED_PROOF_BINDING_INVALID")

    def phases(self, f):
        db, repo, m = RowFixture(f), f.repo, f.m
        db.state["run"]["cleanup_state"] = "pending"
        repo.connect = db.connect
        repo.principal = Mock(return_value=(m["workspace_id"], m["scope_id"]))
        repo.bound_original = Mock(side_effect=lambda c, fp: (deepcopy(m), deepcopy(f.original), deepcopy(f.unknown), {}, deepcopy(f.source), deepcopy(f.management)))
        repo.get = Mock(side_effect=lambda c, kind, identifier, ws, scope, **kw: deepcopy(db.state["run"]))
        repo.require_liability = Mock(return_value=[{"run_id": m["run_id"], "workspace_id": m["workspace_id"], "scope_id": m["scope_id"], "level": level,
            "account_id": account, "unit": unit, "amount": int(unit == "start_unit"), "used": int(unit == "start_unit"), "settled": False}
            for level, account in budget_accounts(m, db.state["run"]).items() for unit in ("start_unit", "http_request_unit")])
        files = {m["task_id"] + "/" + name[len("intake/"):]: raw for name, raw in f.raws.items() if name.startswith("intake/")}
        for name, raw in files.items():
            p = repo.intake_root / m["scope_id"] / m["run_id"] / m["operation_id"] / name
            p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(raw)
        def core_boundary(c, manifest, original, unknown, foundation, observation, reference, verification, resolution, proof, proof_ref, outcome, edge, cancel, rebase):
            # The real shared core factory/three-child transaction is covered
            # above. Here the real transition/CAS plus immutable original data
            # are exercised across proof, placement, rollback and replay.
            self.assertEqual(observation["checks"], [])
            self.assertEqual(observation["coverage"]["pytest"], {"records": None, "failures": None, "errors": None, "skipped": None})
            self.assertNotEqual(outcome, "completed")
            db.state["observation"] = deepcopy(observation)
            return repo.update(c, "Run", deepcopy(db.state["run"]), edge, rebase, execution_state=outcome, ended_at=proof["observed_at"])
        repo.commit_core = Mock(side_effect=core_boundary)
        repo.report = Mock(side_effect=lambda fp, run_id: {"run_id": run_id, "execution_outcome": db.state["run"]["execution_state"],
            "responsibility_retained": not (db.state["resolution"] and db.state["settled"] and not db.state["lock"])})
        return db, files

    def test_cancel_rebase_then_commit_and_replay_keeps_original_five_files_and_one_resolution(self):
        with temporary() as folder:
            f = StoppedFixture(folder); db, files = self.phases(f); before = deepcopy(f.original)
            calls = []
            def readonly_producer(url, route, request, *tls):
                self.assertEqual(route, "/management/resolve"); self.assertEqual(request, f.payload)
                calls.append(digest(request))
                cancel = cancellation(f.m)
                db.state["cancel"] = cancel; db.state["events"] = cancel_events(cancel, f.m["deadline_at"])
                db.state["run"].update(row_version=7, execution_state="cancel_requested")
                return {"envelope": f.envelope()}
            with patch("quality_platform.d4_recovery_control.mtls_post", side_effect=readonly_producer):
                result = f.repo._resolve_locked("3" * 64, f.payload)
                replay = f.repo._resolve_locked("3" * 64, f.payload)
            self.assertFalse(result["responsibility_retained"]); self.assertTrue(replay["replayed"])
            self.assertEqual(db.state["run"]["execution_state"], "cancelled")
            self.assertEqual(db.state["run"]["row_version"], 8)
            self.assertEqual(len(calls), 1); self.assertEqual(f.repo.commit_core.call_count, 1)
            self.assertEqual(sum(q.startswith("INSERT INTO d2.d4_resolutions") for q in db.writes), 1)
            self.assertEqual(f.original, before)
            for name, raw in files.items():self.assertEqual((f.repo.store.final / f.m["run_id"] / name).read_bytes(), raw)
            self.assertFalse(any("INSERT INTO d2.receipts" in q or "INSERT INTO d2.d3_progress" in q or "UPDATE d2.d4_unknowns" in q or "INSERT INTO d2.d4_actions" in q for q in db.writes))

    def test_no_cancel_uses_error_even_when_original_junit_is_one_pass(self):
        with temporary() as folder:
            f = StoppedFixture(folder); db, _ = self.phases(f)
            from quality_platform.d4_junit import parse_junit_xml
            self.assertEqual(parse_junit_xml(f.raws["intake/pytest/junit.xml"])["counts"]["passed"], 1)
            with patch("quality_platform.d4_recovery_control.mtls_post", return_value={"envelope": f.envelope()}):
                result = f.repo._resolve_locked("3" * 64, f.payload)
            self.assertEqual(result["execution_outcome"], "error")
            self.assertEqual(db.state["observation"]["checks"], [])

    def test_final_core_failure_rolls_back_resolution_and_keeps_reservation_and_target_lock(self):
        with temporary() as folder:
            f = StoppedFixture(folder); db, files = self.phases(f)
            f.repo.commit_core.side_effect = RuntimeError("injected final transaction failure")
            with patch("quality_platform.d4_recovery_control.mtls_post", return_value={"envelope": f.envelope()}):
                with self.assertRaisesRegex(RuntimeError, "final transaction failure"):f.repo._resolve_locked("3" * 64, f.payload)
            self.assertIsNone(db.state["resolution"]); self.assertTrue(db.state["lock"]); self.assertFalse(db.state["settled"])
            self.assertEqual(db.state["run"]["execution_state"], "execution_unknown")
            for name, raw in files.items():self.assertEqual((f.repo.store.final / f.m["run_id"] / name).read_bytes(), raw)

    def test_missing_or_tampered_original_junit_cannot_place_or_release(self):
        with temporary() as folder:
            f = StoppedFixture(folder); db, files = self.phases(f)
            path = f.repo.intake_root / f.m["scope_id"] / f.m["run_id"] / f.m["operation_id"] / f.m["task_id"] / "pytest/junit.xml"
            path.write_bytes(b"changed original")
            f.repo.place_original = Mock()
            with patch("quality_platform.d4_recovery_control.mtls_post", return_value={"envelope": f.envelope()}):
                with self.assertRaises(D2Error):f.repo._resolve_locked("3" * 64, f.payload)
            f.repo.place_original.assert_not_called(); self.assertIsNone(db.state["resolution"]); self.assertTrue(db.state["lock"])

    def test_pending_started_report_discloses_actual_cancel_cas_without_claiming_formal_checks_or_proof(self):
        with temporary() as folder:
            f = StoppedFixture(folder); repo, m = f.repo, f.m
            row = RowFixture(f).state["run"]; row.update(row_version=7, execution_state="cancel_requested", cleanup_state="pending")
            queries = []
            class ReadCursor:
                def execute(cur, query, args=()):
                    queries.append(query); cur.one = None; cur.many = []
                    if query.startswith("SET TRANSACTION") or query.startswith("SELECT * FROM d2.d4_resolutions") or query.startswith("SELECT * FROM d2.observation_index"):pass
                    elif query.startswith("SELECT * FROM d2.target_locks"):cur.one = {"run_id": m["run_id"], "quarantined": True}
                    elif query.startswith("SELECT * FROM d2.reservations"):cur.many = [{"settled": False} for _ in range(10)]
                    else:raise AssertionError(query)
                    return cur
                def fetchone(cur):return cur.one
                def fetchall(cur):return cur.many
            @contextmanager
            def connect():yield ReadCursor()
            repo.connect = connect
            repo.readonly_original = Mock(return_value=(m, f.original, f.unknown, {}, f.source, f.management))
            repo.get = Mock(return_value=row)
            result = repo.report("3" * 64, m["run_id"])
            self.assertEqual(result["schema"], "d4-stopped-removed-management-report/v1")
            self.assertEqual(result["proof_kind"], STOPPED_REMOVED)
            self.assertEqual((result["row_version"], result["execution_state"], result["cleanup_state"]), (7, "cancel_requested", "pending"))
            self.assertTrue(result["responsibility_retained"])
            self.assertFalse(result["cleanup_confirmed"])
            self.assertIsNone(result["resolution_envelope"]); self.assertIsNone(result["observation_id"])
            self.assertTrue(all(query.startswith(("SET TRANSACTION", "SELECT ")) and "FOR UPDATE" not in query for query in queries))


if __name__ == "__main__":
    unittest.main()
