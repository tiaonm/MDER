# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Real PG core-contract checks; all DB fixtures roll back, source requests zero.

One actual analysis child is supervised with source admission denied. Its new
engineer-only evidence is retained; it is not a production security result.
"""
from __future__ import annotations
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch
import uuid

import psycopg

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console.execution_core import D12Repository, ExecutionManager, PROFILE
from product_console.execution_adapter import run_worker
from product_console.plans import PlanRepository
from product_console.server import CAPABILITIES
from product_console.store import Store, StoreError, canonical
from verification.d11_lifecycle_checks import snapshots


def native_snapshot(store):
    with store.connect() as db:
        result = {}
        for table in ("entities", "links", "events", "commands", "controller", "operations", "locks", "budgets", "actions", "outbox"):
            rows = db.execute("SELECT to_jsonb(t) AS body FROM d12_core." + table + " t").fetchall()
            values = sorted((row["body"] for row in rows), key=canonical)
            result[table] = {"count": len(values), "sha256": sha256(canonical(values).encode()).hexdigest()}
        return result


def main():
    wall = time.monotonic()
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    folder = ROOT / "runtime/d12/core-checks" / batch
    folder.mkdir(parents=True, exist_ok=False)
    result = {"schema": "d12-core-repository-checks/v1", "batch": batch, "passed": False, "checks": [],
              "new_source_requests": 0, "target_access_count": 0, "database_fixture_policy": "entire engineering transaction rolled back",
              "native_execution_observation_limit": "real owned Python child, all source actions denied; no production security result"}
    connection = None

    def check(name, condition):
        result["checks"].append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    def rejects(name, action, code, status=None):
        try:
            action()
        except StoreError as exc:
            check(name, exc.code == code and (status is None or exc.status == status))
        else:
            check(name, False)

    def sql_rejects(name, action, kind):
        try:
            with connection.transaction():
                action()
        except kind:
            check(name, True)
        else:
            check(name, False)

    key = lambda: str(uuid.uuid4())
    try:
        base = Store.from_root(ROOT, "D12 rollback-only core engineering")
        before = {"product": snapshots(base), "native": native_snapshot(base)}
        result["before"] = before
        connection = base.connect()

        class RollbackStore(Store):
            @contextmanager
            def connect(self):
                with connection.transaction():
                    yield connection

        store = RollbackStore(base.connection, "engineering-d12-core-" + uuid.uuid4().hex, base.actor)
        repo = D12Repository(store, ROOT)
        plans = PlanRepository(store, CAPABILITIES)
        target = repo.catalog()[0]
        check("fixed_catalog_has_real_165_component_input", target["component_count"] == 165 and target["eligible_component_count"] == 150 and target["unknown_component_count"] == 15)
        check("unchanged_core_contract_and_validator_digests_bound", len(repo.contract_hashes) == 6)
        subject = store.create_subject({"kind": "asset_group", "name": "D12回滚工程资产（非执行目标）", "revision": target["source_snapshot"], "target": target["target_ref"], "profile": PROFILE, "identity_ref": "", "notes": "仅回滚仓储与拒绝网络的本机监督检查。"}, key())
        plan_body = {"subject_id": subject["id"], "kind": "security", "title": "D12回滚工程计划", "purpose": "核原生核心与状态屏障", "scope": "固定清单／只在本测试拒绝源动作", "exclusions": "目标服务与利用性检查", "constraints": "所有DB fixture回滚", "checks": [{"id": "dependencies", "capability_id": "d6-dependencies", "selection_reason": "既有方法接线", "target": target["target_ref"], "expected": "来源原件及收尾可核", "expected_source": "具名工程判据", "evidence_required": ["本次原件"], "unknowns": ""}]}
        plan = plans.create(plan_body, key())
        payload = {"subject_id": subject["id"], "expected_subject_version": 1, "plan_id": plan["plan"]["id"], "plan_revision": 1,
                   "plan_body_sha256": plan["revision"]["body_sha256"], "check_id": "dependencies", "target_key": target["target_key"]}
        command_key = key()
        created = repo.admit(payload, command_key)
        run_id = created["run_id"]
        result["engineering_run_id"] = run_id
        check("genuine_core_Run_Task_Attempt_Scope_snapshot_and_security_plan", created["run"]["run_id"] == run_id and created["task"]["run_id"] == run_id and created["attempt"]["task_id"] == created["task_id"] and created["scope"]["scope_kind"] == "asset_group" and created["target_snapshot"]["snapshot_body"]["input_sha256"] == target["input_sha256"] and created["plan_spec"]["kind"] == "security")
        check("core_rows_validate_original_exact_fields_and_owners", all(repo.contract.validate(kind, created[name], owner) for kind, name, owner in (("Run", "run", "orchestrator"), ("Task", "task", "orchestrator"), ("Attempt", "attempt", "orchestrator"), ("Scope", "scope", "scope_service"), ("TargetSnapshot", "target_snapshot", "target_service"))))
        check("initial_execution_has_no_fake_observation_or_formal_verdict", created["observation"] is None and created["formal_verdict"] is None and created["execution_state"] == "preparing")
        check("five_level_start_and_source_budget_reservations", len(created["budgets"]) == 10 and {row["level"] for row in created["budgets"]} == {"Task", "Run", "Assessment", "Scope", "Workspace"})
        initial_post_refs = [("Attempt", created["attempt_id"], "active_grant_id", created["attempt"]["active_grant_id"]),
                             ("Attempt", created["attempt_id"], "job_lease_ref", created["attempt"]["job_lease_ref"]),
                             ("Task", created["task_id"], "active_attempt_id", created["task"]["active_attempt_id"])]
        for kind, object_id, field, target_id in initial_post_refs:
            row = connection.execute("SELECT target_id::text,scope_id::text,target_scope_id::text FROM d12_core.links WHERE kind=%s AND id=%s AND field=%s", (kind, object_id, field)).fetchone()
            check("RC2_postfill_link_" + kind + "_" + field, row is not None and row["target_id"] == target_id and row["scope_id"] == row["target_scope_id"] == created["scope"]["scope_id"])
        from product_console import __version__
        versions = connection.execute("SELECT body->>'version' AS version FROM d12_core.entities WHERE workspace_id=%s AND scope_id=%s AND kind='RegisteredRevisionKey'", (repo.workspace_id, created["scope"]["scope_id"])).fetchall()
        check("RC2_definition_versions_use_current_product_version", len(versions) == 5 and all(row["version"] == __version__ for row in versions))
        for reserved_field in ("id", "workspace_id", "scope_id", "kind", "revision", "namespace", "digest"):
            rejects("RC2_support_rejects_reserved_" + reserved_field, lambda name=reserved_field: repo._support(connection, "ObjectVersionKey", created["scope"]["scope_id"], {name: "override"}, owner="evidence_service"), "NATIVE_SUPPORT_IDENTITY_FIELDS")
        with connection.transaction(force_rollback=True):
            fresh_task = repo._insert(connection, "Task", "orchestrator", created["scope"]["scope_id"], run_id=run_id, plan_spec_id=created["plan_spec"]["plan_spec_id"], check_spec_id=created["task"]["check_spec_id"], graph_node_key="wrong-parent-check", deadline_at=created["deadline_at"])
            rejects("RC2_postfill_rejects_Attempt_of_other_Task", lambda: repo._update(connection, "Task", fresh_task, "EXQ_preparing", {"fixture": "wrong-parent"}, execution_state="preparing", active_attempt_id=created["attempt_id"]), "NATIVE_REFERENCE_PARENT", 409)
            check("RC2_parent_rejection_does_not_advance_CAS", repo._entity(connection, "Task", fresh_task["task_id"])["row_version"] == fresh_task["row_version"] and connection.execute("SELECT count(*) AS n FROM d12_core.links WHERE kind='Task' AND id=%s AND field='active_attempt_id'", (fresh_task["task_id"],)).fetchone()["n"] == 0)
            wrong_completion = repo._support(connection, "CompletionManifestKey", created["scope"]["scope_id"], {"attempt_id": str(uuid.uuid4()), "operation_id": created["operation_id"]}, owner="evidence_service")
            rejects("RC2_postfill_rejects_completion_of_other_Attempt", lambda: repo._update(connection, "Attempt", created["attempt"], "EXP_error", {"fixture": "wrong-completion"}, execution_state="error", ended_at=datetime.now(timezone.utc).isoformat(), completion_manifest_ref=wrong_completion), "NATIVE_REFERENCE_PARENT", 409)
            wrong_scope_completion = repo._support(connection, "CompletionManifestKey", str(uuid.uuid4()), {"attempt_id": created["attempt_id"], "operation_id": created["operation_id"]}, owner="evidence_service")
            rejects("RC2_postfill_rejects_reference_from_other_Scope", lambda: repo._update(connection, "Attempt", created["attempt"], "EXP_error", {"fixture": "wrong-scope"}, execution_state="error", ended_at=datetime.now(timezone.utc).isoformat(), completion_manifest_ref=wrong_scope_completion), "NATIVE_REFERENCE_NOT_FOUND", 404)
        # Reuse all metadata from the observed RC1 105-member failure bundle as
        # inputs to the NEW construction path. Original rows/bytes stay read-only;
        # every new Artifact in this regression is in a rolled-back savepoint.
        with connection.transaction(force_rollback=True):
            old_id = "4ea867a8-5a90-4293-b93a-0351fee14f5b"
            old = connection.execute("SELECT scope_id,files,receipt FROM d12_core.operations WHERE run_id=%s", (old_id,)).fetchone()
            check("RC2_regression_uses_all_105_actual_RC1_members", old is not None and len(old["files"]) == 105)
            old_artifacts = connection.execute("SELECT a.body AS artifact,v.body AS object_version FROM d12_core.entities a JOIN d12_core.entities v ON v.kind='ObjectVersionKey' AND v.id=(a.body->>'object_version_ref')::uuid WHERE a.kind='Artifact' AND a.scope_id=%s", (old["scope_id"],)).fetchall()
            old_by_file = {row["object_version"]["id"]: row["artifact"] for row in old_artifacts}
            scope = created["scope"]["scope_id"]
            retention = str(connection.execute("SELECT id FROM d12_core.entities WHERE workspace_id=%s AND scope_id=%s AND kind='RegisteredRevisionKey' AND body->>'definition_kind'='retention'", (repo.workspace_id, scope)).fetchone()["id"])
            provenance = repo._operation(connection, run_id)["manifest"]["provenance_ref"]
            translated = []
            for member in old["files"]:
                original_artifact = old_by_file[member["id"]]
                object_id = repo._object_version(connection, scope, old["receipt"]["receipt"]["evidence"]["relative_root"], member)
                object_body = repo._entity(connection, "ObjectVersionKey", object_id, scope=scope)
                upload = repo._support(connection, "UploadSessionKey", scope, {"regression_only": True}, owner="evidence_service")
                artifact = repo._insert(connection, "Artifact", "evidence_service", scope, artifact_state="committed", object_version_ref=object_id, upload_session_ref=upload, sha256=member["sha256"], size_bytes=member["size"], media_type="application/octet-stream", provenance_ref=provenance, retention_policy_ref=retention, committed_at=datetime.now(timezone.utc).isoformat())
                translated.append({"file_id": member["id"], "object_version_id": object_id, "body_id": object_body["id"], "body_file_id": object_body["file_id"], "sha256_equal": artifact["sha256"] == object_body["sha256"] == original_artifact["sha256"] == member["sha256"], "size_equal": artifact["size_bytes"] == object_body["size"] == original_artifact["size_bytes"] == member["size"]})
            check("RC2_all_105_ObjectVersionKeys_keep_UUID_and_separate_file_id", len(translated) == 105 and all(row["object_version_id"] == row["body_id"] and row["body_file_id"] == row["file_id"] and row["body_id"] != row["file_id"] for row in translated))
            check("RC2_all_105_actual_Artifact_hashes_and_sizes_preserved", all(row["sha256_equal"] and row["size_equal"] for row in translated))
            result["RC2_105_member_metadata_regression"] = {"source_run_id": old_id, "fixture_only": True, "new_source_requests": 0, "new_Artifact_rows_rolled_back": True, "members": translated}
        check("admit_idempotency_replays_same_real_run", repo.admit(payload, command_key)["run_id"] == run_id)
        rejects("changed_payload_same_command_key_rejected", lambda: repo.admit({**payload, "check_id": "other"}, command_key), "IDEMPOTENCY_CONFLICT", 409)
        rejects("single_active_profile_conflict_before_second_start", lambda: repo.admit(payload, key()), "NATIVE_PROFILE_BUSY", 409)
        rejects("caller_command_or_URL_fields_not_accepted", lambda: repo.admit({**payload, "command": "anything"}, key()), "NATIVE_RUN_FIELDS")
        rejects("arbitrary_target_key_not_accepted", lambda: repo.admit({**payload, "target_key": "https://example.invalid"}, key()), "NATIVE_TARGET_NOT_AVAILABLE")
        other = D12Repository(RollbackStore(base.connection, store.workspace + "-other", base.actor), ROOT)
        rejects("other_workspace_cannot_read_native_run", lambda: other.detail(run_id), "NATIVE_RUN_NOT_FOUND", 404)
        second_parent = D12Repository(store, ROOT)
        rejects("second_Manager_cannot_claim_original_parent_Run", lambda: second_parent.claim(run_id), "NATIVE_EXECUTOR_FENCED", 409)
        check("second_Manager_start_does_not_steal_unclaimed_Run", ExecutionManager(second_parent).start(run_id) is False and repo.detail(run_id)["row_version"] == created["row_version"])
        with connection.transaction(force_rollback=True):
            claimed = repo.claim(run_id)
            m = claimed["manifest"]
            check("first_claim_starts_one_Attempt_and_second_claim_does_not", claimed["claimed"] is True and repo.claim(run_id)["claimed"] is False)
            start_action = {"key": m["operation_id"] + ":tool-start", "kind": "tool_start", "stage": "positive", "host": None, "path": None, "method": None}
            first = repo.authorize_exchange(run_id, start_action, identity=m)
            check("same_start_action_never_executes_twice", first["execute"] is True and repo.authorize_exchange(run_id, start_action, identity=m)["execute"] is False)
            source_action = {"key": m["operation_id"] + ":q1", "kind": "osv_query", "stage": "positive", "host": "api.osv.dev", "path": "/v1/query", "method": "POST"}
            allowed = repo.authorize_exchange(run_id, source_action, identity=m)
            check("source_admission_consumes_all_five_accounts_without_network", allowed["execute"] and all(row["consumed"] == 1 for row in repo.detail(run_id)["budgets"] if row["unit"] == "http_request_unit"))
            rejects("source_URL_host_outside_OSV_denied", lambda: repo.authorize_exchange(run_id, {**source_action, "key": m["operation_id"] + ":bad", "host": "example.invalid"}, identity=m), "NATIVE_SOURCE_DENIED")
            rejects("wrong_generation_identity_rejected_in_state_transaction", lambda: repo.progress(run_id, {"phase": "running"}, identity={**m, "generation": m["generation"] + 1}), "NATIVE_IDENTITY_FENCED", 409)
            rejects("wrong_holder_identity_rejected_in_state_transaction", lambda: repo.progress(run_id, {"phase": "running"}, identity={**m, "holder_ref": str(uuid.uuid4())}), "NATIVE_IDENTITY_FENCED", 409)
            rejects("current_holder_wrong_CAS_rejected", lambda: repo.progress(run_id, {"phase": "running"}, identity=m, expected_version=1), "NATIVE_CAS_CONFLICT", 409)
            with connection.transaction(force_rollback=True):
                connection.execute("UPDATE d12_core.controller SET generation=generation+1 WHERE profile=%s", (PROFILE,))
                rejects("real_current_generation_row_fences_old_writer", lambda: repo.progress(run_id, {"phase": "running"}, identity=m), "NATIVE_GENERATION_FENCED", 409)
            with connection.transaction(force_rollback=True):
                connection.execute("UPDATE d12_core.controller SET holder_ref=%s WHERE profile=%s", (str(uuid.uuid4()), PROFILE))
                rejects("real_current_holder_row_fences_old_writer", lambda: repo.progress(run_id, {"phase": "running"}, identity=m), "NATIVE_GENERATION_FENCED", 409)
            sql_rejects("admitted_manifest_is_immutable_in_database", lambda: connection.execute("UPDATE d12_core.operations SET manifest=manifest || '{\"unapproved\":true}' WHERE run_id=%s", (run_id,)), psycopg.errors.RaiseException)
            sql_rejects("immutable_lease_cannot_be_rewritten", lambda: connection.execute("UPDATE d12_core.entities SET body=body || '{\"holder_ref\":\"wrong\"}',version=version+1 WHERE kind='JobLeaseKey' AND id=%s", (m["lease_ref"],)), psycopg.errors.RaiseException)
            cancelled = repo.cancel(run_id, key(), "engineering cancellation")
            check("cancel_is_request_not_false_terminal", cancelled["execution_state"] == "cancel_requested" and cancelled["cleanup_state"] == "pending")
            rejects("cancel_latch_prevents_new_source_action", lambda: repo.authorize_exchange(run_id, {**source_action, "key": m["operation_id"] + ":after-cancel"}, identity=m), "NATIVE_NOT_EXECUTABLE", 409)
            repo.progress(run_id, {"phase": "collecting"}, identity=m)
            check("cancelled_worker_final_collecting_progress_is_observation_only", repo.detail(run_id)["execution_state"] == "cancel_requested" and repo.detail(run_id)["progress"]["phase"] == "collecting")
            unknown = repo.mark_unknown(run_id, "rollback-only unknown fixture; no actual action")
            check("unknown_retains_lock_and_unsettled_budget", unknown["execution_state"] == "execution_unknown" and ExecutionManager(repo).has_active() and not any(row["settled"] for row in unknown["budgets"]))
            rejects("unknown_does_not_automatically_restart_or_release", lambda: repo.admit(payload, key()), "NATIVE_PROFILE_BUSY", 409)
        # The controlled state/unknown fixture was never committed. Now perform
        # one real analysis-child IPC path, with every OSV action refused.
        claimed = repo.claim(run_id)
        m = claimed["manifest"]
        source_denials = []

        def action(value):
            if value["kind"] == "tool_start":
                return repo.authorize_exchange(run_id, value, identity=m)
            source_denials.append(value)
            return {"execute": False, "reason": "D12 core engineering check forbids all source requests"}

        worker_manifest = dict(m)
        if worker_manifest.get("execution_baseline_sha256") == "engineering-unfrozen-not-authorized-for-live":
            worker_manifest.pop("execution_baseline_sha256")
            result["engineering_worker_fixture"] = "Unfrozen platform digest omitted only in this source-denied test constructor; real core manifest keeps engineering-unfrozen marker. Not a production frozen execution."
        receipt = run_worker(ROOT, worker_manifest, action, lambda value: repo.progress(run_id, value, identity=m), lambda: False)
        check("actual_owned_analysis_child_closed_with_zero_source_requests", receipt["parent_observation"]["exit_confirmed"] is True and receipt["parent_observation"]["no_live_children"] is True and receipt["parent_observation"]["source_requests"] == 0 and bool(source_denials))
        envelope = repo._sign(receipt)
        rejects("forged_parent_receipt_signature_rejected", lambda: repo.closeout(run_id, {**envelope, "signature": "0" * 64}), "NATIVE_RECEIPT_SIGNATURE", 409)
        repo.closeout(run_id, envelope)
        final = repo.commit(run_id)
        check("source_denied_run_is_error_with_true_cleanup_not_pass", final["execution_state"] == "error" and final["cleanup_state"] == "cleaned" and final["formal_verdict"] is None)
        check("committed_Observation_and_Artifacts_bind_real_Attempt_snapshot", final["observation"]["origin_kind"] == "platform_execution" and final["observation"]["attempt_id"] == final["attempt_id"] and final["observation"]["target_snapshot_id"] == final["target_snapshot"]["target_snapshot_id"] and final["observation"]["payload"]["formal_verdict"] is None and len(final["files"]) > 0)
        completion_link = connection.execute("SELECT target_id::text FROM d12_core.links WHERE kind='Attempt' AND id=%s AND field='completion_manifest_ref'", (final["attempt_id"],)).fetchone()
        check("RC2_postfill_link_Attempt_completion_manifest_ref", completion_link is not None and completion_link["target_id"] == final["attempt"]["completion_manifest_ref"])
        final_entities = connection.execute("SELECT kind,id::text,body FROM d12_core.entities WHERE workspace_id=%s AND scope_id=%s", (repo.workspace_id, final["scope"]["scope_id"])).fetchall()
        final_links = connection.execute("SELECT kind,id::text,field,target_kind,target_id::text FROM d12_core.links WHERE workspace_id=%s AND scope_id=%s", (repo.workspace_id, final["scope"]["scope_id"])).fetchall()
        link_map = {(row["kind"], row["id"], row["field"]): (row["target_kind"], row["target_id"]) for row in final_links}
        expected_links = []
        for row in final_entities:
            if row["kind"] in repo.contract.OBJECTS:
                for field in repo.contract.OBJECTS[row["kind"]]["fields"]:
                    if field.get("reference") and row["body"][field["name"]] is not None:
                        expected_links.append(link_map.get((row["kind"], row["id"], field["name"])) == (field["reference"]["target"], row["body"][field["name"]]))
        check("RC2_every_final_core_reference_has_exact_immutable_index", all(expected_links))
        final_versions = connection.execute("SELECT id::text,body FROM d12_core.entities WHERE workspace_id=%s AND scope_id=%s AND kind='ObjectVersionKey'", (repo.workspace_id, final["scope"]["scope_id"])).fetchall()
        check("RC2_new_actual_no_source_worker_Artifact_metadata_identity_is_unambiguous", len(final_versions) == len(final["files"]) and all(row["id"] == row["body"]["id"] and row["body"]["file_id"] in {member["id"] for member in final["files"]} for row in final_versions))
        check("true_closeout_settles_reservations_and_releases_profile_lock", all(row["settled"] and row["reserved"] == 0 for row in final["budgets"]) and not ExecutionManager(repo).has_active())
        check("commit_replay_preserves_original_Observation", repo.commit(run_id)["observation"]["observation_id"] == final["observation"]["observation_id"])
        check("POST_replay_Manager_start_cannot_restart_terminal_Run", ExecutionManager(repo).start(run_id) is False and repo.claim(run_id)["claimed"] is False and repo.detail(run_id)["row_version"] == final["row_version"])
        entry, raw = repo.read_file(run_id, final["report_file_id"])
        check("read_file_validates_committed_manifest_and_actual_bytes", entry["sha256"] == sha256(raw).hexdigest() and entry["size"] == len(raw))
        check("formal_component_denominator_not_a_Run_count", len(final["components"]) == 165 and len(repo.list()) == 1)
        check("no_Evaluation_or_Publication_objects_were_written", connection.execute("SELECT count(*) AS n FROM d12_core.entities WHERE workspace_id=%s AND kind IN('Evaluation','EvaluationPublication')", (repo.workspace_id,)).fetchone()["n"] == 0)
        rejects("formal_Evaluation_writer_not_enabled", lambda: repo._insert(connection, "Evaluation", "admission_service", m["scope_id"]), "NATIVE_OBJECT_NOT_ENABLED")
        rejects("unknown_file_cannot_escape_committed_Run", lambda: repo.read_file(run_id, "other-file"), "NATIVE_FILE_NOT_FOUND", 404)
        rejects("object_version_drift_rejected_before_new_Run", lambda: repo.admit({**payload, "expected_subject_version": 2}, key()), "NATIVE_SUBJECT_BINDING", 409)
        rejects("wrong_plan_hash_rejected_before_new_Run", lambda: repo.admit({**payload, "plan_body_sha256": "0" * 64}, key()), "NATIVE_PLAN_BINDING", 409)
        with connection.transaction(force_rollback=True):
            with patch("product_console.execution_core.RUN_SECONDS", -60):
                expired = repo.admit(payload, key())
            expired_claim = repo.claim(expired["run_id"])
            check("expired_unclaimed_operation_only_claims_no_start_closeout", expired_claim.get("no_start") is True and repo.detail(expired["run_id"])["execution_state"] == "cancel_requested")
            rejects("expired_actual_DB_deadline_lease_rejects_start_action", lambda: repo.authorize_exchange(expired["run_id"], {"key": expired_claim["manifest"]["operation_id"] + ":tool-start", "kind": "tool_start", "stage": "positive", "host": None, "path": None, "method": None}), "NATIVE_LEASE_EXPIRED", 409)
        with connection.transaction(force_rollback=True):
            no_start = repo.admit(payload, key())
            no_start_id = no_start["run_id"]
            repo.cancel(no_start_id, key(), "cancel before first claim")
            claimed_cancel = repo.claim(no_start_id)
            cm = claimed_cancel["manifest"]
            adapter_manifest = dict(cm)
            if adapter_manifest.get("execution_baseline_sha256") == "engineering-unfrozen-not-authorized-for-live":
                adapter_manifest.pop("execution_baseline_sha256")
            before_start_receipt = run_worker(ROOT, adapter_manifest,
                lambda value: repo.authorize_exchange(no_start_id, value, identity=cm),
                lambda value: repo.progress(no_start_id, value, identity=cm),
                lambda: repo.cancel_requested(no_start_id))
            repo.closeout(no_start_id, repo._sign(before_start_receipt))
            no_start_final = repo.commit(no_start_id)
            check("cancel_before_claim_has_real_no_Popen_closeout", claimed_cancel.get("no_start") is True and before_start_receipt["parent_observation"]["pid"] is None and before_start_receipt["parent_observation"]["source_requests"] == 0 and no_start_final["execution_state"] == "cancelled" and no_start_final["cleanup_state"] == "cleaned")
            check("cancel_before_claim_releases_only_after_committed_no_start_proof", no_start_final["observation"] is not None and all(row["settled"] for row in no_start_final["budgets"]) and not ExecutionManager(repo).has_active())
        result["engineering_receipt"] = receipt
        result["engineering_final_projection"] = final
        result["retained_engineering_artifact_root"] = receipt["evidence"]["relative_root"]
        connection.rollback()
        connection.close()
        connection = None
        after = {"product": snapshots(base), "native": native_snapshot(base)}
        check("all_fixture_rows_controller_and_unknown_locks_rolled_back", before == after)
        result.update({"passed": True, "after": after, "fixture_transaction_rolled_back": True})
    except Exception as exc:
        result["error"] = "AssertionError: " + str(exc) if isinstance(exc, AssertionError) else type(exc).__name__
        import traceback
        result["error_frames"] = [{"file": frame.filename, "line": frame.lineno, "function": frame.name} for frame in traceback.extract_tb(exc.__traceback__)]
        if isinstance(exc, (TypeError, KeyError)):
            result["error_detail"] = str(exc)
        if isinstance(exc, StoreError):
            result["error_code"] = exc.code
    finally:
        if connection is not None:
            connection.rollback()
            connection.close()
            result["fixture_transaction_rolled_back"] = True
        result.update(check_count=len(result["checks"]), machine_seconds=round(time.monotonic() - wall, 6))
        path = folder / "result.json"
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"passed": result["passed"], "checks": result["check_count"], "error": result.get("error"), "error_code": result.get("error_code"), "result": str(path)}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
