# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""RC3 completed mirrors and evidence-owner finalization: PG rollback fixtures.

The sole real profile remains occupied by the immutable pending RC2 run. This
test uses a private, in-process profile alias (no API accepts one), and rolls
back every DB fixture. Local Python exit/sleep processes supply real identities;
there are no OSV requests or target accesses. These are control/evidence tests,
not completed dependency-analysis results.
"""
from __future__ import annotations
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch
import uuid

import psutil

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__
from product_console import execution_core as core
from product_console.execution_adapter import process_identity, child_environment
from product_console.execution_evidence import operation_folder, seal, write_new, encoded, file_identity
from product_console.plans import PlanRepository
from product_console.server import CAPABILITIES
from product_console.store import Store, StoreError, canonical, timestamp
from verification.d11_lifecycle_checks import snapshots
from verification.d12_core_checks import native_snapshot


def main():
    wall = time.monotonic()
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    folder = ROOT / "runtime/d12/finalization-checks" / batch
    folder.mkdir(parents=True, exist_ok=False)
    result = {"schema": "d12-evidence-finalization-checks/v1", "batch": batch, "passed": False, "checks": [],
              "source_requests": 0, "target_access_count": 0, "fixture_policy": "private in-process profile alias; entire DB transaction rolled back",
              "limitations": "Protocol-completion fixtures only; no dependency scan or independent security review."}
    connection, profile_patch = None, None
    owned = []

    def check(name, condition):
        result["checks"].append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    def rejects(name, action, code):
        try:
            action()
        except StoreError as exc:
            check(name, exc.code == code)
        else:
            check(name, False)

    key = lambda: str(uuid.uuid4())
    try:
        base = Store.from_root(ROOT, "D12 RC3 rollback-only finalizer engineering")
        before = {"product": snapshots(base), "native": native_snapshot(base)}
        connection = base.connect()

        class FixtureStore(Store):
            @contextmanager
            def connect(self):
                with connection.transaction():
                    yield connection

        test_profile = core.PROFILE + "-rollback-" + uuid.uuid4().hex[:12]
        profile_patch = patch.object(core, "PROFILE", test_profile)
        profile_patch.start()
        store = FixtureStore(base.connection, "engineering-d12-finalization-" + uuid.uuid4().hex, base.actor)
        repo = core.D12Repository(store, ROOT)
        observer = core.D12Repository(store, ROOT)
        target = repo.catalog()[0]
        subject = store.create_subject({"kind": "asset_group", "name": "RC3证据提交协议工程fixture", "revision": target["source_snapshot"], "target": target["target_ref"], "profile": test_profile, "identity_ref": "", "notes": "隔离profile别名，不发源请求；DB全部回滚。"}, key())
        plan = PlanRepository(store, CAPABILITIES).create({"subject_id": subject["id"], "kind": "security", "title": "RC3工程协议", "purpose": "验证completed镜像与证据服务收尾", "scope": "仅本机控制协议fixture", "exclusions": "源请求与目标访问", "constraints": "全部数据库fixture回滚", "checks": [{"id": "dependencies", "capability_id": "d6-dependencies", "selection_reason": "控制链路工程检查", "target": target["target_ref"], "expected": "可信收尾后原子提交", "expected_source": "RC3具名工程判据", "evidence_required": ["真实本机进程世代与签名收尾"], "unknowns": ""}]}, key())
        payload = {"subject_id": subject["id"], "expected_subject_version": 1, "plan_id": plan["plan"]["id"], "plan_revision": 1, "plan_body_sha256": plan["revision"]["body_sha256"], "check_id": "dependencies", "target_key": target["target_key"]}

        def begin():
            value = repo.admit(payload, key())
            manifest = repo.claim(value["run_id"])["manifest"]
            repo.authorize_exchange(manifest["run_id"], {"key": manifest["operation_id"] + ":tool-start", "kind": "tool_start", "stage": "positive", "host": None, "path": None, "method": None}, identity=manifest)
            return manifest

        def receipt_fixture(manifest, *, live=False, no_creation_time=False, sealed=True):
            process = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(30)" if live else "pass"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_environment(), creationflags=subprocess.CREATE_NO_WINDOW)
            owned.append(process)
            identity = process_identity(process)
            if not live:
                process.communicate(timeout=10)
            proof = {**identity, "started_at": timestamp(), "finished_at": timestamp(), "exit_code": 0,
                     "exit_confirmed": True, "no_live_children": True, "generation": manifest["generation"],
                     "child_facts": [], "source_requests": 0, "listener_created": False, "target_access_count": 0,
                     "fixture": "local protocol only, not dependency-analysis completion"}
            if no_creation_time:
                proof["process_create_time_utc"] = None
            value = {"schema": "d12-supervised-execution-receipt/v1", "identity": {name: manifest[name] for name in core.IDENTITY},
                     "execution_state": "completed", "responsibility_retained": False, "parent_observation": proof,
                     "result": {"schema": "d12-engineering-control-fixture/v1", "execution_state": "completed", "fixture": True,
                                "formal": {"components": [], "counts": {}}, "stages": []}, "failure": None,
                     "report_file_id": file_identity("report.md")}
            staging = operation_folder(ROOT, manifest["operation_id"]) / "staging"
            staging.mkdir(parents=True, exist_ok=False)
            write_new(staging, "execution-manifest.json", encoded(manifest))
            write_new(staging, "result.json", encoded(value["result"]))
            write_new(staging, "parent-closeout.json", encoded({key: item for key, item in value.items() if key != "result"}))
            write_new(staging, "report.md", b"Engineering control fixture only. No dependency analysis or source request occurred.\n")
            value["evidence"] = seal(ROOT, manifest, staging) if sealed else {"sealed": False, "relative_root": staging.relative_to(ROOT).as_posix()}
            return value

        normal_m = begin()
        normal_receipt = receipt_fixture(normal_m)
        repo.closeout(normal_m["run_id"], repo._sign(normal_receipt))
        normal = repo.commit(normal_m["run_id"])
        check("normal_completed_chain_commits_all_core_states_and_cleanup", normal["execution_state"] == "completed" and normal["cleanup_state"] == "cleaned" and normal["operation"]["execution_state"] == "completed")
        op_events = connection.execute("SELECT fact,edge FROM d12_core.events WHERE kind='ExecutionOperation' AND id=%s ORDER BY version", (normal_m["operation_id"],)).fetchall()
        check("operation_mirror_has_intermediate_collecting_before_completed", len(op_events) == 4 and [row["edge"] for row in op_events] == ["EX00", "supervisor_receipt", "supervisor_receipt", "supervisor_receipt"])
        check("normal_commit_keeps_original_no_formal_verdict", normal["observation"]["payload"]["formal_verdict"] is None and normal["observation"]["payload"]["tool_result"] == normal_receipt["result"])
        recovery_m = begin()
        recovery_receipt = receipt_fixture(recovery_m)
        repo.closeout(recovery_m["run_id"], repo._sign(recovery_receipt))
        rejects("default_commit_cannot_impersonate_original_executor", lambda: observer.commit(recovery_m["run_id"]), "NATIVE_EXECUTOR_FENCED")
        before_bindings = connection.execute("SELECT manifest,receipt_sha256 FROM d12_core.operations WHERE run_id=%s", (recovery_m["run_id"],)).fetchone()
        recovered = observer.finalize_closed_receipt(recovery_m["run_id"])
        check("evidence_owner_can_finalize_existing_closed_receipt_without_claim", recovered["execution_state"] == "completed" and recovered["cleanup_state"] == "cleaned")
        after_bindings = connection.execute("SELECT manifest,receipt_sha256 FROM d12_core.operations WHERE run_id=%s", (recovery_m["run_id"],)).fetchone()
        check("finalize_preserves_execution_manifest_original_holder_and_receipt_hash", before_bindings == after_bindings and recovered["bindings"]["holder_ref"] == repo.holder_ref and observer.holder_ref != repo.holder_ref)
        audit = recovered["observation"]["payload"]["evidence_finalization"]
        completion = repo._entity(connection, "CompletionManifestKey", recovered["attempt"]["completion_manifest_ref"])
        check("finalizer_real_PID_creation_version_source_SHA_recorded", audit["pid"] == __import__("os").getpid() and abs(audit["process_create_time"] - psutil.Process().create_time()) < .001 and audit["version"] == __version__ and audit["source_sha256"] == sha256(Path(core.__file__).read_bytes()).hexdigest())
        check("CompletionManifest_and_immutable_events_bind_finalization_audit", completion["evidence_finalization"] == audit and bool(connection.execute("SELECT 1 FROM d12_core.events WHERE id=%s AND fact->'evidence_finalization'->>'audit_ref'=%s", (recovery_m["run_id"], audit["audit_ref"])).fetchone()))
        check("finalizer_records_independent_original_generation_absence", audit["checked_original_process_count"] == 1 and repo._entity(connection, "EvidenceFinalizationKey", audit["audit_ref"])["original_process_checks"][0]["state"] in {"original_generation_absent", "PID_reused_original_generation_absent"})
        check("finalizer_does_not_allocate_new_attempt_or_action", connection.execute("SELECT count(*) AS n FROM d12_core.actions WHERE operation_id=%s", (recovery_m["operation_id"],)).fetchone()["n"] == 1 and len(recovered["files"]) == len(recovery_receipt["evidence"]["files"]))
        version = recovered["row_version"]
        check("finalize_replay_is_read_only_and_idempotent", observer.finalize_closed_receipt(recovery_m["run_id"])["row_version"] == version)

        def rejected_case(label, mutate=None, expected=None, *, live=False, no_creation_time=False, sealed=True):
            with connection.transaction(force_rollback=True):
                m = begin()
                value = receipt_fixture(m, live=live, no_creation_time=no_creation_time, sealed=sealed)
                repo.closeout(m["run_id"], repo._sign(value))
                if mutate:
                    mutate(m, value)
                rejects(label, lambda: observer.finalize_closed_receipt(m["run_id"]), expected)
                check(label + "_preserves_lock_and_no_Observation", connection.execute("SELECT observation_id FROM d12_core.operations WHERE run_id=%s", (m["run_id"],)).fetchone()["observation_id"] is None and bool(connection.execute("SELECT 1 FROM d12_core.locks WHERE run_id=%s", (m["run_id"],)).fetchone()))

        rejected_case("live_original_process_generation_blocks_finalize", expected="NATIVE_PROCESS_STILL_ALIVE", live=True)
        # End only this test's owned handle; no production PID is signalled.
        for process in owned:
            if process.poll() is None:
                process.terminate(); process.communicate(timeout=5)
        rejected_case("missing_original_process_creation_time_blocks_finalize", expected="NATIVE_PROCESS_IDENTITY_REQUIRED", no_creation_time=True)
        rejected_case("unsealed_original_evidence_blocks_finalize", expected="NATIVE_EVIDENCE_UNCOMMITTED", sealed=False)
        rejected_case("unknown_Run_is_not_a_finalization_takeover", lambda m, r: repo.mark_unknown(m["run_id"], "rollback unknown fixture"), "NATIVE_UNKNOWN_RETAINED")
        rejected_case("changed_current_generation_blocks_finalize", lambda m, r: connection.execute("UPDATE d12_core.controller SET generation=generation+1 WHERE profile=%s", (test_profile,)), "NATIVE_GENERATION_FENCED")
        rejected_case("closed_receipt_action_ledger_is_rechecked_at_commit", lambda m, r: connection.execute("INSERT INTO d12_core.actions VALUES(%s,%s,%s,%s,%s)", (m["operation_id"], m["operation_id"] + ":forged-extra-source", str(uuid.uuid4()), __import__("psycopg").types.json.Jsonb({"kind": "osv_query"}), timestamp())), "NATIVE_SOURCE_LEDGER_MISMATCH")
        with connection.transaction(force_rollback=True):
            m = begin(); value = receipt_fixture(m); repo.closeout(m["run_id"], repo._sign(value))
            rejects("closed_receipt_forbids_any_new_source_admission", lambda: repo.authorize_exchange(m["run_id"], {"key": m["operation_id"] + ":late", "kind": "osv_query", "stage": "formal", "host": "api.osv.dev", "path": "/v1/query", "method": "POST"}), "NATIVE_OPERATION_CLOSED")
        with connection.transaction(force_rollback=True):
            m = begin()
            rejects("missing_original_receipt_cannot_finalize", lambda: observer.finalize_closed_receipt(m["run_id"]), "NATIVE_RECEIPT_REQUIRED")
        with connection.transaction(force_rollback=True):
            m = begin(); value = receipt_fixture(m)
            envelope = repo._sign(value); envelope["signature"] = "0" * 64
            from psycopg.types.json import Jsonb
            connection.execute("UPDATE d12_core.operations SET receipt=%s,receipt_sha256=%s WHERE run_id=%s", (Jsonb(envelope), core.digest(envelope), m["run_id"]))
            rejects("invalid_original_HMAC_cannot_finalize", lambda: observer.finalize_closed_receipt(m["run_id"]), "NATIVE_RECEIPT_SIGNATURE")
        with connection.transaction(force_rollback=True):
            m = begin(); value = receipt_fixture(m, live=True)
            repo.closeout(m["run_id"], repo._sign(value))
            row = repo._operation(connection, m["run_id"])
            # A caller-supplied audit dict is NOT an authority to skip the
            # independent generation check performed inside the locked commit.
            fabricated_audit = {"authority": "evidence_service.closed_receipt_finalize", "logical_owner": "evidence_service",
                "pid": __import__("os").getpid(), "process_create_time": psutil.Process().create_time(), "version": __version__,
                "source_sha256": sha256(Path(core.__file__).read_bytes()).hexdigest(),
                "original_execution_baseline_sha256": m["execution_baseline_sha256"], "receipt_sha256": row["receipt_sha256"],
                "original_process_checks": [{"state": "fabricated_absence"}]}
            rejects("raw_audit_dict_cannot_bypass_locked_process_generation_check", lambda: observer._commit_closed_receipt(m["run_id"], finalizer=fabricated_audit), "NATIVE_PROCESS_STILL_ALIVE")
            fabricated_audit["pid"] = fabricated_audit["pid"] + 100000
            rejects("raw_audit_dict_cannot_impersonate_finalizer_PID", lambda: observer._commit_closed_receipt(m["run_id"], finalizer=fabricated_audit), "NATIVE_FINALIZER_IDENTITY")
        for process in owned:
            if process.poll() is None:
                process.terminate(); process.communicate(timeout=5)
        with connection.transaction(force_rollback=True):
            m = begin(); value = receipt_fixture(m); repo.closeout(m["run_id"], repo._sign(value))
            original = psutil.Process
            target_pid = value["parent_observation"]["pid"]
            def denied_inspection(pid=None):
                if pid == target_pid:
                    raise psutil.AccessDenied(pid)
                return original(pid)
            with patch.object(core.psutil, "Process", side_effect=denied_inspection):
                rejects("process_inspection_denied_never_means_original_absent", lambda: observer.finalize_closed_receipt(m["run_id"]), "NATIVE_PROCESS_INSPECTION_UNKNOWN")
        result["normal_completed_run"] = normal
        result["evidence_finalization_run"] = recovered
        connection.rollback(); connection.close(); connection = None
        profile_patch.stop(); profile_patch = None
        after = {"product": snapshots(base), "native": native_snapshot(base)}
        check("real_pending_RC2_Run_and_all_product_native_rows_unchanged", before == after)
        result.update(passed=True, before=before, after=after, fixture_transaction_rolled_back=True)
    except Exception as exc:
        import traceback
        result["error"] = {"type": type(exc).__name__, "code": getattr(exc, "code", None), "detail": str(exc) if isinstance(exc, (StoreError, AssertionError, TypeError, KeyError)) else None,
                           "frames": [{"file": f.filename, "line": f.lineno, "function": f.name} for f in traceback.extract_tb(exc.__traceback__)]}
    finally:
        for process in owned:
            if process.poll() is None:
                process.terminate(); process.communicate(timeout=5)
        if connection is not None:
            connection.rollback(); connection.close(); result["fixture_transaction_rolled_back"] = True
        if profile_patch is not None:
            profile_patch.stop()
        result.update(check_count=len(result["checks"]), machine_seconds=round(time.monotonic() - wall, 6))
        path = folder / "result.json";path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"passed": result["passed"], "checks": result["check_count"], "result": str(path), "error": result.get("error", {}).get("code") or result.get("error", {}).get("type")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
