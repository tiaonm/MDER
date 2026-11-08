# D4管理核清控制端无执行准入路由；原执行发布、unknown及采集字节保留，追加resolution后才可事务收尾。
"""Management-only closeout of one protected, explicitly typed container case.

This module has no execution/admission routes and starts no deadline thread.
The old execution release, signed unknown and intake remain unchanged. A new
physical proof is separate from execution receipts and becomes authoritative
for core closeout only in the final indexed-evidence database transaction.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import threading

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from . import __version__
from .d2_common import D2Error, canonical, mtls_post, serve_mtls, utcnow, verify
from .d2_contract import valid_uuid
from .d3_control import aware
from .d4_control import (BINDINGS, FROZEN, PROFILE, D4Repository, TERMINALS, check_reservations,
                         digest, evidence_subject, fields, frozen_platform_binding, strict_json,
                         validate_resources)
from .d4_evidence import EvidenceError, _mkdir, _read, _sync_directory, _write
from .release import regular_path, verify_release

MODE = "d4-created-never-started-management/v1"
REPORT_SCHEMA = "d4-created-never-started-management-report/v1"
STOPPED_MODE = "d4-stopped-removed-management/v1"
STOPPED_REPORT_SCHEMA = "d4-stopped-removed-management-report/v1"
NEVER_STARTED = "created_never_started"
STOPPED_REMOVED = "stopped_removed"
HASH = re.compile(r"[0-9a-f]{64}\Z")
MAX_PROOF_FILES = 32
MAX_PROOF_FILE_BYTES = 512 * 1024
MAX_PROOF_BYTES = 2 * 1024 * 1024
PROOF_FILES = frozenset({"request.json", "approval.json", "manifest.json", "unknown.json", "journal.json", "original-image.json",
    "container-before-id.json", "container-before-name.json", "expected-binding.json", "container-pre-remove-id.json",
    "container-pre-remove-name.json", "remove-dispatch.json", "remove-result.json", "container-after-id.json", "container-after-name.json", "operation-inventory.json"})
STOPPED_PROOF_FILES = frozenset({"request.json", "approval.json", "manifest.json", "unknown.json", "journal.json", "expected-binding.json",
    "original-resources.json", "container-after-id.json", "container-after-name.json", "operation-inventory.json", "os-current.json", "intake-verification.json"})


def require(condition, code):
    if not condition:
        raise D2Error(code)


def bytes_digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_bound(entry, *, maximum=2 * 1024 * 1024):
    require(type(entry) is dict and {"path", "sha256"} <= set(entry), "D4_MANAGEMENT_SOURCE_INVALID")
    require(type(entry["sha256"]) is str and bool(HASH.fullmatch(entry["sha256"])), "D4_MANAGEMENT_SOURCE_INVALID")
    raw = _read(regular_path(Path(entry["path"])), limit=maximum)
    require(bytes_digest(raw) == entry["sha256"], "D4_MANAGEMENT_SOURCE_CHANGED")
    return raw


# 只有已登记的两种核清子型；旧具名案例缺判别字段仅按原never_started解释，不作通用兼容。
def proof_kind(case):
    # Old protected cases predate this discriminator. No other missing-field
    # fallback or caller-selected subtype is accepted.
    kind = case.get("proof_kind", NEVER_STARTED)
    require(type(kind) is str and kind in {NEVER_STARTED, STOPPED_REMOVED}, "D4_MANAGEMENT_PROOF_KIND_DENIED")
    return kind


def validate_listener(settings):
    mode = settings.get("mode")
    expected_port = 18557 if mode == STOPPED_MODE else 18555
    require(mode in {MODE, STOPPED_MODE} and settings.get("host") == "127.0.0.1"
            and type(settings.get("port")) is int and settings["port"] == expected_port,
            "D4_MANAGEMENT_LISTENER_DENIED")


# 先核原回执／journal的启动、停止、移除及完整绑定；这些过去事实仍不替代新物理证明。
def stopped_original(case, manifest, original, journal):
    """Validate original stopped facts without making any OS/daemon request.

    These original records do not by themselves authorize closeout. A new
    independently signed, read-only physical proof is still required later.
    """
    require(manifest.get("entry") == "pytest" and manifest.get("execution_platform_version") == "0.4.0rc4",
            "D4_MANAGEMENT_STOPPED_SOURCE_REQUIRED")
    require(original.get("status") == "unknown" and original.get("error") == "DOCKER_STOP_UNCONFIRMED"
            and original.get("started_at") is not None, "D4_MANAGEMENT_STOPPED_UNKNOWN_REQUIRED")
    require(original.get("manifest_digest") == digest(manifest)
            and all(original.get(key) == manifest[key] for key in (*BINDINGS, *FROZEN))
            and all(manifest.get(key) == case["bindings"][key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")),
            "D4_MANAGEMENT_STOPPED_JOURNAL_BINDING_INVALID")
    action = {"key": "pytest", "kind": "pytest", "action_id": case["bindings"]["action_id"]}
    require(original.get("actions") == [action] and type(original.get("resources")) is list
            and len(original["resources"]) == 1, "D4_MANAGEMENT_STOPPED_RESOURCE_SET_REQUIRED")
    require(validate_resources(original["resources"], original["actions"], manifest, resolved=True) == {"pytest"},
            "D4_MANAGEMENT_STOPPED_RESOURCE_SET_REQUIRED")
    resource = original["resources"][0]
    container = case["container"]
    require(all(resource.get(key) == container[key] for key in ("container_id", "created_at", "image_id"))
            and resource["action_id"] == action["action_id"] and resource["final"]["status"] == "removed",
            "D4_MANAGEMENT_STOPPED_CONTAINER_MISMATCH")
    cleanup = original.get("cleanup")
    require(type(cleanup) is dict and cleanup.get("confirmed") is True
            and type(cleanup.get("attempts")) is list and 0 < len(cleanup["attempts"]) <= 128,
            "D4_MANAGEMENT_ORIGINAL_CLEANUP_REQUIRED")
    stops = [item for item in cleanup["attempts"] if item.get("source") == "supervisor_os_observation"
             and item.get("container_id") == container["container_id"] and item.get("confirmed") is True]
    require(len(stops) == 1 and stops[0].get("observation") == resource["final"]
            and cleanup["attempts"][-1].get("source") == "supervisor_aggregate"
            and cleanup["attempts"][-1].get("confirmed") is True
            and cleanup["attempts"][-1].get("observation") == {"owned_resources": 1, "os_and_original_namespace_checked": True},
            "D4_MANAGEMENT_ORIGINAL_CLEANUP_REQUIRED")
    require(journal.get("schema") == "d4-supervisor-journal/v1" and journal.get("phase") == "receipted"
            and journal.get("operation_id") == manifest["operation_id"] and journal.get("manifest_digest") == digest(manifest)
            and journal.get("started_at") == original["started_at"] and journal.get("actions") == [action]
            and journal.get("dispatches") == [{"key": "pytest", "action_id": action["action_id"], "create_attempted": True, "start_attempted": True}]
            and type(journal.get("resources")) is list and len(journal["resources"]) == 1,
            "D4_MANAGEMENT_STOPPED_JOURNAL_REQUIRED")
    registered = journal["resources"][0]
    require(type(registered) is dict and type(registered.get("handle")) is dict and type(registered.get("proof")) is dict,
            "D4_MANAGEMENT_ORIGINAL_OS_PROOF_REQUIRED")
    handle, osproof = registered.get("handle", {}), registered.get("proof", {})
    require(registered.get("action_key") == "pytest" and registered.get("action_id") == action["action_id"]
            and registered.get("initial") == resource["initial"] and registered.get("final") == resource["final"]
            and all(handle.get(key) == container[key] for key in ("container_id", "name", "created_at")),
            "D4_MANAGEMENT_STOPPED_JOURNAL_BINDING_INVALID")
    binding = handle.get("binding")
    require(type(binding) is dict and handle.get("spec_sha256") == digest(binding)
            and all(binding.get(key) == manifest[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id"))
            and binding.get("action_id") == action["action_id"] and binding.get("image_id") == container["image_id"],
            "D4_MANAGEMENT_STOPPED_JOURNAL_BINDING_INVALID")
    group = osproof.get("cgroup")
    require(set(osproof) == {"host_pid", "processes", "cgroup"}
            and osproof.get("host_pid") == resource["initial"]["host_pid"]
            and osproof.get("processes") == resource["initial"]["processes"]
            and type(group) is str and PurePosixPath(group).is_absolute()
            and PurePosixPath(group).is_relative_to("/sys/fs/cgroup") and ".." not in PurePosixPath(group).parts
            and container["container_id"] in PurePosixPath(group).name,
            "D4_MANAGEMENT_ORIGINAL_OS_PROOF_REQUIRED")
    # This shared verifier only reconstructs the frozen original command/spec;
    # it does not construct a backend or perform an OS/daemon operation.
    from .d4_stopped_removed_proof import original_resource, rebuild_binding
    from .d4_recovery_proof import RecoveryProofError
    try:
        registered = original_resource(case, manifest, journal, original)
        rebuild_binding(case, manifest, registered)
    except RecoveryProofError as exc:
        raise D2Error(exc.code) from None
    return registered


# 案例及批准来自受保护摘要绑定文件，不允许HTTP调用者选路径／命令／子型。
def load_case(settings):
    """One protected object, never an HTTP case/path/command selector."""
    require(settings.get("mode") in {MODE, STOPPED_MODE} and settings.get("profile") == PROFILE, "D4_MANAGEMENT_MODE_REQUIRED")
    raw = read_bound({"path": settings["case_path"], "sha256": settings["case_sha256"]}, maximum=64 * 1024)
    case = strict_json(raw, maximum=64 * 1024)
    kind = proof_kind(case)
    fields(case, {"schema", "approval", "source_release", "original", "original_supervisor", "bindings", "container"}
           | ({"proof_kind"} if "proof_kind" in case else set())
           | ({"original_intake_root"} if kind == STOPPED_REMOVED else set()))
    require((kind == NEVER_STARTED and settings["mode"] == MODE and case["schema"] == "d4-created-never-started-case/v1")
            or (kind == STOPPED_REMOVED and settings["mode"] == STOPPED_MODE and case["schema"] == "d4-stopped-removed-case/v1"),
            "D4_MANAGEMENT_CASE_INVALID")
    fields(case["approval"], {"path", "sha256"})
    approval = strict_json(read_bound(case["approval"], maximum=128 * 1024), maximum=128 * 1024)
    fields(case["source_release"], {"platform_root", "baseline_path", "baseline_sha256", "version"})
    source = case["source_release"]
    require(source["platform_root"] == settings["source_platform_root"] and source["baseline_path"] == settings["source_baseline_path"], "D4_MANAGEMENT_SOURCE_RELEASE_MISMATCH")
    fields(case["original"], {"manifest", "unknown", "journal"})
    for name in ("manifest", "unknown"):
        fields(case["original"][name], {"path", "sha256", "digest"})
        value = strict_json(read_bound(case["original"][name]))
        require(digest(value) == case["original"][name]["digest"], "D4_MANAGEMENT_ORIGINAL_DIGEST_INVALID")
    fields(case["original"]["journal"], {"path", "sha256"})
    journal = strict_json(read_bound(case["original"]["journal"]))
    if kind == NEVER_STARTED:
        require(type(journal.get("dispatches")) is list and len(journal["dispatches"]) == 1
                and journal["dispatches"][0].get("create_attempted") is True and journal["dispatches"][0].get("start_attempted") is False
                and journal.get("resources") == [] and journal.get("started_at") is None, "D4_MANAGEMENT_NEVER_STARTED_JOURNAL_REQUIRED")
    fields(case["original_supervisor"], {"runs_root", "source_root"})
    fields(case["bindings"], {"workspace_id", "scope_id", "run_id", "operation_id", "action_id"})
    require(all(valid_uuid(value) for value in case["bindings"].values()), "D4_MANAGEMENT_CASE_UUID_INVALID")
    require(approval.get("run_id") == case["bindings"]["run_id"] and approval.get("operation_id") == case["bindings"]["operation_id"],
            "D4_MANAGEMENT_APPROVAL_BINDING_INVALID")
    if kind == NEVER_STARTED:
        require(approval.get("schema") == "d4-created-never-started-user-approval/v1"
                and type(approval.get("proposal_original_sha256")) is str and bool(HASH.fullmatch(approval["proposal_original_sha256"])),
                "D4_MANAGEMENT_APPROVAL_BINDING_INVALID")
        require(journal.get("operation_id") == case["bindings"]["operation_id"] and journal.get("manifest_digest") == case["original"]["manifest"]["digest"]
                and journal["dispatches"][0].get("action_id") == case["bindings"]["action_id"], "D4_MANAGEMENT_NEVER_STARTED_JOURNAL_REQUIRED")
    else:
        require(approval.get("schema") == "d4-unified-resolution-user-approval/v1" and type(approval.get("specification_section")) is int
                and approval["specification_section"] == 9
                and type(approval.get("specification_original_sha256")) is str and bool(HASH.fullmatch(approval["specification_original_sha256"])),
                "D4_MANAGEMENT_APPROVAL_BINDING_INVALID")
    fields(case["container"], {"container_id", "name", "created_at", "image_id"})
    require(type(case["container"]["container_id"]) is str and bool(HASH.fullmatch(case["container"]["container_id"])) and re.fullmatch(r"sha256:[0-9a-f]{64}", case["container"]["image_id"]) is not None, "D4_MANAGEMENT_CONTAINER_INVALID")
    aware(case["container"]["created_at"])
    if kind == STOPPED_REMOVED:
        require(type(case["original_intake_root"]) is str, "D4_MANAGEMENT_ORIGINAL_INTAKE_REQUIRED")
        manifest = strict_json(read_bound(case["original"]["manifest"]))
        original = verify(strict_json(read_bound(case["original"]["unknown"])), settings["receipt_public_key"])
        require(source["version"] == "0.4.0rc4", "D4_MANAGEMENT_STOPPED_SOURCE_REQUIRED")
        stopped_original(case, manifest, original, journal)
    return case


def validate_request(payload, case):
    fields(payload, {"run_id", "unknown_digest", "expected_version", "idempotency_key"})
    require(payload["run_id"] == case["bindings"]["run_id"] and payload["unknown_digest"] == case["original"]["unknown"]["digest"], "D4_MANAGEMENT_CASE_DENIED")
    require(type(payload["expected_version"]) is int and payload["expected_version"] > 0
            and type(payload["idempotency_key"]) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", payload["idempotency_key"]) is not None, "D4_MANAGEMENT_COMMAND_INVALID")


# 耐久管理请求只允许跨原取消的连续CAS边，其他并发版本变化拒绝，不通用忽略版本冲突。
def validate_cancel_rebase(current_version, initial_version, events, cancellation):
    """A durable original command may cross only this real cancellation's CAS edges."""
    require(type(current_version) is int and type(initial_version) is int and current_version >= initial_version, "CAS_MISMATCH")
    if current_version == initial_version:
        require(not events, "D4_MANAGEMENT_REBASE_EVENTS_INVALID")
        return {"initial_expected_version": initial_version, "commit_expected_version": current_version, "cancel_event_versions": []}
    require(cancellation is not None and cancellation["completion_first"] is False, "D4_MANAGEMENT_CANCEL_REBASE_REQUIRED")
    require([item["version"] for item in events] == list(range(initial_version + 1, current_version + 1)), "D4_MANAGEMENT_REBASE_EVENTS_INVALID")
    seen_request = False
    for item in events:
        edge, fact = item["edge"], item["fact"]
        require(edge in {"DL_mark", "EX_cancel_request", "EX_cancel_sent"}, "D4_MANAGEMENT_NON_CANCEL_CAS_CHANGE")
        if edge == "DL_mark":
            require(cancellation["reason"] == "deadline_exceeded" and not seen_request and fact.get("time_source") == "control_service_utc", "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
        else:
            require(fact.get("cancel_id") == str(cancellation["cancel_id"]), "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
            if edge == "EX_cancel_request":
                require(fact.get("cancellation_seq") == cancellation["seq"], "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
                require(not seen_request, "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
                seen_request = True
            else:
                require(seen_request or cancellation["expected_version"] < initial_version, "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
                require(fact.get("source") == "signed_registered_supervisor" and type(fact.get("progress_digest")) is str
                        and bool(HASH.fullmatch(fact["progress_digest"])) and type(fact.get("progress_seq")) is int
                        and fact["progress_seq"] > cancellation["seq"], "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
    return {"initial_expected_version": initial_version, "commit_expected_version": current_version,
            "cancel_event_versions": [item["version"] for item in events]}


# 核清无取消只能落error；原取消先于resolution则落cancelled，绝不将unknown改成业务成功。
def closeout_edge(state, cancellation, resolution_seq):
    if cancellation is None:
        require(state == "execution_unknown", "D4_MANAGEMENT_CLOSEOUT_STATE_INVALID")
        return "error", "EXU_error"
    require(cancellation["completion_first"] is False and cancellation["seq"] < resolution_seq, "D4_MANAGEMENT_CANCEL_ORDER_INVALID")
    if state == "execution_unknown":
        return "cancelled", "EXU_cancelled"
    require(state in {"cancel_requested", "cancel_pending"}, "D4_MANAGEMENT_CLOSEOUT_STATE_INVALID")
    return "cancelled", "EX_cancel_stopped"


class D4RecoveryRepository(D4Repository):
    """Use original core helpers, but never the normal receipt/commit resolver."""
    def __init__(self, settings):
        self.projection_context = threading.local()
        self.case = load_case(settings)
        self.case_sha256 = settings["case_sha256"]
        self.management_root = regular_path(Path(settings["management_proof_root"]), directory=True)
        self.supervisor_proof_root = regular_path(Path(settings["supervisor_proof_root"]), directory=True)
        require(not self.management_root.is_relative_to(self.supervisor_proof_root)
                and not self.supervisor_proof_root.is_relative_to(self.management_root), "D4_MANAGEMENT_SEPARATE_PROOF_ROOTS_REQUIRED")
        super().__init__(settings)
        if proof_kind(self.case) == STOPPED_REMOVED:
            expected = self.intake_root / self.case["bindings"]["scope_id"] / self.case["bindings"]["run_id"] / self.case["bindings"]["operation_id"]
            require(Path(self.case["original_intake_root"]) == expected, "D4_MANAGEMENT_ORIGINAL_INTAKE_REQUIRED")
            regular_path(expected, directory=True)
        self.release_bindings()

    # 服务端连接、锁和语句各有界；HTTP超时不替代数据库锁等待预算。
    def connect(self):
        # This management profile never waits indefinitely for an old service's
        # row/session lock. These are server-side bounds, not HTTP timeouts.
        return psycopg.connect(**self.db, row_factory=dict_row, connect_timeout=5,
            options="-c lock_timeout=5s -c statement_timeout=10s")

    def release_bindings(self):
        read_bound({"path": self.settings["case_path"], "sha256": self.case_sha256}, maximum=64 * 1024)
        read_bound(self.case["approval"], maximum=128 * 1024)
        source = self.case["source_release"]
        old = verify_release(Path(source["platform_root"]), Path(source["baseline_path"]))
        require(old["baseline_sha256"] == source["baseline_sha256"], "D4_MANAGEMENT_SOURCE_RELEASE_CHANGED")
        current = verify_release(Path(self.settings["platform_root"]), Path(self.settings["baseline_path"]))
        require(source["version"] != __version__, "D4_MANAGEMENT_EXECUTION_VERSION_MUST_REMAIN_DISTINCT")
        return (frozen_platform_binding(old, source["version"]),
                {"management_platform_version": __version__, "management_baseline_sha256": current["baseline_sha256"]})

    # 重核原执行发布、Scope、授权绑定、动作账本及unknown，旧业务凭据只读核历史，不用于新执行。
    def bound_original(self, c, fp):
        """Historical business credentials are checked, never used to execute."""
        source_binding, management_binding = self.release_bindings()
        case = self.case
        ws, scope = self.principal(c, fp, "operator", scope=case["bindings"]["scope_id"])
        require(ws == case["bindings"]["workspace_id"], "D4_MANAGEMENT_CASE_DENIED")
        row, m = self.locked_run(c, case["bindings"]["run_id"], ws, scope)
        require(all(m.get(key) == value for key, value in case["bindings"].items() if key != "action_id")
                and digest(m) == case["original"]["manifest"]["digest"]
                and m == strict_json(read_bound(case["original"]["manifest"]))
                and all(m.get(key) == value for key, value in source_binding.items()), "D4_MANAGEMENT_ORIGINAL_MANIFEST_CHANGED")
        require(m.get("entry") == "pytest" and m.get("source_root") == case["original_supervisor"]["source_root"]
                and m["environment"]["image_digest"] == case["container"]["image_id"], "D4_MANAGEMENT_CASE_DENIED")
        f = self.registered(c, m["project_ref"], ws, scope)
        self.validate_plans(c, f, source_binding)
        self.validate_foundation(c, self.foundation(c, m["project_ref"]), source_binding)
        require(f["principals"]["operator_fingerprint"] == fp, "D4_MANAGEMENT_OPERATOR_DENIED")
        require(self.get(c, "Scope", scope, ws, scope)["disabled_at"] is None, "SCOPE_DISABLED")
        snapshot = self.get(c, "TargetSnapshot", m["target_snapshot_id"], ws, scope)
        require(snapshot["snapshot_body"]["project"] == m["project"] and snapshot["snapshot_body"]["source_tree_sha256"] == m["source_tree_sha256"]
                and m["driver_revision"] == f["revisions"]["driver"]["id"], "D4_MANAGEMENT_SOURCE_BINDING_INVALID")
        self.authorized_operation(c, f["principals"]["supervisor_fingerprint"], row["token"], m["operation_id"], active=False)
        operation = c.execute("SELECT * FROM d2.operations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
        require(operation and operation["claimed"] and str(operation["run_id"]) == m["run_id"] and str(operation["attempt_id"]) == m["attempt_id"] and operation["manifest_digest"] == digest(m), "D4_MANAGEMENT_ORIGINAL_OPERATION_INVALID")
        unknown = c.execute("SELECT * FROM d2.d4_unknowns WHERE operation_id=%s", (m["operation_id"],)).fetchone()
        require(unknown and unknown["digest"] == digest(unknown["envelope"]) == case["original"]["unknown"]["digest"]
                and unknown["envelope"] == strict_json(read_bound(case["original"]["unknown"])), "D4_MANAGEMENT_ORIGINAL_UNKNOWN_CHANGED")
        original = verify(unknown["envelope"], self.settings["receipt_public_key"])
        require(self.validate_final(c, original, m) is False and original["status"] == "unknown", "D4_MANAGEMENT_ORIGINAL_UNKNOWN_REQUIRED")
        kind = proof_kind(case)
        if kind == NEVER_STARTED:
            require(original["error"] == "DOCKER_OWNERSHIP_CONFLICT" and original["started_at"] is None
                    and original["resources"] == [] and original["cleanup"]["confirmed"] is False,
                    "D4_MANAGEMENT_ORIGINAL_UNKNOWN_REQUIRED")
        else:
            journal = strict_json(read_bound(case["original"]["journal"]))
            stopped_original(case, m, original, journal)
            running = c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind='running'", (m["operation_id"],)).fetchone()
            require(running and running["digest"] == digest(running["envelope"]), "D4_MANAGEMENT_ORIGINAL_RUNNING_REQUIRED")
            progress = verify(running["envelope"], self.settings["receipt_public_key"])
            self.bound_body(progress, m)
            resource = original["resources"][0]
            started = progress.get("resource", {})
            require(progress.get("kind") == "running" and progress.get("started_at") == original["started_at"]
                    and all(started.get(key) == resource[key] for key in ("action_key", "action_id", "container_id", "created_at", "image_id"))
                    and started.get("host_pid") == resource["initial"]["host_pid"]
                    and type(started.get("processes")) is list and bool(started["processes"])
                    and all(item in resource["initial"]["processes"] for item in started["processes"]),
                    "D4_MANAGEMENT_ORIGINAL_RUNNING_REQUIRED")
        actions = c.execute("SELECT * FROM d2.d4_actions WHERE operation_id=%s", (m["operation_id"],)).fetchall()
        require(len(actions) == 1 and str(actions[0]["action_id"]) == case["bindings"]["action_id"] and actions[0]["action_key"] == "pytest"
                and actions[0]["kind"] == "pytest" and actions[0]["unit"] == "start_unit", "D4_MANAGEMENT_ORIGINAL_ACTION_INVALID")
        require(not c.execute("SELECT 1 FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone(), "D4_MANAGEMENT_ORIGINAL_START_OR_END_PRESENT")
        if kind == NEVER_STARTED:
            require(not c.execute("SELECT 1 FROM d2.d3_progress WHERE operation_id=%s AND kind IN ('running','ended')", (m["operation_id"],)).fetchone(), "D4_MANAGEMENT_ORIGINAL_START_OR_END_PRESENT")
            require(not c.execute("SELECT 1 FROM d2.runs WHERE run_id<>%s", (m["run_id"],)).fetchone(), "D4_MANAGEMENT_OTHER_RUN_PRESENT")
        else:
            require(not c.execute("SELECT 1 FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'", (m["operation_id"],)).fetchone(), "D4_MANAGEMENT_ORIGINAL_START_OR_END_PRESENT")
        return m, original, unknown, f, source_binding, management_binding

    def operation_folder(self):
        folder = self.management_root / self.case["bindings"]["operation_id"]
        if getattr(self.projection_context, "readonly", False):
            return regular_path(folder, directory=True)
        return _mkdir(folder)

    def persist_equal(self, path, raw):
        if path.exists():
            require(_read(path, limit=MAX_PROOF_FILE_BYTES) == raw, "D4_MANAGEMENT_IMMUTABLE_FILE_CHANGED")
        else:
            _write(path, raw)
            _sync_directory(path.parent)

    # 管理请求及执行／管理双版本排他保存；存在时仅接受完全相同的请求，不重写原意图。
    def intent(self, fp, payload, *, create=False):
        path = self.operation_folder() / "request.json"
        source, management = self.release_bindings()
        expected = {"schema": "d4-management-intent/v1", "actor_fingerprint": fp, "request": payload,
                    "request_digest": digest(payload), "case_sha256": self.case_sha256,
                    "source_execution_binding": source, "management_binding": management}
        if path.exists():
            require(strict_json(_read(path)) == expected, "D4_MANAGEMENT_INTENT_REPLAY_CONFLICT")
            return True
        if create:
            self.persist_equal(path, canonical(expected) + b"\n")
        return False

    def cancellation_rebase(self, c, m, payload, *, durable_intent):
        run = self.get(c, "Run", m["run_id"], m["workspace_id"], m["scope_id"], lock=True)
        if not durable_intent:
            require(run["row_version"] == payload["expected_version"], "CAS_MISMATCH")
        cancellation = c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
        require(not cancellation or str(cancellation["run_id"]) == m["run_id"] and str(cancellation["operation_id"]) == m["operation_id"], "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
        events = c.execute("SELECT version,edge,fact FROM d2.events WHERE kind='Run' AND id=%s AND version>%s ORDER BY version", (m["run_id"], payload["expected_version"])).fetchall()
        rebase = validate_cancel_rebase(run["row_version"], payload["expected_version"], events, cancellation)
        for item in events:
            if item["edge"] == "DL_mark":
                require(item["fact"].get("deadline_at") == m["deadline_at"], "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
            elif item["edge"] == "EX_cancel_sent":
                record = c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind='stop_accepted'", (m["operation_id"],)).fetchone()
                require(record and record["digest"] == digest(record["envelope"]) == item["fact"]["progress_digest"] and record["seq"] == item["fact"]["progress_seq"], "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
                body = verify(record["envelope"], self.settings["receipt_public_key"])
                self.bound_body(body, m)
                require(body.get("kind") == "stop_accepted" and body.get("cancel_id") == str(cancellation["cancel_id"]) and body.get("cancellation_seq") == cancellation["seq"], "D4_MANAGEMENT_REBASE_CANCEL_BINDING_INVALID")
        return run, cancellation, rebase

    # 签名之外核两版发布、原unknown、零业务动作及精确证明文件集合，resolved标签本身不够。
    def validate_proof(self, envelope, m, original, payload):
        body = verify(envelope, self.settings["receipt_public_key"])
        kind = proof_kind(self.case)
        required = {"schema", "proof_kind", "subject", "run_id", "operation_id", "action_id", "unknown_digest", "manifest_digest", "request_digest",
            "source_execution_platform_version", "source_execution_baseline_sha256", "management_platform_version", "management_baseline_sha256",
            "original_received_at", "observed_at", "new_business_actions", "container", "status", "error", "cleanup", "files", "approval_sha256", "case_sha256"}
        required.add("stopped_removed" if kind == STOPPED_REMOVED else "never_started")
        fields(body, required)
        source, management = self.release_bindings()
        schema = "d4-stopped-removed-proof/v1" if kind == STOPPED_REMOVED else "d4-created-never-started-proof/v1"
        require(body["schema"] == schema and body["proof_kind"] == kind
                and body["subject"] == {key: m[key] for key in BINDINGS}
                and all(body[key] == self.case["bindings"][key] for key in ("run_id", "operation_id", "action_id"))
                and body["unknown_digest"] == payload["unknown_digest"] and body["manifest_digest"] == digest(m)
                and body["request_digest"] == digest(payload) and body["case_sha256"] == self.case_sha256
                and body["approval_sha256"] == self.case["approval"]["sha256"], "D4_MANAGEMENT_PROOF_BINDING_INVALID")
        require(body["source_execution_platform_version"] == source["execution_platform_version"]
                and body["source_execution_baseline_sha256"] == source["execution_baseline_sha256"]
                and all(body[key] == value for key, value in management.items()), "D4_MANAGEMENT_PROOF_RELEASE_MISMATCH")
        require(body["container"] == self.case["container"] and body["original_received_at"] == original["received_at"]
                and type(body["new_business_actions"]) is int and body["new_business_actions"] == 0, "D4_MANAGEMENT_PROOF_BINDING_INVALID")
        require(aware(original["received_at"]) <= aware(body["observed_at"]) <= datetime.now(timezone.utc) + timedelta(seconds=2), "D4_MANAGEMENT_PROOF_TIME_INVALID")
        require(body["status"] == "resolved" and body["error"] is None, "D4_MANAGEMENT_PROOF_UNRESOLVED")
        if kind == NEVER_STARTED:
            fields(body["never_started"], {"journal_sha256", "create_attempted", "start_attempted"})
            require(body["never_started"] == {"journal_sha256": self.case["original"]["journal"]["sha256"], "create_attempted": True, "start_attempted": False}, "D4_MANAGEMENT_NEVER_STARTED_REQUIRED")
        else:
            self.validate_stopped_proof(body, m, original)
        fields(body["cleanup"], {"attempts", "confirmed"})
        require(body["cleanup"]["confirmed"] is True and type(body["cleanup"]["attempts"]) is list and 0 < len(body["cleanup"]["attempts"]) <= 32
                and body["cleanup"]["attempts"][-1].get("confirmed") is True, "D4_MANAGEMENT_REAL_CLEANUP_REQUIRED")
        require(type(body["files"]) is list and 0 < len(body["files"]) <= MAX_PROOF_FILES, "D4_MANAGEMENT_PROOF_FILES_INVALID")
        paths, total = set(), 0
        for item in body["files"]:
            fields(item, {"path", "size_bytes", "sha256"})
            path = item["path"]
            require(type(path) is str and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,100}", path) is not None and path not in {".", "..", "proof-envelope.json"}
                    and path.casefold() not in paths and type(item["size_bytes"]) is int and 0 <= item["size_bytes"] <= MAX_PROOF_FILE_BYTES
                    and type(item["sha256"]) is str and bool(HASH.fullmatch(item["sha256"])), "D4_MANAGEMENT_PROOF_FILES_INVALID")
            paths.add(path.casefold()); total += item["size_bytes"]
        require(total <= MAX_PROOF_BYTES, "D4_MANAGEMENT_PROOF_BYTES_LIMIT")
        require(paths == (STOPPED_PROOF_FILES if kind == STOPPED_REMOVED else PROOF_FILES), "D4_MANAGEMENT_PROOF_FILE_SET_INVALID")
        if kind == STOPPED_REMOVED:
            listed = {item["path"]: item for item in body["files"]}
            for name in ("manifest", "unknown", "journal"):
                require(listed[name + ".json"]["sha256"] == self.case["original"][name]["sha256"], "D4_MANAGEMENT_PROOF_ORIGINAL_BYTES_INVALID")
            require(listed["approval.json"]["sha256"] == self.case["approval"]["sha256"], "D4_MANAGEMENT_PROOF_ORIGINAL_BYTES_INVALID")
        return body

    def validate_stopped_proof(self, body, m, original):
        journal = strict_json(read_bound(self.case["original"]["journal"]))
        registered = stopped_original(self.case, m, original, journal)
        facts = body["stopped_removed"]
        fields(facts, {"journal_sha256", "original_receipt_sha256", "original_cleanup_confirmed", "initial_proof_sha256",
                       "first_stop_diagnostics", "resources", "intake_files"})
        require(facts["journal_sha256"] == self.case["original"]["journal"]["sha256"]
                and facts["original_receipt_sha256"] == self.case["original"]["unknown"]["sha256"]
                and facts["original_cleanup_confirmed"] is True and facts["initial_proof_sha256"] == digest(registered["proof"])
                and facts["first_stop_diagnostics"] == "not_recorded_in_original"
                and facts["intake_files"] == original["intake"]["files"], "D4_MANAGEMENT_STOPPED_PROOF_BINDING_INVALID")
        require(type(facts["resources"]) is list and len(facts["resources"]) == 1, "D4_MANAGEMENT_STOPPED_RESOURCE_SET_REQUIRED")
        resource = facts["resources"][0]
        fields(resource, {"action_key", "action_id", "container_id", "created_at", "image_id", "initial", "original_final", "current"})
        before = original["resources"][0]
        require(all(resource[key] == before[key] for key in ("action_key", "action_id", "container_id", "created_at", "image_id", "initial"))
                and resource["original_final"] == before["final"], "D4_MANAGEMENT_STOPPED_PROOF_BINDING_INVALID")
        current = resource["current"]
        fields(current, {"container_id_absent", "container_name_absent", "original_processes", "cgroup", "listener", "observed_at"})
        require(current["container_id_absent"] is True and current["container_name_absent"] is True
                and aware(original["received_at"]) <= aware(current["observed_at"]) <= aware(body["observed_at"]),
                "D4_MANAGEMENT_CURRENT_STOP_REQUIRED")
        processes = current["original_processes"]
        require(type(processes) is list and len(processes) == len(before["initial"]["processes"]), "D4_MANAGEMENT_CURRENT_PROCESS_REQUIRED")
        seen = set()
        expected = {(item["pid"], item["starttime"]) for item in before["initial"]["processes"]}
        for item in processes:
            fields(item, {"pid", "starttime", "end", "active"})
            identity = (item["pid"], item["starttime"])
            require(type(item["pid"]) is int and type(item["starttime"]) is int and identity in expected and identity not in seen
                    and item["end"] in {"gone", "zombie", "dead"} and item["active"] is False,
                    "D4_MANAGEMENT_CURRENT_PROCESS_REQUIRED")
            seen.add(identity)
        group = current["cgroup"]
        fields(group, {"path", "exists", "populated", "active_processes"})
        require(group["path"] == registered["proof"]["cgroup"] and type(group["exists"]) is bool and group["active_processes"] == []
                and ((group["exists"] is False and group["populated"] is None)
                     or (group["exists"] is True and type(group["populated"]) is int and group["populated"] == 0)),
                "D4_MANAGEMENT_CURRENT_CGROUP_REQUIRED")
        require(before["initial"]["listener"] is None and registered["handle"]["binding"].get("network") == "none"
                and current["listener"] == {"applicable": False, "original": None, "original_cleanup_listener_absent": True,
                                            "current_probe": "not_applicable_none_pytest"},
                "D4_MANAGEMENT_CURRENT_LISTENER_REQUIRED")

    # 从独立监督证明根复制已绑定字节并追加manifest，管理投影不覆盖原执行证据。
    def persist_proof(self, envelope, body):
        source = regular_path(self.supervisor_proof_root / body["operation_id"], directory=True)
        destination = _mkdir(self.operation_folder() / "proof")
        for item in body["files"]:
            raw = _read(source / item["path"], limit=MAX_PROOF_FILE_BYTES)
            require(len(raw) == item["size_bytes"] and bytes_digest(raw) == item["sha256"], "D4_MANAGEMENT_PROOF_BYTES_CHANGED")
            self.persist_equal(destination / item["path"], raw)
        self.persist_equal(destination / "proof-envelope.json", canonical(envelope) + b"\n")
        manifest = {"schema": "d4-management-proof-manifest/v1", "operation_id": body["operation_id"], "envelope_digest": digest(envelope), "files": body["files"]}
        raw = canonical(manifest) + b"\n"
        self.persist_equal(self.operation_folder() / "proof-manifest.json", raw)
        return {"schema": "d4-management-proof-reference/v1", "manifest_ref": body["operation_id"] + "/proof-manifest.json", "manifest_sha256": bytes_digest(raw)}

    def verify_proof_reference(self, reference, envelope):
        fields(reference, {"schema", "manifest_ref", "manifest_sha256"})
        operation = self.case["bindings"]["operation_id"]
        require(reference["schema"] == "d4-management-proof-reference/v1" and reference["manifest_ref"] == operation + "/proof-manifest.json", "D4_MANAGEMENT_PROOF_REFERENCE_INVALID")
        raw = _read(self.management_root / operation / "proof-manifest.json", limit=64 * 1024)
        require(bytes_digest(raw) == reference["manifest_sha256"], "D4_MANAGEMENT_PROOF_BYTES_CHANGED")
        manifest = strict_json(raw, maximum=64 * 1024)
        require(manifest == {"schema": "d4-management-proof-manifest/v1", "operation_id": operation, "envelope_digest": digest(envelope), "files": envelope["body"]["files"]}, "D4_MANAGEMENT_PROOF_REFERENCE_INVALID")
        directory = regular_path(self.management_root / operation / "proof", directory=True)
        require(strict_json(_read(directory / "proof-envelope.json")) == envelope, "D4_MANAGEMENT_PROOF_BYTES_CHANGED")
        require({p.name for p in directory.iterdir()} == {x["path"] for x in manifest["files"]} | {"proof-envelope.json"}, "D4_MANAGEMENT_PROOF_FILE_SET_CHANGED")
        for item in manifest["files"]:
            raw = _read(directory / item["path"], limit=MAX_PROOF_FILE_BYTES)
            require(len(raw) == item["size_bytes"] and bytes_digest(raw) == item["sha256"], "D4_MANAGEMENT_PROOF_BYTES_CHANGED")
        return True

    def resolved_row(self, c, payload, fp):
        old = c.execute("SELECT * FROM d2.d4_resolutions WHERE operation_id=%s", (self.case["bindings"]["operation_id"],)).fetchone()
        if old:
            require(old["request_digest"] == digest(payload) and old["actor_fingerprint"] == fp and old["idempotency_key"] == payload["idempotency_key"], "D4_MANAGEMENT_RESOLUTION_REPLAY_CONFLICT")
        return old

    # 使用原Run证据提交的同一会话互斥锁，忙时拒绝，不并行核清或重新派发旧业务。
    def resolve(self, fp, payload):
        validate_request(payload, self.case)
        with self.connect() as guard:
            ws, scope = self.principal(guard, fp, "operator", scope=self.case["bindings"]["scope_id"])
            self.get(guard, "Run", payload["run_id"], ws, scope)
            key = "d4-evidence-commit:" + payload["run_id"]
            acquired = guard.execute("SELECT pg_try_advisory_lock(hashtextextended(%s,0)) AS locked", (key,)).fetchone()
            require(acquired and acquired["locked"] is True, "D4_MANAGEMENT_COMMIT_BUSY")
            try:
                return self._resolve_locked(fp, payload)
            finally:
                guard.execute("SELECT pg_advisory_unlock(hashtextextended(%s,0))", (key,))

    # 证明、原采集落位及责任重核后，事务内追加resolution／Observation、结算并解锁；原unknown仍保存。
    def _resolve_locked(self, fp, payload):
        with self.connect() as c:
            m, original, unknown, f, source, management = self.bound_original(c, fp)
            if self.resolved_row(c, payload, fp):
                return {**self.report(fp, payload["run_id"]), "replayed": True}
            durable = self.intent(fp, payload)
            run, cancellation, rebase = self.cancellation_rebase(c, m, payload, durable_intent=durable)
            require(run["execution_state"] in {"execution_unknown", "cancel_requested", "cancel_pending"}, "D4_MANAGEMENT_CLOSEOUT_STATE_INVALID")
            self.require_liability(c, m, run)
            self.intent(fp, payload, create=True)
        route = "/management/resolve" if proof_kind(self.case) == STOPPED_REMOVED else "/management/created-never-started"
        response = mtls_post(self.settings["management_supervisor_url"], route, payload, self.settings["cert"], self.settings["key"], self.settings["ca"])
        fields(response, {"envelope"})
        envelope = response["envelope"]
        proof = self.validate_proof(envelope, m, original, payload)
        proof_ref = self.persist_proof(envelope, proof)
        self.verify_proof_reference(proof_ref, envelope)
        files, observation_data = self.intake_bytes(original, m)
        if proof_kind(self.case) == NEVER_STARTED:
            require(observation_data.get("checks") == [] and observation_data.get("coverage", {}).get("nodes", {}).get("started") == 0, "D4_MANAGEMENT_UNEXECUTED_OBSERVATION_REQUIRED")
        else:
            # This subtype commits exactly the recorded intake. In particular
            # an independently readable JUnit pass never fills an empty check
            # list or a missing original pytest coverage count.
            require(observation_data.get("coverage", {}).get("nodes", {}).get("started") == 1
                    and observation_data.get("error") == original["error"], "D4_MANAGEMENT_STARTED_OBSERVATION_REQUIRED")
        reference = self.place_original(fp, m, original, unknown, files)
        verification = self.store.verify(reference, expected_subject=evidence_subject(original))
        require(verification["available"], "COMMITTED_BYTES_UNAVAILABLE")
        with self.connect() as c:
            m2, original2, unknown2, f2, source2, management2 = self.bound_original(c, fp)
            require(m2 == m and original2 == original and unknown2["digest"] == unknown["digest"] and f2 == f and source2 == source and management2 == management, "D4_MANAGEMENT_PARENT_CHANGED")
            require(self.resolved_row(c, payload, fp) is None and not c.execute("SELECT 1 FROM d2.observation_index WHERE run_id=%s", (m["run_id"],)).fetchone(), "D4_MANAGEMENT_CONCURRENT_COMMIT")
            run, cancellation, rebase = self.cancellation_rebase(c, m, payload, durable_intent=True)
            reservations = self.require_liability(c, m, run)
            self.validate_proof(envelope, m, original, payload)
            self.verify_proof_reference(proof_ref, envelope)
            latest = self.store.verify(reference, expected_subject=evidence_subject(original))
            require(latest["available"] and latest["files"] == verification["files"], "COMMITTED_BYTES_UNAVAILABLE")
            resolution = c.execute("INSERT INTO d2.d4_resolutions(operation_id,run_id,unknown_digest,manifest_digest,actor_fingerprint,idempotency_key,request_digest,envelope,digest,proof_reference) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *",
                (m["operation_id"], m["run_id"], unknown["digest"], digest(m), fp, payload["idempotency_key"], digest(payload), Jsonb(envelope), digest(envelope), Jsonb(proof_ref))).fetchone()
            outcome, edge = closeout_edge(run["execution_state"], cancellation, resolution["seq"])
            result = self.commit_core(c, m, original, unknown, f, observation_data, reference, latest, resolution, proof, proof_ref, outcome, edge, cancellation, rebase)
            for item in reservations:
                c.execute("UPDATE d2.accounts SET reserved=reserved-%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s", (item["amount"] - item["used"], m["workspace_id"], m["scope_id"], item["level"], item["account_id"], item["unit"]))
            c.execute("UPDATE d2.reservations SET settled=true WHERE run_id=%s", (m["run_id"],))
            c.execute("DELETE FROM d2.target_locks WHERE run_id=%s", (m["run_id"],))
        return {**self.report(fp, m["run_id"]), "replayed": False}

    # 隔离锁和完整五层未结算预留必须仍属原Run，真实动作扣账不能靠计数猜测。
    def require_liability(self, c, m, run):
        lock = c.execute("SELECT * FROM d2.target_locks WHERE run_id=%s FOR UPDATE", (m["run_id"],)).fetchone()
        require(lock and lock["resource_key"] == "d4-instance:" + m["instance_id"] and lock["quarantined"] is True, "D4_MANAGEMENT_UNKNOWN_LOCK_REQUIRED")
        rows = c.execute("SELECT * FROM d2.reservations WHERE run_id=%s ORDER BY level,unit FOR UPDATE", (m["run_id"],)).fetchall()
        check_reservations(rows, m, run)
        for item in rows:
            require(item["used"] == (1 if item["unit"] == "start_unit" else 0), "D4_MANAGEMENT_ACTION_LEDGER_MISMATCH")
        return rows

    def place_original(self, fp, m, original, unknown, files):
        with self.connect() as c:
            self.principal(c, fp, "operator", scope=m["scope_id"])
            intake = c.execute("SELECT * FROM d2.intakes WHERE run_id=%s", (m["run_id"],)).fetchone()
        if intake:
            require(intake["receipt_digest"] == unknown["digest"], "INTAKE_RECEIPT_MISMATCH")
            staged = intake["reference"]
        else:
            staged = self.store.stage(m["entry"], evidence_subject(original), files)
            with self.connect() as c:
                self.principal(c, fp, "operator", scope=m["scope_id"])
                c.execute("INSERT INTO d2.intakes VALUES(%s,%s,%s)", (m["run_id"], unknown["digest"], Jsonb(staged)))
        reference = {key: staged[key] for key in ("manifest_ref", "manifest_sha256")}
        if not self.store.verify(reference, expected_subject=evidence_subject(original))["available"]:
            reference = self.store.finish(staged)
        return reference

    # Observation继续引用原报告／错误／清理事实，新Completion另列管理证明，不把原失败改成通过。
    def commit_core(self, c, m, original, unknown, f, observation_data, reference, verification, resolution, proof, proof_ref, outcome, edge, cancellation, rebase):
        ws, scope, run_id = m["workspace_id"], m["scope_id"], m["run_id"]
        artifact_ids = []
        for item in verification["files"]:
            version = self.support(c, "ObjectVersionKey", ws, scope, {"relative_path": "evidence/" + run_id + "/" + item["path"], "sha256": item["sha256"], "size_bytes": item["size_bytes"]}, owner="evidence_service")
            upload = self.support(c, "UploadSessionKey", ws, scope, {"run_id": run_id, "receipt_digest": unknown["digest"]}, owner="evidence_service")
            media = "application/json" if item["path"].endswith(".json") else "application/xml" if item["path"].endswith(".xml") else "text/plain"
            artifact = self.insert(c, "Artifact", "evidence_service", ws, scope, artifact_state="committed", object_version_ref=version, upload_session_ref=upload, sha256=item["sha256"], size_bytes=item["size_bytes"], media_type=media, provenance_ref=m["provenance_ref"], retention_policy_ref=f["revisions"]["retention"]["id"], committed_at=utcnow())
            artifact_ids.append(artifact["artifact_id"])
        artifact_set = self.support(c, "ArtifactSetKey", ws, scope, {"artifact_ids": artifact_ids, "reference": reference}, owner="evidence_service")
        management = {"resolution_digest": resolution["digest"], "resolution_seq": resolution["seq"], "proof_reference": proof_ref, **rebase}
        completion = self.support(c, "CompletionManifestKey", ws, scope, {"attempt_id": m["attempt_id"], "operation_id": m["operation_id"], "receipt_digest": unknown["digest"], "required_artifact_ids": artifact_ids, "cleanup": proof["cleanup"], "original_cleanup": original["cleanup"], "reference": reference, "management_resolution": management}, owner="evidence_service")
        observation = self.insert(c, "Observation", "evidence_service", ws, scope, origin_kind="platform_execution", attempt_id=m["attempt_id"], related_task_id=m["task_id"], target_snapshot_id=m["target_snapshot_id"], observed_by_ref=f["supervisor_id"], occurred_at=original["received_at"], committed_at=utcnow(), observation_schema_ref=f["revisions"]["observation_schema"]["id"], payload={"entry": m["entry"], "report": observation_data, "cleanup": original["cleanup"], "error": original["error"], "execution_outcome": outcome, "formal_verdict": None, "management_resolution": management}, artifact_set_ref=artifact_set, provenance_ref=m["provenance_ref"], source_assurance_ref=m["source_assurance_ref"])
        c.execute("INSERT INTO d2.observation_index(run_id,observation_id,reference) VALUES(%s,%s,%s)", (run_id, observation["observation_id"], Jsonb(reference)))
        fact = {"receipt_digest": unknown["digest"], "resolution_digest": resolution["digest"], "resolution_seq": resolution["seq"], "committed_observation_id": observation["observation_id"], "completion_manifest_ref": completion, "cancel_seq": cancellation["seq"] if cancellation else None, "execution_outcome": outcome, "supervisor_cancel_acknowledged": False, **rebase}
        for kind, obj in self.subjects(c, m):
            if obj["cleanup_state"] != "cleaned":
                self.update(c, kind, obj, "CL_done", fact, cleanup_state="cleaned")
        for kind, obj in self.subjects(c, m):
            if kind == "Run":
                self.assert_children(c, m, outcome)
            self.update(c, kind, obj, edge, fact, execution_state=outcome, ended_at=proof["observed_at"], **({"completion_manifest_ref": completion} if kind == "Attempt" else {}))
        self.mirror(c, m, fact, confirmed_ended_at=proof["observed_at"], provider_state_raw={"status": outcome, "original_status": "unknown", "receipt_digest": unknown["digest"], "management_resolution_digest": resolution["digest"], "resolution_seq": resolution["seq"]}, last_queried_at=utcnow())
        c.execute("INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)", ("Attempt", m["attempt_id"], "completion_manifest_ref", "CompletionManifestKey", completion, ws, scope))
        return observation

    # 重复读只读事务中核resolution、原字节、状态及结算，资料不完整仍显示责任，读取不触发恢复。
    def report(self, fp, run_id):
        require(run_id == self.case["bindings"]["run_id"], "D4_MANAGEMENT_CASE_DENIED")
        with self.connect() as c:
            c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            # Original helper row locks are used for mutations, not this report.
            m, original, unknown, f, source, management = self.readonly_original(c, fp)
            run = self.get(c, "Run", run_id, m["workspace_id"], m["scope_id"])
            resolution = c.execute("SELECT * FROM d2.d4_resolutions WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            index = c.execute("SELECT * FROM d2.observation_index WHERE run_id=%s", (run_id,)).fetchone()
            lock = c.execute("SELECT * FROM d2.target_locks WHERE run_id=%s", (run_id,)).fetchone()
            rows = c.execute("SELECT * FROM d2.reservations WHERE run_id=%s ORDER BY level,unit", (run_id,)).fetchall()
            response = {"schema": STOPPED_REPORT_SCHEMA if proof_kind(self.case) == STOPPED_REMOVED else REPORT_SCHEMA, "run_id": run_id, "operation_id": m["operation_id"], "row_version": run["row_version"], "execution_state": run["execution_state"], "cleanup_state": run["cleanup_state"], "unknown_digest": unknown["digest"], "source_execution_binding": source, "management_binding": management, "resolution_digest": None, "resolution_seq": None, "resolution_envelope": None, "proof_reference": None, "observation_id": None, "execution_outcome": run["execution_state"], "cleanup_confirmed": False, "responsibility_retained": True, "target_lock_absent": lock is None, "reservations_settled": len(rows) == 10 and all(x["settled"] for x in rows), "resolution_signature_verified": False, "original_evidence_verified": False, "management_proof_verified": False}
            if proof_kind(self.case) == STOPPED_REMOVED:
                response["proof_kind"] = STOPPED_REMOVED
            intent_path = self.management_root / m["operation_id"] / "request.json"
            response.update(pending_management_request=None, management_request_digest=None)
            if intent_path.exists():
                saved_intent = strict_json(_read(intent_path))
                self.intent(fp, saved_intent["request"])
                response.update(pending_management_request=deepcopy(saved_intent["request"]), management_request_digest=saved_intent["request_digest"])
            if resolution is None:
                require(index is None, "D4_MANAGEMENT_INDEX_WITHOUT_RESOLUTION")
                return response
            require(index is not None and resolution["digest"] == digest(resolution["envelope"]) and resolution["unknown_digest"] == unknown["digest"] and resolution["manifest_digest"] == digest(m), "D4_MANAGEMENT_RESOLUTION_BINDING_INVALID")
            intent = strict_json(_read(self.operation_folder() / "request.json"))
            self.intent(resolution["actor_fingerprint"], intent["request"])
            require(resolution["request_digest"] == digest(intent["request"]), "D4_MANAGEMENT_RESOLUTION_BINDING_INVALID")
            proof = self.validate_proof(resolution["envelope"], m, original, intent["request"])
            self.verify_proof_reference(resolution["proof_reference"], resolution["envelope"])
            verification = self.store.verify(index["reference"], expected_subject=evidence_subject(original))
            require(verification["available"] and verification["files"] == original["intake"]["files"], "COMMITTED_BYTES_UNAVAILABLE")
            observation = self.get(c, "Observation", str(index["observation_id"]), m["workspace_id"], m["scope_id"])
            self.verify_committed(c, m, original, f, resolution, index, observation, verification)
            check_reservations([{**item, "settled": False} for item in rows], m, run)
            require(all(item["used"] == (1 if item["unit"] == "start_unit" else 0) for item in rows), "D4_MANAGEMENT_ACTION_LEDGER_MISMATCH")
            cancellation = c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            outcome = "cancelled" if cancellation else "error"
            require(not cancellation or cancellation["seq"] < resolution["seq"] and cancellation["completion_first"] is False, "D4_MANAGEMENT_CANCEL_ORDER_INVALID")
            require(run["execution_state"] == outcome and run["cleanup_state"] == "cleaned" and lock is None and response["reservations_settled"], "D4_MANAGEMENT_CORE_CLOSEOUT_INCOMPLETE")
            response.update(resolution_digest=resolution["digest"], resolution_seq=resolution["seq"], resolution_envelope=resolution["envelope"], proof_reference=resolution["proof_reference"], observation_id=str(index["observation_id"]), execution_outcome=outcome, cleanup_confirmed=True, responsibility_retained=False, resolution_signature_verified=True, original_evidence_verified=True, management_proof_verified=True, pending_management_request=None)
            return response

    # 只读投影显式抑制历史helper行锁且finally还原线程局部开关，不放宽修改路径的锁要求。
    def readonly_original(self, c, fp):
        # D4's active=False historical resolver takes row locks. Explicitly
        # suppress locks only for this repeatable-read SELECT-only projection.
        self.projection_context.readonly = True
        try:
            return self.bound_original(c, fp)
        finally:
            self.projection_context.readonly = False

    def locked_run(self, c, run_id, ws, scope):
        if not getattr(self.projection_context, "readonly", False):
            return super().locked_run(c, run_id, ws, scope)
        self.get(c, "Run", run_id, ws, scope)
        row = c.execute("SELECT * FROM d2.runs WHERE run_id=%s AND workspace_id=%s AND scope_id=%s", (run_id, ws, scope)).fetchone()
        require(row and row["manifest"].get("profile") == PROFILE, "RUN_SCOPE_DENIED")
        return row, row["manifest"]

    # 从数据库Artifact／版本／上传到实际文件与Completion逐项闭合，确认管理收尾不等于新业务验收。
    def verify_committed(self, c, m, original, f, resolution, index, observation, verification):
        ws, scope = m["workspace_id"], m["scope_id"]
        require(observation["attempt_id"] == m["attempt_id"] and observation["occurred_at"] == original["received_at"] and observation["observation_schema_ref"] == f["revisions"]["observation_schema"]["id"] and observation["payload"]["cleanup"] == original["cleanup"] and observation["payload"]["error"] == original["error"], "D4_MANAGEMENT_OBSERVATION_BINDING_INVALID")
        artifact_set = self.get(c, "ArtifactSetKey", observation["artifact_set_ref"], ws, scope)
        require(artifact_set["reference"] == index["reference"], "D4_MANAGEMENT_ARTIFACT_BINDING_INVALID")
        raw_observation = _read(self.store.final / m["run_id"] / m["task_id"] / "observation.json")
        require(observation["payload"]["report"] == strict_json(raw_observation), "D4_MANAGEMENT_OBSERVATION_BINDING_INVALID")
        found = {}
        for identifier in artifact_set["artifact_ids"]:
            artifact = self.get(c, "Artifact", identifier, ws, scope)
            version = self.get(c, "ObjectVersionKey", artifact["object_version_ref"], ws, scope)
            upload = self.get(c, "UploadSessionKey", artifact["upload_session_ref"], ws, scope)
            require(artifact["artifact_state"] == "committed" and artifact["sha256"] == version["sha256"] and artifact["size_bytes"] == version["size_bytes"] and artifact["provenance_ref"] == m["provenance_ref"] and version["relative_path"] not in found, "D4_MANAGEMENT_ARTIFACT_BINDING_INVALID")
            require(upload["run_id"] == m["run_id"] and upload["receipt_digest"] == self.case["original"]["unknown"]["digest"], "D4_MANAGEMENT_ARTIFACT_BINDING_INVALID")
            found[version["relative_path"]] = (artifact["sha256"], artifact["size_bytes"])
        require(found == {"evidence/" + m["run_id"] + "/" + x["path"]: (x["sha256"], x["size_bytes"]) for x in verification["files"]}, "D4_MANAGEMENT_ARTIFACT_BINDING_INVALID")
        states = []
        for kind, key in (("Run", "run_id"), ("Task", "task_id"), ("Attempt", "attempt_id"), ("ExecutionOperation", "operation_id")):
            body = self.get(c, kind, m[key], ws, scope)
            states.append(body["execution_state"])
            if kind != "ExecutionOperation":
                require(body["cleanup_state"] == "cleaned", "D4_MANAGEMENT_CORE_CLOSEOUT_INCOMPLETE")
            if kind == "Attempt":
                completion = self.get(c, "CompletionManifestKey", body["completion_manifest_ref"], ws, scope)
                require(completion["receipt_digest"] == self.case["original"]["unknown"]["digest"] and completion["reference"] == index["reference"] and completion["management_resolution"]["resolution_digest"] == resolution["digest"] and completion["management_resolution"]["proof_reference"] == resolution["proof_reference"]
                        and completion["original_cleanup"] == original["cleanup"] and completion["cleanup"] == resolution["envelope"]["body"]["cleanup"]
                        and completion["required_artifact_ids"] == artifact_set["artifact_ids"], "D4_MANAGEMENT_COMPLETION_BINDING_INVALID")
        require(len(set(states)) == 1 and states[0] in {"error", "cancelled"}, "D4_MANAGEMENT_CORE_CLOSEOUT_INCOMPLETE")


def create_app(settings):
    repo = D4RecoveryRepository(settings)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.repository = repo

    @app.exception_handler(D2Error)
    async def failure(request, exc):
        return JSONResponse({"ok": False, "error": exc.code}, status_code=403)

    @app.exception_handler(EvidenceError)
    async def evidence_failure(request, exc):
        return JSONResponse({"ok": False, "error": exc.code}, status_code=403)

    def fp(request):
        value = request.scope.get("tls_fingerprint")
        require(type(value) is str, "MTLS_IDENTITY_REQUIRED")
        return value

    @app.post("/management/resolve")
    async def resolve(request: Request):
        import asyncio
        return await asyncio.to_thread(repo.resolve, fp(request), strict_json(await request.body(), maximum=4096))

    @app.post("/management/report")
    async def report(request: Request):
        payload = strict_json(await request.body(), maximum=4096)
        fields(payload, {"run_id"})
        return repo.report(fp(request), payload["run_id"])

    @app.post("/shutdown")
    async def shutdown(request: Request):
        fields(strict_json(await request.body(), maximum=4096), set())
        status = repo.report(fp(request), repo.case["bindings"]["run_id"])
        require(status["responsibility_retained"] is False and status["cleanup_confirmed"] is True, "D4_MANAGEMENT_UNRESOLVED_RESPONSIBILITY")
        callback = getattr(app.state, "shutdown_callback", None)
        require(callback is not None, "D4_MANAGEMENT_SHUTDOWN_UNAVAILABLE")
        callback()
        return {"ok": True}
    return app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--settings", type=Path, required=True)
    args = parser.parse_args()
    settings = strict_json(regular_path(args.settings).read_bytes(), maximum=256 * 1024)
    validate_listener(settings)
    serve_mtls(create_app(settings), settings["host"], settings["port"], settings["cert"], settings["key"], settings["ca"], settings["allowed_fingerprints"])


if __name__ == "__main__":
    main()
