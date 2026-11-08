"""Independent SELECT-only audit of the one approved original RC2 closeout.

Default performs no task I/O. --execute uses the existing runtime credential
FILE reference, repeatable-read READ ONLY PG, historical signatures and sealed
bytes. It never calls management APIs, Docker, a target or a core mutator. The
historical proof is not a new observation of live OS/container state.
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from uuid import UUID, uuid4


ROOT = Path("/srv/quality-platform-d4-6a76cca0b89a")
SOURCE_SHA = "e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de"
MANAGEMENT_SHA = "9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390"
BEFORE_SHA = "ff854217b0bb1bfa3e2e7053fe56e047a37775e4a9c53f9d1f55f1f3baed1bd4"
MODE = "d4-created-never-started-management/v1"
HASH = re.compile(r"[0-9a-f]{64}\Z")


class AuditError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise AuditError(code)


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def compatible(value):
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    raise TypeError(type(value).__name__)


def normalized(value):
    return json.loads(json.dumps(value, default=compatible, allow_nan=False))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_code(error):
    code = getattr(error, "code", None)
    if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_:.-]{0,159}", code):
        return code
    state = getattr(error, "sqlstate", None)
    return type(error).__name__ + (":" + state if type(state) is str and re.fullmatch(r"[A-Z0-9]{5}", state) else "")


def regular(path, *, directory=False):
    path = Path(path).absolute()
    require(".." not in path.parts and path.is_relative_to(ROOT), "ORIGINAL_AUDIT_OUTSIDE_OWNED_ROOT")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400, "ORIGINAL_AUDIT_LINK_DENIED")
    require(path.is_dir() if directory else path.is_file() and path.stat().st_nlink == 1, "ORIGINAL_AUDIT_PATH_KIND_INVALID")
    return path


def read_bytes(path, expected=None):
    path = regular(path)
    require(path.stat().st_size <= 2 * 1024 * 1024, "ORIGINAL_AUDIT_INPUT_SIZE_LIMIT")
    raw = path.read_bytes()
    require(len(raw) <= 2 * 1024 * 1024 and (expected is None or sha(raw) == expected), "ORIGINAL_AUDIT_INPUT_BYTES_CHANGED")
    return raw


def decode(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "ORIGINAL_AUDIT_DUPLICATE_KEY")
            result[key] = value
        return result
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(AuditError("ORIGINAL_AUDIT_NONFINITE_JSON")))
    canonical(value)
    return value


def put(path, value):
    with path.open("xb") as stream:
        if hasattr(os, "fchmod"):
            os.fchmod(stream.fileno(), 0o600)
        stream.write(json.dumps(value, ensure_ascii=False, allow_nan=False, default=compatible, indent=2).encode("utf-8") + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


class Audit:
    def __init__(self, args):
        self.args, self.checks, self.directory, self.snapshot = args, [], None, {}
        self.started, self.tick, self.error = utcnow(), time.monotonic(), None

    def check(self, name, fn):
        try:
            detail = fn()
            self.checks.append({"name": name, "status": "passed", "detail": detail, "at": utcnow()})
        except Exception as error:
            self.checks.append({"name": name, "status": "failed", "error": safe_code(error), "at": utcnow()})

    def prepare(self):
        require(sys.platform == "linux" and self.args.root.absolute() == ROOT, "ORIGINAL_AUDIT_OWNED_LINUX_ONLY")
        require(type(MANAGEMENT_SHA) is str and HASH.fullmatch(MANAGEMENT_SHA), "ORIGINAL_AUDIT_RC4_FREEZE_NOT_BOUND")
        regular(ROOT, directory=True)
        self.settings_path = regular(self.args.control_settings or ROOT / "management-recovery/rc4-v1/control-settings.json")
        require(self.settings_path == ROOT / "management-recovery/rc4-v1/control-settings.json", "ORIGINAL_AUDIT_RC4_PROFILE_REQUIRED")
        self.settings = decode(read_bytes(self.settings_path))
        require(self.settings.get("mode") == MODE, "ORIGINAL_AUDIT_MANAGEMENT_PROFILE_REQUIRED")
        self.case = decode(read_bytes(self.settings["case_path"], self.settings["case_sha256"]))
        require(self.case.get("schema") == "d4-created-never-started-case/v1", "ORIGINAL_AUDIT_CASE_REQUIRED")
        self.bindings = self.case["bindings"]
        self.case_source = self.case["source_release"]
        require(self.case_source["version"] == "0.4.0rc2" and self.case_source["baseline_sha256"] == SOURCE_SHA,
            "ORIGINAL_AUDIT_SOURCE_RELEASE_INVALID")
        self.raw_originals = {key: read_bytes(item["path"], item["sha256"]) for key, item in self.case["original"].items()}
        self.original_manifest = decode(self.raw_originals["manifest"])
        self.original_unknown = decode(self.raw_originals["unknown"])
        self.original_journal = decode(self.raw_originals["journal"])
        require(digest(self.original_manifest) == self.case["original"]["manifest"]["digest"]
            and digest(self.original_unknown) == self.case["original"]["unknown"]["digest"], "ORIGINAL_AUDIT_CANONICAL_BINDING_INVALID")
        self.before_path = regular(self.args.before_snapshot or ROOT / "unknown-observations/20261022T183342Z-6b9d1541/output/database-snapshot.json")
        self.before = decode(read_bytes(self.before_path, BEFORE_SHA))
        platform, baseline = regular(self.settings["platform_root"], directory=True), regular(self.settings["baseline_path"])
        require(platform == ROOT / "releases/platform-0.4.0rc4" and baseline == ROOT / "baselines/platform-0.4.0rc4.json",
            "ORIGINAL_AUDIT_RC4_PATHS_REQUIRED")
        require(sha(read_bytes(baseline)) == MANAGEMENT_SHA, "ORIGINAL_AUDIT_RC4_BASELINE_REQUIRED")
        # Verify the exact release map before importing that code.
        expected = decode(read_bytes(baseline))
        actual = {path.relative_to(platform).as_posix(): sha(read_bytes(path)) for path in platform.rglob("*") if path.is_file()}
        require(expected.get("schema") == "project-portability-baseline/v1" and expected.get("files") == actual and len(actual) == 45,
            "ORIGINAL_AUDIT_RC4_FILE_SET_CHANGED")
        sys.path.insert(0, str(platform / "src"))
        from quality_platform import __version__
        from quality_platform.d2_common import verify
        from quality_platform.d4_control import BINDINGS, evidence_subject
        from quality_platform.d4_evidence import D4EvidenceStore
        from quality_platform.d4_recovery_proof import PROOF_FILES
        from quality_platform.release import verify_release
        require(__version__ == "0.4.0rc4", "ORIGINAL_AUDIT_RC4_IMPORT_REQUIRED")
        self.verify, self.subject, self.verify_release, self.proof_files = verify, evidence_subject, verify_release, PROOF_FILES
        self.common_bindings = BINDINGS
        self.source_release = verify_release(regular(self.case_source["platform_root"], directory=True), regular(self.case_source["baseline_path"]))
        require(self.source_release == {"baseline_sha256": SOURCE_SHA, "platform_files_checked": 42}, "ORIGINAL_AUDIT_RC2_RELEASE_CHANGED")
        self.original_body = verify(self.original_unknown, self.settings["receipt_public_key"])
        self.store_root = regular(self.settings["evidence_root"], directory=True)
        regular(self.store_root / "staging", directory=True)
        regular(self.store_root / "evidence", directory=True)
        self.store = D4EvidenceStore(self.store_root)
        self.db = decode(read_bytes(self.settings["db_file"]))["control"]
        require({key: self.db.get(key) for key in ("host", "port", "dbname", "user")} == {
            "host": "127.0.0.1", "port": 15442, "dbname": "quality_d4_rc2", "user": "d2_control"}, "ORIGINAL_AUDIT_DATABASE_DENIED")
        output = Path(self.args.output_root or ROOT / "original-resolution-audits").absolute()
        forbidden = [platform, Path(self.case_source["platform_root"]), self.store_root, self.settings_path.parent,
            ROOT / "control-secrets", ROOT / "supervisor-secrets", ROOT / "client-secrets", ROOT / "preparation-secrets",
            ROOT / "runs", ROOT / "supervisor", ROOT / "intake", *map(Path, self.case["original_supervisor"].values())]
        require(output != ROOT and output.is_relative_to(ROOT) and ".." not in output.parts
            and not any(output == p or output.is_relative_to(p) or p.is_relative_to(output) for p in forbidden), "ORIGINAL_AUDIT_OUTPUT_BOUNDARY_INVALID")
        parent = output
        while not parent.exists():
            parent = parent.parent
        regular(parent, directory=True)
        output.mkdir(parents=True, mode=0o700, exist_ok=True)
        regular(output, directory=True)
        self.directory = output / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.directory.mkdir(mode=0o700, exist_ok=False)

    def all(self, sql, values=()):
        return self.connection.execute(sql, values).fetchall()

    def one(self, sql, values=()):
        rows = self.all(sql, values)
        require(len(rows) == 1, "ORIGINAL_AUDIT_EXACT_ONE_ROW_REQUIRED")
        return rows[0]

    def entity(self, kind, identifier):
        row = self.one("SELECT kind,id,workspace_id,scope_id,body,version FROM d2.entities WHERE kind=%s AND id=%s AND workspace_id=%s AND scope_id=%s",
            (kind, identifier, self.bindings["workspace_id"], self.bindings["scope_id"]))
        require(row["body"]["row_version"] == row["version"], "ORIGINAL_AUDIT_ROW_VERSION_MISMATCH")
        return row

    def execute(self):
        import psycopg
        from psycopg.rows import dict_row
        with psycopg.connect(**(self.db | {"connect_timeout": 5}), row_factory=dict_row) as connection:
            self.connection = connection
            connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            connection.execute("SET LOCAL statement_timeout='10000ms'")
            connection.execute("SET LOCAL lock_timeout='5000ms'")
            self.check("actual_transaction_is_repeatable_read_read_only_runtime_role", self.transaction)
            b = self.bindings
            self.rows = self.snapshot
            self.rows["run_input"] = self.one("SELECT run_id,workspace_id,scope_id,manifest FROM d2.runs WHERE run_id=%s", (b["run_id"],))
            self.rows["unknowns"] = self.all("SELECT * FROM d2.d4_unknowns WHERE operation_id=%s", (b["operation_id"],))
            self.rows["resolutions"] = self.all("SELECT * FROM d2.d4_resolutions WHERE operation_id=%s", (b["operation_id"],))
            self.rows["cancellations"] = self.all("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (b["operation_id"],))
            self.rows["normal_receipts"] = self.all("SELECT * FROM d2.receipts WHERE operation_id=%s", (b["operation_id"],))
            self.rows["original_progress"] = self.all("SELECT * FROM d2.d3_progress WHERE operation_id=%s", (b["operation_id"],))
            self.rows["actions"] = self.all("SELECT * FROM d2.d4_actions WHERE operation_id=%s", (b["operation_id"],))
            self.rows["legacy_actions"] = self.all("SELECT * FROM d2.actions WHERE operation_id=%s", (b["operation_id"],))
            self.rows["observation_index"] = self.all("SELECT * FROM d2.observation_index WHERE run_id=%s", (b["run_id"],))
            m = self.rows["run_input"]["manifest"]
            self.rows["observations"] = self.all("SELECT id,body FROM d2.entities WHERE kind='Observation' AND workspace_id=%s AND scope_id=%s AND body->>'attempt_id'=%s",
                (b["workspace_id"], b["scope_id"], m["attempt_id"]))
            self.rows["intakes"] = self.all("SELECT * FROM d2.intakes WHERE run_id=%s", (b["run_id"],))
            self.rows["reservations"] = self.all("SELECT * FROM d2.reservations WHERE run_id=%s ORDER BY level,unit", (b["run_id"],))
            self.rows["accounts"] = self.all("SELECT * FROM d2.accounts WHERE workspace_id=%s AND scope_id=%s ORDER BY level,account_id,unit", (b["workspace_id"], b["scope_id"]))
            self.rows["target_locks"] = self.all("SELECT * FROM d2.target_locks WHERE run_id=%s OR resource_key=%s", (b["run_id"], "d4-instance:" + m["instance_id"]))
            self.rows["core"] = [self.entity(kind, m[key]) for kind, key in (("Run", "run_id"), ("Task", "task_id"), ("Attempt", "attempt_id"), ("ExecutionOperation", "operation_id"))]
            self.rows["events"] = []
            for row in self.rows["core"]:
                self.rows["events"] += self.all("SELECT * FROM d2.events WHERE kind=%s AND id=%s ORDER BY version", (row["kind"], row["id"]))
            self.rows["other_runs"] = self.all("SELECT run_id FROM d2.runs WHERE run_id<>%s", (b["run_id"],))
            self.check("original_db_manifest_and_signed_unknown_are_unchanged", self.original_bindings)
            self.check("one_resolution_one_observation_one_action_no_new_business_facts", self.cardinality)
            self.check("original_normal_receipts_and_progress_remain_zero", lambda: self.ensure(not self.rows["normal_receipts"] and not self.rows["original_progress"] and not self.rows["legacy_actions"], "ORIGINAL_FACT_ROWS_WERE_INVENTED"))
            self.check("original_event_prefix_is_unchanged", self.original_events)
            self.check("cancel_then_resolution_service_sequence_and_original_unacknowledged_cancel", self.cancel_order)
            self.check("four_core_entities_terminal_cancelled_and_cleanup_mirrored", self.core_state)
            self.check("three_core_closeout_events_use_real_cancel_and_resolution_facts", self.closeout_events)
            self.check("core_event_versions_are_contiguous_and_match_current_cas", self.cas)
            self.check("all_ten_original_reservations_settled_without_rewriting_consumption", self.reservations)
            self.check("five_level_accounts_preserve_original_start_consumption_without_refund", self.accounts)
            self.check("original_quarantined_target_lock_is_absent", lambda: self.ensure(not self.rows["target_locks"], "ORIGINAL_LOCK_RETAINS_RESPONSIBILITY"))
            self.check("new_management_signature_and_source_execution_bindings_are_distinct", self.management_signature)
            self.check("original_intake_four_bytes_committed_once_without_junit_or_started_checks", self.original_evidence)
            self.check("independent_management_proof_reference_and_all_signed_bytes_match", self.management_evidence)
            self.check("observation_preserves_original_unknown_error_and_cleanup_history", self.observation)
            self.check("original_manifest_unknown_journal_raw_files_still_have_original_sha256", self.unchanged_files)
            self.check("source_rc2_and_management_rc4_full_release_maps_still_match_original_baselines", self.releases)
            put(self.directory / "database.read-only-snapshot.json", normalized(self.snapshot))

    @staticmethod
    def ensure(condition, code):
        require(condition, code)
        return True

    def transaction(self):
        row = self.one("SELECT current_setting('transaction_read_only') AS read_only,current_setting('transaction_isolation') AS isolation,current_database() AS db,current_user AS role")
        require(row == {"read_only": "on", "isolation": "repeatable read", "db": "quality_d4_rc2", "role": "d2_control"}, "ORIGINAL_AUDIT_TRANSACTION_INVALID")
        return row

    def original_bindings(self):
        m = self.rows["run_input"]["manifest"]
        require(m == self.original_manifest and digest(m) == self.case["original"]["manifest"]["digest"], "ORIGINAL_MANIFEST_CHANGED")
        rows = self.rows["unknowns"]
        require(len(rows) == 1 and rows[0]["envelope"] == self.original_unknown and rows[0]["digest"] == digest(self.original_unknown), "ORIGINAL_UNKNOWN_CHANGED")
        require(normalized(self.rows["actions"]) == self.before["d4_actions"], "ORIGINAL_ACTION_CHANGED")
        return {"source_execution_platform_version": m["execution_platform_version"], "source_execution_baseline_sha256": m["execution_baseline_sha256"], "unknown_digest": rows[0]["digest"]}

    def cardinality(self):
        require(len(self.rows["resolutions"]) == len(self.rows["observations"]) == len(self.rows["observation_index"]) == len(self.rows["intakes"]) == len(self.rows["actions"]) == 1
            and not self.rows["other_runs"], "ORIGINAL_AUDIT_CLOSEOUT_CARDINALITY_INVALID")
        return {"resolutions": 1, "observations": 1, "actions": 1, "intakes": 1, "other_original_database_runs": 0}

    def original_events(self):
        current = {str(row["event_id"]): row for row in normalized(self.rows["events"])}
        require(all(current.get(row["event_id"]) == row for row in self.before["events"]), "ORIGINAL_EVENT_HISTORY_CHANGED")
        return {"original_events_preserved": len(self.before["events"])}

    def cancel_order(self):
        require(len(self.rows["cancellations"]) == len(self.rows["resolutions"]) == 1, "ORIGINAL_CANCEL_AND_RESOLUTION_REQUIRED")
        cancel, resolution = self.rows["cancellations"][0], self.rows["resolutions"][0]
        require(cancel["reason"] == "deadline_exceeded" and cancel["completion_first"] is False and cancel["seq"] < resolution["seq"]
            and self.original_body["cancel_id"] is None and self.original_body["cancellation_seq"] is None, "ORIGINAL_CANCEL_ORDER_INVALID")
        return {"actual_cancel_seq": cancel["seq"], "management_resolution_seq": resolution["seq"], "ordering_source": "same database d3_fact_order sequence", "original_cancel_acknowledged": False}

    def core_state(self):
        require(all(row["body"]["execution_state"] == "cancelled" for row in self.rows["core"])
            and all(row["body"]["cleanup_state"] == "cleaned" for row in self.rows["core"] if row["kind"] != "ExecutionOperation"), "ORIGINAL_CORE_NOT_CANCELLED_AND_CLEANED")
        return {row["kind"]: {"state": row["body"]["execution_state"], "row_version": row["version"]} for row in self.rows["core"]}

    def closeout_events(self):
        cancel, resolution = self.rows["cancellations"][0], self.rows["resolutions"][0]
        result = {}
        for kind in ("Run", "Task", "Attempt"):
            events = [row for row in self.rows["events"] if row["kind"] == kind]
            request = [row for row in events if row["edge"] == "EX_cancel_request"]
            close = [row for row in events if row["edge"] in {"EX_cancel_stopped", "EXU_cancelled"}]
            cleanup = [row for row in events if row["edge"] == "CL_done"]
            require(len(request) == len(close) == len(cleanup) == 1 and request[0]["version"] < cleanup[0]["version"] < close[0]["version"]
                and close[0]["edge"] == "EX_cancel_stopped", "ORIGINAL_CLOSEOUT_EDGE_ORDER_INVALID")
            require(request[0]["fact"]["cancellation_seq"] == cancel["seq"], "ORIGINAL_CANCEL_EVENT_BINDING_INVALID")
            for row in (cleanup[0], close[0]):
                fact = row["fact"]
                require(fact["cancel_seq"] == cancel["seq"] and fact["resolution_seq"] == resolution["seq"] and fact["resolution_digest"] == resolution["digest"]
                    and fact["receipt_digest"] == self.case["original"]["unknown"]["digest"] and fact["execution_outcome"] == "cancelled"
                    and fact["supervisor_cancel_acknowledged"] is False, "ORIGINAL_FINAL_EVENT_FACT_INVALID")
            result[kind] = {"cancel_version": request[0]["version"], "cleanup_version": cleanup[0]["version"], "terminal_version": close[0]["version"], "terminal_edge": close[0]["edge"]}
        return result

    def cas(self):
        for core in self.rows["core"]:
            versions = sorted(row["version"] for row in self.rows["events"] if row["kind"] == core["kind"])
            require(versions == list(range(2 if core["kind"] == "ExecutionOperation" else 1, core["version"] + 1)), "ORIGINAL_CAS_EVENT_SEQUENCE_INVALID")
        return True

    def reservations(self):
        old = {(row["level"], row["unit"]): row for row in self.before["reservations"]}
        current = {(row["level"], row["unit"]): row for row in normalized(self.rows["reservations"])}
        require(len(current) == 10 and set(current) == set(old), "ORIGINAL_TEN_RESERVATIONS_REQUIRED")
        for key, row in current.items():
            require(row == old[key] | {"settled": True} and row["used"] == (1 if row["unit"] == "start_unit" else 0), "ORIGINAL_RESERVATION_USAGE_CHANGED")
        return {"reservations_settled": 10, "start_consumption_at_each_level": 1, "http_consumption_at_each_level": 0}

    def accounts(self):
        key = lambda row: (row["level"], str(row["account_id"]), row["unit"])
        old = {key(row): row for row in self.before["corresponding_accounts"]}
        current = {key(row): row for row in normalized(self.rows["accounts"])}
        require(len(current) == 10 and current == old, "ORIGINAL_ACCOUNT_DEBIT_OR_CEILING_CHANGED")
        require(all(row["reserved"] == 0 and row["consumed"] == (1 if row["unit"] == "start_unit" else 0) for row in current.values()), "ORIGINAL_CONSUMPTION_REFUNDED_OR_RESERVATION_RETAINS_AMOUNT")
        return {"accounts_unchanged": 10, "consumption_refunded": False, "remaining_reserved_amount": 0}

    def management_signature(self):
        resolution = self.rows["resolutions"][0]
        proof = self.verify(resolution["envelope"], self.settings["receipt_public_key"])
        require(resolution["digest"] == digest(resolution["envelope"]) and proof["status"] == "resolved" and proof["cleanup"]["confirmed"] is True
            and proof["source_execution_platform_version"] == "0.4.0rc2" and proof["source_execution_baseline_sha256"] == SOURCE_SHA
            and proof["management_platform_version"] == "0.4.0rc4" and proof["management_baseline_sha256"] == MANAGEMENT_SHA
            and proof["unknown_digest"] == self.case["original"]["unknown"]["digest"] and proof["manifest_digest"] == digest(self.original_manifest)
            and proof["case_sha256"] == self.settings["case_sha256"] and proof["subject"] == {key: self.original_manifest[key] for key in self.common_bindings}
            and proof["new_business_actions"] == 0, "ORIGINAL_MANAGEMENT_SIGNATURE_OR_BINDING_INVALID")
        return {"source_execution": "0.4.0rc2", "management": "0.4.0rc4", "resolution_digest": resolution["digest"]}

    def original_evidence(self):
        index, intake = self.rows["observation_index"][0], self.rows["intakes"][0]
        require(intake["receipt_digest"] == self.case["original"]["unknown"]["digest"], "ORIGINAL_INTAKE_PARENT_CHANGED")
        checked = self.store.verify(index["reference"], expected_subject=self.subject(self.original_body))
        require(checked["available"] is True and checked["files"] == self.original_body["intake"]["files"] and len(checked["files"]) == 4, "ORIGINAL_FOUR_EVIDENCE_BYTES_CHANGED")
        m = self.original_manifest
        report = decode(read_bytes(self.store_root / "evidence" / m["run_id"] / m["task_id"] / "observation.json"))
        execution = decode(read_bytes(self.store_root / "evidence" / m["run_id"] / m["task_id"] / "pytest/execution.json"))
        require(report["checks"] == [] and report["coverage"]["nodes"]["started"] == 0 and execution["exit_code"] is None
            and execution["stdout_available"] is False and execution["stderr_available"] is False
            and not any(item["path"].endswith("/junit.xml") for item in checked["files"]), "ORIGINAL_UNEXECUTED_FACTS_CHANGED")
        return {"files": len(checked["files"]), "checks_started": 0, "junit_invented": False}

    def management_evidence(self):
        resolution = self.rows["resolutions"][0]
        reference, envelope = resolution["proof_reference"], resolution["envelope"]
        op = self.bindings["operation_id"]
        require(reference["manifest_ref"] == op + "/proof-manifest.json", "ORIGINAL_MANAGEMENT_REFERENCE_INVALID")
        raw = read_bytes(Path(self.settings["management_proof_root"]) / reference["manifest_ref"], reference["manifest_sha256"])
        manifest = decode(raw)
        require(manifest["files"] == envelope["body"]["files"] and manifest["envelope_digest"] == resolution["digest"]
            and {item["path"] for item in manifest["files"]} == self.proof_files, "ORIGINAL_MANAGEMENT_FILE_SET_INVALID")
        base = regular(Path(self.settings["management_proof_root"]) / op / "proof", directory=True)
        for item in manifest["files"]:
            require(item["path"] in self.proof_files, "ORIGINAL_MANAGEMENT_PATH_INVALID")
            require(len(read_bytes(base / item["path"], item["sha256"])) == item["size_bytes"], "ORIGINAL_MANAGEMENT_PROOF_BYTES_CHANGED")
        request = decode(read_bytes(base / "request.json"))
        require(digest(request) == resolution["request_digest"] == envelope["body"]["request_digest"], "ORIGINAL_MANAGEMENT_COMMAND_BINDING_INVALID")
        require(decode(read_bytes(base / "proof-envelope.json")) == envelope, "ORIGINAL_MANAGEMENT_ENVELOPE_BYTES_CHANGED")
        return {"management_files": len(manifest["files"]), "source_intake_separate": True}

    def observation(self):
        row, index = self.rows["observations"][0], self.rows["observation_index"][0]
        require(str(row["id"]) == str(index["observation_id"]), "ORIGINAL_OBSERVATION_INDEX_MISMATCH")
        body = row["body"]
        original_report = decode(read_bytes(self.store_root / "evidence" / self.bindings["run_id"] / self.original_manifest["task_id"] / "observation.json"))
        require(body["payload"]["report"] == original_report and body["occurred_at"] == self.original_body["received_at"]
            and body["payload"]["cleanup"] == self.original_body["cleanup"] and body["payload"]["error"] == "DOCKER_OWNERSHIP_CONFLICT"
            and body["payload"]["formal_verdict"] is None and body["payload"]["execution_outcome"] == "cancelled", "ORIGINAL_OBSERVATION_HISTORY_CHANGED")
        return {"observation_id": str(row["id"]), "original_cleanup_confirmed": False, "final_outcome": "cancelled"}

    def unchanged_files(self):
        for name, record in self.case["original"].items():
            require(read_bytes(record["path"], record["sha256"]) == self.raw_originals[name], "ORIGINAL_RAW_FILE_CHANGED_DURING_AUDIT")
        return {name: sha(raw) for name, raw in self.raw_originals.items()}

    def releases(self):
        source = self.verify_release(Path(self.case_source["platform_root"]), Path(self.case_source["baseline_path"]))
        management = self.verify_release(Path(self.settings["platform_root"]), Path(self.settings["baseline_path"]))
        require(source == {"baseline_sha256": SOURCE_SHA, "platform_files_checked": 42}
            and management == {"baseline_sha256": MANAGEMENT_SHA, "platform_files_checked": 45}, "ORIGINAL_AUDIT_FROZEN_RELEASE_CHANGED")
        return {"source_execution_rc2": source, "management_rc4": management}

    def run(self):
        try:
            self.prepare()
            self.execute()
        except Exception as error:
            self.error = safe_code(error)
        counts = {name: sum(item["status"] == name for item in self.checks) for name in ("passed", "failed")}
        result = {"schema": "d4-original-resolution-audit/v1", "started_at": self.started, "finished_at": utcnow(),
            "elapsed_seconds": round(time.monotonic() - self.tick, 6), "source_execution_platform_version": "0.4.0rc2",
            "source_execution_baseline_sha256": SOURCE_SHA, "management_platform_version": "0.4.0rc4", "management_baseline_sha256": MANAGEMENT_SHA,
            "checks": self.checks, "summary": counts, "fatal_error": self.error, "exit_satisfied": bool(self.checks) and counts["failed"] == 0 and self.error is None,
            "human_hours": None, "limits": ["Repeatable-read SELECT-only audit, not an independent quality/security review.",
                "Historical signed cleanup is checked; no new Docker/OS/process/listener observation or mTLS request is made.",
                "No credential values, capability tokens, private keys, mutating SQL, business retry or service operation."]}
        if self.directory:
            put(self.directory / "result.json", result)
        print(json.dumps({"result": str(self.directory / "result.json") if self.directory else None, "summary": counts,
            "exit_satisfied": result["exit_satisfied"], "error": self.error}, ensure_ascii=False))
        return 0 if result["exit_satisfied"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--control-settings", type=Path)
    parser.add_argument("--before-snapshot", type=Path)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "task_reads": 0, "task_writes": 0, "network_requests": 0,
            "requires": "approved original RC2 operation already resolved; existing RC4 management settings and original read-only snapshot",
            "project_executions": 0, "database_mutations": 0, "services_started": False}))
        return 0
    return Audit(args).run()


if __name__ == "__main__":
    raise SystemExit(main())
