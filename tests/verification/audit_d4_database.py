"""Read-only, explicit-Run D4 database/committed-evidence audit.

Default prepares only. --execute reads the dedicated Control credentials and
uses a repeatable-read READ ONLY transaction. It never repairs, writes SQL,
starts an operation, probes privileges by mutating data, or contacts a target.
Signed stop facts are checked as historical facts; this does not independently
observe live OS processes. Root's separate execution-boundary verifier does.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import time
from uuid import UUID, uuid4


PROFILE = "d4-linux-private-v1"
TERMINALS = {"completed", "error", "cancelled"}
UNITS = ("start_unit", "http_request_unit")


def utcnow():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def uuid_text(value):
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise argparse.ArgumentTypeError("a canonical UUID is required") from None
    return value


class CheckFailure(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise CheckFailure(code)


def read_json(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 256 * 1024:
        raise CheckFailure("AUDIT_LOCAL_INPUT_INVALID")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise CheckFailure("AUDIT_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(CheckFailure("AUDIT_NONFINITE_JSON")))


def safe_code(exc):
    code = getattr(exc, "code", None)
    return code if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_:.\-]{0,159}", code) else type(exc).__name__


class Audit:
    def __init__(self, settings, scopes, run_ids):
        from quality_platform.d4_control import D4Repository
        self.settings, self.scopes, self.run_ids = settings, scopes, run_ids
        self.repo = D4Repository(settings)
        self.checks, self.runs = [], []

    def check(self, name, function, *, run_id=None):
        begin = time.monotonic()
        try:
            detail = function()
            self.checks.append({"name": name, "run_id": run_id, "status": "passed", "detail": detail,
                                "elapsed_seconds": round(time.monotonic() - begin, 6)})
        except Exception as exc:
            self.checks.append({"name": name, "run_id": run_id, "status": "failed", "error": safe_code(exc),
                                "elapsed_seconds": round(time.monotonic() - begin, 6)})

    def execute(self):
        from quality_platform.release import verify_release
        self.check("frozen_platform_complete_files_match_original_baseline", lambda: verify_release(
            Path(self.settings["platform_root"]), Path(self.settings["baseline_path"])))
        with self.repo.connect() as c:
            c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            c.execute("SET LOCAL statement_timeout = '10000ms'")
            self.c = c
            self.check("audit_transaction_is_repeatable_read_and_read_only", self.transaction)
            self.check("control_role_has_no_superuser_or_ddl_privilege", self.role)
            self.check("d4_immutable_tables_deny_mutating_privileges", self.immutable_privileges)
            rows = c.execute("SELECT * FROM d2.runs WHERE manifest->>'profile'=%s AND scope_id=ANY(%s::uuid[]) ORDER BY run_id LIMIT 101",
                             (PROFILE, self.scopes)).fetchall()
            require(len(rows) <= 100, "AUDIT_SCOPED_RUN_LIMIT")
            self.rows = {str(row["run_id"]): row for row in rows}
            self.check("requested_runs_exist_in_explicit_scopes_and_d4_profile", self.selection)
            self.check("no_unresolved_run_is_hidden_in_selected_scopes", self.unresolved)
            for run_id in self.run_ids:
                if run_id not in self.rows:
                    continue
                self.audit_run(run_id, self.rows[run_id])
            self.check("all_scoped_budget_accounts_match_action_ledgers_and_remaining_reservations", self.accounts)
        return self.checks

    def transaction(self):
        row = self.c.execute("SELECT current_setting('transaction_read_only') AS ro, current_setting('transaction_isolation') AS isolation").fetchone()
        require(row == {"ro": "on", "isolation": "repeatable read"}, "AUDIT_TRANSACTION_NOT_READ_ONLY")
        return row

    def role(self):
        row = self.c.execute("SELECT rolsuper,rolcreatedb,rolcreaterole,rolbypassrls,"
            "has_schema_privilege(current_user,'d2','CREATE') AS schema_create,"
            "has_database_privilege(current_user,current_database(),'CREATE') AS database_create "
            "FROM pg_roles WHERE rolname=current_user").fetchone()
        require(row is not None and not any(row.values()), "CONTROL_ROLE_EXCESS_PRIVILEGE")
        return row

    def immutable_privileges(self):
        result = {}
        for table in ("d4_projects", "d4_actions", "d4_unknowns", "d3_progress", "d3_cancellations"):
            row = self.c.execute("SELECT has_table_privilege(current_user,%s,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS mutation",
                                 ("d2." + table,)).fetchone()
            result[table] = row["mutation"]
        require(not any(result.values()), "IMMUTABLE_TABLE_MUTATION_PRIVILEGE")
        # Existing D2 receipts/events/index use their original immutable-row
        # triggers. Their older UPDATE grant is not falsely reported as absent.
        for table in ("receipts", "events", "observation_index", "d4_projects", "d4_actions", "d4_unknowns"):
            trigger = self.c.execute("SELECT count(*) AS n FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid "
                "WHERE t.tgrelid=%s::regclass AND NOT t.tgisinternal AND t.tgenabled='O' AND p.proname='immutable_row'",
                ("d2." + table,)).fetchone()
            require(trigger["n"] >= 1, "IMMUTABLE_ROW_TRIGGER_MISSING")
        result["original_d2_immutable_row_triggers_present"] = True
        return result

    def selection(self):
        require(set(self.run_ids) <= set(self.rows), "REQUESTED_RUN_MISSING_OR_FOREIGN_SCOPE")
        return {"requested": len(self.run_ids), "scoped_d4_runs": len(self.rows), "scope_ids": self.scopes}

    def unresolved(self):
        unresolved = []
        for run_id, row in self.rows.items():
            body = self.repo.get(self.c, "Run", run_id, str(row["workspace_id"]), str(row["scope_id"]))
            if body["execution_state"] not in TERMINALS:
                unresolved.append({"run_id": run_id, "execution_state": body["execution_state"], "cleanup_state": body["cleanup_state"]})
        # The complete list is kept even when the named check must fail.
        self.unresolved_runs = unresolved
        require(not unresolved, "SCOPED_RUNS_RETAIN_UNRESOLVED_RESPONSIBILITY")
        return {"all_scoped_runs_terminal": True}

    def audit_run(self, run_id, row):
        from quality_platform.d4_control import digest, evidence_subject, strict_json
        from quality_platform.d2_common import verify
        from quality_platform.d4_evidence import _read
        m = row["manifest"]
        ws, scope = str(row["workspace_id"]), str(row["scope_id"])
        summary = {"run_id": run_id, "workspace_id": ws, "scope_id": scope, "entry": m.get("entry")}
        self.runs.append(summary)
        def check(name, function):
            self.check(name, function, run_id=run_id)
        def entity(kind, identifier):
            return self.repo.get(self.c, kind, identifier, ws, scope)
        def run_binding():
            require(m.get("profile") == PROFILE and m.get("run_id") == run_id and m.get("workspace_id") == ws and m.get("scope_id") == scope,
                    "RUN_MANIFEST_SCOPE_BINDING_INVALID")
            return {"manifest_sha256": digest(m), "execution_baseline_sha256": m["execution_baseline_sha256"],
                    "execution_platform_version": m["execution_platform_version"]}
        check("run_manifest_profile_scope_and_original_release_bound", run_binding)
        try:
            run = entity("Run", run_id)
            task = entity("Task", m["task_id"])
            attempt = entity("Attempt", m["attempt_id"])
            operation = entity("ExecutionOperation", m["operation_id"])
            registration = self.repo.registered(self.c, m["project_ref"], ws, scope)
            summary.update(execution_state=run["execution_state"], cleanup_state=run["cleanup_state"])
        except Exception as exc:
            check("core_entities_and_registered_project_resolve_in_same_scope", lambda: (_ for _ in ()).throw(exc))
            return

        def children():
            tasks = self.c.execute("SELECT id,body FROM d2.entities WHERE kind='Task' AND workspace_id=%s AND scope_id=%s AND body->>'run_id'=%s", (ws, scope, run_id)).fetchall()
            attempts = self.c.execute("SELECT id,body FROM d2.entities WHERE kind='Attempt' AND workspace_id=%s AND scope_id=%s AND body->>'task_id'=%s", (ws, scope, m["task_id"])).fetchall()
            require([str(item["id"]) for item in tasks] == [m["task_id"]] and [str(item["id"]) for item in attempts] == [m["attempt_id"]], "CHILD_MEMBERSHIP_NOT_SINGLE")
            require(task["run_id"] == run_id and task["active_attempt_id"] == m["attempt_id"] and attempt["task_id"] == m["task_id"]
                    and attempt["operation_id"] == m["operation_id"] and operation["attempt_id"] == m["attempt_id"], "ACTIVE_PARENT_CHAIN_INVALID")
            return {"tasks": 1, "attempts": 1, "active_attempt_matches": True}
        check("one_task_one_attempt_and_active_parent_operation_chain", children)

        def mirrors():
            states = {item["execution_state"] for item in (run, task, attempt, operation)}
            require(len(states) == 1 and states <= TERMINALS, "CORE_EXECUTION_NOT_CLOSED_AND_MIRRORED")
            require(all(item["cleanup_state"] == "cleaned" for item in (run, task, attempt)), "CORE_CLEANUP_NOT_CLEANED")
            require(all(item["deadline_at"] == m["deadline_at"] for item in (run, task, attempt)), "DEADLINE_BINDING_INVALID")
            return {"execution_state": run["execution_state"], "cleanup_state": "cleaned"}
        check("closed_run_task_attempt_operation_states_and_deadline_mirror", mirrors)

        def cas():
            for kind, body, identifier in (("Run", run, run_id), ("Task", task, m["task_id"]), ("Attempt", attempt, m["attempt_id"]), ("ExecutionOperation", operation, m["operation_id"])):
                current = self.c.execute("SELECT version FROM d2.entities WHERE kind=%s AND id=%s AND workspace_id=%s AND scope_id=%s", (kind, identifier, ws, scope)).fetchone()
                events = self.c.execute("SELECT version FROM d2.events WHERE kind=%s AND id=%s ORDER BY version", (kind, identifier)).fetchall()
                start = 2 if kind == "ExecutionOperation" else 1
                require(current["version"] == body["row_version"] and [item["version"] for item in events] == list(range(start, body["row_version"] + 1)), "EVENT_CAS_SEQUENCE_INVALID")
            return {"four_entity_event_sequences_contiguous": True}
        check("event_cas_versions_contiguous_and_match_entity_projection", cas)
        check("registered_revisions_and_plans_bind_original_complete_release", lambda: self.repo.validate_plans(self.c, registration,
            {key: m[key] for key in ("execution_baseline_sha256", "execution_platform_version")}))

        actions = self.c.execute("SELECT * FROM d2.d4_actions WHERE operation_id=%s ORDER BY recorded_at,action_key", (m["operation_id"],)).fetchall()
        ledger = Counter(item["unit"] for item in actions)
        def stable_operation():
            record = self.c.execute("SELECT * FROM d2.operations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            require(record and record["claimed"] and str(record["run_id"]) == run_id and str(record["attempt_id"]) == m["attempt_id"] and record["manifest_digest"] == digest(m), "STABLE_OPERATION_CLAIM_INVALID")
            definitions = {item["key"]: item for item in m["actions"]}
            require(len({item["action_key"] for item in actions}) == len(actions) and len({str(item["action_id"]) for item in actions}) == len(actions), "DUPLICATE_CHARGED_ACTION")
            prior = set()
            for item in actions:
                definition = definitions.get(item["action_key"])
                require(definition and item["kind"] == definition["kind"] and item["unit"] == definition["unit"] and set(definition["requires"]) <= prior, "ACTION_NOT_IN_FROZEN_ORDER")
                prior.add(item["action_key"])
            return {"claimed": True, "charged_actions": len(actions), "units": dict(ledger)}
        check("stable_operation_claim_and_unique_frozen_action_order", stable_operation)

        receipt = self.c.execute("SELECT * FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone()
        unknown = self.c.execute("SELECT * FROM d2.d4_unknowns WHERE operation_id=%s", (m["operation_id"],)).fetchone()
        body = None
        def signed_receipt():
            nonlocal body
            require(receipt is not None and unknown is None and receipt["digest"] == digest(receipt["envelope"]), "TRUSTED_RESOLVED_RECEIPT_REQUIRED")
            body = verify(receipt["envelope"], self.settings["receipt_public_key"])
            self.repo.bound_body(body, m)
            require(self.repo.validate_final(self.c, body, m) is True, "SIGNED_FACT_DOES_NOT_CONFIRM_ORIGINAL_RESOURCE_STOP")
            return {"receipt_sha256": receipt["digest"], "resources": len(body["resources"]), "cleanup_confirmed": body["cleanup"]["confirmed"],
                    "cancel_acknowledged": body["cancel_id"] is not None}
        check("signed_resolved_receipt_binds_original_pid_starttime_listener_and_real_cleanup", signed_receipt)

        def unknown_liability():
            lock = self.c.execute("SELECT * FROM d2.target_locks WHERE run_id=%s", (run_id,)).fetchone()
            reservations = self.c.execute("SELECT settled FROM d2.reservations WHERE run_id=%s", (run_id,)).fetchall()
            if unknown is not None or run["execution_state"] == "execution_unknown":
                require(lock and lock["quarantined"] and all(item["settled"] is False for item in reservations), "UNKNOWN_RESPONSIBILITY_WAS_RELEASED")
                raise CheckFailure("UNKNOWN_RESPONSIBILITY_RETAINED_NOT_ACCEPTED_AS_COMPLETE")
            require(lock is None and run["execution_state"] in TERMINALS, "TARGET_LOCK_NOT_RELEASED_AFTER_CLOSEOUT")
            return {"target_lock_released": True, "unknown_record": False}
        check("unknown_liability_is_not_hidden_and_closed_target_lock_is_released", unknown_liability)

        def outcome_order():
            require(body is not None, "NO_VERIFIED_RECEIPT")
            ended = self.c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'", (m["operation_id"],)).fetchone()
            cancel = self.c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            require(ended and ended["digest"] == receipt["digest"], "SIGNED_END_SERVICE_ORDER_MISSING")
            if cancel:
                first = ended["seq"] < cancel["seq"]
                require(cancel["completion_first"] == first and (not first or body["status"] == "finished"), "CANCEL_END_SERVICE_ORDER_INVALID")
                expected = "completed" if first else "cancelled"
            else:
                expected = "completed" if body["status"] == "finished" else "error"
            require(run["execution_state"] == expected, "CORE_OUTCOME_DISAGREES_WITH_SERVICE_ORDER")
            return {"outcome": expected, "ended_seq": ended["seq"], "cancel_seq": cancel["seq"] if cancel else None}
        check("final_outcome_uses_committed_service_event_order_g12", outcome_order)

        def budgets():
            reservations = self.c.execute("SELECT * FROM d2.reservations WHERE run_id=%s", (run_id,)).fetchall()
            accounts = {"Task": m["task_id"], "Run": run_id, "Assessment": run["assessment_id"], "Scope": scope, "Workspace": ws}
            require(len(reservations) == 10 and {(item["level"], item["unit"]) for item in reservations} == {(level, unit) for level in accounts for unit in UNITS}, "FIVE_LEVEL_TWO_UNIT_RESERVATIONS_REQUIRED")
            for item in reservations:
                require(str(item["workspace_id"]) == ws and str(item["scope_id"]) == scope and str(item["account_id"]) == accounts[item["level"]]
                        and item["amount"] == sum(action["unit"] == item["unit"] for action in m["actions"])
                        and item["used"] == ledger[item["unit"]] and item["settled"] is True, "RESERVATION_PARENT_USAGE_OR_SETTLEMENT_INVALID")
            return {"reservation_count": 10, "units_charged_at_each_level": {unit: ledger[unit] for unit in UNITS}, "all_settled": True}
        check("five_levels_two_units_use_exact_action_ledger_and_settle_once", budgets)

        index = self.c.execute("SELECT * FROM d2.observation_index WHERE run_id=%s", (run_id,)).fetchone()
        observation = None
        verification = None
        def observation_index():
            nonlocal observation
            require(index is not None and body is not None, "COMMITTED_OBSERVATION_INDEX_REQUIRED")
            observation = entity("Observation", str(index["observation_id"]))
            require(observation["attempt_id"] == m["attempt_id"] and observation["related_task_id"] == m["task_id"]
                    and observation["target_snapshot_id"] == m["target_snapshot_id"] and observation["provenance_ref"] == m["provenance_ref"]
                    and observation["source_assurance_ref"] == m["source_assurance_ref"] and observation["committed_at"] is not None
                    and observation["observation_schema_ref"] == registration["revisions"]["observation_schema"]["id"], "OBSERVATION_SCOPE_PARENT_CHAIN_INVALID")
            require(index["reference"].get("manifest_ref") == "evidence/" + run_id + "/manifest.json", "OBSERVATION_REFERENCE_NOT_OWN_RUN")
            return {"observation_id": str(index["observation_id"]), "committed_at": observation["committed_at"]}
        check("observation_index_resolves_committed_same_scope_attempt_target_source", observation_index)

        def verified_store():
            nonlocal verification
            require(index is not None and body is not None and observation is not None, "COMMITTED_PARENT_FACTS_REQUIRED")
            verification = self.repo.store.verify(index["reference"], expected_subject=evidence_subject(body))
            require(verification["available"] is True, "COMMITTED_EVIDENCE_BYTES_UNAVAILABLE")
            require(verification.get("placement") == "placed", "EVIDENCE_NOT_FINAL_PLACEMENT")
            require(len(verification["files"]) == len(body["intake"]["files"]), "INTAKE_FINAL_FILE_COUNT_CHANGED")
            expected = {item["path"]: (item["size_bytes"], item["sha256"]) for item in body["intake"]["files"]}
            actual = {item["path"]: (item["size_bytes"], item["sha256"]) for item in verification["files"]}
            require(actual == expected, "SIGNED_INTAKE_FINAL_BYTES_MISMATCH")
            raw = _read(self.repo.store.final / run_id / m["task_id"] / "observation.json")
            require(strict_json(raw) == observation["payload"]["report"], "DATABASE_OBSERVATION_DIFFERS_FROM_ORIGINAL_BYTES")
            return {"manifest_sha256": index["reference"]["manifest_sha256"], "files_verified": len(actual), "placement_is_not_the_commit_authority": True}
        check("original_signed_intake_and_committed_manifest_all_file_bytes_match", verified_store)

        def artifact_chain():
            require(observation is not None and verification is not None and verification["available"], "VERIFIED_COMMITTED_OBSERVATION_REQUIRED")
            artifact_set = entity("ArtifactSetKey", observation["artifact_set_ref"])
            completion = entity("CompletionManifestKey", attempt["completion_manifest_ref"])
            require(artifact_set.get("reference") == index["reference"] and completion.get("reference") == index["reference"]
                    and completion.get("receipt_digest") == receipt["digest"] and completion.get("attempt_id") == m["attempt_id"]
                    and completion.get("operation_id") == m["operation_id"]
                    and completion.get("cleanup") == body["cleanup"]
                    and completion.get("required_artifact_ids") == artifact_set.get("artifact_ids"), "COMPLETION_ARTIFACT_SET_BINDING_INVALID")
            committed = {}
            for identifier in artifact_set["artifact_ids"]:
                artifact = entity("Artifact", identifier)
                version = entity("ObjectVersionKey", artifact["object_version_ref"])
                upload = entity("UploadSessionKey", artifact["upload_session_ref"])
                path = version.get("relative_path")
                require(path not in committed and artifact["artifact_state"] == "committed" and artifact["committed_at"] is not None
                        and artifact["provenance_ref"] == m["provenance_ref"] and artifact["retention_policy_ref"] == registration["revisions"]["retention"]["id"]
                        and artifact["sha256"] == version.get("sha256") and artifact["size_bytes"] == version.get("size_bytes")
                        and upload.get("run_id") == run_id and upload.get("receipt_digest") == receipt["digest"], "ARTIFACT_VERSION_UPLOAD_PARENT_OR_BYTES_INVALID")
                committed[path] = (artifact["size_bytes"], artifact["sha256"])
            require(committed == {"evidence/" + run_id + "/" + item["path"]: (item["size_bytes"], item["sha256"]) for item in verification["files"]}, "ARTIFACT_FILE_COLLECTION_MISMATCH")
            return {"artifacts_committed": len(committed), "completion_manifest_matches_original_receipt": True}
        check("completion_artifact_set_versions_uploads_have_same_scope_original_bytes", artifact_chain)

    def accounts(self):
        reservations = self.c.execute("SELECT b.* FROM d2.reservations b JOIN d2.runs r ON r.run_id=b.run_id "
            "WHERE r.manifest->>'profile'=%s AND r.scope_id=ANY(%s::uuid[])", (PROFILE, self.scopes)).fetchall()
        actions = self.c.execute("SELECT a.*,r.run_id FROM d2.d4_actions a JOIN d2.operations o ON o.operation_id=a.operation_id "
            "JOIN d2.runs r ON r.run_id=o.run_id WHERE r.manifest->>'profile'=%s AND r.scope_id=ANY(%s::uuid[])", (PROFILE, self.scopes)).fetchall()
        charged = Counter((str(item["run_id"]), item["unit"]) for item in actions)
        expected = defaultdict(lambda: {"reserved": 0, "consumed": 0})
        for reservation in reservations:
            key = tuple(str(reservation[name]) for name in ("workspace_id", "scope_id", "level", "account_id", "unit"))
            used = charged[(str(reservation["run_id"]), reservation["unit"])]
            require(reservation["used"] == used and used <= reservation["amount"], "AGGREGATE_RESERVATION_DISAGREES_WITH_LEDGER")
            expected[key]["consumed"] += used
            if not reservation["settled"]:
                expected[key]["reserved"] += reservation["amount"] - used
        for key, totals in expected.items():
            actual = self.c.execute("SELECT reserved,consumed,ceiling FROM d2.accounts WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s", key).fetchone()
            require(actual and actual["reserved"] == totals["reserved"] and actual["consumed"] == totals["consumed"]
                    and actual["reserved"] + actual["consumed"] <= actual["ceiling"], "FIVE_LEVEL_ACCOUNT_AGGREGATE_MISMATCH")
        require(bool(expected), "NO_ACTUAL_BUDGET_ACCOUNTS_AUDITED")
        return {"accounts_verified": len(expected), "scoped_runs_in_aggregate": len(self.rows), "includes_unsettled_responsibility": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control-settings", type=Path, required=True)
    parser.add_argument("--scope-id", action="append", type=uuid_text, required=True)
    parser.add_argument("--run-id", action="append", type=uuid_text, default=[])
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if len(args.scope_id) > 2 or len(set(args.scope_id)) != len(args.scope_id) or len(set(args.run_id)) != len(args.run_id) or len(args.run_id) > 100:
        parser.error("one or two distinct scopes and at most 100 distinct explicit runs are required")
    if not args.execute:
        print(json.dumps({"mode": "prepare_only", "executed": False, "profile": PROFILE,
            "scope_ids": args.scope_id, "run_ids": args.run_id,
            "effects_when_execute": ["read the explicitly registered local Control settings", "read-only scoped PostgreSQL snapshot", "read committed evidence bytes", "write one new result directory"],
            "not_proven": ["live OS state", "new TLS requests", "human hours", "quality or security verdict"]}, ensure_ascii=False, indent=2))
        return 0
    if not args.run_id:
        parser.error("--execute requires one or more explicit --run-id values")
    settings = read_json(args.control_settings)
    if settings.get("profile") != PROFILE:
        raise CheckFailure("AUDIT_PROFILE_DENIED")
    platform_root = Path(settings["platform_root"])
    sys.path.insert(0, str(platform_root / "src"))
    from quality_platform.release import regular_path
    output_root = regular_path(args.output_root, directory=True)
    directory = output_root / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:12])
    directory.mkdir(mode=0o700, exist_ok=False)
    started, begin = utcnow(), time.monotonic()
    audit = None
    result = {"schema": "d4-database-audit/v1", "profile": PROFILE, "executed": True,
        "started_at": started, "scope_ids": args.scope_id, "run_ids": args.run_id, "checks": [],
        "limitations": ["Self-check without independent review; observation only, no quality/security judgment.",
            "Read-only database snapshot and committed bytes; historical signed OS facts do not independently inspect live processes.",
            "No TLS, target requests, cancellation stimulus or privilege mutation is performed; those need separate real runs.",
            "Unresolved scoped runs remain visible and prevent this audit from meeting the completion exit."]}
    try:
        audit = Audit(settings, args.scope_id, args.run_id)
        audit.execute()
    except Exception as exc:
        result["fatal_error"] = safe_code(exc)
    finally:
        result["checks"] = audit.checks if audit else []
        result["runs"] = audit.runs if audit else []
        result["unresolved_scoped_runs"] = getattr(audit, "unresolved_runs", []) if audit else []
        result["finished_at"] = utcnow()
        result["machine_elapsed_seconds"] = round(time.monotonic() - begin, 6)
        result["checks_passed"] = sum(item["status"] == "passed" for item in result["checks"])
        result["checks_failed"] = sum(item["status"] != "passed" for item in result["checks"])
        result["exit_satisfied"] = bool(result["checks"]) and not result["checks_failed"] and not result.get("fatal_error")
        with (directory / "result.json").open("xb") as stream:
            stream.write((json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8"))
    print(json.dumps({"result_path": str(directory / "result.json"), "exit_satisfied": result["exit_satisfied"],
                      "checks_passed": result["checks_passed"], "checks_failed": result["checks_failed"]}, ensure_ascii=False))
    return 0 if result["exit_satisfied"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
