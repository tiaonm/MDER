# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Real, bounded D3 checks; the default command never starts a service.

The external verifier reuses D2's transport, database snapshots and OS ownership
helpers. It never changes a stored execution fact or calls a production test
hook. The sole interruption experiment suspends and resumes the Supervisor
process that this verifier itself launched and identified through its listener.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from uuid import uuid4

import psutil
from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
from quality_platform.d2_common import D2Error, canonical, fingerprint, utcnow, verify
from quality_platform.release import verify_release
from run_d2_checks import Checks as D2Checks, listeners, original_alive, read, sha, write


SCENARIOS = ("deadline", "connection_failure", "manual_cancel", "normal", "http_timeout")
GROUPS = (
    "environment_and_frozen_release", "scope_identity_and_legacy_preservation",
    "deadline_and_confirmed_stop", "connection_failure_without_deadline",
    "manual_cancel_and_retained_responsibility", "cancel_first_and_late_response",
    "completion_first_race", "http_timeout_is_not_run_deadline",
    "committed_evidence_and_customer_report", "owned_resource_cleanup",
)
TERMINALS = frozenset({"completed", "error", "cancelled"})


def stable_digest(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        default=str, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class Checks(D2Checks):
    """D3 orchestrations only; inherited helpers do no scenario mutation."""

    def __init__(self, runtime):
        self.runtime = runtime.resolve()
        self.control_settings = read(self.runtime / "control-secrets/settings.json")
        self.supervisor_settings = read(self.runtime / "supervisor-secrets/settings.json")
        self.operator = read(self.runtime / "client-secrets/settings.json")
        self.dispatcher = read(self.runtime / "control-secrets/dispatch-client.json")
        self.unauthorized = read(self.runtime / "client-secrets/unauthorized-client.json")
        self.db = read(self.control_settings["db_file"])
        self.fixture = read(self.runtime / "fixture.json")
        self.fp = fingerprint(self.operator["cert"])
        self.evidence = self.runtime / "checks" / (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.evidence.mkdir(parents=True, exist_ok=False)
        verifier_sources = []
        for source, name in ((Path(__file__).resolve(), "verifier.executed.py"),
                (working_path(ROOT, 'verification/run_d2_checks.py'), "verifier-helper.run_d2_checks.executed.py")):
            raw = source.read_bytes()
            with (self.evidence / name).open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            verifier_sources.append({"source": str(source.relative_to(ROOT)), "snapshot": name,
                "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)})
        self.result = {"kind": "d3_controlled_local_acceptance", "profile": "d3-local-windows-v1",
            "started_at": utcnow(), "passed": False, "planned_scenarios": list(SCENARIOS),
            "verifier": {"capture": "before environment verification or service/target start",
                "captured_at": utcnow(), "sources": verifier_sources},
            "groups": [{"number": n + 1, "name": name, "status": "not_run", "checks": []}
                for n, name in enumerate(GROUPS)],
            "runs": [], "api_observations": [], "interruption_experiments": [],
            "cleanup": {"attempts": [], "confirmed": False},
            "evidence_directory": str(self.evidence), "runtime_AVs_executed": 0,
            "attestations_issued": 0, "limitations": [
                "One reviewed Windows loopback target; no Linux isolation or arbitrary target code",
                "Source stdout triggers the experiment but is not a trusted execution receipt",
                "Trusted order uses committed server cancellation and signed Supervisor progress",
                "Observation comparison makes no business quality or security judgement",
                "Three D3 exit scenarios plus two independent timeout/race counterexamples"]}
        self.processes = {}
        self.owned_runs = []
        self.suspended = None
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="d3-external-verifier")
        self.dispatches = {}
        self.legacy_before = None

    def command(self, suffix, **changes):
        scenario = changes.pop("scenario", suffix)
        plan = self.fixture["scenarios"][scenario]["plan_spec_id"]
        return {"idempotency_key": self.evidence.name + ":" + suffix,
            "scope_id": self.fixture["scope_id"], "plan_spec_id": plan,
            "center": "quality", "scenario": scenario, **changes}

    def wait_for(self, name, callback, *, seconds=15):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            value = callback()
            if value:
                return value
            time.sleep(0.025)
        raise D2Error("D3_EVENT_NOT_OBSERVED:" + name)

    def old_database_snapshot(self):
        """Read complete rows owned by other Scopes, never modify them."""
        scope = self.fixture["scope_id"]
        with self.connect() as c:
            snapshots = {}
            for table in ("entities", "entity_links", "runs", "accounts", "reservations", "principals"):
                rows = c.execute(sql.SQL("SELECT to_jsonb(t) AS body FROM d2.{} t WHERE scope_id<>%s ORDER BY to_jsonb(t)::text").format(
                    sql.Identifier(table)), (scope,)).fetchall()
                snapshots[table] = {"rows": len(rows), "sha256": stable_digest(rows)}
            for table, column in (("events", "id"), ("outbox", "run_id"),
                    ("observation_index", "run_id"), ("intakes", "run_id"),
                    ("operations", "run_id"), ("actions", "operation_id"),
                    ("receipts", "operation_id")):
                if table == "events":
                    condition = "EXISTS(SELECT 1 FROM d2.entities e WHERE e.kind=t.kind AND e.id=t.id AND e.scope_id<>%s)"
                elif column == "operation_id":
                    condition = "EXISTS(SELECT 1 FROM d2.operations o JOIN d2.runs r ON r.run_id=o.run_id WHERE o.operation_id=t.operation_id AND r.scope_id<>%s)"
                else:
                    condition = "EXISTS(SELECT 1 FROM d2.runs r WHERE r.run_id=t.run_id AND r.scope_id<>%s)"
                rows = c.execute(sql.SQL("SELECT to_jsonb(t) AS body FROM d2.{} t WHERE " + condition + " ORDER BY to_jsonb(t)::text").format(
                    sql.Identifier(table)), (scope,)).fetchall()
                snapshots[table] = {"rows": len(rows), "sha256": stable_digest(rows)}
        return snapshots

    def old_file_snapshot(self):
        roots = [ROOT / "runtime/d2/store/evidence", ROOT / "runtime/d2/checks",
            *sorted((ROOT / "runtime/d2").glob("report-*")), ROOT / "releases"]
        result = {}
        for root in roots:
            if root.is_file():
                result[root.relative_to(ROOT).as_posix()] = sha(root)
            elif root.is_dir():
                for path in sorted(root.rglob("*")):
                    if path.is_file():
                        result[path.relative_to(ROOT).as_posix()] = sha(path)
        return {"files": result, "sha256": stable_digest(result)}

    def environment(self):
        baseline = Path(self.control_settings["baseline_path"])
        release = verify_release(working_path(ROOT, 'platform'), baseline)
        self.baseline_sha = sha(baseline)
        with self.connect() as c:
            version = c.execute("SHOW server_version").fetchone()["server_version"]
            role = c.execute("SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user").fetchone()
        self.record(1, "real_postgresql16_and_approved_python", version.startswith("16.")
            and sys.version_info[:3] == (3, 12, 3), {"postgresql": version, "python": sys.version.split()[0]})
        self.record(1, "candidate_exact_release_frozen_before_target_execution", True, release)
        self.record(2, "runtime_role_has_no_superuser_or_role_creation", not any(role.values()), dict(role))
        self.record(1, "exact_five_scenarios_have_immutable_registered_plans",
            set(self.fixture["scenarios"]) == set(SCENARIOS),
            {name: value["plan_spec_id"] for name, value in self.fixture["scenarios"].items()})
        self.legacy_before = {"database": self.old_database_snapshot(), "files": self.old_file_snapshot()}
        write(self.evidence / "legacy-before.json", self.legacy_before)

    def service_identity(self, name):
        owned = self.processes[name]
        ports = listeners(owned["port"])
        pids = {entry["pid"] for entry in ports}
        if len(pids) != 1 or any(entry["host"] != "127.0.0.1" for entry in ports):
            return None
        pid = next(iter(pids))
        try:
            process = psutil.Process(pid)
            ancestors = {parent.pid for parent in process.parents()}
            if pid != owned["pid"] and owned["pid"] not in ancestors:
                raise D2Error("D3_SERVICE_LISTENER_NOT_OWNED:" + name)
            return {"pid": pid, "create_time": process.create_time(),
                "exe": process.exe(), "argv": process.cmdline(), "parent_pid": process.ppid()}
        except psutil.NoSuchProcess:
            return None

    def start_services(self):
        for name, settings in (("control", self.control_settings), ("supervisor", self.supervisor_settings)):
            if listeners(settings["port"]):
                raise D2Error("D3_SERVICE_PORT_OCCUPIED:" + name)
            with (self.evidence / (name + ".log")).open("xb") as log:
                process = subprocess.Popen([sys.executable, "-B", str(working_path(ROOT, 'platform/d3.py')), name,
                    "--settings", str(self.runtime / ("control-secrets" if name == "control" else "supervisor-secrets") / "settings.json")],
                    cwd=ROOT, env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"},
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}))
            self.processes[name] = {"handle": process, "pid": process.pid,
                "create_time": psutil.Process(process.pid).create_time(), "port": settings["port"]}
            identity = self.wait_for(name + "_listener_identity", lambda: self.service_identity(name))
            self.processes[name]["identity"] = identity
            self.record(1, name + "_independent_service_listener_belongs_to_launched_process", True, identity)
        write(self.evidence / "service_handles.json", {key: {k: v for k, v in body.items() if k != "handle"}
            for key, body in self.processes.items()})
        self.rejected(2, "valid_ca_unauthorized_certificate_cannot_read_report",
            lambda: self.api("/report", {"run_id": str(uuid4())}, caller=self.unauthorized),
            {"CERTIFICATE_NOT_AUTHORIZED"})

    def row(self, run_id):
        with self.connect() as c:
            row = c.execute("SELECT * FROM d2.runs WHERE run_id=%s AND scope_id=%s",
                (run_id, self.fixture["scope_id"])).fetchone()
            if not row:
                raise D2Error("D3_OWNED_RUN_MISSING")
            return row

    def facts(self, run_id):
        manifest = self.row(run_id)["manifest"]
        with self.connect() as c:
            states = {}
            for kind, key in (("Run", "run_id"), ("Task", "task_id"), ("Attempt", "attempt_id"),
                    ("ExecutionOperation", "operation_id")):
                row = c.execute("SELECT body FROM d2.entities WHERE kind=%s AND id=%s AND scope_id=%s",
                    (kind, manifest[key], self.fixture["scope_id"])).fetchone()
                states[kind] = row["body"] if row else None
            events = c.execute("SELECT event_id::text,kind,id::text,version,edge,recorded_at,fact FROM d2.events WHERE id IN (%s,%s,%s) ORDER BY recorded_at,event_id",
                (manifest["run_id"], manifest["task_id"], manifest["attempt_id"])).fetchall()
            receipt = c.execute("SELECT * FROM d2.receipts WHERE operation_id=%s", (manifest["operation_id"],)).fetchone()
            progress = c.execute("SELECT operation_id::text,kind,seq,envelope,digest,recorded_at FROM d2.d3_progress WHERE operation_id=%s ORDER BY seq", (manifest["operation_id"],)).fetchall()
            cancellation = c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (manifest["operation_id"],)).fetchone()
            lock = c.execute("SELECT resource_key,run_id::text,quarantined FROM d2.target_locks WHERE run_id=%s", (run_id,)).fetchone()
            reservations = c.execute("SELECT level,unit,amount,used,settled FROM d2.reservations WHERE run_id=%s ORDER BY level,unit", (run_id,)).fetchall()
            actions = c.execute("SELECT kind,ordinal,action_id::text,created_at FROM d2.actions WHERE operation_id=%s ORDER BY created_at", (manifest["operation_id"],)).fetchall()
        return {"states": states, "events": events, "receipt": receipt, "progress": progress,
            "cancellation": cancellation, "lock": lock, "reservations": reservations, "actions": actions}

    def serializable(self, value):
        return json.loads(json.dumps(value, ensure_ascii=False, default=str))

    def target_events(self, run_id):
        operation = self.row(run_id)["manifest"]["operation_id"]
        path = self.runtime / "supervisor" / operation / "stdout.log"
        result = []
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                if isinstance(value, dict):
                    result.append(value)
        return result

    def admit(self, scenario):
        command = self.command(scenario)
        admitted = self.api("/run", command)
        run_id = admitted["run_id"]
        self.owned_runs.append(run_id)
        self.result["runs"].append({"scenario": scenario, **admitted})
        self.record(2, scenario + "_independent_run_admitted_with_fixed_scope_plan", run_id not in self.owned_runs[:-1]
            and self.row(run_id)["manifest"]["scope_id"] == self.fixture["scope_id"],
            {"run_id": run_id, "plan_spec_id": command["plan_spec_id"]})
        return run_id

    def dispatch(self, run_id):
        future = self.executor.submit(self.api, "/dispatch", {"run_id": run_id})
        self.dispatches[run_id] = future
        return future

    def cancel(self, run_id, suffix="manual"):
        report = self.api("/report", {"run_id": run_id})
        payload = {"run_id": run_id, "idempotency_key": self.evidence.name + ":cancel:" + suffix,
            "expected_version": report["run"]["row_version"], "reason": "user_cancel"}
        return self.api("/cancel", payload), payload

    def cancel_negative_checks(self, run_id):
        """Use the completed provider operation; create no synthetic Run."""
        report = self.api("/report", {"run_id": run_id})
        payload = {"run_id": run_id, "idempotency_key": self.evidence.name + ":cancel:denied",
            "expected_version": report["run"]["row_version"], "reason": "user_cancel"}
        before = self.snapshot()
        self.rejected(2, "cancel_wrong_expected_version_is_rejected_before_latching",
            lambda: self.api("/cancel", {**payload, "expected_version": payload["expected_version"] + 1}),
            {"CAS_MISMATCH"})
        self.rejected(2, "operator_cannot_claim_private_service_deadline_reason",
            lambda: self.api("/cancel", {**payload, "reason": "deadline_exceeded"}),
            {"CANCEL_COMMAND_INVALID"})
        self.rejected(2, "supervisor_service_identity_cannot_issue_operator_cancel",
            lambda: self.api("/cancel", payload, caller=self.supervisor_settings),
            {"IDENTITY_OR_SCOPE_DENIED"})
        with self.connect() as c:
            foreign = c.execute("SELECT run_id::text FROM d2.runs WHERE scope_id<>%s ORDER BY run_id LIMIT 1",
                (self.fixture["scope_id"],)).fetchone()
        if foreign is None:
            raise D2Error("D3_EXISTING_D2_SCOPE_NEEDED_FOR_CROSS_SCOPE_NEGATIVE")
        self.rejected(2, "operator_cannot_cancel_existing_other_scope_run",
            lambda: self.api("/cancel", {**payload, "run_id": foreign["run_id"]}),
            {"REFERENCE_SCOPE_OR_TYPE_MISMATCH", "RUN_SCOPE_DENIED"})
        self.record(2, "denied_cancel_commands_leave_entities_events_budgets_and_target_lock_unchanged",
            before == self.snapshot() and self.facts(run_id)["cancellation"] is None)

    def pause_supervisor(self, run_id):
        identity = self.processes["supervisor"]["identity"]
        if not original_alive(identity["pid"], identity["create_time"]):
            raise D2Error("D3_SUPERVISOR_IDENTITY_CHANGED_BEFORE_SUSPEND")
        if self.service_identity("supervisor") != identity:
            raise D2Error("D3_SUPERVISOR_OWNERSHIP_CHANGED_BEFORE_SUSPEND")
        process = psutil.Process(identity["pid"])
        process.suspend()
        self.suspended = {"pid": identity["pid"], "create_time": identity["create_time"],
            "run_id": run_id, "suspended_at": utcnow(), "resumed_at": None}
        self.result["interruption_experiments"].append(self.suspended)
        write(self.evidence / "supervisor_interruption.json", self.result["interruption_experiments"])

    def resume_supervisor(self):
        if self.suspended is None:
            return
        suspended = self.suspended
        if not original_alive(suspended["pid"], suspended["create_time"]):
            raise D2Error("D3_SUSPENDED_SUPERVISOR_IDENTITY_CHANGED")
        psutil.Process(suspended["pid"]).resume()
        suspended["resumed_at"] = utcnow()
        self.suspended = None
        write(self.evidence / "supervisor_interruption.json", self.result["interruption_experiments"])

    def manual_cancel(self, run_id):
        manifest = self.row(run_id)["manifest"]
        def checking():
            events = self.target_events(run_id)
            if not any(
                event.get("event") == "check_received" and event.get("path") == "/slow"
                and event.get("instance_id") == manifest["instance_id"] for event in events):
                return None
            # Never open the provider's mutable journal while it atomically
            # replaces that file. A normal Windows reader can deny rename.
            # Stdout only triggers this inspection; ownership is independently
            # resolved from a verified, committed Supervisor progress fact.
            with self.connect() as c:
                progress = c.execute("SELECT envelope,digest FROM d2.d3_progress WHERE operation_id=%s AND kind='running'",
                    (manifest["operation_id"],)).fetchone()
                check = c.execute("SELECT action_id::text FROM d2.actions WHERE operation_id=%s AND kind='check' AND ordinal=1",
                    (manifest["operation_id"],)).fetchone()
            if progress is None or check is None:
                return None
            body = verify(progress["envelope"], Path(self.control_settings["receipt_public_key"]))
            if (stable_digest(progress["envelope"]) != progress["digest"]
                    or body.get("kind") != "running" or body.get("operation_id") != manifest["operation_id"]
                    or body.get("run_id") != run_id or body.get("instance_id") != manifest["instance_id"]):
                raise D2Error("D3_RUNNING_PROGRESS_OWNERSHIP_BINDING_MISMATCH")
            return {"process": body["process"]["ownership"], "progress_digest": progress["digest"],
                "check_action_id": check["action_id"]}
        active = self.wait_for("manual_slow_check_actually_received", checking, seconds=6)
        owned = active["process"]
        self.record(5, "manual_check_trigger_has_signed_running_ownership_and_actual_check_authorization",
            owned["instance_id"] == manifest["instance_id"],
            {"progress_digest": active["progress_digest"], "check_action_id": active["check_action_id"],
                "trigger_source": "target stdout; ownership authority is verified persisted Supervisor progress"})
        self.pause_supervisor(run_id)
        try:
            response, payload = self.cancel(run_id)
            before = self.facts(run_id)
            write(self.evidence / "manual_cancel.pending-facts.json", self.serializable(before))
            active = original_alive(owned["pid"], owned["create_time"])
            ports = listeners(owned["port"])
            self.record(5, "cancel_ack_is_not_stop_proof_while_real_target_is_still_active",
                active and any(port["pid"] == owned["pid"] for port in ports)
                and before["cancellation"] is not None
                and all(before["states"][kind]["execution_state"] not in TERMINALS
                    for kind in ("Run", "Task", "Attempt")),
                {"cancel_response": response, "target_alive": active, "listeners": ports,
                    "states": {kind: body["execution_state"] for kind, body in before["states"].items() if body}})
            self.record(5, "unconfirmed_stop_retains_target_lock_and_unsettled_five_level_liability",
                before["lock"] is not None and len(before["reservations"]) == 10
                and not any(row["settled"] for row in before["reservations"]),
                {"lock": before["lock"], "reservations": before["reservations"]})
            self.rejected(5, "second_run_conflicts_before_new_start_while_cancellation_is_unconfirmed",
                lambda: self.api("/run", self.command("pending-conflict", scenario="normal")), {"TARGET_CONFLICT"})
            replay = self.api("/cancel", payload)
            again = self.facts(run_id)
            self.record(5, "same_cancel_command_replays_original_latch_without_new_cancellation",
                before["cancellation"]["cancel_id"] == again["cancellation"]["cancel_id"]
                and before["cancellation"]["seq"] == again["cancellation"]["seq"],
                {"replay": replay, "cancel_seq": again["cancellation"]["seq"]})
            operation = self.row(run_id)
            before_action = self.snapshot()
            self.rejected(5, "latched_cancel_rejects_replayed_business_action_at_actual_action_endpoint",
                lambda: self.api("/supervisor/action", {
                    "operation_id": operation["manifest"]["operation_id"], "token": operation["token"],
                    "kind": "check", "action_key": operation["manifest"]["operation_id"] + ":check:1"},
                    caller=self.supervisor_settings), {"CANCELLATION_LATCHED"})
            self.record(5, "cancelled_action_denial_does_not_add_debits_or_new_execution",
                before_action == self.snapshot()
                and self.facts(run_id)["actions"] == again["actions"])
            self.wait_for("target_sent_real_delayed_response_during_suspension", lambda: any(
                event.get("event") == "response_sent" and event.get("path") == "/slow"
                and event.get("instance_id") == manifest["instance_id"]
                for event in self.target_events(run_id)), seconds=6)
            write(self.evidence / "manual_cancel.target-trigger-events.json", self.target_events(run_id))
        finally:
            self.resume_supervisor()

    def verify_receipt(self, run_id, facts):
        row = facts["receipt"]
        if row is None:
            raise D2Error("D3_TRUSTED_FINAL_RECEIPT_MISSING")
        envelope = row["envelope"]
        body = verify(envelope, Path(self.control_settings["receipt_public_key"]))
        manifest = self.row(run_id)["manifest"]
        for field in ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id", "operation_id",
                "target_snapshot_id", "instance_id", "target_ref", "provenance_ref", "source_assurance_ref", "identity_ref"):
            if body.get(field) != manifest[field]:
                raise D2Error("D3_SIGNED_FINAL_RECEIPT_BINDING_MISMATCH")
        if stable_digest(envelope) != row["digest"]:
            raise D2Error("D3_FINAL_RECEIPT_DIGEST_MISMATCH")
        write(self.evidence / (self.scenario(run_id) + ".receipt.json"), envelope)
        return body

    def scenario(self, run_id):
        return next(entry["scenario"] for entry in self.result["runs"] if entry["run_id"] == run_id)

    def check_terminal(self, run_id, expected, *, deadline=False):
        facts = self.facts(run_id)
        body = self.verify_receipt(run_id, facts)
        scenario = self.scenario(run_id)
        group = {"deadline": 3, "connection_failure": 4, "manual_cancel": 6,
            "normal": 7, "http_timeout": 8}[scenario]
        progress_valid = True
        for entry in facts["progress"]:
            progress_body = verify(entry["envelope"], Path(self.control_settings["receipt_public_key"]))
            progress_valid = progress_valid and stable_digest(entry["envelope"]) == entry["digest"] \
                and progress_body.get("operation_id") == body["operation_id"]
        self.record(group, scenario + "_server_progress_order_is_bound_to_actual_signed_supervisor_facts",
            progress_valid and any(entry["kind"] == "running" for entry in facts["progress"])
            and any(entry["kind"] == "ended" for entry in facts["progress"]),
            [{"kind": entry["kind"], "seq": entry["seq"], "digest": entry["digest"]}
                for entry in facts["progress"]])
        counts = {kind: sum(entry["kind"] == kind for entry in facts["actions"])
            for kind in ("start", "probe", "check")}
        self.record(group, scenario + "_single_start_check_attempt_and_bounded_readiness_are_budgeted",
            counts["start"] == 1 and counts["check"] == 1 and 1 <= counts["probe"] <= 5
            and counts["check"] == body["check_count"] and counts["probe"] == body["probe_count"],
            {"authorized_action_counts": counts, "check_count_semantics": "one authorized attempt; failed connect does not imply HTTP bytes were sent"})
        self.record(group, scenario + "_trusted_signed_capture_and_confirmed_owned_stop",
            body["cleanup"]["confirmed"] is True and body["cleanup"]["attempts"][-1]["confirmed"] is True,
            {"status": body["status"], "error": body.get("error"), "cleanup": body["cleanup"]})
        states = facts["states"]
        self.record(group, scenario + "_run_task_attempt_have_correct_aggregated_terminal",
            all(states[kind]["execution_state"] == expected and states[kind]["cleanup_state"] == "cleaned"
                for kind in ("Run", "Task", "Attempt")),
            {kind: {key: state.get(key) for key in ("execution_state", "cleanup_state", "deadline_at", "deadline_exceeded_at")}
                for kind, state in states.items() if state})
        self.record(group, scenario + "_deadline_marker_is_separate_and_has_correct_reason",
            all(bool(states[kind]["deadline_exceeded_at"]) is deadline for kind in ("Run", "Task", "Attempt"))
            and all(state["execution_state"] != "deadline_exceeded" for state in states.values() if state),
            {"deadline_expected": deadline, "cancellation": self.serializable(facts["cancellation"])})
        owned = body["process"].get("ownership")
        if owned:
            self.record(group, scenario + "_original_pid_and_its_listener_are_actually_absent",
                not original_alive(owned["pid"], owned["create_time"])
                and not any(port["pid"] == owned["pid"] for port in listeners(owned["port"])),
                {"pid": owned["pid"], "create_time": owned["create_time"]})
        self.record(group, scenario + "_target_released_only_after_real_stop_and_commit",
            facts["lock"] is None and len(facts["reservations"]) == 10
            and all(row["settled"] for row in facts["reservations"]),
            {"lock": facts["lock"], "reservations": facts["reservations"]})
        if scenario == "manual_cancel":
            cancel = facts["cancellation"]
            ended = next((entry for entry in facts["progress"] if entry["kind"] == "ended"), None)
            self.record(6, "cancel_first_late_real_200_never_becomes_normal_completion",
                cancel is not None and ended is not None and cancel["completion_first"] is False
                and cancel["seq"] < ended["seq"] and body["response"]["received"] is True
                and body["response"]["status"] == 200 and body["response"]["body_available"] is True,
                {"cancel_seq": cancel["seq"] if cancel else None,
                    "ended_seq": ended["seq"] if ended else None, "response": body["response"]})
        elif scenario == "connection_failure":
            self.record(4, "connection_failure_records_actual_connect_error_and_unavailable_body",
                body["response"]["received"] is False and body["response"]["body_available"] is False
                and body["request"]["actually_sent"] is False and bool(body["response"].get("missing_reason")),
                {"request": body["request"], "response": body["response"]})
        elif scenario == "http_timeout":
            self.record(8, "actual_http_timeout_keeps_run_deadline_unmarked",
                body["response"]["received"] is False and bool(body["response"].get("missing_reason"))
                and facts["cancellation"] is None,
                {"response": body["response"], "error": body.get("error")})
        elif scenario == "normal":
            cancel = facts["cancellation"]
            ended = next((entry for entry in facts["progress"] if entry["kind"] == "ended"), None)
            self.record(7, "trusted_completion_first_records_cancel_ineffective_and_uses_g12",
                cancel is not None and ended is not None and cancel["completion_first"] is True
                and ended["seq"] < cancel["seq"]
                and any(event["edge"] == "EX_cancel_completed" for event in facts["events"]),
                {"ended_seq": ended["seq"] if ended else None,
                    "cancel_seq": cancel["seq"] if cancel else None,
                    "edges": [event["edge"] for event in facts["events"]]})
        write(self.evidence / (scenario + ".facts.json"), self.serializable(facts))
        return body

    def committed_report(self, run_id):
        committed = self.api("/commit", {"run_id": run_id})
        report = self.api("/report", {"run_id": run_id})
        scenario = self.scenario(run_id)
        reference = committed["reference"]
        manifest = self.row(run_id)["manifest"]
        source = Path(self.control_settings["evidence_root"]) / reference["final_relative_path"]
        folder = self.evidence / "reports" / scenario
        destination = folder / "evidence" / run_id
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, destination)
        (folder / "report.md").write_text(report["markdown"], encoding="utf-8")
        actual_manifest = read(destination / "manifest.json")
        files = actual_manifest["files"]
        actual_files = {path.relative_to(destination).as_posix() for path in destination.rglob("*") if path.is_file()}
        self.record(9, scenario + "_four_committed_files_and_manifest_match_actual_bytes",
            report["verification"]["available"] is True and report["observation"] is not None
            and len(files) == 4 and files == reference["files"]
            and actual_files == {"manifest.json", *(entry["path"] for entry in files)}
            and all(sha(destination / entry["path"]) == entry["sha256"]
                and (destination / entry["path"]).stat().st_size == entry["size_bytes"] for entry in files),
            {"observation_id": committed["observation_id"], "copied_files": sorted(actual_files)})
        markdown = report["markdown"]
        portable_links = ["./evidence/" + run_id + "/manifest.json", *(
            "./evidence/" + run_id + "/" + manifest["task_id"] + "/" + name
            for name in ("request.json", "response.json", "body.sha256", "meta.json"))]
        self.record(9, scenario + "_customer_report_has_template_metadata_limits_and_portable_links",
            all(link in markdown for link in portable_links)
            and "只记录观察，不做质量/安全判定" in markdown and "报告模板 v1" in markdown
            and "生成于" in markdown and "当前已实现" in markdown
            and str(ROOT) not in markdown and ROOT.as_posix() not in markdown,
            {"report": str((folder / "report.md").relative_to(self.evidence)),
                "template": "v1", "links": portable_links})
        response = read(destination / manifest["task_id"] / "response.json")
        digest_text = (destination / manifest["task_id"] / "body.sha256").read_text(encoding="ascii").strip()
        self.record(9, scenario + "_unavailable_response_body_never_gets_fake_empty_body_digest",
            bool(digest_text) if response.get("body_available") is True else digest_text == "",
            {"body_available": response.get("body_available"), "body_digest_present": bool(digest_text)})
        before = self.snapshot()
        repeated = self.api("/commit", {"run_id": run_id})
        self.record(9, scenario + "_repeated_commit_preserves_original_observation_and_entity_counts",
            repeated["observation_id"] == committed["observation_id"] and repeated["replayed"] is True
            and self.snapshot() == before)
        facts = self.facts(run_id)
        before_receipt_replay = self.snapshot()
        replay = self.api("/supervisor/receipt", {"envelope": facts["receipt"]["envelope"]},
            caller=self.supervisor_settings)
        self.record(9, scenario + "_identical_signed_receipt_replay_preserves_facts_and_terminal",
            replay["accepted"] is True and replay["replayed"] is True
            and before_receipt_replay == self.snapshot()
            and self.facts(run_id)["receipt"]["digest"] == facts["receipt"]["digest"])
        def forbidden_fact_update(table, field):
            with self.connect() as c:
                c.execute(sql.SQL("UPDATE d2.{} SET {}={} WHERE operation_id=%s").format(
                    sql.Identifier(table), sql.Identifier(field), sql.Identifier(field)),
                    (manifest["operation_id"],))
        self.rejected(9, scenario + "_persisted_signed_progress_is_immutable_to_runtime_role",
            lambda: forbidden_fact_update("d3_progress", "digest"), {"SQLSTATE:42501", "SQLSTATE:P0001"})
        if facts["cancellation"] is not None:
            self.rejected(9, scenario + "_persisted_cancellation_order_is_immutable_to_runtime_role",
                lambda: forbidden_fact_update("d3_cancellations", "seq"), {"SQLSTATE:42501", "SQLSTATE:P0001"})
        write(self.evidence / (scenario + ".reference.json"), reference)
        for entry in self.result["runs"]:
            if entry["run_id"] == run_id:
                entry.update(observation_id=committed["observation_id"], report=str(folder / "report.md"))
        return report

    def run_scenario(self, scenario):
        run_id = self.admit(scenario)
        future = self.dispatch(run_id)
        if scenario == "manual_cancel":
            self.manual_cancel(run_id)
        future.result(timeout=25)
        before = self.facts(run_id)
        self.verify_receipt(run_id, before)
        if scenario in {"connection_failure", "http_timeout"}:
            operation = self.row(run_id)
            liabilities = self.snapshot()
            denied_code = None
            unexpected_result = None
            try:
                # Probe 2 is a new, ordinarily well-formed action. Replaying an
                # existing check would only prove the older action-order guard.
                # Calling admission does not itself send anything to the target.
                unexpected_result = self.api("/supervisor/action", {
                    "operation_id": operation["manifest"]["operation_id"], "token": operation["token"],
                    "kind": "probe", "action_key": operation["manifest"]["operation_id"] + ":probe:2"},
                    caller=self.supervisor_settings)
            except D2Error as exc:
                denied_code = exc.code
            after_denial = self.facts(run_id)
            self.record(4 if scenario == "connection_failure" else 8,
                scenario + "_ended_failure_rejects_new_probe_without_action_or_budget_change",
                denied_code == "OPERATION_ALREADY_ENDED" and self.snapshot() == liabilities
                and after_denial["actions"] == before["actions"]
                and after_denial["receipt"]["digest"] == before["receipt"]["digest"],
                {"requested_new_action": "probe:2", "error": denied_code,
                    "unexpected_authorization_result": unexpected_result,
                    "action_count_before": len(before["actions"]),
                    "action_count_after": len(after_denial["actions"]),
                    "original_failed_receipt_digest": before["receipt"]["digest"]})
        self.record(9, scenario + "_final_receipt_alone_does_not_release_target_or_skip_evidence_commit",
            before["states"]["Run"]["execution_state"] not in TERMINALS and before["lock"] is not None,
            {"execution_state": before["states"]["Run"]["execution_state"], "lock": before["lock"]})
        if scenario == "normal":
            self.record(7, "completion_first_waits_for_trusted_collecting_fact_before_cancel",
                before["states"]["Run"]["execution_state"] == "collecting"
                and before["receipt"] is not None and before["cancellation"] is None,
                {"progress": self.serializable(before["progress"])})
            self.cancel_negative_checks(run_id)
            cancel_result, payload = self.cancel(run_id, "completion-first")
            cancelled = self.facts(run_id)
            replay = self.api("/cancel", payload)
            self.record(7, "completion_first_cancel_same_key_replays_original_outcome",
                replay == cancel_result and self.facts(run_id)["cancellation"]["seq"] == cancelled["cancellation"]["seq"])
            self.rejected(2, "same_cancel_key_with_changed_payload_is_rejected",
                lambda: self.api("/cancel", {**payload, "expected_version": payload["expected_version"] + 1}),
                {"IDEMPOTENCY_PAYLOAD_MISMATCH"})
        self.committed_report(run_id)
        self.check_terminal(run_id, {"deadline": "cancelled", "connection_failure": "error",
            "manual_cancel": "cancelled", "normal": "completed", "http_timeout": "error"}[scenario],
            deadline=scenario == "deadline")

    def finish(self):
        self.resume_supervisor()
        # Finish only the exact Runs admitted by this verifier. Unknown work is
        # retained if management cannot establish its real outcome.
        for run_id in self.owned_runs:
            error = None
            try:
                facts = self.facts(run_id)
                if facts["states"]["Run"]["execution_state"] not in TERMINALS:
                    if facts["receipt"] is not None:
                        # A resolved failed end is already known. Cancellation
                        # cannot precede that fact; commit its original error.
                        self.api("/commit", {"run_id": run_id})
                    else:
                        if facts["cancellation"] is None:
                            self.cancel(run_id, "cleanup-" + run_id)
                        future = self.dispatches.get(run_id)
                        if future:
                            future.result(timeout=25)
                        if self.facts(run_id)["receipt"] is not None:
                            self.api("/commit", {"run_id": run_id})
            except Exception as exc:
                error = getattr(exc, "code", type(exc).__name__)
            facts = self.facts(run_id)
            self.cleanup_attempt(run_id, "authorized_cancel_and_verified_commit_if_needed",
                facts["states"]["Run"]["execution_state"] in TERMINALS and facts["lock"] is None,
                {"execution_state": facts["states"]["Run"]["execution_state"],
                    "retained_lock": facts["lock"], "error": error})
        for name in ("supervisor", "control"):
            owned = self.processes.get(name)
            if owned is None:
                self.cleanup_attempt(name, "not_started", True, {"process_created": False})
                continue
            error = None
            wait_error = None
            acknowledged = False
            try:
                identity = owned.get("identity", {})
                if identity and original_alive(identity["pid"], identity["create_time"]):
                    self.api("/shutdown", {}, caller=self.dispatcher if name == "supervisor" else self.operator,
                        supervisor=name == "supervisor")
                    acknowledged = True
            except Exception as exc:
                error = getattr(exc, "code", type(exc).__name__)
            # A lost HTTP acknowledgement is still followed by the same bounded
            # wait. Only absence of the original processes/listener confirms it.
            try:
                owned["handle"].wait(timeout=10)
            except Exception as exc:
                wait_error = getattr(exc, "code", type(exc).__name__)
            identity = owned.get("identity", {})
            alive = bool(identity) and original_alive(identity["pid"], identity["create_time"])
            launcher_alive = original_alive(owned["pid"], owned["create_time"])
            ports = listeners(owned["port"])
            self.cleanup_attempt(name, "authenticated_shutdown_and_actual_os_wait",
                not alive and not launcher_alive and not ports,
                {"identity": identity, "original_alive": alive, "launcher_alive": launcher_alive,
                    "listeners": ports, "shutdown_acknowledged": acknowledged,
                    "shutdown_request_error": error, "os_wait_error": wait_error})
        target_ports = listeners(self.control_settings["recipe"]["port"])
        self.cleanup_attempt("target_listener", "actual_os_listener_observation", not target_ports,
            {"listeners": target_ports})
        self.executor.shutdown(wait=True)

    def preserve_owned_facts(self, label):
        """Also retain unknown envelopes stored on ExecutionOperation events."""
        for run_id in self.owned_runs:
            try:
                facts = self.facts(run_id)
                write(self.evidence / (self.scenario(run_id) + "." + label + ".json"),
                    self.serializable(facts))
                state = facts["states"]["Run"]["execution_state"]
                if state not in TERMINALS:
                    self.result.setdefault("unresolved_runs", {})[run_id] = {
                        "scenario": self.scenario(run_id), "execution_state": state,
                        "target_lock": facts["lock"], "resolved_receipt_committed": facts["receipt"] is not None,
                        "signed_unknown_facts_location": "ExecutionOperation.provider_state_raw and immutable events"}
                else:
                    self.result.get("unresolved_runs", {}).pop(run_id, None)
            except Exception as exc:
                self.result.setdefault("fact_capture_errors", []).append({"run_id": run_id,
                    "stage": label, "error": getattr(exc, "code", type(exc).__name__)})

    def execute(self):
        try:
            self.environment()
            self.start_services()
            for scenario in SCENARIOS:
                self.run_scenario(scenario)
            after = {"database": self.old_database_snapshot(), "files": self.old_file_snapshot()}
            write(self.evidence / "legacy-after.json", after)
            self.record(2, "old_d2_scopes_events_evidence_reports_and_archived_releases_unchanged",
                after == self.legacy_before, {"database_unchanged": after["database"] == self.legacy_before["database"],
                    "old_files": len(after["files"]["files"]), "files_digest": after["files"]["sha256"]})
            release = verify_release(working_path(ROOT, 'platform'), Path(self.control_settings["baseline_path"]))
            self.record(1, "candidate_release_unchanged_after_all_five_real_scenarios",
                release["baseline_sha256"] == self.baseline_sha, release)
        except Exception as exc:
            self.result["failure"] = {"type": type(exc).__name__,
                "code": getattr(exc, "code", "D3_VERIFICATION_FAILED"), "detail": str(exc)}
        finally:
            self.preserve_owned_facts("before-cleanup")
            try:
                self.finish()
                self.record(10, "all_owned_services_targets_and_run_responsibilities_confirmed_finished",
                    self.result["cleanup"]["confirmed"], self.result["cleanup"])
            except Exception as exc:
                self.result.setdefault("failure", {"type": type(exc).__name__,
                    "code": getattr(exc, "code", "D3_CLEANUP_UNCONFIRMED"), "detail": str(exc)})
            self.preserve_owned_facts("after-cleanup")
            self.result["finished_at"] = utcnow()
            self.result["passed"] = not self.result.get("failure") and all(
                group["status"] == "passed" for group in self.result["groups"]) and self.result["cleanup"]["confirmed"]
            write(self.evidence / "result.json", self.result)
            write(self.runtime / "d3_acceptance_latest.json", self.result)
        return self.result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-root", type=Path, default=ROOT / "runtime/d3")
    parser.add_argument("--execute", action="store_true", help="Requires approved profile, migration and a frozen release")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "services_started": False, "target_started": False,
            "planned_scenarios": list(SCENARIOS), "planned_groups": len(GROUPS),
            "interruption": "owned Supervisor OS suspend/resume; target remains independently observable",
            "required_next_step": "Prepare approved D3 profile, migrate and freeze the candidate before --execute"}))
        return 0
    result = Checks(args.runtime_root).execute()
    print(json.dumps({"passed": result["passed"], "groups_passed": sum(
        group["status"] == "passed" for group in result["groups"]), "groups_total": len(GROUPS),
        "checks_passed": sum(check["passed"] for group in result["groups"] for check in group["checks"]),
        "actual_runs": len(result["runs"]), "cleanup": result["cleanup"],
        "failure": result.get("failure"), "evidence_directory": result["evidence_directory"]}, ensure_ascii=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
