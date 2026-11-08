# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Real D2 integration checks. Default is prepare-only; --execute starts services.

Fault injection is confined to this external verifier and the approved local DB.
No production API accepts a test hook. No unknown operation is deleted/restarted.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import importlib.metadata
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
from uuid import uuid4

import psutil
import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
from quality_platform.d2_common import D2Error, canonical, fingerprint, mtls_post, sign, utcnow, verify
from quality_platform.d2_control import Repository, digest
from quality_platform.release import verify_release


GROUPS = [
    "environment_and_frozen_release", "scope_parent_and_revision_bindings",
    "fixed_single_task_attempt", "mtls_identity_and_owner_permissions", "target_exclusion",
    "five_level_atomic_budget", "action_point_authorization", "stable_operation_and_outbox",
    "real_process_and_target_identity", "one_actual_http_check", "four_files_and_manifest",
    "signed_source_and_parent_bindings", "staging_and_database_faults",
    "committed_idempotent_immutable_records", "report_auth_and_evidence_damage",
    "trusted_completion_and_cleanup", "child_aggregation_and_settlement",
    "readable_observation_report", "delivery_recheck_and_resource_cleanup",
]


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, body):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name("." + uuid4().hex + ".tmp")
    with temporary.open("xb") as stream:
        stream.write((json.dumps(body, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def listeners(port):
    return [{"pid": c.pid, "host": c.laddr.ip, "port": c.laddr.port}
        for c in psutil.net_connections(kind="tcp")
        if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port]


def original_alive(pid, created):
    try:
        return abs(psutil.Process(pid).create_time() - created) < 0.0001
    except psutil.NoSuchProcess:
        return False


class Checks:
    def __init__(self, runtime):
        self.runtime = runtime.resolve()
        self.control_settings = read(self.runtime / "control-secrets/settings.json")
        self.supervisor_settings = read(self.runtime / "supervisor-secrets/settings.json")
        self.operator = read(self.runtime / "client-secrets/settings.json")
        self.dispatcher = read(self.runtime / "control-secrets/dispatch-client.json")
        self.unauthorized = read(self.runtime / "client-secrets/unauthorized-client.json")
        self.db = read(self.control_settings["db_file"])
        self.fixture = read(self.runtime / "fixture.json")
        self.repo = Repository(self.control_settings)
        self.fp = fingerprint(self.operator["cert"])
        self.sfp = fingerprint(self.supervisor_settings["cert"])
        self.evidence = self.runtime / "checks" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.evidence.mkdir(parents=True, exist_ok=False)
        self.result = {"kind": "d2_controlled_local_acceptance", "profile": "d2-local-windows-v1",
            "started_at": utcnow(), "passed": False, "groups": [
                {"number": i + 1, "name": name, "status": "not_run", "checks": []}
                for i, name in enumerate(GROUPS)], "runs": [], "api_observations": [],
            "cleanup": {"attempts": [], "confirmed": False}, "evidence_directory": str(self.evidence),
            "runtime_AVs_executed": 0, "attestations_issued": 0, "D3_status": "not_started",
            "limitations": ["Single controlled Windows host and reviewed loopback health target",
                "Signed supervisor observations are not independent human review or network packet capture",
                "No Linux isolation, arbitrary customer code, security methods, pytest/OpenAPI or formal quality/security judgement",
                "Fault-injection staging/orphan evidence is preserved; it is not a committed Observation"]}
        self.processes = {}
        self.owned_runs = []

    def record(self, group, name, passed, observation=None):
        entry = {"check": name, "passed": passed is True, "at": utcnow(), "observation": observation}
        self.result["groups"][group - 1]["checks"].append(entry)
        self.result["groups"][group - 1]["status"] = "passed" if all(
            c["passed"] for c in self.result["groups"][group - 1]["checks"]) else "failed"
        write(self.evidence / "progress.json", self.result)
        if not passed:
            raise D2Error("D2_CHECK_FAILED:" + name)

    def rejected(self, group, name, callback, codes=None):
        code = None
        try:
            callback()
        except D2Error as exc:
            code = exc.code
        except psycopg.Error as exc:
            code = "SQLSTATE:" + (exc.sqlstate or "UNKNOWN")
        self.record(group, name, code is not None and (codes is None or code in codes), {"error": code})
        return code

    def api(self, path, payload, *, caller=None, supervisor=False, headers=None):
        caller = caller or self.operator
        url = caller["supervisor_url"] if supervisor else caller["control_url"]
        started = utcnow()
        try:
            if headers is None:
                result = mtls_post(url, path, payload, caller["cert"], caller["key"], caller["ca"])
            else:
                port = 18444 if supervisor else 18443
                context = ssl.create_default_context(cafile=caller["ca"])
                context.load_cert_chain(caller["cert"], caller["key"])
                connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=30)
                try:
                    connection.request("POST", path, body=canonical(payload),
                        headers={"Content-Type": "application/json", **headers})
                    response = connection.getresponse()
                    raw = response.read(262145)
                    if len(raw) > 262144:
                        raise D2Error("CHECK_RESPONSE_LIMIT")
                    result = json.loads(raw)
                    if response.status != 200:
                        raise D2Error(result.get("error", "CHECK_REJECTED"))
                finally:
                    connection.close()
            self.result["api_observations"].append({"path": path, "service": "supervisor" if supervisor else "control",
                "at": started, "accepted": True})
            return result
        except D2Error as exc:
            self.result["api_observations"].append({"path": path, "service": "supervisor" if supervisor else "control",
                "at": started, "accepted": False, "error": exc.code})
            raise

    def connect(self, admin=False, **kwargs):
        return psycopg.connect(**self.db["admin" if admin else "control"], row_factory=dict_row, **kwargs)

    def command(self, suffix, **changes):
        return {"idempotency_key": self.evidence.name + ":" + suffix,
            "plan_spec_id": self.fixture["plan_spec_id"], "scope_id": self.fixture["scope_id"],
            "center": "quality", **changes}

    def snapshot(self):
        with self.connect() as c:
            result={name: c.execute(sql.SQL("SELECT count(*) AS n FROM d2.{}").format(sql.Identifier(name))).fetchone()["n"]
                for name in ("entities", "runs", "reservations", "target_locks", "outbox", "commands", "events")}
            liabilities=c.execute("SELECT workspace_id::text AS ws,scope_id::text AS scope,level,account_id::text AS account,unit,reserved,consumed FROM d2.accounts ORDER BY ws,scope,level,account,unit").fetchall()
            result['account_liability_digest']=digest(liabilities)
            reservations=c.execute("SELECT run_id::text AS run,level,unit,amount,used,settled FROM d2.reservations ORDER BY run,level,unit").fetchall()
            result['reservation_liability_digest']=digest(reservations)
            return result

    def environment(self):
        baseline = Path(self.control_settings["baseline_path"])
        release = verify_release(working_path(ROOT, 'platform'), baseline)
        old = read(ROOT / "runtime/d1/baselines/platform-0.1.0.json")
        archived = ROOT / "releases/platform-0.1.0"
        actual = {p.relative_to(archived).as_posix(): sha(p) for p in archived.rglob("*") if p.is_file()}
        with self.connect() as c:
            version = c.execute("SHOW server_version").fetchone()["server_version"]
            role = c.execute("SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user").fetchone()
        versions = {name: importlib.metadata.version(name) for name in ("psycopg", "cryptography", "fastapi", "PyYAML", "psutil")}
        self.record(1, "real_postgresql16_and_locked_dependencies", version.startswith("16.") and sys.version_info[:3] == (3,12,3),
            {"postgresql": version, "python": sys.version.split()[0], "dependencies": versions, "release": release})
        self.record(1, "d1_full_release_and_original_baseline_preserved", actual == old["files"] and len(actual) == 12)
        self.record(4, "runtime_database_role_has_no_superuser_or_role_creation", not any(role.values()), dict(role))
        self.rejected(4, "runtime_role_cannot_create_table", lambda: self._forbidden_ddl(), {"SQLSTATE:42501"})
        self.baseline_sha = sha(baseline)
        self.record(1, "new_platform_frozen_before_first_d2_target", True, {"baseline_sha256": self.baseline_sha})

    def _forbidden_ddl(self):
        with self.connect() as c:
            c.execute("CREATE TABLE d2.verifier_should_never_exist(value integer)")
            raise D2Error("RUNTIME_DDL_WAS_ALLOWED")

    def start_services(self):
        for name, settings in (("control", self.control_settings), ("supervisor", self.supervisor_settings)):
            if listeners(settings["port"]):
                raise D2Error("CHECK_SERVICE_PORT_OCCUPIED:" + name)
            log_path = self.evidence / (name + ".log")
            with log_path.open("xb") as log:
                process = subprocess.Popen([sys.executable, "-B", str(working_path(ROOT, 'platform/d2.py')), name,
                    "--settings", str(self.runtime / ("control-secrets" if name == "control" else "supervisor-secrets") / "settings.json")],
                    cwd=ROOT, env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"},
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}))
            created = psutil.Process(process.pid).create_time()
            self.processes[name] = {"handle": process, "pid": process.pid, "create_time": created, "port": settings["port"]}
            write(self.evidence / "service_handles.json", {key:{k:v for k,v in body.items() if k != "handle"} for key,body in self.processes.items()})
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise D2Error("CHECK_SERVICE_EXITED:" + name)
                try:
                    if name == "supervisor":
                        result = self.api("/inspect", {"operation_id":str(uuid4())}, caller=self.dispatcher, supervisor=True)
                        if result.get("status") == "not_registered":
                            break
                    else:
                        try:
                            self.api("/report", {"run_id":str(uuid4())})
                        except D2Error as exc:
                            if exc.code in {"REFERENCE_SCOPE_OR_TYPE_MISMATCH", "REFERENCE_INVALID"}:
                                break
                except D2Error:
                    pass
                time.sleep(0.1)
            else:
                raise D2Error("CHECK_SERVICE_NOT_READY:" + name)

    def boundary_checks(self):
        stalled=socket.create_connection(("127.0.0.1",18443),timeout=3)
        started=time.monotonic()
        try:
            code=None
            try:
                self.api("/report",{"run_id":str(uuid4())})
            except D2Error as exc:
                code=exc.code
            elapsed=time.monotonic()-started
            self.record(4,"unfinished_tls_handshake_does_not_block_other_authenticated_requests",
                code=="REFERENCE_SCOPE_OR_TYPE_MISMATCH" and elapsed<3,
                {"elapsed_seconds":elapsed,"authenticated_response":code})
        finally:
            stalled.close()
        self.rejected(4, "valid_ca_unauthorized_certificate_denied", lambda: self.api("/report", {"run_id":str(uuid4())}, caller=self.unauthorized), {"CERTIFICATE_NOT_AUTHORIZED"})
        self.rejected(4, "self_reported_identity_header_cannot_authorize", lambda: self.api("/report", {"run_id":str(uuid4())}, caller=self.unauthorized,
            headers={"X-Service-Fingerprint":self.fp,"X-Authorized":"true"}), {"CERTIFICATE_NOT_AUTHORIZED"})
        self.rejected(2, "cross_scope_command_denied", lambda: self.api("/run", self.command("wrong-scope",scope_id=str(uuid4()))), {"IDENTITY_OR_SCOPE_DENIED"})
        self.rejected(2, "wrong_plan_reference_denied", lambda: self.api("/run", self.command("wrong-plan",plan_spec_id=str(uuid4()))), {"REFERENCE_SCOPE_OR_TYPE_MISMATCH"})
        with self.repo.connect() as c:
            self.rejected(2, "registered_revision_wrong_type_denied", lambda: self.repo.revision(c,self.fixture["revisions"]["driver"]["id"],"policy",self.fixture["workspace_id"],self.fixture["scope_id"]), {"REVISION_TYPE_OR_DIGEST_MISMATCH"})
            self.rejected(2, "parent_scope_chain_mismatch_denied", lambda: self.repo.get(c,"PlanSpec",self.fixture["plan_spec_id"],self.fixture["workspace_id"],str(uuid4())), {"REFERENCE_SCOPE_OR_TYPE_MISMATCH"})

    def budget_checks(self):
        for level in ("Task", "Run", "Assessment", "Scope", "Workspace"):
            suffix = uuid4().hex[:10]
            function, trigger = "verify_budget_"+suffix, "verify_budget_"+suffix
            before = self.snapshot()
            prior_accounts=[]
            try:
                with self.connect(admin=True,autocommit=True) as c:
                    if level in {"Assessment","Scope","Workspace"}:
                        account=self.fixture[{"Assessment":"assessment_id","Scope":"scope_id","Workspace":"workspace_id"}[level]]
                        prior_accounts=c.execute("SELECT workspace_id,scope_id,level,account_id,unit,ceiling FROM d2.accounts WHERE level=%s AND account_id=%s AND unit='http_request_unit'",(level,account)).fetchall()
                        c.execute("UPDATE d2.accounts SET ceiling=reserved+consumed WHERE level=%s AND account_id=%s AND unit='http_request_unit'",(level,account))
                    c.execute(sql.SQL("CREATE FUNCTION d2.{}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.level=TG_ARGV[0] AND NEW.unit='http_request_unit' THEN NEW.ceiling=0; END IF; RETURN NEW; END $$").format(sql.Identifier(function)))
                    c.execute(sql.SQL("CREATE TRIGGER {} BEFORE INSERT ON d2.accounts FOR EACH ROW EXECUTE FUNCTION d2.{}({})").format(sql.Identifier(trigger),sql.Identifier(function),sql.Literal(level)))
                self.rejected(6, "budget_"+level+"_insufficient_rejects_entire_admission", lambda: self.api("/run", self.command("budget-"+level)), {"BUDGET_EXHAUSTED:"+level+":http_request_unit"})
                self.record(6, "budget_"+level+"_rollback_has_no_partial_business_write", self.snapshot()==before)
            finally:
                with self.connect(admin=True,autocommit=True) as c:
                    c.execute(sql.SQL("DROP TRIGGER IF EXISTS {} ON d2.accounts").format(sql.Identifier(trigger)))
                    c.execute(sql.SQL("DROP FUNCTION IF EXISTS d2.{}()").format(sql.Identifier(function)))
                    for account in prior_accounts:
                        c.execute("UPDATE d2.accounts SET ceiling=%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s",(account['ceiling'],account['workspace_id'],account['scope_id'],account['level'],account['account_id'],account['unit']))

    def row(self, run_id):
        with self.connect() as c:
            return c.execute("SELECT * FROM d2.runs WHERE run_id=%s",(run_id,)).fetchone()

    def patch_entity(self, kind, id, changes):
        with self.connect(admin=True) as c:
            row = c.execute("SELECT body,version FROM d2.entities WHERE kind=%s AND id=%s FOR UPDATE",(kind,id)).fetchone()
            old=deepcopy(row["body"])
            after={**old,**changes,"row_version":row["version"]+1}
            c.execute("UPDATE d2.entities SET body=%s,version=version+1 WHERE kind=%s AND id=%s",(Jsonb(after),kind,id))
            return old

    def auth_checks(self, run_id):
        row=self.row(run_id);m=row["manifest"];token=row["token"]
        register=lambda: self.api("/supervisor/register", {"manifest":m,"token":token}, caller=self.supervisor_settings)
        with self.connect() as c:
            attempt=self.repo.get(c,"Attempt",m["attempt_id"],m["workspace_id"],m["scope_id"])
            grant=self.repo.get(c,"ExecutionGrant",token["body"]["grant_id"],m["workspace_id"],m["scope_id"])
        for label,changes in (("expired_grant",{"expires_at":(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()}),("revoked_grant",{"grant_state":"revoked"})):
            old=self.patch_entity("ExecutionGrant",grant["grant_id"],changes)
            try:
                self.rejected(7,label+"_denied_at_registration",register,{"GRANT_INACTIVE"})
            finally:
                self.patch_entity("ExecutionGrant",grant["grant_id"],{k:old[k] for k in changes})
        with self.repo.connect() as c:
            original_lease=self.repo.get(c,"JobLeaseKey",attempt["job_lease_ref"],m["workspace_id"],m["scope_id"])
            expired=self.repo.support(c,"JobLeaseKey",m["workspace_id"],m["scope_id"],
                {k:v for k,v in original_lease.items() if k not in {"id","digest","workspace_id","scope_id","kind","revision","expires_at"}} |
                {"expires_at":(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()},owner="orchestrator")
        self.patch_entity("Attempt",attempt["attempt_id"],{"job_lease_ref":expired})
        try:
            self.rejected(7,"expired_registered_lease_denied_at_registration",register,{"LEASE_INACTIVE"})
        finally:
            self.patch_entity("Attempt",attempt["attempt_id"],{"job_lease_ref":attempt["job_lease_ref"]})
        with self.connect(admin=True) as c:
            previous=c.execute("SELECT value FROM d2.meta WHERE key='generation'").fetchone()["value"]
            c.execute("UPDATE d2.meta SET value=%s WHERE key='generation'",(Jsonb(previous+1),))
        try:
            self.rejected(7,"stale_control_generation_denied_at_registration",register,{"CONTROL_GENERATION_MISMATCH"})
        finally:
            with self.connect(admin=True) as c:
                c.execute("UPDATE d2.meta SET value=%s WHERE key='generation'",(Jsonb(previous),))
        altered=deepcopy(token["body"]);altered["holder_fingerprint"]="0"*64
        wrong=sign(altered,Path(self.control_settings["grant_private_key"]))
        self.rejected(7,"signed_wrong_holder_token_denied",lambda:self.api("/supervisor/register",{"manifest":m,"token":wrong},caller=self.supervisor_settings),{"TOKEN_HOLDER_OR_BINDING_INVALID"})
        with self.connect() as c:
            count=c.execute("SELECT count(*) AS n FROM d2.operations WHERE operation_id=%s",(m["operation_id"],)).fetchone()["n"]
        self.record(7,"all_auth_denials_precede_operation_or_external_action",count==0)

    def source_checks(self, run_id):
        row=self.row(run_id);m=row["manifest"]
        fields=("workspace_id","scope_id","run_id","task_id","attempt_id","operation_id","target_snapshot_id","instance_id","target_ref","driver_revision","provenance_ref","source_assurance_ref","identity_ref")
        body={k:m[k] for k in fields};body.update(manifest_digest=digest(m),status="finished",check_count=1,probe_count=1,cleanup={"attempts":[],"confirmed":True},process={},request={"actually_sent":True})
        signed=sign(body,Path(self.supervisor_settings["receipt_private_key"]))
        invalid=deepcopy(signed);invalid["signature"]="AA=="
        self.rejected(12,"invalid_signature_receipt_denied",lambda:self.api("/supervisor/receipt",{"envelope":invalid},caller=self.supervisor_settings),{"SIGNATURE_INVALID"})
        for field in ("task_id","attempt_id","target_snapshot_id","provenance_ref","source_assurance_ref"):
            forged={**body,field:str(uuid4())}
            envelope=sign(forged,Path(self.supervisor_settings["receipt_private_key"]))
            self.rejected(12,"signed_wrong_"+field+"_denied",lambda e=envelope:self.api("/supervisor/receipt",{"envelope":e},caller=self.supervisor_settings),{"RECEIPT_PARENT_OR_SOURCE_MISMATCH"})
        self.rejected(12,"correct_signature_without_real_execution_facts_denied",lambda:self.api("/supervisor/receipt",{"envelope":signed},caller=self.supervisor_settings),{"COMPLETION_FACTS_INCOMPLETE","EXECUTION_RECEIPT_INCOMPLETE","SUPERVISOR_FACTS_INVALID"})

    def action_budget_snapshot(self,operation_id):
        base=self.snapshot()
        with self.connect() as c:
            actions=c.execute("SELECT kind,ordinal,action_id::text AS action_id FROM d2.actions WHERE operation_id=%s ORDER BY kind,ordinal",(operation_id,)).fetchall()
        return {"account_liability_digest":base["account_liability_digest"],
            "reservation_liability_digest":base["reservation_liability_digest"],
            "operation_actions_digest":digest(actions),"operation_action_count":len(actions)}

    def action_authorization_checks(self,run_id):
        """Real /action denials on an existing, collected operation, never re-execution.

        The invalid-auth code must occur before the resolver's collecting-state
        refusal. No terminal is reopened, new operation claimed or action sent.
        """
        row=self.row(run_id);m=row["manifest"];token=row["token"]
        before=self.action_budget_snapshot(m["operation_id"])
        payload={"operation_id":m["operation_id"],"token":token,"kind":"check",
            "action_key":m["operation_id"]+":check:1"}
        action=lambda:self.api("/supervisor/action",payload,caller=self.supervisor_settings)
        with self.connect() as c:
            attempt=self.repo.get(c,"Attempt",m["attempt_id"],m["workspace_id"],m["scope_id"])
            grant=self.repo.get(c,"ExecutionGrant",token["body"]["grant_id"],m["workspace_id"],m["scope_id"])
        for label,changes in (("expired_grant",{"expires_at":(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()}),
                ("revoked_grant",{"grant_state":"revoked"})):
            old=self.patch_entity("ExecutionGrant",grant["grant_id"],changes)
            try:
                self.rejected(7,label+"_denied_at_real_action_endpoint",action,{"GRANT_INACTIVE"})
            finally:
                self.patch_entity("ExecutionGrant",grant["grant_id"],{k:old[k] for k in changes})
        with self.repo.connect() as c:
            original_lease=self.repo.get(c,"JobLeaseKey",attempt["job_lease_ref"],m["workspace_id"],m["scope_id"])
            expired=self.repo.support(c,"JobLeaseKey",m["workspace_id"],m["scope_id"],
                {k:v for k,v in original_lease.items() if k not in {"id","digest","workspace_id","scope_id","kind","revision","expires_at"}} |
                {"expires_at":(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()},owner="orchestrator")
        self.patch_entity("Attempt",attempt["attempt_id"],{"job_lease_ref":expired})
        try:
            self.rejected(7,"expired_registered_lease_denied_at_real_action_endpoint",action,{"LEASE_INACTIVE"})
        finally:
            self.patch_entity("Attempt",attempt["attempt_id"],{"job_lease_ref":attempt["job_lease_ref"]})
        with self.connect(admin=True) as c:
            generation=c.execute("SELECT value FROM d2.meta WHERE key='generation'").fetchone()["value"]
            c.execute("UPDATE d2.meta SET value=%s WHERE key='generation'",(Jsonb(generation+1),))
        try:
            self.rejected(7,"stale_control_generation_denied_at_real_action_endpoint",action,{"CONTROL_GENERATION_MISMATCH"})
        finally:
            with self.connect(admin=True) as c:
                c.execute("UPDATE d2.meta SET value=%s WHERE key='generation'",(Jsonb(generation),))
        for label,field,value in (("holder","holder_fingerprint","0"*64),("operation_binding","operation_id",str(uuid4()))):
            altered={**token["body"],field:value}
            wrong=sign(altered,Path(self.control_settings["grant_private_key"]))
            self.rejected(7,"signed_wrong_"+label+"_denied_at_real_action_endpoint",
                lambda wrong=wrong:self.api("/supervisor/action",{**payload,"token":wrong},caller=self.supervisor_settings),
                {"TOKEN_HOLDER_OR_BINDING_INVALID"})
        after=self.action_budget_snapshot(m["operation_id"])
        with self.connect() as c:
            current=self.repo.get(c,"Attempt",m["attempt_id"],m["workspace_id"],m["scope_id"])
        ports=listeners(18761)
        self.record(7,"real_action_denials_change_no_actions_or_budget_and_send_no_new_request",
            before==after and current["execution_state"]==attempt["execution_state"]=="collecting" and not ports,
            {"before":before,"after":after,"attempt_state":current["execution_state"],"target_listeners":ports,
                "scope":"Invalid authorization gates were exercised at /supervisor/action on a collected operation; no eligible operation was reopened or retried"})

    def main_run(self, suffix, *, initial=False, failpoint=None):
        command=self.command(suffix)
        admitted=self.api("/run",command)
        run_id=admitted["run_id"]
        self.owned_runs.append(run_id)
        self.result["runs"].append({"run_id":run_id,"scenario":suffix,"task_id":admitted["task_id"],"attempt_id":admitted["attempt_id"],"operation_id":admitted["operation_id"]})
        row=self.row(run_id);m=row["manifest"]
        if initial:
            replay=self.api("/run",command)
            self.record(14,"same_admission_key_payload_returns_original_identifiers",replay==admitted)
            self.rejected(14,"same_admission_key_changed_payload_denied",lambda:self.api("/run",{**command,"center":"security"}),{"IDEMPOTENCY_PAYLOAD_MISMATCH"})
            for center in ("quality","security"):
                self.rejected(5,center+"_same_target_conflict_precedes_second_start",lambda center=center:self.api("/run",self.command("conflict-"+center,center=center)),{"TARGET_CONFLICT"})
            self.rejected(5,"client_target_alias_cannot_replace_registered_instance",lambda:self.api("/run",{**self.command("alias"),"target_ref":str(uuid4())}),{"RUN_COMMAND_INVALID"})
            self.rejected(16,"commit_without_trusted_execution_receipt_denied",lambda:self.api("/commit",{"run_id":run_id}),{"TRUSTED_RECEIPT_REQUIRED"})
            self.auth_checks(run_id)
            self.source_checks(run_id)
        with self.connect() as c:
            tasks=c.execute("SELECT body FROM d2.entities WHERE kind='Task' AND body->>'run_id'=%s",(run_id,)).fetchall()
            attempts=c.execute("SELECT body FROM d2.entities WHERE kind='Attempt' AND body->>'task_id'=%s",(admitted["task_id"],)).fetchall()
            compiled=self.repo.get(c,"CompiledPlanKey",m["compiled_plan_ref"],m["workspace_id"],m["scope_id"])
        self.record(3,suffix+"_one_real_task_attempt_and_fixed_single_node",len(tasks)==len(attempts)==len(compiled["nodes"])==1 and tasks[0]["body"]["active_attempt_id"]==admitted["attempt_id"] and attempts[0]["body"]["attempt_no"]==1)
        self.api("/dispatch",{"run_id":run_id})
        with self.connect() as c:
            receipt=c.execute("SELECT * FROM d2.receipts WHERE operation_id=%s",(m["operation_id"],)).fetchone()
            actions=c.execute("SELECT kind,count(*) AS n FROM d2.actions WHERE operation_id=%s GROUP BY kind",(m["operation_id"],)).fetchall()
        body=verify(receipt["envelope"],Path(self.control_settings["receipt_public_key"]))
        write(self.evidence / (suffix+".receipt.json"),receipt["envelope"])
        counts={a["kind"]:a["n"] for a in actions}
        self.record(10,suffix+"_one_check_and_bounded_counted_readiness_requests",body["check_count"]==counts.get("check")==1 and body["probe_count"]==counts.get("probe") and 1<=body["probe_count"]<=5,{"check_count":body["check_count"],"probe_count":body["probe_count"],"authorized_actions":counts,"source":"signed_supervisor_http_capture"})
        owned=body["process"]["ownership"];observed=body["process"]["started_observation"];ports=body["process"]["listener_observation"]
        self.record(9,suffix+"_signed_os_process_listener_and_target_binding",observed["pid"]==owned["pid"] and observed["create_time"]==owned["create_time"] and observed["argv"]==[m["recipe"]["interpreter"],"-B",m["recipe"]["script_path"]] and all(p["pid"]==owned["pid"] and p.get("host",p.get("address"))=="127.0.0.1" and p["port"]==18761 for p in ports),{"process":observed,"listeners":ports,"source":"signed_supervisor_os_observation"})
        self.record(16,suffix+"_trusted_cleanup_and_real_target_absence",body["cleanup"]["confirmed"] is True and not original_alive(owned["pid"],owned["create_time"]) and not listeners(18761),body["cleanup"])
        before=self.snapshot()
        if initial:
            self.action_authorization_checks(run_id)
            with self.connect(admin=True) as c:
                c.execute("UPDATE d2.outbox SET acknowledged=false WHERE run_id=%s",(run_id,))
            replay=self.api("/dispatch",{"run_id":run_id})
            repeated=self.api("/dispatch",{"manifest":m,"token":row["token"]},caller=self.dispatcher,supervisor=True)
            with self.connect() as c:
                after_actions=c.execute("SELECT kind,count(*) AS n FROM d2.actions WHERE operation_id=%s GROUP BY kind",(m["operation_id"],)).fetchall()
                receipt_after=c.execute("SELECT digest FROM d2.receipts WHERE operation_id=%s",(m["operation_id"],)).fetchone()["digest"]
            self.record(8,"lost_ack_and_same_operation_redelivery_use_original_receipt",replay["acknowledged"] is True and repeated.get("envelope")==receipt["envelope"] and receipt_after==receipt["digest"] and {a["kind"]:a["n"] for a in after_actions}==counts and not listeners(18761),{"actual_registered_start_count":counts.get("start"),"actual_registered_check_count":counts.get("check"),"receipt_digest":receipt_after})
        precommit=self.api("/report",{"run_id":run_id})
        self.record(16,suffix+"_receipt_alone_does_not_complete_uncommitted_run",precommit["run"]["execution_state"]=="collecting" and precommit["observation"] is None and precommit["verification"]["available"] is False)
        if failpoint:
            code="INJECTED_AFTER_STAGE" if failpoint=="after_stage" else "INJECTED_AFTER_MOVE_BEFORE_DB_COMMIT"
            self.rejected(13,failpoint+"_fault_observed",lambda:self.repo.commit(self.fp,run_id,failpoint=failpoint),{code})
            report=self.api("/report",{"run_id":run_id})
            with self.connect() as c:
                lock=c.execute("SELECT 1 FROM d2.target_locks WHERE run_id=%s",(run_id,)).fetchone()
                obs=c.execute("SELECT 1 FROM d2.observation_index WHERE run_id=%s",(run_id,)).fetchone()
            final=Path(self.control_settings["evidence_root"]) / "evidence" / run_id
            self.record(13,failpoint+"_uncommitted_files_absent_from_report_and_lock_retained",report["observation"] is None and obs is None and report["run"]["execution_state"]=="collecting" and lock is not None and (failpoint!="after_move" or final.is_dir()),{"orphan_final_directory":final.is_dir(),"committed_observation":False,"target_lock_retained":bool(lock)})
        committed=self.api("/commit",{"run_id":run_id})
        report=self.api("/report",{"run_id":run_id})
        reference=committed["reference"]
        self.record(11,suffix+"_four_actual_files_and_manifest_match_db_reference",report["verification"]["available"] is True and len(reference["files"])==4 and self.repo.store.verify(reference)["available"] is True)
        folder=Path(self.control_settings["evidence_root"]) / reference["final_relative_path"]
        actual_manifest=read(folder / "manifest.json")
        self.record(11,suffix+"_original_body_digest_distinct_from_stored_file_digest",(folder / m["task_id"] / "body.sha256").read_text(encoding="ascii").strip()==body["response"]["body_sha256"] and actual_manifest["files"]==reference["files"])
        with self.connect() as c:
            states={kind:self.repo.get(c,kind,id,m["workspace_id"],m["scope_id"]) for kind,id in (("Run",run_id),("Task",m["task_id"]),("Attempt",m["attempt_id"]))}
            op=self.repo.get(c,"ExecutionOperation",m["operation_id"],m["workspace_id"],m["scope_id"])
            completion=self.repo.get(c,"CompletionManifestKey",states["Attempt"]["completion_manifest_ref"],m["workspace_id"],m["scope_id"])
            reservations=c.execute("SELECT * FROM d2.reservations WHERE run_id=%s",(run_id,)).fetchall()
            locks=c.execute("SELECT count(*) AS n FROM d2.target_locks WHERE run_id=%s",(run_id,)).fetchone()["n"]
        self.record(16,suffix+"_completed_requires_committed_artifacts_and_completion_manifest",all(s["execution_state"]=="completed" and s["cleanup_state"]=="cleaned" for s in states.values()) and op["execution_state"]=="completed" and completion["required_artifact_ids"]==reference["artifact_ids"] and completion["receipt_digest"]==receipt["digest"])
        self.record(17,suffix+"_unique_children_settled_all_five_levels_and_released_target",len(reservations)==10 and all(r["settled"] for r in reservations) and {r["level"] for r in reservations}=={"Task","Run","Assessment","Scope","Workspace"} and all(r["used"]==(1 if r["unit"]=="start_unit" else body["probe_count"]+1) for r in reservations) and locks==0)
        self.record(18,suffix+"_readable_observation_report_has_names_links_and_limits",report["observation"] is not None and "controlled_health_observation" in json.dumps(report,ensure_ascii=False) and "manifest" in report["markdown"] and "request.json" in report["markdown"] and "未经正式独立复核" in report["markdown"] and "没有正式质量/安全判定" in report["markdown"])
        (self.evidence / (suffix+".report.md")).write_text(report["markdown"],encoding="utf-8")
        write(self.evidence / (suffix+".reference.json"),reference)
        if initial:
            self.report_and_immutability_checks(run_id,report,reference)
        self.result["runs"][-1].update(observation_id=committed["observation_id"],execution_state="completed",cleanup=body["cleanup"])
        return run_id

    def report_and_immutability_checks(self,run_id,report,reference):
        before=self.snapshot()
        repeated=self.api("/commit",{"run_id":run_id})
        self.record(14,"repeated_commit_returns_original_observation_without_new_writes",repeated["replayed"] is True and repeated["observation_id"]==report["observation"]["observation_id"] and before==self.snapshot())
        self.rejected(15,"unauthorized_report_read_denied",lambda:self.api("/report",{"run_id":run_id},caller=self.unauthorized),{"CERTIFICATE_NOT_AUTHORIZED"})
        self.rejected(4,"supervisor_role_cannot_read_operator_report",lambda:self.api("/report",{"run_id":run_id},caller=self.supervisor_settings),{"IDENTITY_OR_SCOPE_DENIED"})
        def mutate_observation():
            with self.connect() as c:
                c.execute("UPDATE d2.entities SET version=version+1,body=jsonb_set(body,'{payload}','{}'::jsonb) WHERE kind='Observation' AND id=%s",(report["observation"]["observation_id"],))
        self.rejected(14,"immutable_observation_update_denied_by_database",mutate_observation,{"SQLSTATE:P0001"})
        def mutate_plan():
            with self.connect() as c:
                c.execute("UPDATE d2.entities SET version=version+1,body=jsonb_set(body,'{spec_body}','{}'::jsonb) WHERE kind='PlanSpec' AND id=%s",(self.fixture["plan_spec_id"],))
        self.rejected(3,"frozen_plan_update_denied_by_database",mutate_plan,{"SQLSTATE:P0001"})
        path=Path(self.control_settings["evidence_root"]) / reference["final_relative_path"] / reference["files"][0]["path"]
        original=path.read_bytes()
        try:
            path.write_bytes(original+b" ")
            damaged=self.api("/report",{"run_id":run_id})
            self.record(15,"committed_file_tamper_is_evidence_unavailable",damaged["observation"] is not None and damaged["verification"]["available"] is False and "证据当前不可用" in damaged["markdown"])
        finally:
            path.write_bytes(original)
        self.record(15,"restored_original_bytes_match_same_immutable_reference",self.api("/report",{"run_id":run_id})["verification"]["available"] is True)

    def cleanup_attempt(self,resource,action,confirmed,observation):
        self.result["cleanup"]["attempts"].append({"resource":resource,"action":action,"at":utcnow(),
            "source":"integration_verifier","confirmed":confirmed is True,"observation":observation})
        final={a["resource"]:a["confirmed"] for a in self.result["cleanup"]["attempts"]}
        self.result["cleanup"]["confirmed"]=bool(final) and all(final.values())

    def finish(self):
        for name in ("supervisor","control"):
            owned=self.processes.get(name)
            if owned is None:
                self.cleanup_attempt(name,"not_started",True,{"process_created":False})
                continue
            error=None
            try:
                if original_alive(owned["pid"],owned["create_time"]):
                    self.api("/shutdown",{},caller=self.dispatcher if name=="supervisor" else self.operator,supervisor=name=="supervisor")
                owned["handle"].wait(timeout=10)
            except Exception as exc:
                error=getattr(exc,"code",type(exc).__name__)
            alive=original_alive(owned["pid"],owned["create_time"])
            ports=listeners(owned["port"])
            self.cleanup_attempt(name,"authenticated_shutdown_and_os_wait",not alive and not ports,
                {"pid":owned["pid"],"create_time":owned["create_time"],"original_alive":alive,"listeners":ports,"error":error})
        target_ports=listeners(18761)
        with self.connect() as c:
            locks=c.execute("SELECT run_id,quarantined FROM d2.target_locks").fetchall()
        own_locks=[{"run_id":str(r["run_id"]),"quarantined":r["quarantined"]} for r in locks if str(r["run_id"]) in self.owned_runs]
        self.cleanup_attempt("target_and_responsibility","verify_no_listener_and_no_owned_run_lock",not target_ports and not own_locks,
            {"target_listeners":target_ports,"retained_owned_run_locks":own_locks})

    def execute(self):
        try:
            self.environment()
            self.start_services()
            self.boundary_checks()
            self.budget_checks()
            self.main_run("normal",initial=True)
            self.main_run("after-stage",failpoint="after_stage")
            self.main_run("after-move",failpoint="after_move")
            self.record(19,"new_platform_file_set_and_sha_unchanged_after_all_runs",verify_release(working_path(ROOT, 'platform'),Path(self.control_settings["baseline_path"]))["baseline_sha256"]==self.baseline_sha)
        except Exception as exc:
            self.result["failure"]={"type":type(exc).__name__,"code":getattr(exc,"code", "D2_VERIFICATION_FAILED")}
        finally:
            try:
                self.finish()
                self.record(19,"all_owned_services_and_target_resources_confirmed_stopped",self.result["cleanup"]["confirmed"],self.result["cleanup"])
            except Exception as exc:
                self.result.setdefault("failure",{"type":type(exc).__name__,"code":getattr(exc,"code","D2_CLEANUP_UNCONFIRMED")})
            self.result["finished_at"]=utcnow()
            self.result["passed"]=not self.result.get("failure") and all(g["status"]=="passed" for g in self.result["groups"]) and self.result["cleanup"]["confirmed"]
            write(self.evidence / "result.json",self.result)
            write(self.runtime / "d2_acceptance_latest.json",self.result)
        return self.result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-root",type=Path,default=ROOT / "runtime/d2")
    parser.add_argument("--execute",action="store_true",help="Run actual DB/mTLS/process checks only after release freeze")
    args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only":True,"services_started":False,"target_started":False,
            "planned_groups":len(GROUPS),"required_next_step":"Freeze platform-0.2.0 then explicitly pass --execute"}))
        return 0
    result=Checks(args.runtime_root).execute()
    print(json.dumps({"passed":result["passed"],"groups_passed":sum(g["status"]=="passed" for g in result["groups"]),
        "groups_total":len(result["groups"]),"checks_passed":sum(c["passed"] for g in result["groups"] for c in g["checks"]),
        "cleanup":result["cleanup"],"failure":result.get("failure"),"evidence_directory":result["evidence_directory"]},ensure_ascii=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    raise SystemExit(main())
