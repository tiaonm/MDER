"""Real, negative-only D4 Control preflight; default performs no task I/O.

--execute reads the owned Linux profile, uses real READ ONLY PG transactions and
real loopback mTLS, and writes one new private result batch. Both registry
projects MUST still be prepared=false. No project is admitted, no source is
executed, no service/VM/container is started, and no SQL mutation is attempted.
The optional Supervisor checks are explicitly unexecuted when it is absent.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit
from uuid import uuid4


SESSION = "6a76cca0b89a"
OWNED_ROOT = Path("/srv/quality-platform-d4-" + SESSION)
BASELINES = {"0.4.0rc1": "6baf79b42a9cfa47a8b9fc34b3cb02da73c57aedffcd45f17e0a48bd3d5d44d1",
             "0.4.0rc2": "e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de",
             "0.4.0rc3": "392bed8ac03e2ae6e40cab78299f5d4a936b8b26776e0b5d8541b6ebe8950722",
             "0.4.0rc4": "9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390", "0.4.0rc5": "693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e", "0.4.0rc6": "803ee836a8a516f84e70ae044ee1b10d65045ddc7ac4a0abb16797d6c5ab7eb7", "0.4.0rc7": "8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53"}
PLATFORM_VERSION = "0.4.0rc7"
BASELINE_SHA256 = BASELINES[PLATFORM_VERSION]
PLATFORM_FILES = {"0.4.0rc1": 42, "0.4.0rc2": 42, "0.4.0rc3": 45, "0.4.0rc4": 45, "0.4.0rc5": 46, "0.4.0rc6": 46, "0.4.0rc7": 46}
TABLES = ("entities", "entity_links", "meta", "principals", "target_locks", "runs", "accounts",
          "reservations", "operations", "actions", "events", "commands", "outbox", "receipts",
          "observation_index", "intakes", "d3_progress", "d3_cancellations", "d4_projects", "d4_actions", "d4_unknowns")
IMMUTABLE_TABLES = ("d3_progress", "d3_cancellations", "d4_projects", "d4_actions", "d4_unknowns")
PROTECTED_TABLES = ("receipts", "events", "actions", "entity_links", "observation_index", "commands", "intakes", *IMMUTABLE_TABLES)
BUSINESS_KINDS = ("Run", "Task", "Attempt", "ExecutionOperation", "ExecutionGrant", "Observation", "Assessment", "PlanSpec", "CheckSpec")
SUPERVISOR_CHECKS = ("supervisor_control_certificate_can_inspect_absent_original_operation",
    "supervisor_operator_certificate_is_not_authorized", "supervisor_forged_manifest_is_rejected",
    "supervisor_negative_requests_do_not_create_journals")


class PreflightError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise PreflightError(code)


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_error(exc):
    code = getattr(exc, "code", None)
    if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_:.\-]{0,159}", code):
        return code
    state = getattr(exc, "sqlstate", None)
    return type(exc).__name__ + (":" + state if type(state) is str and re.fullmatch(r"[0-9A-Z]{5}", state) else "")


def regular(path, *, directory=False):
    path = Path(path).absolute()
    for component in (*reversed(path.parents), path):
        info = component.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                "PREFLIGHT_LINK_OR_REPARSE_DENIED")
    require(path.is_dir() if directory else path.is_file(), "PREFLIGHT_PATH_KIND_INVALID")
    return path


def read_json(path, *, limit=256 * 1024):
    path = regular(path)
    require(path.stat().st_size <= limit, "PREFLIGHT_JSON_LIMIT")
    raw = path.read_bytes()
    require(len(raw) <= limit, "PREFLIGHT_JSON_LIMIT")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "PREFLIGHT_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(PreflightError("PREFLIGHT_NONFINITE_JSON")))
    encoded(result)
    return result


def write_json(path, value):
    with Path(path).open("xb") as stream:
        if hasattr(os, "fchmod"):
            os.fchmod(stream.fileno(), 0o600)
        stream.write(json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2).encode("utf-8") + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def endpoint(value, port):
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname == "127.0.0.1" and parsed.port == port
        and parsed.path in {"", "/"} and not parsed.query and not parsed.fragment
        and parsed.username is None and parsed.password is None, "PREFLIGHT_ENDPOINT_DENIED")
    return parsed


def selected_release_binding(version, expected_sha256):
    require(version in BASELINES and type(BASELINES[version]) is str
            and re.fullmatch(r"[0-9a-f]{64}", BASELINES[version]) is not None
            and expected_sha256 == BASELINES[version]
            and type(PLATFORM_FILES.get(version)) is int and 1 <= PLATFORM_FILES[version] <= 128,
            "PREFLIGHT_SELECTED_RELEASE_NOT_FROZEN")


def bootstrap_release(platform, baseline, *, version=PLATFORM_VERSION, expected_sha256=BASELINE_SHA256):
    selected_release_binding(version, expected_sha256)
    platform, baseline = regular(platform, directory=True), regular(baseline)
    require(not baseline.is_relative_to(platform), "PREFLIGHT_BASELINE_INSIDE_RELEASE")
    require(baseline.stat().st_size <= 2 * 1024 * 1024, "PREFLIGHT_BASELINE_SIZE_LIMIT")
    raw = baseline.read_bytes()
    require(version in BASELINES and expected_sha256 == BASELINES[version] and sha(raw) == expected_sha256,
            "PREFLIGHT_NOT_SELECTED_ORIGINAL_BASELINE")
    expected = read_json(baseline, limit=2 * 1024 * 1024)
    require(expected.get("schema") == "project-portability-baseline/v1" and type(expected.get("files")) is dict,
            "PREFLIGHT_BASELINE_INVALID")
    actual = {}
    for path in sorted(platform.rglob("*")):
        regular(path, directory=path.is_dir())
        if path.is_file():
            actual[path.relative_to(platform).as_posix()] = sha(path.read_bytes())
    require(actual == expected["files"] and len(actual) == PLATFORM_FILES[version], "PREFLIGHT_FROZEN_RELEASE_CHANGED")
    return {"baseline_sha256": expected_sha256, "platform_files_checked": len(actual), "platform_version": version}


class Preflight:
    def __init__(self, args):
        self.args, self.checks, self.calls = args, [], []
        self.directory, self.before, self.after = None, None, None
        self.started_at, self.started = now(), time.monotonic()
        self.connection, self.fatal = None, None
        self.version = args.platform_version
        self.baseline_sha256 = args.baseline_sha256 or BASELINES[self.version]
        extra = ("d4_resolutions",) if self.version in {"0.4.0rc3", "0.4.0rc4", "0.4.0rc5", "0.4.0rc6", "0.4.0rc7"} else ()
        self.tables = TABLES + extra
        self.immutable_tables = IMMUTABLE_TABLES + extra
        self.protected_tables = PROTECTED_TABLES + extra

    def verify_release(self):
        return bootstrap_release(self.platform, self.baseline, version=self.version, expected_sha256=self.baseline_sha256)

    def check(self, name, function, *, required=True):
        started = time.monotonic()
        try:
            detail = function()
            self.checks.append({"name": name, "status": "passed", "detail": detail,
                "observed_at": now(), "elapsed_seconds": round(time.monotonic() - started, 6)})
            return detail
        except Exception as exc:
            self.checks.append({"name": name, "status": "failed", "error": safe_error(exc),
                "observed_at": now(), "elapsed_seconds": round(time.monotonic() - started, 6)})
            if required:
                raise
            return None

    def prepare(self):
        require(sys.platform == "linux", "PREFLIGHT_OWNED_LINUX_ONLY")
        self.root = regular(self.args.root, directory=True)
        require(self.root == OWNED_ROOT and read_json(self.root / "owner.json").get("session") == SESSION,
                "PREFLIGHT_OWNED_ROOT_MISMATCH")
        revision = {"0.4.0rc1": "rc1", "0.4.0rc2": "rc2", "0.4.0rc3": "rc3", "0.4.0rc4": "rc4", "0.4.0rc5": "rc5", "0.4.0rc6": "rc6", "0.4.0rc7": "rc7-gpg-v1"}[self.version]
        suffix = Path(revision) if revision != "rc1" else Path()
        self.private_suffix = suffix
        settings_path = Path(self.args.control_settings or self.root / "control-secrets" / suffix / "settings.json").absolute()
        require(settings_path.is_relative_to(self.root), "PREFLIGHT_SETTINGS_OUTSIDE_OWNED_ROOT")
        self.settings = read_json(settings_path)
        require(self.settings.get("profile") == "d4-linux-private-v1" and self.settings.get("profile_revision") == "rc7-gpg-v1", "PREFLIGHT_PROFILE_INVALID")
        for name in ("registry_path", "db_file", "cert", "key", "ca"):
            require(Path(self.settings[name]).is_absolute() and Path(self.settings[name]).is_relative_to(self.root),
                "PREFLIGHT_CONTROL_MATERIAL_OUTSIDE_ROOT")
        self.platform, self.baseline = Path(self.settings["platform_root"]), Path(self.settings["baseline_path"])
        require(self.platform.is_relative_to(self.root) and self.baseline.is_relative_to(self.root), "PREFLIGHT_RELEASE_OUTSIDE_OWNED_ROOT")
        self.release = self.verify_release()
        sys.path.insert(0, str(self.platform / "src"))
        from quality_platform import __version__
        from quality_platform.d2_common import fingerprint, mtls_post
        from quality_platform.d4_control import REVISION_KINDS, load_registry, revision_definition
        import quality_platform
        require(__version__ == self.version and Path(quality_platform.__file__).absolute().is_relative_to(self.platform),
                "PREFLIGHT_IMPORT_NOT_SELECTED_FROZEN_RELEASE")
        self.fingerprint, self.mtls_post = fingerprint, mtls_post
        self.revision_kinds, self.revision_definition = REVISION_KINDS, revision_definition
        self.registry = load_registry(self.settings)
        self.refs = sorted(self.registry["projects"])
        require(len(self.refs) == 2 and all(item["prepared"] is False for item in self.registry["projects"].values()),
                "PREFLIGHT_REQUIRES_EXACTLY_TWO_UNPREPARED_PROJECTS")
        self.principals = self.settings["project_principals"]
        require(set(self.principals) == set(self.refs), "PREFLIGHT_PRINCIPALS_PROJECT_SET_INVALID")
        paths = self.settings.get("client_settings", {})
        supervisors = self.settings.get("supervisor_settings", {})
        require(not paths or set(paths) == set(self.refs), "PREFLIGHT_CLIENT_SETTINGS_MAP_INVALID")
        require(not supervisors or set(supervisors) == set(self.refs), "PREFLIGHT_SUPERVISOR_SETTINGS_MAP_INVALID")
        self.clients, self.supervisor_profiles = {}, {}
        for ref in self.refs:
            client_path = Path(paths.get(ref, self.root / "client-secrets" / suffix / ref / "settings.json"))
            supervisor_path = Path(supervisors.get(ref, self.root / "supervisor-secrets" / suffix / ref / "settings.json"))
            require(client_path.is_relative_to(self.root) and supervisor_path.is_relative_to(self.root), "PREFLIGHT_PARTICIPANT_SETTINGS_OUTSIDE_ROOT")
            self.clients[ref], self.supervisor_profiles[ref] = read_json(client_path), read_json(supervisor_path)
        unauthorized_path = Path(self.settings.get("unauthorized_client_settings", self.root / "client-secrets" / suffix / "unauthorized/settings.json"))
        require(unauthorized_path.is_relative_to(self.root), "PREFLIGHT_UNAUTHORIZED_CERT_SETTINGS_OUTSIDE_ROOT")
        self.unauthorized = read_json(unauthorized_path)
        endpoint(self.settings["control_url"], 18553)
        for client in [*self.clients.values(), self.unauthorized]:
            endpoint(client.get("control_url", client.get("url", "")), 18553)
            for name in ("cert", "key", "ca"):
                require(regular(client[name]).is_relative_to(self.root), "PREFLIGHT_CLIENT_MATERIAL_OUTSIDE_ROOT")
        self.db = read_json(self.settings["db_file"])["control"]
        require({key: self.db.get(key) for key in ("host", "port", "dbname", "user")} == {
            "host": "127.0.0.1", "port": 15442, "dbname": "quality_d4_" + revision.replace("-", "_") if revision != "rc1" else "quality_d4", "user": "d2_control"}, "PREFLIGHT_DATABASE_ENDPOINT_DENIED")
        if self.args.supervisor_settings:
            require(Path(self.args.supervisor_settings).absolute().is_relative_to(self.root), "PREFLIGHT_SUPERVISOR_SETTINGS_OUTSIDE_ROOT")
        self.supervisor = read_json(self.args.supervisor_settings) if self.args.supervisor_settings else None
        if self.supervisor:
            endpoint(self.supervisor["supervisor_url"], 18554)
        self.runtime_roots = {"runs": self.root / "runs" / suffix, "journals": self.root / "supervisor" / suffix,
            "evidence": Path(self.settings["evidence_root"]), "intake": Path(self.settings["intake_root"])}
        for root in self.runtime_roots.values():
            require(root.is_relative_to(self.root), "PREFLIGHT_RUNTIME_OUTSIDE_ROOT")
            regular(root, directory=True)
        output = Path(self.args.output_root or self.root / "control-preflight").absolute()
        require(output != self.root and output.is_relative_to(self.root), "PREFLIGHT_OUTPUT_BOUNDARY_INVALID")
        forbidden = [self.platform, self.baseline, *self.runtime_roots.values(), self.root / "control-secrets",
            self.root / "client-secrets", self.root / "supervisor-secrets", self.root / "preparation-secrets"]
        for item in self.registry["projects"].values():
            forbidden.extend([Path(item["source_root"]), Path(item["config_dir"])])
        require(not any(output == path or output.is_relative_to(path) or path.is_relative_to(output) for path in forbidden),
                "PREFLIGHT_OUTPUT_OVERLAPS_PRIVATE_OR_EXECUTION_INPUT")
        existing = output
        while not existing.exists():
            existing = existing.parent
        regular(existing, directory=True)
        output.mkdir(parents=True, exist_ok=True, mode=0o700)
        regular(output, directory=True)
        self.directory = output / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.directory.mkdir(exist_ok=False, mode=0o700)
        (self.directory / "verifier.executed.py").write_bytes(Path(__file__).read_bytes())
        (self.directory / "baseline.executed.json").write_bytes(self.baseline.read_bytes())
        self.settings_sha256 = sha(settings_path.read_bytes())

    def connect(self):
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(**self.db, row_factory=dict_row, connect_timeout=5)

    def readonly(self, connection):
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        connection.execute("SET LOCAL statement_timeout = '10000ms'")

    def database_snapshot(self):
        result = {}
        with self.connect() as connection:
            self.readonly(connection)
            for table in self.tables:
                # Identifiers come solely from the fixed allowlist above.
                rows = connection.execute("SELECT to_jsonb(t) AS value FROM d2." + table + " t ORDER BY to_jsonb(t)::text LIMIT 10001").fetchall()
                require(len(rows) <= 10000, "PREFLIGHT_DATABASE_SNAPSHOT_ROW_LIMIT")
                values = [row["value"] for row in rows]
                result[table] = {"count": len(values), "rows_sha256": sha(encoded(values))}
        return result

    def runtime_snapshot(self):
        result = {}
        for name, root in self.runtime_roots.items():
            require(root.is_relative_to(self.root), "PREFLIGHT_RUNTIME_OUTSIDE_ROOT")
            files, directories = {}, []
            if root.exists():
                regular(root, directory=True)
                for path in sorted(root.rglob("*")):
                    regular(path, directory=path.is_dir())
                    if path.is_dir():
                        require(len(directories) < 4096, "PREFLIGHT_RUNTIME_DIRECTORY_LIMIT")
                        directories.append(path.relative_to(root).as_posix())
                    if path.is_file():
                        require(len(files) < 2048 and path.stat().st_size <= 8 * 1024 * 1024, "PREFLIGHT_RUNTIME_SNAPSHOT_LIMIT")
                        files[path.relative_to(root).as_posix()] = {"size_bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}
            result[name] = {"exists": root.exists(), "directories": directories, "files": files}
        return result

    def transaction_check(self):
        row = self.connection.execute("SELECT current_setting('transaction_read_only') AS ro,current_setting('transaction_isolation') AS isolation").fetchone()
        require(row == {"ro": "on", "isolation": "repeatable read"}, "PREFLIGHT_TRANSACTION_NOT_READ_ONLY")
        return row

    def role_check(self):
        row = self.connection.execute("SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,"
            "has_schema_privilege(current_user,'d2','CREATE') AS d2_create,has_schema_privilege(current_user,'public','CREATE') AS public_create,"
            "has_database_privilege(current_user,current_database(),'CREATE') AS database_create,"
            "has_database_privilege(current_user,current_database(),'TEMPORARY') AS database_temporary FROM pg_roles WHERE rolname=current_user").fetchone()
        require(row is not None and not any(row.values()), "PREFLIGHT_CONTROL_ROLE_EXCESS_PRIVILEGE")
        return row

    def privilege_check(self):
        result = {}
        for table in self.immutable_tables:
            row = self.connection.execute("SELECT has_table_privilege(current_user,%s,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS mutation",
                ("d2." + table,)).fetchone()
            result[table] = row["mutation"]
        require(not any(result.values()), "PREFLIGHT_IMMUTABLE_TABLE_MUTATION_PRIVILEGE")
        return {"forbidden_mutation_privileges": result, "method": "catalog privilege inspection; no mutation attempted",
            "legacy_d2": "original D2 grants are guarded by original immutable-row triggers; absent grants are not falsely claimed"}

    def trigger_check(self):
        result = {}
        for table in self.protected_tables:
            row = self.connection.execute("SELECT count(*) AS n FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid "
                "WHERE t.tgrelid=%s::regclass AND NOT t.tgisinternal AND t.tgenabled='O' AND p.proname='immutable_row'", ("d2." + table,)).fetchone()
            require(row["n"] >= 1, "PREFLIGHT_IMMUTABLE_TRIGGER_MISSING")
            result[table] = row["n"]
        for table, procedure in (("entities", "protect_entity"), ("outbox", "protect_outbox"), ("runs", "immutable_row")):
            row = self.connection.execute("SELECT count(*) AS n FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid "
                "WHERE t.tgrelid=%s::regclass AND NOT t.tgisinternal AND t.tgenabled='O' AND p.proname=%s", ("d2." + table, procedure)).fetchone()
            require(row["n"] >= 1, "PREFLIGHT_PROTECTED_TRIGGER_MISSING")
            result[table] = row["n"]
        return result

    def principal_check(self):
        actual = self.connection.execute("SELECT * FROM d2.principals ORDER BY fingerprint").fetchall()
        require(len(actual) == 4, "PREFLIGHT_EXPECTED_FOUR_SCOPED_PRINCIPALS")
        expected, scopes = {}, set()
        for ref in self.refs:
            value, client = self.principals[ref], self.clients[ref]
            scopes.add((value["workspace_id"], value["scope_id"]))
            require(self.fingerprint(client["cert"]) == value["operator_fingerprint"], "PREFLIGHT_OPERATOR_CERT_BINDING_INVALID")
            supervisor = self.supervisor_profiles[ref]
            require(self.fingerprint(supervisor["cert"]) == value["supervisor_fingerprint"], "PREFLIGHT_SUPERVISOR_CERT_BINDING_INVALID")
            for role in ("operator", "supervisor"):
                expected[value[role + "_fingerprint"]] = (role, value["workspace_id"], value["scope_id"], True)
        require(len(scopes) == 2 and set(self.settings["allowed_fingerprints"]) == set(expected), "PREFLIGHT_SCOPE_OR_TLS_ALLOWLIST_NOT_DISTINCT")
        for row in actual:
            require(expected.get(row["fingerprint"]) == (row["role"], str(row["workspace_id"]), str(row["scope_id"]), row["enabled"]),
                "PREFLIGHT_PERSISTED_PRINCIPAL_SCOPE_INVALID")
        return {"principals": len(actual), "distinct_workspace_scope_pairs": len(scopes), "client_certificates_match_registered_fingerprints": True}

    def entity(self, kind, identifier, workspace, scope):
        row = self.connection.execute("SELECT body FROM d2.entities WHERE kind=%s AND id=%s AND workspace_id=%s AND scope_id=%s",
            (kind, identifier, workspace, scope)).fetchone()
        require(row is not None, "PREFLIGHT_SCOPE_ENTITY_CHAIN_MISSING")
        body = row["body"]
        require(body.get("workspace_id") == workspace and body.get("scope_id") == scope, "PREFLIGHT_SCOPE_ENTITY_BODY_MISMATCH")
        if "digest" in body:
            require(body["digest"] == sha(encoded({key: value for key, value in body.items() if key != "digest"})), "PREFLIGHT_IMMUTABLE_ENTITY_DIGEST_INVALID")
        return body

    def foundation_check(self):
        binding = {"execution_baseline_sha256": self.baseline_sha256, "execution_platform_version": self.version}
        result = {}
        for ref in self.refs:
            row = self.connection.execute("SELECT value FROM d2.meta WHERE key=%s", ("d4_scope:" + ref,)).fetchone()
            require(row is not None, "PREFLIGHT_BOOTSTRAPPED_SCOPE_MISSING")
            value, principal = row["value"], self.principals[ref]
            ws, scope = principal["workspace_id"], principal["scope_id"]
            require(value["workspace_id"] == ws and value["scope_id"] == scope and value["principals"] == principal
                and value["platform_binding"] == binding and set(value["revisions"]) == set(self.revision_kinds), "PREFLIGHT_FOUNDATION_RELEASE_BINDING_INVALID")
            self.entity("WorkspaceKey", ws, ws, scope)
            scope_body = self.entity("Scope", scope, ws, scope)
            project = self.entity("ProjectKey", scope_body["project_id"], ws, scope)
            require(project["project_ref"] == ref and scope_body["disabled_at"] is None
                and scope_body["policy_revision_ref"] == value["revisions"]["policy"]["id"], "PREFLIGHT_SCOPE_PROJECT_POLICY_CHAIN_INVALID")
            for name in self.revision_kinds:
                expected = value["revisions"][name]
                revision = self.entity("RegisteredRevisionKey", expected["id"], ws, scope)
                require(revision["definition_kind"] == name and revision["namespace"] == "d4/v1"
                    and revision["definition"] == self.revision_definition(name, binding) and revision["digest"] == expected["digest"],
                    "PREFLIGHT_DRIVER_OR_POLICY_RELEASE_BINDING_INVALID")
            links = self.connection.execute("SELECT field,target_id FROM d2.entity_links WHERE kind='Scope' AND id=%s AND workspace_id=%s AND scope_id=%s",
                (scope, ws, scope)).fetchall()
            references = {row["field"]: str(row["target_id"]) for row in links}
            require(references.get("project_id") == scope_body["project_id"] and references.get("policy_revision_ref") == scope_body["policy_revision_ref"],
                "PREFLIGHT_SCOPE_FOREIGN_LINK_MISSING")
            result[ref] = {"scope_id": scope, "revision_kinds": list(self.revision_kinds), "platform_binding": binding,
                "driver_revision_ref": value["revisions"]["driver"]["id"], "plans": "not admitted while prepared=false"}
        return result

    def no_business_check(self):
        rows = self.connection.execute("SELECT kind,count(*) AS n FROM d2.entities WHERE kind=ANY(%s) GROUP BY kind", (list(BUSINESS_KINDS),)).fetchall()
        require(not rows and self.before["d4_projects"]["count"] == 0 and all(self.before[table]["count"] == 0 for table in (
            "runs", "target_locks", "accounts", "reservations", "operations", "commands", "outbox", "receipts", "observation_index", "intakes", "d4_actions", "d4_unknowns")),
            "PREFLIGHT_REQUIRES_NO_ADMITTED_PROJECT_OR_BUSINESS_OPERATION")
        return {"business_entity_kinds": {name: 0 for name in BUSINESS_KINDS}, "registered_projects": 0,
            "meaning": "foundation/Driver revisions exist; executable plans, grants and Runs do not"}

    def post_expect(self, client, path, payload, code, *, url=None):
        started = time.monotonic()
        call = {"path": path, "request": payload, "client_fingerprint": self.fingerprint(client["cert"]), "expected_error": code}
        try:
            value = self.mtls_post(url or self.settings["control_url"], path, payload, client["cert"], client["key"], client["ca"])
            call.update(outcome="unexpected_accepted", response_sha256=sha(encoded(value)), response_fields=sorted(value) if type(value) is dict else None)
            raise PreflightError("PREFLIGHT_NEGATIVE_REQUEST_UNEXPECTEDLY_ACCEPTED")
        except Exception as exc:
            call.setdefault("outcome", "rejected")
            call["actual_error"] = safe_error(exc)
            require(getattr(exc, "code", None) == code, "PREFLIGHT_EXPECTED_ERROR_NOT_OBSERVED")
            return {"expected_error": code, "actual_error": getattr(exc, "code", None), "real_mtls": True}
        finally:
            call.update(observed_at=now(), elapsed_seconds=round(time.monotonic() - started, 6))
            self.calls.append(call)

    def raw_post(self, *, client, path, payload, headers=None, url=None):
        parsed = endpoint(url or self.settings["control_url"], 18554 if url else 18553)
        ca = client["ca"] if client else next(iter(self.clients.values()))["ca"]
        context = ssl.create_default_context(cafile=ca)
        if client:
            context.load_cert_chain(client["cert"], client["key"])
        connection = http.client.HTTPSConnection("127.0.0.1", parsed.port, context=context, timeout=3)
        record = {"path": path, "client_certificate": client is not None, "injected_header_names": sorted(headers or {}), "observed_at": now()}
        try:
            connection.request("POST", path, body=encoded(payload), headers={"Content-Type": "application/json", **(headers or {})})
            response = connection.getresponse()
            raw = response.read(256 * 1024 + 1)
            require(len(raw) <= 256 * 1024, "PREFLIGHT_HTTP_RESPONSE_LIMIT")
            value = json.loads(raw)
            record.update(http_status=response.status, response_sha256=sha(raw), response_size_bytes=len(raw),
                response={key: value[key] for key in ("ok", "error", "status", "operation_id") if key in value})
            return response.status, value
        except ssl.SSLError as exc:
            reason = getattr(exc, "reason", "")
            record.update(tls_error=type(exc).__name__, tls_reason=reason)
            raise
        finally:
            connection.close()
            self.calls.append(record)

    def tls_no_certificate(self, headers=None):
        try:
            self.raw_post(client=None, path="/project/register", payload={"project_ref": self.refs[0]}, headers=headers)
        except ssl.SSLError as exc:
            require(getattr(exc, "reason", "") in {"TLSV13_ALERT_CERTIFICATE_REQUIRED", "SSLV3_ALERT_HANDSHAKE_FAILURE", "PEER_DID_NOT_RETURN_A_CERTIFICATE"},
                "PREFLIGHT_AMBIGUOUS_TLS_FAILURE")
            return {"tls_error": type(exc).__name__, "tls_reason": exc.reason, "certificate_absent": True}
        raise PreflightError("PREFLIGHT_NO_CERTIFICATE_REACHED_HTTP")

    def forged_headers(self):
        other = self.principals[self.refs[1]]
        return {"X-Client-Cert-Fingerprint": other["operator_fingerprint"], "X-TLS-Fingerprint": other["operator_fingerprint"],
            "X-Workspace-Id": other["workspace_id"], "X-Scope-Id": other["scope_id"], "X-Forwarded-Client-Cert": "forged-public-identity"}

    def forged_unauthorized(self):
        status, value = self.raw_post(client=self.unauthorized, path="/project/register", payload={"project_ref": self.refs[0]}, headers=self.forged_headers())
        require(status == 403 and value.get("error") == "CERTIFICATE_NOT_AUTHORIZED", "PREFLIGHT_FORGED_HEADER_CHANGED_CERT_AUTHORIZATION")
        return {"http_status": status, "error": value["error"]}

    def forged_scoped(self):
        status, value = self.raw_post(client=self.clients[self.refs[0]], path="/project/register", payload={"project_ref": self.refs[1]}, headers=self.forged_headers())
        require(status == 403 and value.get("error") == "IDENTITY_OR_SCOPE_DENIED", "PREFLIGHT_FORGED_HEADER_CHANGED_SCOPE")
        return {"http_status": status, "error": value["error"]}

    def supervisor_checks(self):
        if self.supervisor is None:
            for name in SUPERVISOR_CHECKS:
                self.checks.append({"name": name, "status": "unexecuted", "reason": "no --supervisor-settings supplied; no Supervisor was started"})
            return
        supervisor = self.supervisor
        journal = Path(supervisor["journal_root"])
        require(journal.is_relative_to(self.root), "PREFLIGHT_SUPERVISOR_JOURNAL_OUTSIDE_ROOT")
        before = self.runtime_snapshot()
        operation = str(uuid4())
        control = {key: self.settings[key] for key in ("cert", "key", "ca")}
        try:
            status, value = self.raw_post(client=control, url=supervisor["supervisor_url"], path="/inspect", payload={"operation_id": operation})
        except ConnectionRefusedError:
            for name in SUPERVISOR_CHECKS:
                self.checks.append({"name": name, "status": "unexecuted", "reason": "registered Supervisor loopback endpoint is not running"})
            return
        self.check(SUPERVISOR_CHECKS[0], lambda: self.expected_absent(value, operation, status))
        client = self.clients[supervisor["project_ref"]]
        self.check(SUPERVISOR_CHECKS[1], lambda: self.post_expect(client, "/inspect", {"operation_id": operation}, "CERTIFICATE_NOT_AUTHORIZED", url=supervisor["supervisor_url"]))
        self.check(SUPERVISOR_CHECKS[2], lambda: self.post_expect(control, "/dispatch", {"manifest": {"operation_id": operation}, "token": {}}, "SUPERVISOR_TOKEN_INVALID", url=supervisor["supervisor_url"]))
        self.check(SUPERVISOR_CHECKS[3], lambda: self.identical(before, self.runtime_snapshot(), "PREFLIGHT_SUPERVISOR_CREATED_EXECUTION_FILES"))

    @staticmethod
    def expected_absent(value, operation, status):
        require(status == 200 and value.get("operation_id") == operation and value.get("status") == "not_registered", "PREFLIGHT_SUPERVISOR_INSPECT_NOT_ORIGINAL_ABSENCE")
        return {"operation_id": operation, "status": value["status"]}

    @staticmethod
    def identical(before, after, code):
        require(before == after, code)
        return {"unchanged": True, "before_sha256": sha(encoded(before)), "after_sha256": sha(encoded(after))}

    def execute(self):
        self.check("frozen_" + self.version + "_complete_" + str(PLATFORM_FILES[self.version]) + "_file_set_matches_original_baseline_before_requests", lambda: self.release)
        self.check("registry_has_exactly_two_prepared_false_projects_with_pending_environment", lambda: {
            "generation": self.registry["generation"], "projects": {ref: {"prepared": False,
                "environment_fields": sorted(self.registry["projects"][ref]["environment"])} for ref in self.refs},
            "meaning": "pending declarations only; not ready/admitted/executed"})
        self.before, self.runtime_before = self.database_snapshot(), self.runtime_snapshot()
        write_json(self.directory / "database.before.json", self.before)
        write_json(self.directory / "runtime.before.json", self.runtime_before)
        try:
            with self.connect() as connection:
                self.connection = connection
                self.readonly(connection)
                self.check("database_inspection_is_repeatable_read_read_only", self.transaction_check)
                self.check("control_role_is_non_superuser_and_has_no_database_or_schema_ddl", self.role_check)
                self.check("d3_d4_immutable_tables_have_no_mutating_runtime_privileges", self.privilege_check)
                self.check("original_immutable_and_protected_row_triggers_are_enabled", self.trigger_check)
                self.check("four_certificate_principals_resolve_to_two_real_scope_chains", self.principal_check)
                self.check("scope_driver_and_plan_foundations_bind_selected_original_baseline", self.foundation_check)
                self.check("unprepared_projects_have_no_executable_plan_run_grant_lock_budget_or_observation", self.no_business_check)
            for ref in self.refs:
                self.check("own_operator_" + ref + "_registration_requires_prepared_environment",
                    lambda ref=ref: self.post_expect(self.clients[ref], "/project/register", {"project_ref": ref}, "D4_PREPARED_ENVIRONMENT_REQUIRED"))
            for index, ref in enumerate(self.refs):
                other = self.refs[1 - index]
                self.check("operator_" + ref + "_cannot_register_other_scope_project",
                    lambda ref=ref, other=other: self.post_expect(self.clients[ref], "/project/register", {"project_ref": other}, "IDENTITY_OR_SCOPE_DENIED"))
            self.check("valid_ca_but_unregistered_client_certificate_is_rejected",
                lambda: self.post_expect(self.unauthorized, "/project/register", {"project_ref": self.refs[0]}, "CERTIFICATE_NOT_AUTHORIZED"))
            self.check("missing_client_certificate_is_rejected_by_real_tls", self.tls_no_certificate)
            self.check("forged_identity_headers_cannot_replace_client_certificate", lambda: self.tls_no_certificate(self.forged_headers()))
            self.check("forged_headers_cannot_authorize_valid_ca_unregistered_certificate", self.forged_unauthorized)
            self.check("forged_headers_cannot_switch_registered_operator_scope", self.forged_scoped)
            client = self.clients[self.refs[0]]
            self.check("project_registration_missing_fields_is_rejected", lambda: self.post_expect(client, "/project/register", {}, "D4_FIELDS_INVALID"))
            self.check("project_registration_caller_state_is_rejected", lambda: self.post_expect(client, "/project/register",
                {"project_ref": self.refs[0], "execution_state": "completed"}, "D4_FIELDS_INVALID"))
            self.check("run_missing_fields_is_rejected_without_admission", lambda: self.post_expect(client, "/run", {}, "D4_FIELDS_INVALID"))
            self.check("run_caller_state_is_rejected_without_admission", lambda: self.post_expect(client, "/run", {
                "project_ref": self.refs[0], "entry": "pytest", "scope_id": self.principals[self.refs[0]]["scope_id"],
                "idempotency_key": "negative-preflight-" + uuid4().hex, "baseline_run_id": None, "execution_state": "completed"}, "D4_FIELDS_INVALID"))
            self.supervisor_checks()
        finally:
            self.after, runtime_after = self.database_snapshot(), self.runtime_snapshot()
            write_json(self.directory / "database.after.json", self.after)
            write_json(self.directory / "runtime.after.json", runtime_after)
            self.check("all_business_and_foundation_table_counts_unchanged_after_negative_requests", lambda: self.identical(
                {key: value["count"] for key, value in self.before.items()}, {key: value["count"] for key, value in self.after.items()}, "PREFLIGHT_DATABASE_COUNTS_CHANGED"), required=False)
            self.check("all_business_and_foundation_row_content_hashes_unchanged_after_negative_requests",
                lambda: self.identical(self.before, self.after, "PREFLIGHT_DATABASE_ROWS_CHANGED"), required=False)
            self.check("run_journal_intake_and_evidence_files_unchanged_after_negative_requests",
                lambda: self.identical(self.runtime_before, runtime_after, "PREFLIGHT_EXECUTION_FILES_CHANGED"), required=False)
            self.check("frozen_" + self.version + "_complete_" + str(PLATFORM_FILES[self.version]) + "_file_set_still_matches_same_original_baseline",
                self.verify_release, required=False)

    def finish(self):
        counts = {status: sum(item["status"] == status for item in self.checks) for status in ("passed", "failed", "unexecuted")}
        result = {"schema": "d4-control-preflight/v1", "started_at": self.started_at, "finished_at": now(),
            "elapsed_seconds": round(time.monotonic() - self.started, 6), "platform_version": self.version,
            "execution_baseline_sha256": self.baseline_sha256, "settings_sha256": getattr(self, "settings_sha256", None),
            "summary": counts, "control_preflight_passed": counts["failed"] == 0 and self.fatal is None,
            "all_listed_checks_executed": counts["unexecuted"] == 0, "fatal_error": self.fatal,
            "checks": self.checks, "calls": self.calls, "human_hours": None,
            "limits": ["Only real negative admission/TLS and read-only DB/catalog checks; no project or application execution.",
                "Absent Supervisor checks are unexecuted, never passed.", "No mutating SQL privilege probe or repair was performed.",
                "These checks do not accept D4 migration, independent review or malicious multi-tenant safety."]}
        if self.directory:
            write_json(self.directory / "result.json", result)
            rows = ["# D4 Control 真实负例预检", "", "原平台 " + self.version + "；两个项目仍 prepared=false；未启动或接纳项目代码；旧版本成绩不迁移。", "",
                "| 检查 | 状态 | 事实或错误 |", "| --- | --- | --- |"]
            for item in self.checks:
                detail = item.get("error", item.get("reason", json.dumps(item.get("detail"), ensure_ascii=False, sort_keys=True)))
                rows.append("| " + item["name"] + " | " + item["status"] + " | " + str(detail).replace("|", "\\|").replace("\n", " ") + " |")
            rows.extend(["", "人时未登记；机器耗时单独记录于 result.json。", "未执行项目、未产生迁移完成或质量/安全判定。"])
            with (self.directory / "checks.md").open("x", encoding="utf-8") as stream:
                stream.write("\n".join(rows) + "\n")
        return result


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=OWNED_ROOT)
    parser.add_argument("--control-settings", type=Path)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--supervisor-settings", type=Path)
    parser.add_argument("--platform-version", choices=("0.4.0rc7",), default=PLATFORM_VERSION)
    parser.add_argument("--baseline-sha256", help="optional explicit SHA; must equal the selected original release baseline")
    parser.add_argument("--execute", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "task_reads": 0, "task_writes": 0, "network_requests": 0,
            "requires": "owned Linux D4 directory; real PG/TLS bootstrap; exactly two prepared=false registry projects",
            "not_executed": "database, mTLS, Supervisor, targets and project code"}, ensure_ascii=False))
        return 0
    selected_release_binding(args.platform_version, args.baseline_sha256 or BASELINES[args.platform_version])
    preflight = Preflight(args)
    try:
        preflight.prepare()
        preflight.execute()
    except Exception as exc:
        preflight.fatal = safe_error(exc)
    result = preflight.finish()
    print(json.dumps({"result": str(preflight.directory / "result.json") if preflight.directory else None,
        "summary": result["summary"], "control_preflight_passed": result["control_preflight_passed"],
        "all_listed_checks_executed": result["all_listed_checks_executed"], "error": result["fatal_error"]}, ensure_ascii=False))
    return 0 if result["control_preflight_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
