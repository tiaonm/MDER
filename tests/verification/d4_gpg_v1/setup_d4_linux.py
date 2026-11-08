"""Operator-only lifecycle for this task's already-owned Kali environment.

This is outside the platform release. It installs no software, runs no target,
never lists foreign containers, and never performs global prune/cache deletion.
Only declared immutable images and exact owned service handles are accepted.
"""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time
from uuid import uuid4

try:from .prepare_d4_profile import checked_root, profile_paths, raw_json, SESSION, PROFILE_VERSIONS
except ImportError:from prepare_d4_profile import checked_root, profile_paths, raw_json, SESSION, PROFILE_VERSIONS

IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
ROLE = re.compile(r"[a-z][a-z0-9_-]{0,80}\Z")
IDENTIFIER = re.compile(r"[0-9a-f]{64}\Z")
APPROVED_OLD_SUPERVISOR_ID = "71cf57916e5c884bdfa9c3ca46b768b05f1e880eaa1a7ff7d0b968094fd4f44e"


def require_ordinary_service_operation(record):
    if record.get("id") == APPROVED_OLD_SUPERVISOR_ID:
        raise RuntimeError("the original unresolved Supervisor requires the approved committed-report SIGTERM-only retirement path")


def normal_profile_binding(settings, root):
    """Fresh normal revisions never reuse earlier private/runtime/store roots."""
    revision = settings.get("profile_revision", "rc1")
    if (settings.get("profile") != "d4-linux-private-v1" or settings.get("mode") is not None
            or revision != "rc7-gpg-v1"):
        raise ValueError("only a normal explicitly supported D4 profile is allowed")
    root = Path(root)
    if (Path(settings["platform_root"]) != root / "releases" / ("platform-" + PROFILE_VERSIONS[revision])
            or Path(settings["baseline_path"]) != root / "baselines" / ("platform-" + PROFILE_VERSIONS[revision] + ".json")):
        raise ValueError("normal profile revision and frozen release references differ")
    if revision in {"rc3", "rc4", "rc5", "rc6", "rc7", "rc7-gpg-v1"}:
        paths = profile_paths(root, revision)
        if Path(settings["intake_root"]) != paths["intake"]:
            raise ValueError("the selected normal revision requires its fresh intake root")
        if "receipt_private_key" in settings:
            ref = service_role(settings["project_ref"])
            expected = {"runs_root": paths["runs"] / ref, "journal_root": paths["supervisor"] / ref,
                        "runtime_root": paths["supervisor"] / ref, "docker_config_dir": paths["docker-config"] / ref}
        else:
            expected = {"db_file": paths["control-secrets"] / "db.json", "evidence_root": paths["store"]}
        if any(Path(settings[key]) != value for key, value in expected.items()):
            raise ValueError("the selected normal revision cannot use old database, journal, run or store roots")
    return revision


def database_target(admin, control):
    """The one existing cluster and either explicitly supported D4 database."""
    name = control.get("dbname")
    if name != "quality_d4_rc7_gpg_v1" or admin.get("dbname") != name:
        raise ValueError("admin and runtime credentials must select the same owned D4 database")
    for value, user in ((admin, "d4_admin"), (control, "d2_control")):
        if (value.get("host") != "127.0.0.1" or value.get("port") != 15442 or value.get("user") != user
                or type(value.get("password")) is not str or not value["password"]):
            raise ValueError("only the original owned PostgreSQL cluster and roles are allowed")
    return name


def service_role(role):
    if type(role) is not str or not ROLE.fullmatch(role):
        raise ValueError("one exact owned service role is required")
    return role


def validate_service_handle(record, *, expected_role=None):
    if type(record) is not dict or set(record) != {"id", "created", "image", "name", "role"}:
        raise ValueError("original exact service handle is required")
    role = service_role(record["role"])
    if (expected_role is not None and role != service_role(expected_role)
            or type(record["id"]) is not str or not IDENTIFIER.fullmatch(record["id"])
            or type(record["image"]) is not str or not IMAGE.fullmatch(record["image"])
            or record["name"] != "quality-d4-" + SESSION + "-" + role):
        raise ValueError("service handle identity or explicit role differs")
    created = datetime.fromisoformat(record["created"].replace("Z", "+00:00"))
    if created.tzinfo is None:
        raise ValueError("original Docker creation instant is required")
    return record


def validate_service_identity(record, inspected, *, expected_role=None):
    validate_service_handle(record, expected_role=expected_role)
    role = record["role"]
    labels = inspected["Config"].get("Labels") or {}
    if (inspected["Id"] != record["id"] or inspected["Created"] != record["created"]
            or inspected["Image"] != record["image"] or inspected["Name"] != "/" + record["name"]
            or labels.get("quality-platform.d4.session") != SESSION
            or labels.get("quality-platform.d4.service") != role):
        raise RuntimeError("service ownership mismatch")
    return inspected


def require_stopped(inspected):
    state = inspected["State"]
    if (state.get("Running") is not False or type(state.get("Pid")) is not int or state["Pid"] != 0
            or state.get("Paused") is not False or state.get("Restarting") is not False
            or state.get("Status") not in {"created", "exited"}):
        raise RuntimeError("retire requires the exact owned service already stopped with Pid0")
    return state


def absent_owned_inspect(result, identifier):
    """A daemon/transport error is never evidence that removal succeeded."""
    expected = {"Error: No such object: " + identifier, "Error response from daemon: No such container: " + identifier}
    if (result.returncode != 1 or result.stdout.strip() != b"[]"
            or result.stderr.decode("utf-8", errors="strict").strip() not in expected):
        raise RuntimeError("exact removed container absence is unconfirmed; retain retirement responsibility")


def atomic_archive_noreplace(source, destination, *, durable=True):
    """One same-volume atomic move, without overwriting or copy fallback."""
    source, destination = Path(source), Path(destination)
    info = source.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_nlink != 1
            or info.st_dev != destination.parent.stat().st_dev):
        raise ValueError("archive needs an ordinary same-volume original file")
    if sys.platform == "linux":
        library = ctypes.CDLL(None, use_errno=True)
        rename = getattr(library, "renameat2", None)
        if rename is None:
            raise RuntimeError("atomic no-replace archive is unavailable; no fallback")
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        for folder in {source.parent, destination.parent} if durable else ():
            descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    elif sys.platform == "win32":
        # Windows rename also refuses an existing destination; pure tests only.
        source.rename(destination)
    else:
        raise RuntimeError("atomic no-replace archive is unsupported; no fallback")


def supervisor_management_options():
    # Only the trusted provider sees the daemon and the original host PID and
    # cgroup namespaces. The Worker/SUT/helper backend stays frozen and confined.
    return ["--pid", "host", "--cgroupns", "host", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
            "--mount", "type=bind,src=/usr/bin/docker,dst=/usr/bin/docker,readonly",
            "--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock"]


def save(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw_json(value))
        stream.flush()
        os.fsync(stream.fileno())
    if sys.platform == "linux":
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def process_identity(pid):
    try:
        raw = Path("/proc", str(pid), "stat").read_text()
        fields = raw.rsplit(")", 1)[1].split()
        return {"pid": pid, "starttime": int(fields[19]), "state": fields[0]}
    except FileNotFoundError:
        return None


class Operator:
    def __init__(self, args):
        self.args, self.root = args, checked_root(args.root)
        self.events = self.root / "operator-events" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.events.mkdir(mode=0o700, parents=True, exist_ok=False)
        config = self.root / "docker-config/rc7-gpg-v1/operator"
        config.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(config),
                    "LANG": "C.UTF-8", "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": str(config)}
        self.sequence = 0

    def settings_path(self):
        path = Path(getattr(self.args, "settings", None) or self.root / "control-secrets/settings.json").absolute()
        if ".." in path.parts or not path.is_relative_to(self.root):
            raise ValueError("selected settings must stay in the owned D4 directory")
        for component in (*reversed(path.parents), path):
            if component.is_symlink():
                raise ValueError("selected settings cannot traverse a link")
        return path

    def docker(self, arguments, timeout=20, *, allowed_failure=False):
        self.sequence += 1
        path = self.events / f"{self.sequence:03d}"
        argv = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", *arguments]
        start = time.monotonic()
        result = subprocess.run(argv, env=self.env, capture_output=True, timeout=timeout)
        if len(result.stdout) > 2 * 1024 * 1024 or len(result.stderr) > 2 * 1024 * 1024:
            raise RuntimeError("operator CLI output limit exceeded; no action repeated")
        path.with_suffix(".stdout").write_bytes(result.stdout)
        path.with_suffix(".stderr").write_bytes(result.stderr)
        save(path.with_suffix(".json"), {"argv": argv, "exit_code": result.returncode,
                                       "elapsed_seconds": time.monotonic() - start})
        if result.returncode and not allowed_failure:
            raise RuntimeError("owned Docker command failed; raw logs remain in operator event directory")
        return result

    def inspect(self, identifier, *, timeout=20):
        value = self.docker(["inspect", identifier], timeout=timeout)
        records = json.loads(value.stdout)
        if len(records) != 1:
            raise RuntimeError("exact service inspection required")
        return records[0]

    def image(self, identifier):
        if not IMAGE.fullmatch(identifier):
            raise ValueError("only an already-local immutable image ID is allowed")
        result = self.docker(["image", "inspect", identifier])
        value = json.loads(result.stdout)[0]
        if value["Id"] != identifier:
            raise ValueError("prepared image identity differs")
        return value

    def handle_path(self, role):
        return self.root / "service-handles" / (service_role(role) + ".json")

    def retirement_path(self, role):
        return self.root / "service-handles" / (service_role(role) + ".retiring.json")

    def owned(self, record):
        validate_service_handle(record)
        value = self.inspect(record["id"])
        return validate_service_identity(record, value)

    def create_service(self, role, image, options, command):
        if self.retirement_path(role).exists() or self.retirement_path(role).is_symlink():
            raise RuntimeError("an unresolved service retirement prevents any restart or recreation")
        self.image(image)
        path = self.handle_path(role)
        if path.exists():
            record = read(path)
            validate_service_handle(record, expected_role=role)
            if record["image"] != image:
                raise RuntimeError("an existing service handle belongs to a different image")
            inspected = self.owned(record)
            if inspected["Config"].get("Cmd") != command:
                raise RuntimeError("the original service uses different commands/settings; stop and retire that exact handle first")
            return record, inspected
        name = "quality-d4-" + SESSION + "-" + role
        save(self.events / (role + "-intended.json"), {"role": role, "name": name, "image": image})
        value = self.docker(["create", "--pull", "never", "--name", name,
            "--label", "quality-platform.d4.session=" + SESSION,
            "--label", "quality-platform.d4.service=" + role,
            "--network", "host", "--restart", "no", "--no-healthcheck",
            "--security-opt", "no-new-privileges", *options, image, *command])
        identifier = value.stdout.decode().strip()
        inspected = self.inspect(identifier)
        record = {"id": identifier, "created": inspected["Created"], "image": image, "name": name, "role": role}
        save(path, record)
        self.owned(record)
        self.docker(["start", identifier])
        inspected = self.owned(record)
        initial = process_identity(inspected["State"]["Pid"]) if inspected["State"]["Pid"] > 0 else None
        save(self.events / (role + "-started.json"), {"handle": record, "state": inspected["State"], "initial_process": initial})
        return record, inspected

    def database(self):
        admin = read(self.root / "preparation-secrets/db-admin.json")
        password = self.root / "preparation-secrets/postgres-password"
        if not password.exists():
            with password.open("x", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(admin["password"] + "\n")
        data = self.root / "postgres-data"
        data.mkdir(mode=0o700, exist_ok=True)
        image = self.args.pg_image
        record, inspected = self.create_service("postgres", image, ["--memory", "512m", "--pids-limit", "128",
            "--mount", "type=bind,src=" + str(data) + ",dst=/var/lib/postgresql/data",
            "--mount", "type=bind,src=" + str(password) + ",dst=/run/secrets/admin-password,readonly",
            "--env", "POSTGRES_USER=d4_admin", "--env", "POSTGRES_DB=quality_d4",
            "--env", "POSTGRES_PASSWORD_FILE=/run/secrets/admin-password",
            "--env", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256 --encoding=UTF8 --locale=C.UTF-8"],
            ["postgres", "-p", "15442", "-c", "listen_addresses=127.0.0.1", "-c", "password_encryption=scram-sha-256",
             "-c", "max_connections=24", "-c", "shared_buffers=64MB"])
        print(json.dumps({"database_started": inspected["State"]["Running"], "id": record["id"], "events": str(self.events)}))

    def migrate(self):
        import psycopg
        from psycopg import sql
        settings = read(self.settings_path())
        revision = normal_profile_binding(settings, self.root)
        platform = Path(settings["platform_root"])
        sys.path.insert(0, str(platform / "src"))
        from quality_platform.release import verify_release
        verify_release(platform, Path(settings["baseline_path"]))
        admin = read(getattr(self.args, "admin_settings", None) or
                     profile_paths(self.root, settings.get("profile_revision", "rc1"))["preparation-secrets"] / "db-admin.json")
        control = read(settings["db_file"])["control"]
        database = database_target(admin, control)
        if database != ("quality_d4" if revision == "rc1" else "quality_d4_" + revision.replace("-", "_")):
            raise ValueError("normal migration database and selected profile revision differ")
        end = time.monotonic() + 30
        while True:
            try:
                connection = psycopg.connect(**admin, autocommit=True)
                break
            except psycopg.OperationalError:
                if time.monotonic() >= end:
                    raise RuntimeError("owned PostgreSQL readiness expired") from None
                time.sleep(.2)
        with connection as db:
            if not db.execute("SELECT 1 FROM pg_roles WHERE rolname='d2_control'").fetchone():
                db.execute(sql.SQL("CREATE ROLE d2_control LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}").format(sql.Literal(control["password"])))
            db.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database)))
            db.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO d2_control").format(sql.Identifier(database)))
            db.execute(sql.SQL("ALTER DATABASE {} SET timezone='UTC'").format(sql.Identifier(database)))
            db.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
            db.execute("CREATE SCHEMA IF NOT EXISTS d2 AUTHORIZATION d4_admin")
            db.execute("GRANT USAGE ON SCHEMA d2 TO d2_control")
            db.execute("ALTER DEFAULT PRIVILEGES FOR ROLE d4_admin IN SCHEMA d2 GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO d2_control")
            db.execute("ALTER DEFAULT PRIVILEGES FOR ROLE d4_admin IN SCHEMA d2 GRANT USAGE,SELECT ON SEQUENCES TO d2_control")
            db.execute("ALTER ROLE d2_control SET search_path TO d2,public")
            db.execute("CREATE TABLE IF NOT EXISTS public.d4_migration_history(name text PRIMARY KEY,sha256 text NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp())")
            results = []
            for path in sorted((platform / "migrations").glob("*.sql")):
                raw = path.read_bytes()
                digest = hashlib.sha256(raw).hexdigest()
                old = db.execute("SELECT sha256 FROM public.d4_migration_history WHERE name=%s", (path.name,)).fetchone()
                if old:
                    if old[0] != digest:
                        raise RuntimeError("applied migration bytes changed")
                    results.append({"name": path.name, "sha256": digest, "replayed": True})
                    continue
                with db.transaction():
                    db.execute(raw.decode("utf-8"))
                    db.execute("INSERT INTO public.d4_migration_history(name,sha256) VALUES(%s,%s)", (path.name, digest))
                results.append({"name": path.name, "sha256": digest, "replayed": False})
        with psycopg.connect(**control) as db:
            row = db.execute("SELECT version(),current_user,rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user").fetchone()
            if row[2:] != (False, False, False):
                raise RuntimeError("runtime DB role has excess privileges")
        save(self.events / "migration-result.json", {"migrations": results, "runtime_role": row[1], "server_version": row[0], "superuser": False,
             "database": database, "settings": str(self.settings_path()), "created_database": False})
        print(json.dumps({"migrated": True, "count": len(results), "events": str(self.events)}))

    def platform_service(self, *, bootstrap=False):
        settings_path = self.settings_path()
        settings = read(settings_path)
        normal_profile_binding(settings, self.root)
        platform = Path(settings["platform_root"])
        sys.path.insert(0, str(platform / "src"))
        from quality_platform.release import verify_release
        verified = verify_release(platform, Path(settings["baseline_path"]))
        registry = read(settings["registry_path"])
        supervisor = "receipt_private_key" in settings
        role = "supervisor-" + settings["project_ref"] if supervisor else "control"
        if bootstrap:
            if supervisor:
                raise ValueError("bootstrap belongs to Control only")
            role = "bootstrap"
        options = ["--read-only", "--cap-drop", "ALL", "--memory", "512m", "--pids-limit", "192",
                   "--env", "PYTHONPATH=" + str(platform / "src"), "--env", "PYTHONDONTWRITEBYTECODE=1"]
        mounts = {}

        def mount(path, *, writable=False):
            path = Path(path)
            if not path.is_absolute() or not path.is_relative_to(self.root) or path == self.root:
                raise ValueError("service mount must be an exact registered child of the D4 directory")
            for component in (*reversed(path.parents), path):
                if component.is_symlink():
                    raise ValueError("service mount cannot traverse a symlink")
            if not path.exists():
                raise ValueError("prepared service mount is missing")
            if path in mounts and mounts[path] != writable:
                raise ValueError("conflicting service mount")
            mounts[path] = writable

        mount(platform)
        mount(settings["baseline_path"])
        mount(settings["registry_path"])
        mount(settings_path.parent)
        if supervisor:
            ref = settings["project_ref"]
            project = registry["projects"][ref]
            mount(project["source_root"])
            mount(project["config_dir"])
            for key in ("runs_root", "journal_root", "docker_config_dir"):
                path = Path(settings[key])
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                mount(path, writable=True)
            intake = Path(settings["intake_root"]) / settings["scope_id"]
            intake.mkdir(mode=0o700, parents=True, exist_ok=True)
            mount(intake, writable=True)
            # This management process is trusted and outside all untrusted
            # domains. Only it receives the local Docker socket and host PIDs.
            options.extend(supervisor_management_options())
        else:
            for project in registry["projects"].values():
                mount(project["source_root"])
                mount(project["config_dir"])
            for name in ("evidence_root", "intake_root"):
                mount(settings[name], writable=name == "evidence_root")
        for path, writable in mounts.items():
            options.extend(["--mount", "type=bind,src=" + str(path) + ",dst=" + str(path) + ("" if writable else ",readonly")])
        command = ["/usr/local/bin/python", "-B", "-m", "quality_platform.d4_supervisor" if supervisor else "quality_platform.d4_control",
                   "--settings", str(settings_path)]
        if bootstrap:
            command.append("--bootstrap")
        record, inspected = self.create_service(role, self.args.platform_image, options, command)
        save(self.events / "release-binding.json", verified)
        print(json.dumps({"role": role, "id": record["id"], "state": inspected["State"], "events": str(self.events)}))

    def start(self):
        self.platform_service()

    def bootstrap(self):
        self.platform_service(bootstrap=True)

    def stop(self):
        role = service_role(self.args.role)
        record = read(self.handle_path(role))
        validate_service_handle(record, expected_role=role)
        require_ordinary_service_operation(record)
        inspected = self.owned(record)
        if inspected["State"]["Running"] and (role == "control" or role.startswith("supervisor-")):
            settings = read(self.settings_path())
            # A caller may select its original Supervisor settings for stop;
            # only the same profile's Control certificate can authorize it.
            if "receipt_private_key" in settings:
                directories = profile_paths(self.root, settings.get("profile_revision", "rc1"))
                settings = read(directories["control-secrets"] / "settings.json")
            sys.path.insert(0, str(Path(settings["platform_root"]) / "src"))
            from quality_platform.d2_common import mtls_post
            if role == "control":
                ref = next(iter(settings["project_principals"]))
                directories = profile_paths(self.root, settings.get("profile_revision", "rc1"))
                caller = read(settings.get("client_settings", {}).get(ref, directories["client-secrets"] / ref / "settings.json"))
                endpoint = caller["control_url"]
            else:
                caller = settings
                endpoint = settings["supervisor_url"]
            # The service refuses shutdown while a Run/domain is unresolved.
            mtls_post(endpoint, "/shutdown", {}, caller["cert"], caller["key"], caller["ca"])
        if inspected["State"]["Running"] and role == "postgres":
            import psycopg
            selected = read(self.settings_path())
            control = read(selected["db_file"])["control"]
            if ({key: control.get(key) for key in ("host", "port", "user")} != {"host": "127.0.0.1", "port": 15442, "user": "d2_control"}
                    or control.get("dbname") not in {"quality_d4", "quality_d4_rc2", "quality_d4_rc3", "quality_d4_rc4", "quality_d4_rc5", "quality_d4_rc6", "quality_d4_rc7", "quality_d4_rc7_gpg_v1"}):
                raise ValueError("postgres stop guard requires the explicitly selected owned D4 database")
            with psycopg.connect(**control) as db:
                active = db.execute("SELECT 1 FROM d2.runs r JOIN d2.entities e ON e.kind='Run' AND e.id=r.run_id WHERE r.manifest->>'profile'='d4-linux-private-v1' AND e.body->>'execution_state' NOT IN ('completed','error','cancelled')").fetchone()
                if active:
                    raise RuntimeError("unresolved D4 Runs in the selected database retain responsibility; stop refused")
        original = process_identity(inspected["State"]["Pid"]) if inspected["State"]["Pid"] > 0 else None
        if inspected["State"]["Running"]:
            self.docker(["stop", "--time", "10", record["id"]], timeout=20)
        inspected = self.owned(record)
        current = process_identity(original["pid"]) if original else None
        process_ended = (original is None or current is None or current["starttime"] != original["starttime"] or current["state"] in {"Z", "X"})
        confirmed = inspected["State"]["Running"] is False and inspected["State"]["Pid"] == 0 and process_ended
        if not confirmed:
            save(self.events / "stop-unconfirmed.json", {"handle": record, "state": inspected["State"], "original": original, "current": current})
            raise RuntimeError("owned service stop is not confirmed; no remove")
        save(self.events / "stop-confirmed.json", {"handle": record, "state": inspected["State"], "original": original,
             "current": current, "confirmed": True, "removed": False})
        print(json.dumps({"role": role, "stopped": True, "removed": False, "events": str(self.events)}))

    def retire(self):
        """Remove one stopped owned service; retain unknown handles and facts.

        A durable pending marker blocks create_service through daemon/archival
        uncertainty. It is archived only after removal, exact absence and the
        original handle's atomic archive are all durably recorded. No retry or
        recovery clears this marker automatically.
        """
        role = service_role(self.args.role)
        path, pending = self.handle_path(role), self.retirement_path(role)
        if pending.exists() or pending.is_symlink():
            raise RuntimeError("original retirement remains unresolved; no repeat or handle clearing")
        for component in (*reversed(path.parents), path):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("service handle cannot traverse a link or reparse point")
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536:
            raise ValueError("one ordinary bounded original service handle is required")
        raw = path.read_bytes()
        record = json.loads(raw.decode("utf-8"))
        validate_service_handle(record, expected_role=role)
        require_ordinary_service_operation(record)
        first = validate_service_identity(record, self.inspect(record["id"]), expected_role=role)
        require_stopped(first)
        with (self.events / (role + "-original-handle.json")).open("xb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        save(self.events / "retire-inspect-before.json", first)
        second = validate_service_identity(record, self.inspect(record["id"]), expected_role=role)
        require_stopped(second)
        save(self.events / "retire-inspect-stopped.json", second)
        save(self.events / "retire-stop-facts.json", {"handle": record, "confirmed": True,
             "state": second["State"], "source": "independent_exact_owned_container_inspection",
             "original_process_identity": "not captured by this retire invocation",
             "original_pid_disappearance_independently_observed": False, "stop_command_sent": False})
        if path.read_bytes() != raw:
            raise RuntimeError("original service handle changed before retirement")
        save(pending, {"role": role, "handle": record, "events": str(self.events),
                       "original_handle_sha256": hashlib.sha256(raw).hexdigest(), "state": "retirement_in_progress"})
        try:
            removed = self.docker(["rm", record["id"]])  # No force, volumes, name or global selection.
            if removed.stdout.decode("utf-8", errors="strict").strip() != record["id"]:
                raise RuntimeError("daemon removal result does not identify the original service")
            after = self.docker(["inspect", record["id"]], allowed_failure=True)
            absent_owned_inspect(after, record["id"])
            save(self.events / "retire-removal-confirmed.json", {"handle": record, "removed": True,
                 "source": "exact_id_remove_then_exact_missing_object_inspect", "force": False, "volumes_removed": False})
            if path.read_bytes() != raw:
                raise RuntimeError("original service handle changed before archive")
            atomic_archive_noreplace(path, self.events / (role + "-retired-handle.json"))
            save(self.events / "retire-completed.json", {"handle": record, "removed": True, "handle_archived": True,
                 "original_handle_sha256": hashlib.sha256(raw).hexdigest(), "pending_marker_release_is_final_step": True})
            # All removal/archive facts above are durable before releasing the
            # gate. A crash may leave/recreate the pending marker and block a
            # future start conservatively; no later filesystem operation can
            # turn this acknowledged move into an ambiguous cleared gate.
            atomic_archive_noreplace(pending, self.events / (role + "-retirement-marker.json"), durable=False)
        except Exception as exc:
            save(self.events / "retire-unconfirmed.json", {"role": role, "handle": record, "error_type": type(exc).__name__,
                 "automatic_recreation_allowed": False, "note": "original handle and/or pending marker retain responsibility; no overwrite or copy fallback"})
            raise
        print(json.dumps({"role": role, "retired": True, "removed": True, "handle_archived": True, "events": str(self.events)}))

    def retire_approved_supervisor(self):
        # This is an approved single-case management exception; the ordinary
        # stop/retire path and Worker/SUT ownership guards remain unchanged.
        from retire_d4_approved_supervisor import retire
        retire(self)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("migrate", "bootstrap", "start"))
    parser.add_argument("--root", required=True)
    parser.add_argument("--settings")
    parser.add_argument("--admin-settings", help="explicit owned migration admin credentials; default retains the original RC1 path")
    parser.add_argument("--pg-image")
    parser.add_argument("--platform-image")
    parser.add_argument("--role")
    parser.add_argument("--management-profile", help="only for the fixed approved original RC2 Supervisor retirement")
    parser.add_argument("--management-client-settings", help="original operator six-field mTLS client for the fixed management report")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared_only": True, "action": args.action, "side_effects": "none"}))
        return
    if sys.platform != "linux":
        raise ValueError("only the user-designated Linux node is supported")
    operator = Operator(args)
    getattr(operator, args.action.replace("-", "_"))()


if __name__ == "__main__":
    main()
