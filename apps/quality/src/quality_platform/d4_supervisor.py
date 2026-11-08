# D4监督者拥有原资源及私有采集责任，不持Control数据库或Grant签发权；accepted不是完成回执。
"""Independent, finite D4 provider for the three registered execution entries.

Control owns authorization, budgets, cancellation order and core state. This
process owns original Docker/OS handles and private raw intake, not the Control
DB or Grant signing key. Durable ACK only claims one operation; it is never a
completion receipt. Existing journals/receipts are inspected, never restarted.
"""
from __future__ import annotations

import argparse
import asyncio
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import http.client
from itertools import chain
import json
import math
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
import threading
import time
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import __version__
from .d2_common import canonical, fingerprint, serve_mtls, sign, utcnow, verify, write_json
from .d4_control import BINDINGS, FROZEN, build_actions, evidence_subject
from .d4_docker import DockerBackend, DockerBackendError, DockerUnknown
from .d4_evidence import _read as read_bytes
from .d4_evidence import MAX_SCHEMA_DOCUMENT_BYTES, evidence_file_limit
from .d4_flow import resolve_step
from .d4_project import verify_source_files
from .release import regular_path, release_files, verify_release


PROFILE = "d4-linux-private-v1"
MAX_FILE_BYTES = 2 * 1024 * 1024
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_ENV = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")
_ERROR = re.compile(r"[A-Z][A-Z0-9_]{0,127}\Z")
_ROLES = {"initialize", "sut", "pytest", "helper"}


class SupervisorError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _fail(code):
    raise SupervisorError(code)


def aware(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError()
        return parsed
    except (ValueError, TypeError, AttributeError):
        _fail("SUPERVISOR_TIME_INVALID")


def uuid_text(value):
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        _fail("SUPERVISOR_UUID_INVALID")
    return value


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def read_json(path, *, limit=MAX_FILE_BYTES):
    raw = read_bytes(Path(path), limit=limit)
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=lambda token: (_ for _ in ()).throw(ValueError()))
        canonical(value)
        return value
    except (ValueError, UnicodeError, RecursionError, TypeError):
        _fail("SUPERVISOR_RECORDED_JSON_INVALID")


# 当前环境与历史环境分开核固定资源／期限字段，凭据只按登记角色注入，本地构建来源不混成上游wheel。
def validate_environment(value, *, historical=False):
    required = {"schema", "image_digest", "python", "port", "base_env", "role_env", "credential_env", "limits",
                "poll_interval_seconds", "cli_timeout_seconds", "cleanup_timeout_seconds"}
    if type(historical) is not bool:
        _fail("SUPERVISOR_ENVIRONMENT_INVALID")
    if not historical:
        required.add("cleanup_total_seconds")
    if type(value) is not dict or not required <= set(value) or set(value) - required - {"locally_built"} or value["schema"] != "d4-docker-environment/v1":
        _fail("SUPERVISOR_ENVIRONMENT_INVALID")
    if (type(value["image_digest"]) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", value["image_digest"])
            or value["python"] != "/usr/local/bin/python" or value["port"] != 18786 or type(value["port"]) is not int):
        _fail("SUPERVISOR_ENVIRONMENT_INVALID")
    if type(value["role_env"]) is not dict or type(value["credential_env"]) is not dict or set(value["role_env"]) != _ROLES or set(value["credential_env"]) != _ROLES:
        _fail("SUPERVISOR_ENVIRONMENT_ROLES_INVALID")
    mappings = [value["base_env"], *value["role_env"].values()]
    for mapping in mappings:
        if type(mapping) is not dict or len(mapping) > 64:
            _fail("SUPERVISOR_ENVIRONMENT_VARIABLE_INVALID")
        for key, item in mapping.items():
            if (type(key) is not str or not _ENV.fullmatch(key) or type(item) is not str or len(item) > 8192
                    or any(ord(char) < 32 or ord(char) == 127 for char in item)
                    or key in {"PYTEST_ADDOPTS", "PYTEST_PLUGINS", "DOCKER_HOST", "DOCKER_CONTEXT", "LD_PRELOAD", "BASH_ENV", "PYTHONSTARTUP"}):
                _fail("SUPERVISOR_ENVIRONMENT_VARIABLE_INVALID")
    if value["base_env"].get("TMPDIR") != "/run-work/tmp":
        _fail("SUPERVISOR_TEMP_DIRECTORY_DENIED")
    for role in _ROLES:
        merged = value["base_env"] | value["role_env"][role]
        if merged.get("TMPDIR") != "/run-work/tmp" or role != "initialize" and any(key.startswith("DJANGO_SUPERUSER_") for key in merged):
            _fail("SUPERVISOR_CREDENTIAL_ROLE_DENIED")
        mapping = value["credential_env"][role]
        if type(mapping) is not dict or role != "initialize" and mapping:
            _fail("SUPERVISOR_CREDENTIAL_ROLE_DENIED")
        for key, reference in mapping.items():
            if (type(key) is not str or not _ENV.fullmatch(key) or type(reference) is not dict
                    or set(reference) != {"credential_ref", "field"} or type(reference["credential_ref"]) is not str
                    or reference["field"] not in {"username", "password"}):
                _fail("SUPERVISOR_CREDENTIAL_REFERENCE_INVALID")
    limits = value["limits"]
    if type(limits) is not dict or set(limits) != {"memory_bytes", "cpus", "pids_limit"}:
        _fail("SUPERVISOR_RESOURCE_PROFILE_INVALID")
    if (type(limits["memory_bytes"]) is not int or not 16 * 1024 * 1024 <= limits["memory_bytes"] <= 16 * 1024 ** 3
            or type(limits["pids_limit"]) is not int or not 1 <= limits["pids_limit"] <= 1024
            or type(limits["cpus"]) is not str or not re.fullmatch(r"(?:[1-9][0-9]*|0)(?:\.[0-9]{1,3})?", limits["cpus"])
            or not .1 <= float(limits["cpus"]) <= 16):
        _fail("SUPERVISOR_RESOURCE_PROFILE_INVALID")
    built = value.get("locally_built", [])
    if type(built) is not list or len(built) > 32:
        _fail("SUPERVISOR_BUILD_SOURCE_METADATA_INVALID")
    for item in built:
        keys = {"name", "version", "source", "builder_image_digest", "sdist_sha256", "wheel_sha256", "source_date_epoch"}
        if (type(item) is not dict or set(item) != keys or item["source"] != "locally-built from sdist"
                or any(type(item[key]) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}", item[key]) for key in ("name", "version"))
                or type(item["builder_image_digest"]) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", item["builder_image_digest"])
                or any(type(item[key]) is not str or not _HASH.fullmatch(item[key]) for key in ("sdist_sha256", "wheel_sha256"))
                or type(item["source_date_epoch"]) is not int or not 0 <= item["source_date_epoch"] <= 4102444800):
            _fail("SUPERVISOR_BUILD_SOURCE_METADATA_INVALID")
    for key, minimum, maximum in (("poll_interval_seconds", .02, 1), ("cli_timeout_seconds", 1, 30), ("cleanup_timeout_seconds", 1, 60)):
        if type(value[key]) not in (int, float) or not math.isfinite(value[key]) or not minimum <= value[key] <= maximum:
            _fail("SUPERVISOR_POLL_PROFILE_INVALID")
    if not historical and (type(value["cleanup_total_seconds"]) is not int or value["cleanup_total_seconds"] != 180):
        _fail("SUPERVISOR_CLEANUP_TOTAL_PROFILE_INVALID")
    if len(canonical(value)) > 65536:
        _fail("SUPERVISOR_ENVIRONMENT_LIMIT")
    return deepcopy(value)


# 签名及manifest／持有者绑定总是必需，active=false仅供旧事实读取与重贴，不授权新动作。
def validate_token(token, manifest, settings, *, active):
    try:
        body = verify(token, settings["grant_public_key"])
        expected = {key: manifest[key] for key in ("workspace_id", "scope_id", "run_id", "attempt_id", "operation_id", "generation")}
        expected.update(audience="d4-supervisor", holder_fingerprint=fingerprint(settings["cert"]), manifest_digest=digest(manifest))
        if any(body.get(key) != item for key, item in expected.items()):
            _fail("SUPERVISOR_TOKEN_BINDING_DENIED")
        if active and aware(body["expires_at"]) <= datetime.now(timezone.utc):
            _fail("SUPERVISOR_TOKEN_EXPIRED")
        return body
    except SupervisorError:
        raise
    except Exception:
        _fail("SUPERVISOR_TOKEN_INVALID")


class ControlTransport:
    def __init__(self, settings):
        self.settings = settings
        self.parsed = urlsplit(settings["control_url"])
        if self.parsed.scheme != "https" or self.parsed.hostname != "127.0.0.1" or self.parsed.path not in {"", "/"}:
            _fail("SUPERVISOR_CONTROL_ADDRESS_DENIED")
        self.context = ssl.create_default_context(cafile=settings["ca"])
        self.context.load_cert_chain(settings["cert"], settings["key"])

    def __call__(self, path, payload):
        connection = http.client.HTTPSConnection("127.0.0.1", self.parsed.port, context=self.context, timeout=1)
        try:
            connection.request("POST", path, body=canonical(payload), headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(256 * 1024 + 1)
            if len(raw) > 256 * 1024:
                _fail("SUPERVISOR_CONTROL_RESPONSE_LIMIT")
            result = json.loads(raw)
            if response.status != 200 or type(result) is not dict:
                code = result.get("error") if type(result) is dict else None
                _fail(code if type(code) is str and _ERROR.fullmatch(code) else "SUPERVISOR_CONTROL_REJECTED")
            return result
        except SupervisorError:
            raise
        except Exception:
            _fail("SUPERVISOR_CONTROL_UNAVAILABLE")
        finally:
            connection.close()


class LinuxProof:
    """Read original host PID identities and their original unified cgroup."""
    def __init__(self, proc_root=Path("/proc"), cgroup_root=Path("/sys/fs/cgroup")):
        self.proc_root, self.cgroup_root = Path(proc_root), Path(cgroup_root)

    @staticmethod
    def deadline(deadline):
        if deadline is not None and time.monotonic() >= deadline:
            _fail("SUPERVISOR_CLEANUP_DEADLINE_EXCEEDED")

    def identity(self, pid, *, deadline=None):
        self.deadline(deadline)
        try:
            path = self.proc_root / str(pid)
            text = (path / "stat").read_text(encoding="ascii")
            fields = text[text.rfind(")") + 2:].split()
            self.deadline(deadline)
            return {"pid": pid, "starttime": int(fields[19]), "state": fields[0]}
        except FileNotFoundError:
            return None
        except (OSError, ValueError, IndexError):
            _fail("SUPERVISOR_PROCESS_IDENTITY_UNKNOWN")

    # 从实际宿主PID及统一cgroup取得初始身份，PID/starttime必须在该原cgroup集合内。
    def snapshot(self, handle, facts):
        if not facts["running"] or facts["pid"] < 1:
            _fail("SUPERVISOR_INITIAL_PID_UNAVAILABLE")
        pid = facts["pid"]
        try:
            lines = (self.proc_root / str(pid) / "cgroup").read_text(encoding="ascii").splitlines()
            paths = [line[3:] for line in lines if line.startswith("0::")]
            if len(paths) != 1 or handle["container_id"] not in paths[0] or ".." in paths[0].split("/"):
                raise ValueError()
            cgroup = self.cgroup_root / paths[0].lstrip("/")
            observed = self.identity(pid)
            if observed is None:
                raise ValueError()
            identities = self.cgroup_identities(cgroup)
            if (pid, observed["starttime"]) not in {(item["pid"], item["starttime"]) for item in identities}:
                raise ValueError()
        except (OSError, ValueError):
            _fail("SUPERVISOR_CGROUP_IDENTITY_UNKNOWN")
        return {"host_pid": pid, "processes": identities, "cgroup": str(cgroup)}

    def cgroup_identities(self, cgroup, *, deadline=None):
        self.deadline(deadline)
        result = {}
        if not Path(cgroup).exists():
            return []
        for count, directory in enumerate(chain((Path(cgroup),), Path(cgroup).rglob("*")), 1):
            self.deadline(deadline)
            if count > 4096:
                _fail("SUPERVISOR_CGROUP_LIMIT")
            if not directory.is_dir():
                continue
            try:
                pids = (directory / "cgroup.procs").read_text(encoding="ascii").split()
            except FileNotFoundError:
                continue
            for raw in pids:
                item = self.identity(int(raw), deadline=deadline)
                if item is not None:
                    result[(item["pid"], item["starttime"])] = {key: item[key] for key in ("pid", "starttime")}
        if len(result) > 1024:
            _fail("SUPERVISOR_PROCESS_LIMIT")
        return sorted(result.values(), key=lambda item: item["pid"])

    # 原PID世代均须不再活动且原cgroup没有活动成员；读取异常不当作退出，检查受总窗限制。
    def ended(self, proof, *, deadline=None):
        self.deadline(deadline)
        ended = []
        for original in proof["processes"]:
            current = self.identity(original["pid"], deadline=deadline)
            end = "gone" if current is None else "reused" if current["starttime"] != original["starttime"] else "zombie" if current["state"] == "Z" else "dead" if current["state"] in {"X", "x"} else None
            if end is None:
                _fail("SUPERVISOR_ORIGINAL_PROCESS_ACTIVE")
            ended.append({**original, "end": end, "active": False})
        for item in self.cgroup_identities(proof["cgroup"], deadline=deadline):
            current = self.identity(item["pid"], deadline=deadline)
            if current is not None and current["state"] not in {"Z", "X", "x"}:
                _fail("SUPERVISOR_CGROUP_ACTIVE")
        self.deadline(deadline)
        return ended


class Supervisor:
    def __init__(self, settings, *, control=None, backend_factory=DockerBackend,
                 proof=None, release_verifier=verify_release):
        if settings.get("profile") != PROFILE or any(key in settings for key in ("db_file", "db", "db_password", "database", "grant_private_key")):
            _fail("SUPERVISOR_FORBIDDEN_CONFIGURATION")
        self.settings, self.backend_factory = deepcopy(settings), backend_factory
        self.control = control or ControlTransport(settings)
        self.proof, self.release_verifier = proof or LinuxProof(), release_verifier
        self.platform = regular_path(Path(settings["platform_root"]), directory=True)
        self.source = regular_path(Path(settings["source_root"]), directory=True)
        self.roots = {}
        for name in ("runs_root", "journal_root", "intake_root", "docker_config_dir"):
            path = Path(settings[name]).absolute()
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.roots[name] = regular_path(path, directory=True)
        for path in (*self.roots.values(), self.source):
            if path == self.platform or path.is_relative_to(self.platform):
                _fail("SUPERVISOR_RUNTIME_INSIDE_RELEASE")
        roots = list(self.roots.values())
        if any(one == two or one.is_relative_to(two) or two.is_relative_to(one) for index, one in enumerate(roots) for two in roots[index + 1:]):
            _fail("SUPERVISOR_RUNTIME_ROOTS_OVERLAP")
        if any(self.source == path or self.source.is_relative_to(path) or path.is_relative_to(self.source) for path in roots):
            _fail("SUPERVISOR_SOURCE_RUNTIME_OVERLAP")
        credentials = regular_path(Path(settings["credential_registry_path"]))
        if any(credentials == path or credentials.is_relative_to(path) for path in [self.platform, self.source, *roots]):
            _fail("SUPERVISOR_CREDENTIAL_LOCATION_DENIED")
        self.lock, self.threads = threading.RLock(), {}

    # 新操作须重核本Scope、源目录、动作编译、完整源码树和实际冻结发布，不以原标签代替当前输入。
    def _validate_manifest(self, manifest):
        expected = set(BINDINGS + FROZEN) | {"project", "environment", "source_root", "source_tree_sha256", "config_digests", "actions", "baseline_run_id", "compiled_plan_ref", "binding_set_ref", "backend_binding_ref"}
        if type(manifest) is not dict or set(manifest) != expected or manifest["profile"] != PROFILE or manifest["entry"] not in {"pytest", "openapi", "flow"}:
            _fail("SUPERVISOR_MANIFEST_INVALID")
        for name in ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id", "operation_id", "target_snapshot_id", "instance_id", "driver_revision", "identity_ref"):
            uuid_text(manifest[name])
        if any(manifest[key] != self.settings[key] for key in ("workspace_id", "scope_id", "project_ref")):
            _fail("SUPERVISOR_SCOPE_DENIED")
        if regular_path(Path(manifest["source_root"]), directory=True) != self.source:
            _fail("SUPERVISOR_SOURCE_ROOT_DENIED")
        project = manifest["project"]
        if (type(project) is not dict or project.get("schema") != "d4-project-config/v1"
                or manifest["config_digests"] != project.get("input_sha256")
                or manifest["target_ref"] != project["startup"]["target_ref"]
                or manifest["instance_id"] != project["startup"]["instance_ref"]
                or manifest["actions"] != build_actions(project, manifest["entry"])):
            _fail("SUPERVISOR_PROJECT_BINDING_INVALID")
        validate_environment(manifest["environment"])
        aware(manifest["deadline_at"])
        if manifest["execution_platform_version"] != __version__:
            _fail("SUPERVISOR_EXECUTION_VERSION_MISMATCH")
        result = self.release_verifier(self.platform, Path(self.settings["baseline_path"]))
        if result["baseline_sha256"] != manifest["execution_baseline_sha256"]:
            _fail("SUPERVISOR_BASELINE_MISMATCH")
        if digest(release_files(self.source)) != manifest["source_tree_sha256"]:
            _fail("SUPERVISOR_SOURCE_TREE_CHANGED")
        verify_source_files(self.source, project)

    # 已有receipt只读返回；无receipt时根据本实例线程显示pending或unknown，不自动恢复执行。
    def inspect(self, operation_id):
        operation_id = uuid_text(operation_id)
        folder = self.roots["journal_root"] / operation_id
        if not folder.exists():
            return {"ok": True, "operation_id": operation_id, "status": "not_registered"}
        regular_path(folder, directory=True)
        if (folder / "receipt.json").exists():
            envelope = read_json(folder / "receipt.json", limit=256 * 1024)
            return {"ok": True, "operation_id": operation_id, "status": envelope["body"]["status"], "pending": False, "envelope": envelope}
        journal = read_json(folder / "journal.json", limit=256 * 1024)
        thread = self.threads.get(operation_id)
        return {"ok": True, "operation_id": operation_id, "status": "accepted" if thread and thread.is_alive() else "unknown",
                "pending": bool(thread and thread.is_alive()), "phase": journal["phase"]}

    # 持久journal先于线程启动；同operation只重贴已有事实，首次领取才创建新的运行责任。
    def dispatch(self, manifest, token):
        with self.lock:
            validate_token(token, manifest, self.settings, active=False)
            operation = uuid_text(manifest["operation_id"])
            folder = self.roots["journal_root"] / operation
            if folder.exists():
                journal = read_json(folder / "journal.json", limit=256 * 1024)
                if journal["manifest_digest"] != digest(manifest):
                    _fail("SUPERVISOR_OPERATION_PAYLOAD_CONFLICT")
                old = self.inspect(operation)
                if "envelope" in old:
                    self.control("/supervisor/receipt", {"envelope": old["envelope"]})
                return old
            self._validate_manifest(manifest)
            validate_token(token, manifest, self.settings, active=True)
            registration = self.control("/supervisor/register", {"manifest": manifest, "token": token})
            if registration.get("operation_id") != operation:
                _fail("SUPERVISOR_REGISTRATION_MISMATCH")
            if registration.get("claim") is not True:
                return {"ok": True, "operation_id": operation, "status": "unknown", "pending": False, "envelope": registration.get("receipt")}
            folder.mkdir(mode=0o700, exist_ok=False)
            journal = {"schema": "d4-supervisor-journal/v1", "operation_id": operation, "manifest_digest": digest(manifest),
                       "phase": "claimed", "actions": [], "resources": [], "dispatches": [], "started_at": None,
                       "sequence": 0, "stop": None}
            write_json(folder / "journal.json", journal)
            operation_runner = Operation(self, deepcopy(manifest), deepcopy(token), folder, journal)
            thread = threading.Thread(target=operation_runner.run, name="d4-" + operation, daemon=True)
            self.threads[operation] = thread
            thread.start()
            return {"ok": True, "operation_id": operation, "status": "accepted", "pending": True}


class Operation:
    def __init__(self, owner, manifest, token, folder, journal):
        self.owner, self.m, self.token, self.folder, self.journal = owner, manifest, token, folder, journal
        self.env, self.project = validate_environment(manifest["environment"]), manifest["project"]
        self.stop_event, self.done = threading.Event(), threading.Event()
        self.mutex = threading.RLock()
        self.stop_reason, self.stop_unknown, self.cancel_id, self.cancel_seq = None, False, None, None
        self.resources, self.intake_files, self.checks, self.gaps, self.response_bodies = [], {}, [], [], []
        self.cleanup_deadline, self.stop_attempts = None, []
        self.http_started = set()
        self.helper, self.sut = None, None
        self.backend = owner.backend_factory(workspace_id=manifest["workspace_id"], scope_id=manifest["scope_id"], run_id=manifest["run_id"],
            allowed_input_roots=[owner.source, owner.platform], runs_root=owner.roots["runs_root"],
            forbidden_roots=[owner.roots["journal_root"], owner.roots["intake_root"], Path(owner.settings["credential_registry_path"]).parent],
            allowed_programs=[self.env["python"]], allowed_env_keys=set(self.env["base_env"]) | {key for item in self.env["role_env"].values() for key in item} | {key for item in self.env["credential_env"].values() for key in item} | {"PYTEST_DISABLE_PLUGIN_AUTOLOAD"},
            docker_config_dir=owner.roots["docker_config_dir"], cli_timeout=self.env["cli_timeout_seconds"],
            stop_timeout=min(30, max(1, int(self.project["startup"]["timeouts"]["stop_seconds"]))), allowed_modules=("pytest",),
            stop_observer=self.record_stop_attempt)
        self.work_root = owner.roots["runs_root"] / manifest["run_id"] / manifest["operation_id"]
        self.work_root.mkdir(parents=True, exist_ok=False, mode=0o700)
        for name in ("workspace", "driver"):
            (self.work_root / name).mkdir(mode=0o777)
            os.chmod(self.work_root / name, 0o777)
        for name in ("tmp", "home", "data", "media", "static", "backup", "consume", "log", "actions"):
            path = self.work_root / "workspace" / name
            path.mkdir(mode=0o777)
            os.chmod(path, 0o777)
        for name in ("tmp", "home"):
            path = self.work_root / "driver" / name
            path.mkdir(mode=0o777)
            os.chmod(path, 0o777)

    def save(self):
        with self.mutex:
            self.journal["resources"] = deepcopy(self.resources)
            write_json(self.folder / "journal.json", self.journal)

    def cleanup_remaining(self):
        if self.cleanup_deadline is None:
            return None
        remaining = self.cleanup_deadline - time.monotonic()
        if remaining <= 0:
            _fail("SUPERVISOR_CLEANUP_DEADLINE_EXCEEDED")
        return remaining

    # 每次stop诊断先排他落盘再继续收尾，daemon已停仅是阶段事实，OS／cgroup／监听另核。
    def record_stop_attempt(self, diagnostic):
        """Append each daemon query/stop result before any later closeout.

        A daemon confirmation is only a stage fact; OS/cgroup/listener proof is
        still required. Persistence failure blocks subsequent backend mutations.
        """
        if (any(diagnostic.get(key) != self.m[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id"))
                or not any(resource["handle"]["container_id"] == diagnostic.get("container_id")
                    and resource["handle"]["created_at"] == diagnostic.get("created_at")
                    and resource["action_id"] == diagnostic.get("action_id") for resource in self.resources)):
            self.stop_unknown = True
            _fail("SUPERVISOR_STOP_DIAGNOSTIC_BINDING_INVALID")
        raw = canonical(diagnostic) + b"\n"
        if len(raw) > 4096 or len(self.stop_attempts) >= 32:
            self.stop_unknown = True
            _fail("SUPERVISOR_STOP_DIAGNOSTIC_LIMIT")
        filename = "stop-attempt-" + str(diagnostic["sequence"]).zfill(4) + ".json"
        try:
            with (self.folder / filename).open("xb") as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            attempt = {"at": diagnostic["finished_at"], "source": "supervisor_stop_diagnostic",
                "resource": diagnostic["container_id"], "container_id": diagnostic["container_id"],
                "action": "记录停止调用和daemon状态；原PID及cgroup另行核验", "confirmed": False,
                "observation": deepcopy(diagnostic), "diagnostic_ref": filename,
                "diagnostic_sha256": hashlib.sha256(raw).hexdigest()}
            self.stop_attempts.append(attempt)
            self.journal["stop"] = {"attempts": deepcopy(self.stop_attempts)}
            self.save()
        except Exception:
            self.stop_unknown = True
            raise

    def common(self):
        return {key: self.m[key] for key in BINDINGS + FROZEN} | {"manifest_digest": digest(self.m)}

    def signed_progress(self, kind, resource=None):
        path = self.folder / (kind + ".json")
        if path.exists():
            envelope = read_json(path, limit=256 * 1024)
        else:
            body = self.common() | {"kind": kind, "started_at": self.journal["started_at"], "resource": resource}
            if kind == "stop_accepted":
                body.update(cancel_id=self.cancel_id, cancellation_seq=self.cancel_seq)
            envelope = sign(body, self.owner.settings["receipt_private_key"])
            write_json(path, envelope)
        self.owner.control("/supervisor/progress", {"envelope": envelope})

    def poll_once(self):
        result = self.owner.control("/supervisor/poll", {"operation_id": self.m["operation_id"], "token": self.token})
        if result.get("stop") is True:
            self.stop_reason = "SUPERVISOR_DEADLINE_REACHED" if result.get("reason") == "deadline_exceeded" else "SUPERVISOR_CANCELLED"
            self.cancel_id, self.cancel_seq = result.get("cancel_id"), result.get("cancellation_seq")
            self.stop_event.set()
        return result

    # 期限或连续控制轮询失败锁存停止信号；不把控制不可达当继续工作的许可。
    def monitor(self):
        failures = 0
        while not self.done.is_set():
            if aware(self.m["deadline_at"]) <= datetime.now(timezone.utc):
                self.stop_reason = "SUPERVISOR_DEADLINE_REACHED"
                self.stop_event.set()
            try:
                self.poll_once()
                failures = 0
            except Exception:
                failures += 1
                if failures >= 2:
                    self.stop_unknown, self.stop_reason = True, "SUPERVISOR_CONTROL_POLL_UNKNOWN"
                    self.stop_event.set()
            if self.done.wait(self.env["poll_interval_seconds"]):
                return

    def check_live(self):
        if self.stop_event.is_set():
            _fail(self.stop_reason or "SUPERVISOR_STOP_REQUESTED")
        validate_token(self.token, self.m, self.owner.settings, active=True)
        if aware(self.m["deadline_at"]) <= datetime.now(timezone.utc):
            self.stop_reason = "SUPERVISOR_DEADLINE_REACHED"
            self.stop_event.set()
            _fail(self.stop_reason)

    # 每个固定动作只准入一次，动作回执写journal后才进入真实执行路径。
    def action(self, key):
        self.check_live()
        selected = [item for item in self.m["actions"] if item["key"] == key]
        if len(selected) != 1 or any(item["key"] == key for item in self.journal["actions"]):
            _fail("SUPERVISOR_ACTION_REDISPATCH_DENIED")
        item = selected[0]
        result = self.owner.control("/supervisor/action", {"operation_id": self.m["operation_id"], "token": self.token,
                                    "kind": item["kind"], "action_key": self.m["operation_id"] + ":" + key})
        if result.get("allowed") is not True or result.get("execute") is not True:
            _fail("SUPERVISOR_ACTION_NOT_EXECUTABLE")
        action = {"key": key, "kind": item["kind"], "action_id": uuid_text(result.get("action_id"))}
        self.journal["actions"].append(action)
        self.save()
        return action

    # 放行nonce gate前再次核既有动作：必须返回同action_id且execute=false，不二次记账或业务重放。
    def revalidate_action(self, action):
        self.check_live()
        result = self.owner.control("/supervisor/action", {"operation_id": self.m["operation_id"], "token": self.token,
            "kind": action["kind"], "action_key": self.m["operation_id"] + ":" + action["key"]})
        if result.get("allowed") is not True or result.get("execute") is not False or result.get("action_id") != action["action_id"]:
            _fail("SUPERVISOR_ACTION_REVALIDATION_FAILED")

    # 仅从私有登记表按本项目引用取凭据，原值不进入公共manifest或证据引用。
    def credential(self, identity_ref):
        identities = self.project["identities"]
        if identity_ref not in identities:
            _fail("SUPERVISOR_IDENTITY_UNREGISTERED")
        reference = identities[identity_ref]
        registry = read_json(self.owner.settings["credential_registry_path"], limit=65536)
        if type(registry) is not dict or set(registry) != {"schema", "credentials"} or registry["schema"] != "d4-credentials/v1":
            _fail("SUPERVISOR_CREDENTIAL_REGISTRY_INVALID")
        item = registry["credentials"].get(reference["credential_ref"])
        required = {"username", "password"} if reference["scheme"] == "basic" else {"token"}
        if type(item) is not dict or not required <= set(item) or set(item) - required - {"email"} or any(type(item[key]) is not str for key in required):
            _fail("SUPERVISOR_CREDENTIAL_UNAVAILABLE")
        return {"scheme": reference["scheme"], **{key: item[key] for key in required}}

    def role_environment(self, role):
        env = self.env["base_env"] | self.env["role_env"][role]
        if role == "pytest":
            env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        for key, reference in self.env["credential_env"][role].items():
            identities = [name for name, item in self.project["identities"].items() if item["credential_ref"] == reference["credential_ref"]]
            if len(identities) != 1:
                _fail("SUPERVISOR_CREDENTIAL_REFERENCE_UNBOUND")
            env[key] = self.credential(identities[0])[reference["field"]]
        return env

    def wait_file(self, path, seconds, *, management=False):
        end = time.monotonic() + seconds
        if management and self.cleanup_deadline is not None:
            self.cleanup_remaining()
            end = min(end, self.cleanup_deadline)
        while time.monotonic() < end:
            if path.exists():
                value = read_json(path)
                if management:
                    self.cleanup_remaining()
                return value
            if not management:
                self.check_live()
            time.sleep(min(self.env["poll_interval_seconds"], max(0, end - time.monotonic())))
        if management:
            self.cleanup_remaining()
        _fail("SUPERVISOR_OUTPUT_WAIT_TIMEOUT")

    # create/start意图各先写journal，实际宿主身份与nonce核真后才开gate；回包丢失不自动再派发。
    def launch(self, key, role, original=None, *, timeout=None, authorized_action=None):
        action = self.action(key) if authorized_action is None else authorized_action
        if authorized_action is not None and (action not in self.journal["actions"] or action["key"] != key):
            _fail("SUPERVISOR_ACTION_NOT_EXECUTABLE")
        local_environment = self.role_environment(role)
        # Prepared-image rejection is a known pre-dispatch failure. Record a
        # create attempt only after this read-only gate; create checks again.
        self.backend.preflight_image(self.env["image_digest"], local_environment)
        nonce = secrets.token_hex(32)
        work = self.work_root / ("driver" if role == "helper" else "workspace")
        relative = "session" if role == "helper" else "actions/" + action["action_id"]
        output = work / relative
        output.mkdir(parents=True, exist_ok=False, mode=0o777)
        os.chmod(output, 0o777)
        seconds = timeout or self.project["startup"]["timeouts"]["run_seconds"]
        argv = [self.env["python"], "-I", "-S", "-B", "/platform/src/quality_platform/d4_worker.py", "http-loop" if role == "helper" else "exec",
                "--output", "/run-work/" + relative, "--operation-id", self.m["operation_id"], "--action-id", action["action_id"],
                "--nonce", nonce, "--seconds", str(seconds), "--port", str(self.env["port"])]
        if role != "helper":
            argv.extend(["--command-json", canonical(original).decode("utf-8")])
        if role == "pytest":
            argv.append("--parse-junit")
        dispatch = {"key": key, "action_id": action["action_id"], "create_attempted": True, "start_attempted": False}
        self.journal["dispatches"].append(dispatch)
        self.save()  # Durable BEFORE the daemon-side create/start can occur.
        created = self.backend.create(role="helper" if role == "helper" else "sut" if role == "sut" else "worker",
            operation_id=self.m["operation_id"], action_id=action["action_id"], image_digest=self.env["image_digest"], argv=argv,
            cwd="/source" + ("/" + self.project["startup"]["cwd"] if self.project["startup"]["cwd"] != "." else ""),
            env=local_environment, input_mounts=[{"source": str(self.owner.source), "target": "/source"}, {"source": str(self.owner.platform), "target": "/platform"}],
            run_dir=str(work), **self.env["limits"], network_target=self.sut["handle"] if role == "helper" else None)
        handle = created["handle"]
        resource = {"action_key": key, "action_id": action["action_id"], "handle": handle, "initial": {"host_pid": 0, "processes": [], "listener": None},
                    "final": None, "proof": None, "output": str(output), "nonce": nonce}
        self.resources.append(resource)
        self.save()
        self.check_live()
        dispatch["start_attempted"] = True
        self.save()
        started = self.backend.start(handle)
        proof = self.owner.proof.snapshot(handle, started["facts"])
        resource["proof"] = proof
        resource["initial"] = {"host_pid": proof["host_pid"], "processes": proof["processes"], "listener": None}
        self.save()
        ready = self.wait_file(output / "ready.json", 5)
        if (ready.get("action_id") != action["action_id"] or ready.get("nonce_sha256") != hashlib.sha256(nonce.encode()).hexdigest()
                or ready.get("starttime") not in {item["starttime"] for item in proof["processes"] if item["pid"] == proof["host_pid"]}):
            _fail("SUPERVISOR_WORKER_GATE_IDENTITY_MISMATCH")
        self.revalidate_action(action)
        write_json(output / "gate.json", {"nonce": nonce, "action_id": action["action_id"]})
        if self.journal["started_at"] is None:
            self.journal["started_at"] = utcnow()
            self.save()
            self.signed_progress("running", {"action_key": key, "action_id": action["action_id"], "container_id": handle["container_id"],
                "created_at": handle["created_at"], "image_id": handle["binding"]["image_id"], "host_pid": proof["host_pid"], "processes": proof["processes"]})
        return resource

    # 缺初始OS证明也先停止自有域但保留unknown；完整收尾合并观察到的子孙，再核原cgroup无活动。
    def stop_resource(self, resource, *, listener_absent=True, remove=True):
        self.cleanup_remaining()
        if resource["final"] is not None:
            if remove and resource["final"]["status"] != "removed":
                self.backend.remove_owned(resource["handle"])
                resource["final"]["status"] = "removed"
                resource["final"]["observed_at"] = utcnow()
                self.save()
            return
        handle, proof = resource["handle"], resource["proof"]
        if proof is None:
            # Failure to capture the initial PID never excuses leaving an owned
            # domain active. Stop it, but retain unknown because the original OS
            # identities were not captured and cannot be invented afterwards.
            resource["stop_without_initial_proof"] = self.backend.stop_owned(handle)
            self.save()
            _fail("SUPERVISOR_INITIAL_PID_UNAVAILABLE")
        # Include live descendants seen at closeout, before stopping the domain.
        try:
            observed = self.owner.proof.cgroup_identities(proof["cgroup"], deadline=self.cleanup_deadline)
        except Exception:
            resource["stop_without_final_snapshot"] = self.backend.stop_owned(handle)
            self.save()
            raise
        merged = {(item["pid"], item["starttime"]): item for item in [*proof["processes"], *observed]}
        proof["processes"] = sorted(merged.values(), key=lambda item: item["pid"])
        resource["initial"]["processes"] = proof["processes"]
        self.save()
        self.cleanup_remaining()
        stopped = self.backend.stop_owned(handle)
        self.cleanup_remaining()
        ended = self.owner.proof.ended(proof, deadline=self.cleanup_deadline)
        if stopped.get("container_stop_confirmed") is not True or stopped["facts"].get("running") is not False or stopped["facts"].get("pid") != 0:
            _fail("SUPERVISOR_CONTAINER_STOP_UNCONFIRMED")
        resource["final"] = {"running": False, "pid": 0, "status": "exited", "exit_code": stopped["facts"]["exit_code"],
                             "original_processes": ended, "listener_absent": listener_absent, "observed_at": utcnow()}
        self.save()
        if remove:
            self.cleanup_remaining()
            self.backend.remove_owned(handle)
            resource["final"]["status"] = "removed"
            resource["final"]["observed_at"] = utcnow()
            self.save()

    def original(self, command):
        cwd = self.project["startup"]["cwd"]
        script = "/source/" + ((cwd + "/") if cwd != "." else "") + command["script"]
        return [self.env["python"], "-B", script, *command["argv"]]

    def run_original(self, key, role, command, timeout, *, authorized_action=None):
        resource = self.launch(key, role, command, timeout=timeout, authorized_action=authorized_action)
        if role == "pytest":
            self.pytest_resource = resource
        result = self.wait_file(Path(resource["output"]) / "execution.json", timeout + 1)
        if result.get("argv_sha256") != digest(command):
            _fail("SUPERVISOR_ORIGINAL_COMMAND_CHANGED")
        if role == "pytest":
            self.wait_file(Path(resource["output"]) / "parser-observation.json", 5)
        self.stop_resource(resource)
        return resource, result

    # 普通响应和具名schema动作分别固定上限，逐次动作／序号绑定原捕获字节，绝不按URL自行扩大预算。
    def http(self, key, request):
        action = self.action(key)
        purpose = "http_response"
        if key == "schema":
            contract = self.project.get("contract", {})
            operation = contract.get("operation", {})
            if (self.m["entry"] != "openapi" or action["kind"] != "schema"
                    or request["method"] != "GET" or request["path"] != contract.get("schema_path")
                    or request.get("query", {}) != contract.get("schema_query", {})
                    or request["identity_ref"] != operation.get("identity_ref")
                    or request.get("headers") != {"Accept": contract.get("document_media_type")}
                    or request.get("body") is not None):
                _fail("SUPERVISOR_SCHEMA_ACTION_BINDING_INVALID")
            purpose = "schema_document"
        self.journal["sequence"] += 1
        sequence = self.journal["sequence"]
        self.save()
        command = {"schema": "d4-http-command/v1", "kind": "http", "purpose": purpose, "sequence": sequence,
            "operation_id": self.m["operation_id"], "action_id": action["action_id"], "port": self.env["port"],
            "method": request["method"], "path": request["path"], "query": request.get("query", {}),
            "json_body": request.get("body"), "identity_ref": request["identity_ref"],
            "credential": self.credential(request["identity_ref"]), "headers": request.get("headers", self.project["http_headers"]),
            "timeout_seconds": request.get("timeout", self.project["startup"]["timeouts"]["request_seconds"])}
        output = Path(self.helper["output"])
        self.check_live()
        write_json(output / "commands" / f"{sequence:04d}.json", command)
        result_dir = output / "responses" / f"{sequence:04d}"
        try:
            self.wait_file(result_dir / "done.json", command["timeout_seconds"] + 2)
        finally:
            self.collect_http_files(result_dir, key, action["action_id"], sequence)
        meta, response = read_json(result_dir / "meta.json"), read_json(result_dir / "response.json")
        if meta.get("operation_id") != self.m["operation_id"] or meta.get("action_id") != action["action_id"] or meta.get("sequence") != sequence:
            _fail("SUPERVISOR_HTTP_CAPTURE_BINDING_MISMATCH")
        self.http_started.add(key)
        body_limit = MAX_SCHEMA_DOCUMENT_BYTES if purpose == "schema_document" else MAX_FILE_BYTES
        raw = read_bytes(result_dir / "wire.body", limit=body_limit) if response.get("body_available") is True else None
        if raw is not None and hashlib.sha256(raw).hexdigest() != response.get("body_sha256"):
            _fail("SUPERVISOR_HTTP_BODY_CHANGED")
        stored_digest = read_bytes(result_dir / "body.sha256", limit=128).decode("ascii").strip()
        if stored_digest != (response.get("body_sha256") or ""):
            _fail("SUPERVISOR_HTTP_BODY_DIGEST_FILE_CHANGED")
        self.response_bodies.append({"step_id": key, "body_sha256": response.get("body_sha256"), "body_complete": response.get("body_complete")})
        return {"meta": meta, "response": response, "raw": raw, "sequence": sequence}

    def collect_http_files(self, folder, key, action_id, sequence):
        files = [folder / name for name in ("request.json", "response.json", "body.sha256", "meta.json")]
        if all(path.exists() for path in files):
            meta = read_json(folder / "meta.json")
            if meta.get("operation_id") != self.m["operation_id"] or meta.get("action_id") != action_id or meta.get("sequence") != sequence:
                _fail("SUPERVISOR_HTTP_CAPTURE_BINDING_MISMATCH")
            for path in files:
                self.intake_files[self.m["task_id"] + "/" + key + "/" + path.name] = path

    # 解析事实须逐字段匹配operation、action、序号和输入摘要，不凭解析器自报标签取代原件。
    def parser_command(self, kind, action_id, inputs, **parameters):
        self.journal["sequence"] += 1
        sequence = self.journal["sequence"]
        self.save()
        output = Path(self.helper["output"])
        command = {"kind": kind, "operation_id": self.m["operation_id"], "sequence": sequence,
                   "port": self.env["port"], "action_id": action_id, **parameters}
        write_json(output / "commands" / f"{sequence:04d}.json", command)
        folder = output / "responses" / f"{sequence:04d}"
        self.wait_file(folder / "done.json", 5)
        fact = read_json(folder / "parser.json")
        if (type(fact) is not dict or set(fact) != {"schema", "operation_id", "action_id", "sequence", "kind", "inputs", "error", "result"}
                or fact["schema"] != "d4-parser-fact/v1" or fact["operation_id"] != self.m["operation_id"]
                or fact["action_id"] != action_id or fact["sequence"] != sequence or fact["kind"] != kind
                or fact["inputs"] != inputs):
            _fail("SUPERVISOR_PARSER_BINDING_MISMATCH")
        if fact["error"] is not None:
            code = fact["error"].get("code") if type(fact["error"]) is dict else None
            _fail(code if type(code) is str and _ERROR.fullmatch(code) else "SUPERVISOR_ISOLATED_PARSER_ERROR")
        return fact["result"]

    def listener_probe(self):
        self.cleanup_remaining()
        if self.helper is None:
            _fail("SUPERVISOR_LISTENER_PROBE_UNAVAILABLE")
        self.journal["sequence"] += 1
        sequence = self.journal["sequence"]
        self.save()
        self.cleanup_remaining()
        output = Path(self.helper["output"])
        command = {"kind": "listener", "operation_id": self.m["operation_id"], "sequence": sequence, "port": self.env["port"]}
        write_json(output / "commands" / f"{sequence:04d}.json", command)
        folder = output / "responses" / f"{sequence:04d}"
        self.wait_file(folder / "done.json", self.env["cleanup_timeout_seconds"], management=True)
        fact = read_json(folder / "listener.json")
        if (fact.get("port") != self.env["port"] or type(fact.get("listener_absent")) is not bool
                or type(fact.get("listeners")) is not list or fact["listener_absent"] != (not fact["listeners"])):
            _fail("SUPERVISOR_LISTENER_FACT_INVALID")
        return fact

    def check_row(self, name, unit, target, expected, actual, observation, source, *, started=True):
        self.checks.append({"name": name, "unit": unit, "target": target, "expected": expected, "actual": actual,
                            "observation": observation, "source": source, "started": started})

    # JUnit阶段记录只展开有界子集，全记录留原XML；跳过／异常和执行器收尾不混算。
    def pytest(self):
        selected = self.project["startup"]["pytest"]
        # The action UUID determines the original XML path after authorization.
        action = self.action("pytest")
        output = "/run-work/actions/" + action["action_id"]
        command = [self.env["python"], "-B", "-m", "pytest", "-o", "addopts=", "-o", "junit_family=xunit2", "-p", "no:cacheprovider",
                   "--junitxml=" + output + "/junit.xml"]
        for plugin in selected["plugins"]:
            command.extend(["-p", "pytest_django.plugin" if plugin == "django" else plugin])
        command.extend(selected["paths"])
        try:
            resource, result = self.run_original("pytest", "pytest", command, selected["timeout_seconds"], authorized_action=action)
        finally:
            self.collect_pytest_files()
        folder = Path(resource["output"])
        raw = read_bytes(folder / "junit.xml", limit=MAX_FILE_BYTES) if (folder / "junit.xml").exists() else None
        parsed = read_json(folder / "parser-observation.json")
        if (type(parsed) is not dict or set(parsed) != {"schema", "execution_sha256", "junit_sha256", "error", "observation"}
                or parsed["schema"] != "d4-pytest-parser/v1"
                or parsed["execution_sha256"] != hashlib.sha256(read_bytes(folder / "execution.json", limit=MAX_FILE_BYTES)).hexdigest()
                or parsed["junit_sha256"] != (hashlib.sha256(raw).hexdigest() if raw is not None else None)):
            _fail("SUPERVISOR_JUNIT_PARSER_BINDING_MISMATCH")
        if parsed["error"] is not None:
            _fail("SUPERVISOR_ISOLATED_JUNIT_PARSER_ERROR")
        observed = parsed["observation"]
        if (type(observed) is not dict or type(observed.get("tool_status")) is not str
                or type(observed.get("limitations")) is not list
                or observed.get("observation") not in {"观察一致", "观察不一致", "错误", "未执行"}):
            _fail("SUPERVISOR_JUNIT_PARSER_SHAPE_INVALID")
        self.pytest_observed = observed
        records = (observed.get("junit") or {}).get("records", [])
        source = {"ref": self.project["startup"]["snapshot"]["source_ref"], "sha256": self.m["source_tree_sha256"], "locator": ";".join(selected["paths"])}
        for record in records[:256]:
            self.check_row(record["name"], "JUnit记录", record.get("classname"), "pytest 原用例的记录状态", record["outcome"], record["observation"], source, started=record["outcome"] != "skipped")
        if not records:
            self.check_row("pytest 采集", "节点", selected["paths"], "所选节点产生可核对的原始 JUnit 记录", observed["tool_status"], "错误", source)
        if len(records) > 256:
            self.gaps.append("报告仅展开前256条JUnit记录；全部原记录仍在不可变junit.xml，不冒充唯一用例数")
        self.gaps.extend(observed["limitations"])
        normal = {"observed_consistent", "test_failures", "test_errors", "all_skipped"}
        if observed["tool_status"] not in normal:
            _fail("PYTEST_" + observed["tool_status"].upper())

    def collect_pytest_files(self):
        resource = getattr(self, "pytest_resource", None)
        if resource is not None:
            folder = Path(resource["output"])
            for filename in ("stdout.log", "stderr.log", "execution.json", "junit.xml"):
                if (folder / filename).exists():
                    self.intake_files[self.m["task_id"] + "/pytest/" + filename] = folder / filename

    # 初始化、就绪、契约或流程按冻结动作串行；前置不一致的流程步骤保留未执行，不补响应。
    def http_entries(self):
        startup = self.project["startup"]
        for index, command in enumerate(startup["initialize"], 1):
            _resource, result = self.run_original(f"init-{index:02d}", "initialize", self.original(command), startup["timeouts"]["run_seconds"])
            if result["exit_reason"] != "exited" or result["exit_code"] != 0:
                _fail("SUPERVISOR_INITIALIZATION_FAILED")
        self.sut = self.launch("start-sut", "sut", self.original(startup["serve"]))
        self.helper = self.launch("start-driver", "helper")
        ready = startup["readiness"]
        for index in range(1, ready["attempts"] + 1):
            result = self.http(f"readiness-{index:02d}", {"method": "GET", "path": ready["path"], "identity_ref": ready["identity_ref"], "timeout": ready["timeout_seconds"]})
            if result["meta"]["error"] is None and result["response"]["status"] == ready["status"]:
                break
            if index == ready["attempts"]:
                _fail("SUPERVISOR_READINESS_FAILED")
            time.sleep(ready["interval_seconds"])
        listener = self.listener_probe()
        if listener["listener_absent"] or any(item["address_hex"] not in {"0100007F", "00000000000000000000000001000000"} for item in listener["listeners"]):
            _fail("SUPERVISOR_LOOPBACK_LISTENER_MISMATCH")
        self.sut["initial"]["listener"] = {"host": "127.0.0.1", "port": self.env["port"]}
        self.save()
        if self.m["entry"] == "openapi":
            contract = self.project["contract"]
            operation = contract["operation"]
            schema = self.http("schema", {"method": "GET", "path": contract["schema_path"], "query": contract.get("schema_query", {}), "identity_ref": operation["identity_ref"], "headers": {"Accept": contract["document_media_type"]}})
            if schema["meta"]["error"] or schema["response"]["status"] != 200 or schema["raw"] is None:
                _fail("SUPERVISOR_CONTRACT_SOURCE_UNAVAILABLE")
            source = self.folder / ("contract-source.json" if contract["document_media_type"] == "application/json" else "contract-source.yaml")
            source.write_bytes(schema["raw"])
            self.intake_files[self.m["task_id"] + "/contract/source." + ("json" if source.suffix == ".json" else "yaml")] = source
            schema_action = next(item for item in self.journal["actions"] if item["key"] == "schema")
            source_binding = {"sequence": schema["sequence"], "body_sha256": schema["response"]["body_sha256"]}
            self.parser_command("contract_compile", schema_action["action_id"], [source_binding],
                source_sequence=schema["sequence"], media_type=contract["document_media_type"],
                method=operation["method"], path_template=operation["path_template"])
            self.oas_supported = True
            actual = self.http("contract", {"method": operation["method"], "path": operation["path"], "identity_ref": operation["identity_ref"]})
            if actual["meta"]["error"] or actual["raw"] is None:
                _fail("SUPERVISOR_CONTRACT_RESPONSE_UNAVAILABLE")
            contract_action = next(item for item in self.journal["actions"] if item["key"] == "contract")
            observation = self.parser_command("contract_compare", contract_action["action_id"],
                [source_binding, {"sequence": actual["sequence"], "body_sha256": actual["response"]["body_sha256"]}],
                response_sequence=actual["sequence"], expected_status=operation["expected_status"])
            if (type(observation) is not dict or observation.get("observation") not in {"观察一致", "观察不一致", "错误", "未执行"}
                    or type(observation.get("issues")) is not list or type(observation.get("coverage_gaps")) is not list):
                _fail("SUPERVISOR_OPENAPI_PARSER_SHAPE_INVALID")
            self.check_row("OpenAPI 响应", "契约操作", operation["method"] + " " + operation["path"],
                {"status": operation["expected_status"], "contract": "所选原生3.0.3响应闭包"},
                {"status": actual["response"]["status"], "comparison": observation["issues"] or "状态及已声明约束一致"}, observation["observation"], operation["source"])
            self.gaps.extend(observation["coverage_gaps"])
        else:
            prior = {}
            for step in self.project["compiled_flow"]["steps"]:
                try:
                    request = resolve_step(self.project["compiled_flow"], step["step_id"], prior, self.project["data"], run_id=self.m["run_id"])
                except Exception:
                    self.check_row(step["step_id"], "流程步骤", step["method"], step["expect"], "前置观察未一致或引用不可用", "未执行", step["source"], started=False)
                    prior[step["step_id"]] = {"observation": "未执行"}
                    continue
                actual = self.http("step-" + step["step_id"], request)
                body = None
                try:
                    if actual["meta"]["error"] is not None or actual["raw"] is None:
                        raise ValueError()
                    action = next(item for item in self.journal["actions"] if item["key"] == "step-" + step["step_id"])
                    parsed = self.parser_command("flow_observe", action["action_id"],
                        [{"sequence": actual["sequence"], "body_sha256": actual["response"]["body_sha256"]}],
                        response_sequence=actual["sequence"], expectation=request["expect"], data=self.project["data"])
                    if type(parsed) is not dict or set(parsed) != {"json_body", "status_code", "comparison"} or parsed["status_code"] != actual["response"]["status"]:
                        _fail("SUPERVISOR_FLOW_PARSER_SHAPE_INVALID")
                    body, observation = parsed["json_body"], parsed["comparison"]
                    if type(observation) is not dict or observation.get("observation") not in {"观察一致", "观察不一致", "错误", "未执行"}:
                        _fail("SUPERVISOR_FLOW_PARSER_SHAPE_INVALID")
                except Exception:
                    observation = {"observation": "错误", "issues": ["HTTP或JSON采集不可用"]}
                prior[step["step_id"]] = {"observation": observation["observation"], "status_code": actual["response"]["status"], "json_body": body}
                self.check_row(step["step_id"], "流程步骤", step["method"] + " " + request["path"], request["expect"], observation, observation["observation"], step["source"])
        self.gaps.append("readiness仅为入场条件，不计正式检查；未执行其他API、并发、安全扫描或完整上游测试")

    # 一个总收尾窗口中先停业务域，再在原netns核监听，最后停helper并移除原SUT；任一不明保留责任。
    def cleanup(self):
        if self.cleanup_deadline is None:
            self.cleanup_deadline = time.monotonic() + self.env["cleanup_total_seconds"]
        self.backend.set_cleanup_deadline(self.cleanup_deadline)
        attempts, confirmed = [], True
        if self.cancel_id is not None and self.journal["started_at"] is not None:
            try:
                self.cleanup_remaining()
                self.signed_progress("stop_accepted")
            except Exception:
                self.stop_unknown = True
        for resource in reversed(self.resources):
            if resource is self.helper:
                continue
            try:
                self.stop_resource(resource, listener_absent=resource is not self.sut, remove=resource is not self.sut)
                attempts.append({"at": utcnow(), "source": "supervisor_os_observation", "container_id": resource["handle"]["container_id"], "confirmed": True, "observation": resource["final"]})
            except Exception as exc:
                confirmed = False
                attempts.append({"at": utcnow(), "source": "supervisor_os_observation", "container_id": resource["handle"]["container_id"], "confirmed": False, "error": getattr(exc, "code", "SUPERVISOR_STOP_UNKNOWN")})
        if self.sut is not None and self.helper is not None:
            try:
                self.cleanup_remaining()
                fact = self.listener_probe()
                if fact["listener_absent"] is not True or self.sut["final"] is None:
                    _fail("SUPERVISOR_LISTENER_STILL_PRESENT")
                self.sut["final"]["listener_absent"] = True
                attempts.append({"at": utcnow(), "source": "supervisor_original_netns", "confirmed": True, "observation": fact})
            except Exception as exc:
                confirmed = False
                attempts.append({"at": utcnow(), "source": "supervisor_original_netns", "confirmed": False, "error": getattr(exc, "code", "SUPERVISOR_LISTENER_UNKNOWN")})
        elif self.sut is not None:
            confirmed = False
        if self.helper is not None:
            try:
                self.stop_resource(self.helper)
                attempts.append({"at": utcnow(), "source": "supervisor_os_observation", "confirmed": True, "observation": self.helper["final"]})
            except Exception as exc:
                confirmed = False
                attempts.append({"at": utcnow(), "source": "supervisor_os_observation", "confirmed": False, "error": getattr(exc, "code", "SUPERVISOR_HELPER_STOP_UNKNOWN")})
        if self.sut is not None and self.sut["final"] is not None and self.sut["final"]["status"] != "removed":
            try:
                self.stop_resource(self.sut)
                attempts.append({"at": utcnow(), "source": "supervisor_owned_container", "confirmed": True,
                                 "observation": {"container_id": self.sut["handle"]["container_id"], "removed": True}})
            except Exception as exc:
                confirmed = False
                attempts.append({"at": utcnow(), "source": "supervisor_owned_container", "confirmed": False,
                                 "error": getattr(exc, "code", "SUPERVISOR_REMOVE_UNKNOWN")})
        if any(item["create_attempted"] and not any(resource["action_id"] == item["action_id"] for resource in self.resources) for item in self.journal["dispatches"]):
            confirmed = False
            attempts.append({"at": utcnow(), "source": "supervisor_journal", "confirmed": False, "observation": {"create_dispatch_unresolved": True}})
        if not self.resources and not self.journal["dispatches"]:
            attempts.append({"at": utcnow(), "source": "supervisor_journal", "confirmed": True, "observation": {"process_created": False}})
        try:
            self.cleanup_remaining()
        except SupervisorError:
            confirmed = False
            attempts.append({"at": utcnow(), "source": "supervisor_cleanup_deadline", "confirmed": False,
                             "error": "SUPERVISOR_CLEANUP_DEADLINE_EXCEEDED"})
        attempts = deepcopy(self.stop_attempts) + attempts
        attempts.append({"at": utcnow(), "source": "supervisor_aggregate", "confirmed": confirmed,
                         "observation": {"owned_resources": len(self.resources), "os_and_original_namespace_checked": confirmed}})
        if not self.resources and not self.journal["dispatches"] and confirmed:
            attempts[-1] = {"at": utcnow(), "source": "supervisor_journal", "confirmed": True, "observation": {"process_created": False}}
        descriptions = {"supervisor_os_observation": "停止自有容器并核验原进程与cgroup",
                        "supervisor_original_netns": "检查原网络命名空间的冻结端口监听",
                        "supervisor_owned_container": "移除已停止的自有容器",
                        "supervisor_journal": "核对原operation派发日志",
                        "supervisor_stop_diagnostic": "记录停止调用和daemon状态；原PID及cgroup另行核验",
                        "supervisor_cleanup_deadline": "最终清理总期限耗尽；保留未知责任",
                        "supervisor_aggregate": "汇总实际停止及监听复核事实"}
        for attempt in attempts:
            attempt["resource"] = attempt.get("container_id", "operation:" + self.m["operation_id"])
            attempt["action"] = descriptions[attempt["source"]]
        return {"attempts": attempts, "confirmed": confirmed}

    # 原件逐份按入口预算封存，缺pytest日志的占位明确不可当真实空输出，覆盖分母仍保留未知。
    def intake(self, error):
        self.collect_pytest_files()
        coverage = {"source_ref": "manifest:" + digest(self.m), "nodes": {"planned": 1, "started": int(self.journal["started_at"] is not None), "implemented": 3},
            "pytest": {"records": None, "failures": None, "errors": None, "skipped": None},
            "oas": {"registered": 1 if self.m["entry"] == "openapi" else 0, "selected": 1 if self.m["entry"] == "openapi" else 0,
                    "supported": int(getattr(self, "oas_supported", False)), "executed": int("contract" in self.http_started)},
            "flow": {"planned": len(self.project["compiled_flow"]["steps"]) if self.m["entry"] == "flow" else 0,
                     "started": sum(item["unit"] == "流程步骤" and item["started"] for item in self.checks),
                     "blocked": sum(item["unit"] == "流程步骤" and not item["started"] for item in self.checks)}}
        observed = getattr(self, "pytest_observed", None)
        if observed and observed.get("junit"):
            counts = observed["junit"]["counts"]
            coverage["pytest"] = {"records": counts["records"], "failures": counts["failed"], "errors": counts["errors"], "skipped": counts["skipped"]}
        if self.m["entry"] == "pytest":
            self.gaps.append("工具退出/JUnit来自本Run受限域，不构成抵抗恶意测试代码伪造自身输出的真实性认证；无独立质量/安全判定")
            prefix = self.m["task_id"] + "/pytest/"
            availability = {name: prefix + name in self.intake_files for name in ("stdout.log", "stderr.log")}
            for filename in ("stdout.log", "stderr.log"):
                if prefix + filename not in self.intake_files:
                    self.intake_files[prefix + filename] = b""
            if prefix + "execution.json" not in self.intake_files:
                self.intake_files[prefix + "execution.json"] = canonical({"schema": "d4-command-result/v1", "exit_code": None,
                    "exit_reason": "worker_result_unavailable", "stdout_available": availability["stdout.log"],
                    "stderr_available": availability["stderr.log"], "stdout_complete": False, "stderr_complete": False, "supervisor_error": error})
                self.gaps.append("pytest原进程回执/XML或日志未完整采集；空日志占位明确不可当成真实空输出")
        observation = {"schema": "d4-observation/v1", "operation_id": self.m["operation_id"], "entry": self.m["entry"],
            "coverage": coverage, "checks": self.checks, "gaps": self.gaps or ["仅运行登记的最小入口；不覆盖其他业务、完整测试、安全或独立复核"],
            "response_bodies": self.response_bodies, "error": error}
        self.intake_files[self.m["task_id"] + "/observation.json"] = canonical(observation) + b"\n"
        root = self.owner.roots["intake_root"] / self.m["scope_id"] / self.m["run_id"] / self.m["operation_id"]
        if len(self.intake_files) > 128:
            _fail("SUPERVISOR_INTAKE_FILE_COUNT_LIMIT")
        root.mkdir(parents=True, exist_ok=False, mode=0o700)
        entries, total = [], 0
        # This temporary time validates only the namespace used to derive the
        # per-file limit. The receipt's actual finished/received time remains
        # generated after intake has completed, as before.
        limit_subject = evidence_subject(self.m | {"received_at": utcnow()})
        for relative, source in sorted(self.intake_files.items()):
            limit = evidence_file_limit(self.m["entry"], limit_subject, relative)
            raw = read_bytes(source, limit=limit) if isinstance(source, Path) else source
            if len(raw) > limit:
                _fail("SUPERVISOR_INTAKE_FILE_LIMIT")
            total += len(raw)
            if total > 8 * 1024 * 1024:
                _fail("SUPERVISOR_INTAKE_TOTAL_LIMIT")
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with path.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            entries.append({"path": relative, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        return {"files": entries}

    # 方法运行、实际清理、采集及签名回报分开；unknown或投递失败保留原journal，不冒充已提交Observation。
    def run(self):
        status, error = "finished", None
        monitor = threading.Thread(target=self.monitor, daemon=True)
        monitor.start()
        try:
            self.journal["phase"] = "running"
            self.save()
            if self.m["entry"] == "pytest":
                self.pytest()
            else:
                self.http_entries()
        except Exception as exc:
            code = getattr(exc, "code", None)
            error = code if type(code) is str and _ERROR.fullmatch(code) else "SUPERVISOR_EXECUTION_OR_COLLECTION_ERROR"
            status = "unknown" if isinstance(exc, DockerUnknown) or self.stop_unknown else "failed"
            if self.stop_event.is_set():
                error = self.stop_reason or error
        finally:
            try:
                cleanup = self.cleanup()
            except Exception as exc:
                cleanup = {"attempts": [{"at": utcnow(), "source": "supervisor_cleanup_error", "confirmed": False,
                                         "error": getattr(exc, "code", "SUPERVISOR_STOP_UNKNOWN")}], "confirmed": False}
            self.done.set()
            monitor.join(timeout=2)
            try:
                self.poll_once()
            except Exception:
                self.stop_unknown = True
            if self.stop_event.is_set() and status != "unknown":
                status, error = "failed", self.stop_reason or "SUPERVISOR_CANCELLED"
            if cleanup["confirmed"] is not True or self.stop_unknown:
                status, error = "unknown", error or "SUPERVISOR_STOP_UNCONFIRMED"
            try:
                intake = self.intake(error)
                finished = utcnow()
                resources = [{"action_key": resource["action_key"], "action_id": resource["action_id"],
                    "container_id": resource["handle"]["container_id"], "created_at": resource["handle"]["created_at"],
                    "image_id": resource["handle"]["binding"]["image_id"], "initial": resource["initial"], "final": resource["final"]} for resource in self.resources]
                body = self.common() | {"schema": "d4-supervisor-receipt/v1", "status": status, "error": error,
                    "started_at": self.journal["started_at"], "finished_at": finished, "received_at": finished,
                    "actions": self.journal["actions"], "resources": resources, "cleanup": cleanup, "intake": intake,
                    "cancel_id": self.cancel_id, "cancellation_seq": self.cancel_seq}
                envelope = sign(body, self.owner.settings["receipt_private_key"])
                if len(canonical(envelope)) > 256 * 1024:
                    _fail("SUPERVISOR_RECEIPT_LIMIT")
                write_json(self.folder / "receipt.json", envelope)
                self.journal["phase"] = "receipted"
                self.save()
                self.owner.control("/supervisor/receipt", {"envelope": envelope})
            except Exception as exc:
                write_json(self.folder / "delivery_error.json", {"at": utcnow(), "error": getattr(exc, "code", "SUPERVISOR_RECEIPT_DELIVERY_UNKNOWN")})


def create_app(settings):
    supervisor = Supervisor(settings)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.supervisor = supervisor
    def authenticated(request):
        if request.scope.get("tls_fingerprint") not in settings["allowed_control_fingerprints"]:
            _fail("SUPERVISOR_CALLER_DENIED")
    @app.exception_handler(SupervisorError)
    async def rejected(_request, exc):
        return JSONResponse(status_code=409, content={"ok": False, "error": exc.code})
    @app.post("/dispatch")
    async def dispatch(request: Request):
        authenticated(request)
        body = await request.json()
        if type(body) is not dict or set(body) != {"manifest", "token"}:
            _fail("SUPERVISOR_DISPATCH_INVALID")
        return await asyncio.to_thread(supervisor.dispatch, body["manifest"], body["token"])
    @app.post("/inspect")
    async def inspect(request: Request):
        authenticated(request)
        body = await request.json()
        if type(body) is not dict or set(body) != {"operation_id"}:
            _fail("SUPERVISOR_INSPECT_INVALID")
        return supervisor.inspect(body["operation_id"])
    @app.post("/shutdown")
    async def shutdown(request: Request):
        authenticated(request)
        if any(thread.is_alive() for thread in supervisor.threads.values()):
            _fail("SUPERVISOR_ACTIVE_OPERATION")
        for folder in supervisor.roots["journal_root"].iterdir():
            if folder.is_dir():
                old = supervisor.inspect(folder.name)
                if old.get("envelope", {}).get("body", {}).get("cleanup", {}).get("confirmed") is not True:
                    _fail("SUPERVISOR_UNRESOLVED_RESOURCE")
        callback = getattr(app.state, "shutdown_callback", None)
        if callback is None:
            _fail("SUPERVISOR_SHUTDOWN_UNAVAILABLE")
        threading.Timer(.1, callback).start()
        return {"ok": True}
    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", required=True, type=Path)
    args = parser.parse_args(argv)
    settings = read_json(args.settings, limit=256 * 1024)
    if settings.get("host") != "127.0.0.1" or sys.platform != "linux":
        _fail("SUPERVISOR_LINUX_LOOPBACK_ONLY")
    app = create_app(settings)
    serve_mtls(app, settings["host"], settings["port"], settings["cert"], settings["key"], settings["ca"], settings["allowed_control_fingerprints"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
