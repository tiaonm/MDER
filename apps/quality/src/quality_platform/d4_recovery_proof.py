# 已批准的具名created-never-started核清证明；不启动业务，单次普通移除前先耐久领取管理责任。
"""One protected, approved created-but-never-started management case.

This provider has no Control database, business token/Grant key or scheduler.
Its caller holds the original Run commit advisory lock. A durable local claim
precedes daemon access; a repeated/uncertain remove is NEVER dispatched. This
module does not change the normal Docker eight-label or PID validators.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
from copy import deepcopy
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import __version__
from .d2_common import canonical, serve_mtls, sign, utcnow, verify
from .d4_control import BINDINGS, FROZEN
from .d4_docker import CLIResult, DockerBackend, DockerBackendError, PROFILE as DOCKER_PROFILE, run_cli
from .d4_evidence import _read
from .d4_supervisor import validate_environment
from .release import regular_path, verify_release


MODE = "d4-created-never-started-management/v1"
CASE_SCHEMA = "d4-created-never-started-case/v1"
PROOF_SCHEMA = "d4-created-never-started-proof/v1"
PREFIX = "quality-platform.d4."
PREPARATION_KEYS = frozenset(PREFIX + name for name in ("application-image-job", "application-project", "session"))
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
PROOF_FILES = frozenset({"request.json", "approval.json", "manifest.json", "unknown.json", "journal.json",
    "original-image.json", "container-before-id.json", "container-before-name.json", "expected-binding.json",
    "container-pre-remove-id.json", "container-pre-remove-name.json", "remove-dispatch.json", "remove-result.json",
    "container-after-id.json", "container-after-name.json", "operation-inventory.json"})
HEX = re.compile(r"[0-9a-f]{64}\Z")
ZERO_TIME = "0001-01-01T00:00:00Z"


class RecoveryProofError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise RecoveryProofError(code)


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def raw_digest(value):
    return hashlib.sha256(value).hexdigest()


def fields(value, names):
    require(type(value) is dict and set(value) == set(names), "RECOVERY_FIELDS_INVALID")


def decode(raw):
    require(type(raw) is bytes and len(raw) <= MAX_FILE_BYTES, "RECOVERY_FILE_LIMIT")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "RECOVERY_DUPLICATE_KEY")
            result[key] = value
        return result
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        canonical(result)
        return result
    except (ValueError, UnicodeError, RecursionError, TypeError):
        raise RecoveryProofError("RECOVERY_JSON_INVALID") from None


def fsync_dir(path):
    if hasattr(os, "O_DIRECTORY"):
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def write_new(path, raw):
    require(type(raw) is bytes and len(raw) <= MAX_FILE_BYTES, "RECOVERY_FILE_LIMIT")
    with path.open("xb") as stream:
        if hasattr(os, "fchmod"):
            os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fsync_dir(path.parent)


# 请求固定原Run、unknown摘要及CAS版本，不能用HTTP参数选择另一个资源。
def validate_request(value, case):
    fields(value, {"run_id", "unknown_digest", "expected_version", "idempotency_key"})
    require(value["run_id"] == case["bindings"]["run_id"] and value["unknown_digest"] == case["original"]["unknown"]["digest"],
        "RECOVERY_CASE_MISMATCH")
    require(type(value["expected_version"]) is int and value["expected_version"] >= 1,
        "RECOVERY_EXPECTED_VERSION_INVALID")
    key = value["idempotency_key"]
    require(type(key) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", key), "RECOVERY_IDEMPOTENCY_INVALID")
    return deepcopy(value)


# 按原冻结pytest实现重建命令及环境，仅原nonce从已核容器读回；不是从容器自报内容生成期望。
def rebuild_binding(case, manifest, journal, container):
    """Rebuild RC2 Operation.pytest/launch arguments; only its nonce is lost.

    The source release is fully verified before this function. No program or
    environment expectation is copied from the container except the disclosed
    single bounded nonce; the expected command then binds its original label.
    """
    action = case["bindings"]["action_id"]
    require(manifest["entry"] == "pytest", "RECOVERY_ONLY_ORIGINAL_PYTEST_CASE")
    fields(journal, {"schema", "operation_id", "manifest_digest", "phase", "actions", "resources", "dispatches", "started_at", "sequence", "stop"})
    require(journal["schema"] == "d4-supervisor-journal/v1" and journal["operation_id"] == manifest["operation_id"]
        and journal["manifest_digest"] == digest(manifest) and journal["started_at"] is None and journal["resources"] == []
        and journal["phase"] == "receipted" and journal["stop"] is None,
        "RECOVERY_ORIGINAL_JOURNAL_NOT_NEVER_STARTED")
    require(journal["actions"] == [{"key": "pytest", "kind": "pytest", "action_id": action}]
        and journal["dispatches"] == [{"key": "pytest", "action_id": action, "create_attempted": True, "start_attempted": False}],
        "RECOVERY_ORIGINAL_DISPATCH_NOT_NEVER_STARTED")
    environment = validate_environment(manifest["environment"], historical=True)
    require(environment["credential_env"]["pytest"] == {}, "RECOVERY_CREDENTIALS_FORBIDDEN")
    selected = manifest["project"]["startup"]["pytest"]
    output = "/run-work/actions/" + action
    original = [environment["python"], "-B", "-m", "pytest", "-o", "addopts=", "-o", "junit_family=xunit2", "-p", "no:cacheprovider", "--junitxml=" + output + "/junit.xml"]
    for plugin in selected["plugins"]:
        original.extend(["-p", "pytest_django.plugin" if plugin == "django" else plugin])
    original.extend(selected["paths"])
    config = container.get("Config", {})
    command = (config.get("Entrypoint") or []) + (config.get("Cmd") or [])
    require(type(command) is list and all(type(part) is str for part in command) and command.count("--nonce") == 1,
        "RECOVERY_ORIGINAL_NONCE_INVALID")
    nonce_at = command.index("--nonce") + 1
    require(nonce_at < len(command) and HEX.fullmatch(command[nonce_at]), "RECOVERY_ORIGINAL_NONCE_INVALID")
    argv = [environment["python"], "-I", "-S", "-B", "/platform/src/quality_platform/d4_worker.py", "exec",
        "--output", output, "--operation-id", manifest["operation_id"], "--action-id", action,
        "--nonce", command[nonce_at], "--seconds", str(selected["timeout_seconds"]), "--port", str(environment["port"]),
        "--command-json", canonical(original).decode("utf-8"), "--parse-junit"]
    require(command == argv, "RECOVERY_ORIGINAL_COMMAND_MISMATCH")
    env = environment["base_env"] | environment["role_env"]["pytest"] | {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    source = case["original_supervisor"]["source_root"]
    require(source == manifest["source_root"], "RECOVERY_SOURCE_ROOT_MISMATCH")
    work = str(Path(case["original_supervisor"]["runs_root"]) / manifest["run_id"] / manifest["operation_id"] / "workspace")
    mounts = sorted([{"source": source, "target": "/source", "readonly": True},
        {"source": case["source_release"]["platform_root"], "target": "/platform", "readonly": True},
        {"source": work, "target": "/run-work", "readonly": False}], key=lambda item: item["target"])
    startup = manifest["project"]["startup"]
    limits = environment["limits"]
    return {"profile": DOCKER_PROFILE, **{key: manifest[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")},
        "action_id": action, "role": "worker", "image_ref": environment["image_digest"], "image_id": case["container"]["image_id"],
        "command_sha256": digest(argv), "environment_sha256": digest(env), "cwd": "/source" + ("/" + startup["cwd"] if startup["cwd"] != "." else ""),
        "mounts": mounts, "memory_bytes": limits["memory_bytes"], "nano_cpus": int(Decimal(limits["cpus"]) * 1000000000),
        "pids_limit": limits["pids_limit"], "network": "none", "network_target": None}


# 原镜像／执行标签、零启动时间、无原netns及完整配置均核真；只在副本剥离已核继承标签，不改daemon或普通验证器。
def verify_created(case, binding, image, payload):
    """Strip only precisely verified inherited preparation labels in a copy.

    Normal DockerBackend._verify is reused without modifying its implementation
    or the actual daemon payload. A single extra execution prefix still fails.
    """
    require(image.get("Id") == case["container"]["image_id"] == binding["image_id"], "RECOVERY_ORIGINAL_IMAGE_MISMATCH")
    labels = (image.get("Config") or {}).get("Labels")
    require(type(labels) is dict and all(type(key) is str and type(value) is str for key, value in labels.items()), "RECOVERY_IMAGE_LABELS_INVALID")
    preparation = {key: value for key, value in labels.items() if key.startswith(PREFIX)}
    require(set(preparation) == PREPARATION_KEYS, "RECOVERY_PREPARATION_LABELS_MISMATCH")
    container_labels = (payload.get("Config") or {}).get("Labels")
    require(type(container_labels) is dict and all(type(key) is str and type(value) is str for key, value in container_labels.items()), "RECOVERY_CONTAINER_LABELS_INVALID")
    execution = DockerBackend._labels(binding)
    require(not set(execution) & set(preparation) and {key: value for key, value in container_labels.items() if key.startswith(PREFIX)} == execution | preparation,
        "RECOVERY_EXECUTION_LABELS_MISMATCH")
    require(payload.get("RestartCount") == 0 and type(payload.get("RestartCount")) is int, "RECOVERY_RESTARTED_OR_STATE_UNKNOWN")
    state = payload.get("State")
    require(type(state) is dict and state.get("Status") == "created" and state.get("Running") is False and type(state.get("Pid")) is int
        and state["Pid"] == 0 and state.get("StartedAt") == ZERO_TIME and state.get("FinishedAt") == ZERO_TIME
        and state.get("Restarting") is False and state.get("Paused") is False and state.get("OOMKilled") is False
        and state.get("Dead") is False and state.get("Error") in ("", None), "RECOVERY_NOT_NEVER_STARTED")
    network = payload.get("NetworkSettings")
    require(type(network) is dict and all(network.get(key) == "" for key in ("SandboxID", "SandboxKey"))
        and ("EndpointID" not in network or network["EndpointID"] == "") and not network.get("Ports"), "RECOVERY_ORIGINAL_NETWORK_NAMESPACE_PRESENT")
    networks = network.get("Networks")
    require(type(networks) is dict and set(networks) == {"none"} and type(networks["none"]) is dict,
        "RECOVERY_ORIGINAL_NETWORK_NAMESPACE_PRESENT")
    endpoint = networks["none"]
    require(all(endpoint.get(key) == "" for key in ("NetworkID", "EndpointID", "IPAddress", "Gateway", "IPv6Gateway", "GlobalIPv6Address", "MacAddress"))
        and all(endpoint.get(key) == 0 for key in ("IPPrefixLen", "GlobalIPv6PrefixLen"))
        and all(endpoint.get(key) in (None, []) for key in ("Aliases", "Links", "DNSNames")), "RECOVERY_ORIGINAL_NETWORK_NAMESPACE_PRESENT")
    handle = {"schema": "d4-docker-handle/v1", **{key: case["container"][key] for key in ("container_id", "name", "created_at")},
        "binding": binding, "spec_sha256": digest(binding)}
    check = deepcopy(payload)
    for key in preparation:
        del check["Config"]["Labels"][key]
    # _verify only needs these bound IDs; bypassing __init__ here grants no
    # authority, creates no backend and issues no command.
    verifier = object.__new__(DockerBackend)
    for key in ("workspace_id", "scope_id", "run_id"):
        setattr(verifier, key, binding[key])
    DockerBackend._verify(verifier, handle, check)
    return handle


# 仅将顶层Mounts完整项作无序比较，不去重、不归一其他数组、不重写原inspect原件。
def same_original_inspect(left, right):
    """Ignore only top-level Mounts order, retaining every item and field.

    Both inputs must independently pass verify_created before comparison.
    Canonical sorting does not deduplicate mounts or normalize any other array;
    the recorded daemon payloads are never rewritten.
    """
    compared = []
    for payload in (left, right):
        require(type(payload) is dict and type(payload.get("Mounts")) is list
            and all(type(item) is dict for item in payload["Mounts"]), "RECOVERY_MOUNT_COMPARE_INVALID")
        value = deepcopy(payload)
        value["Mounts"] = sorted(value["Mounts"], key=canonical)
        compared.append(canonical(value))
    return compared[0] == compared[1]


class RecoveryProof:
    # 管理版本与原执行版本分离，批准、原始事实及发布摘要先绑定；不持Control DB或Grant签发权。
    def __init__(self, settings, *, runner=None, release_verifier=verify_release):
        fields(settings, {"mode", "owned_root", "case_path", "case_sha256", "platform_root", "baseline_path", "proof_root", "docker_config_dir",
            "receipt_private_key", "receipt_public_key", "allowed_control_fingerprints", "host", "port", "cert", "key", "ca", "cli_timeout_seconds"})
        require(settings["mode"] == MODE and settings["host"] == "127.0.0.1" and settings["port"] == 18556
            and type(settings["port"]) is int and settings["cli_timeout_seconds"] == 10, "RECOVERY_PROFILE_INVALID")
        fingerprints = settings["allowed_control_fingerprints"]
        require(type(fingerprints) is list and 1 <= len(fingerprints) <= 2 and len(set(fingerprints)) == len(fingerprints)
            and all(type(value) is str and HEX.fullmatch(value) for value in fingerprints), "RECOVERY_PRINCIPALS_INVALID")
        self.settings, self.runner, self.release_verifier = deepcopy(settings), runner or run_cli, release_verifier
        self.root = regular_path(Path(settings["owned_root"]), directory=True)
        require(self.root != Path(self.root.anchor), "RECOVERY_OWNED_ROOT_REQUIRED")
        for key in ("case_path", "platform_root", "baseline_path", "proof_root", "docker_config_dir", "receipt_private_key", "receipt_public_key", "cert", "key", "ca"):
            path = Path(settings[key])
            require(path.is_absolute() and path.is_relative_to(self.root) and ".." not in path.parts, "RECOVERY_PATH_OUTSIDE_ROOT")
            regular_path(path, directory=key in {"platform_root", "proof_root", "docker_config_dir"})
        raw_case = _read(Path(settings["case_path"]), limit=MAX_FILE_BYTES)
        require(raw_digest(raw_case) == settings["case_sha256"], "RECOVERY_CASE_BYTES_CHANGED")
        self.case = decode(raw_case)
        fields(self.case, {"schema", "approval", "source_release", "original", "original_supervisor", "bindings", "container"})
        require(self.case["schema"] == CASE_SCHEMA, "RECOVERY_CASE_SCHEMA_INVALID")
        fields(self.case["approval"], {"path", "sha256"})
        fields(self.case["source_release"], {"platform_root", "baseline_path", "baseline_sha256", "version"})
        fields(self.case["original"], {"manifest", "unknown", "journal"})
        fields(self.case["original_supervisor"], {"runs_root", "source_root"})
        fields(self.case["bindings"], {"workspace_id", "scope_id", "run_id", "operation_id", "action_id"})
        fields(self.case["container"], {"container_id", "name", "created_at", "image_id"})
        for value in self.case["bindings"].values():
            try:
                require(type(value) is str and str(UUID(value)) == value, "RECOVERY_CASE_UUID_INVALID")
            except (ValueError, TypeError, AttributeError):
                raise RecoveryProofError("RECOVERY_CASE_UUID_INVALID") from None
        require(type(self.case["container"]["container_id"]) is str and HEX.fullmatch(self.case["container"]["container_id"])
            and type(self.case["container"]["name"]) is str and re.fullmatch(r"d4-[0-9a-f]{40}", self.case["container"]["name"])
            and type(self.case["container"]["image_id"]) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", self.case["container"]["image_id"]),
            "RECOVERY_CASE_CONTAINER_INVALID")
        for key, names in (("manifest", {"path", "sha256", "digest"}), ("unknown", {"path", "sha256", "digest"}), ("journal", {"path", "sha256"})):
            fields(self.case["original"][key], names)
        source = self.case["source_release"]
        require(source["version"] == "0.4.0rc2" and __version__ != source["version"], "RECOVERY_MANAGEMENT_EXECUTION_VERSION_NOT_SEPARATE")
        self.original_bytes = {name + ".json": self.bound_file(value) for name, value in self.case["original"].items()}
        self.original_bytes["approval.json"] = self.bound_file(self.case["approval"])
        approval = decode(self.original_bytes["approval.json"])
        require(type(approval) is dict and approval.get("schema") == "d4-created-never-started-user-approval/v1"
            and approval.get("run_id") == self.case["bindings"]["run_id"] and approval.get("operation_id") == self.case["bindings"]["operation_id"]
            and type(approval.get("proposal_original_sha256")) is str and HEX.fullmatch(approval["proposal_original_sha256"]),
            "RECOVERY_APPROVAL_BINDING_INVALID")
        self.manifest = decode(self.original_bytes["manifest.json"])
        self.unknown = decode(self.original_bytes["unknown.json"])
        self.journal = decode(self.original_bytes["journal.json"])
        require(digest(self.manifest) == self.case["original"]["manifest"]["digest"]
            and digest(self.unknown) == self.case["original"]["unknown"]["digest"], "RECOVERY_ORIGINAL_DIGEST_MISMATCH")
        body = verify(self.unknown, settings["receipt_public_key"])
        require(body["status"] == "unknown" and body["error"] == "DOCKER_OWNERSHIP_CONFLICT" and body["started_at"] is None
            and body["resources"] == [] and body["cleanup"]["confirmed"] is False
            and body["manifest_digest"] == digest(self.manifest), "RECOVERY_ORIGINAL_UNKNOWN_INVALID")
        require(all(body[key] == self.manifest[key] for key in (*BINDINGS, *FROZEN)), "RECOVERY_ORIGINAL_BINDINGS_MISMATCH")
        require(all(self.manifest[key] == self.case["bindings"][key] for key in ("workspace_id", "scope_id", "run_id", "operation_id"))
            and body["actions"] == [{"key": "pytest", "kind": "pytest", "action_id": self.case["bindings"]["action_id"]}], "RECOVERY_CASE_BINDINGS_MISMATCH")
        require(self.manifest["execution_platform_version"] == source["version"]
            and self.manifest["execution_baseline_sha256"] == source["baseline_sha256"]
            and self.manifest["environment"]["image_digest"] == self.case["container"]["image_id"], "RECOVERY_SOURCE_BINDING_MISMATCH")
        for path in (*self.case["original_supervisor"].values(), source["platform_root"], source["baseline_path"]):
            self.checked_path(path)
        self.original_body = body
        challenge = {"schema": "d4-management-key-binding/v1", "case_sha256": settings["case_sha256"]}
        require(verify(sign(challenge, settings["receipt_private_key"]), settings["receipt_public_key"]) == challenge,
            "RECOVERY_SIGNING_KEY_PAIR_INVALID")
        self.source_baseline = self.check_release(source["platform_root"], source["baseline_path"], source["baseline_sha256"])
        require(self.source_baseline["platform_files_checked"] == 42, "RECOVERY_ORIGINAL_RELEASE_FILE_SET_CHANGED")
        self.management_baseline = self.check_release(settings["platform_root"], settings["baseline_path"])
        require(self.management_baseline["baseline_sha256"] != source["baseline_sha256"], "RECOVERY_MANAGEMENT_BASELINE_NOT_SEPARATE")
        self.folder = Path(settings["proof_root"]) / self.case["bindings"]["operation_id"]
        require(not any(Path(settings["proof_root"]).is_relative_to(Path(value)) or Path(value).is_relative_to(Path(settings["proof_root"]))
            for value in (source["platform_root"], settings["platform_root"], *self.case["original_supervisor"].values())), "RECOVERY_PROOF_ROOT_OVERLAP")
        self.lock = threading.Lock()

    def checked_path(self, value):
        path = Path(value)
        require(path.is_absolute() and path.is_relative_to(self.root) and ".." not in path.parts, "RECOVERY_PATH_OUTSIDE_ROOT")
        return regular_path(path, directory=path.is_dir())

    def bound_file(self, record):
        raw = _read(self.checked_path(record["path"]), limit=MAX_FILE_BYTES)
        require(type(record["sha256"]) is str and HEX.fullmatch(record["sha256"]) and raw_digest(raw) == record["sha256"], "RECOVERY_BOUND_FILE_CHANGED")
        return raw

    def check_release(self, platform, baseline, expected=None):
        platform, baseline = self.checked_path(platform), self.checked_path(baseline)
        require(platform.is_dir() and baseline.is_file() and not baseline.is_relative_to(platform), "RECOVERY_RELEASE_PATH_INVALID")
        result = self.release_verifier(platform, baseline)
        require(expected is None or result["baseline_sha256"] == expected, "RECOVERY_BASELINE_CHANGED")
        return result

    # 证明只准写登记成员且单包有界，排他新文件不覆盖旧管理原件。
    def store(self, name, value, *, raw=False):
        require(name in PROOF_FILES, "RECOVERY_PROOF_PATH_INVALID")
        payload = value if raw else canonical(value) + b"\n"
        total = len(payload) + sum(item.stat().st_size for item in self.folder.iterdir() if item.is_file())
        require(total <= MAX_TOTAL_BYTES, "RECOVERY_PROOF_TOTAL_LIMIT")
        write_new(self.folder / name, payload)

    # 管理CLI结果／超时／截断先留原件，失败保持未知；客户端失败不授权重复移除。
    def cli(self, arguments, filename):
        environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": self.settings["docker_config_dir"], "HOME": "/nonexistent"}
        try:
            result = self.runner(["/usr/bin/docker", *arguments], timeout=10, max_bytes=MAX_FILE_BYTES // 4, environment=environment)
        except Exception:
            self.store(filename, {"schema": "d4-management-cli/v1", "argv": arguments, "at": utcnow(), "unavailable": True})
            raise RecoveryProofError("RECOVERY_DAEMON_DISPATCH_OR_QUERY_UNKNOWN") from None
        require(isinstance(result, CLIResult) and type(result.stdout) is bytes and type(result.stderr) is bytes,
            "RECOVERY_DAEMON_RESULT_INVALID")
        self.store(filename, {"schema": "d4-management-cli/v1", "argv": arguments, "at": utcnow(), "returncode": result.returncode,
            "timed_out": result.timed_out, "truncated": result.truncated, "capture_error": result.capture_error,
            "stdout_b64": base64.b64encode(result.stdout).decode("ascii"), "stderr_b64": base64.b64encode(result.stderr).decode("ascii")})
        require(type(result.returncode) is int and not result.timed_out and not result.truncated and not result.capture_error
            and len(result.stdout) <= MAX_FILE_BYTES // 4 and len(result.stderr) <= MAX_FILE_BYTES // 4, "RECOVERY_DAEMON_DISPATCH_OR_QUERY_UNKNOWN")
        return result

    def inspect(self, identifier, filename, *, image=False, absent=False):
        result = self.cli(["image" if image else "container", "inspect", identifier], filename)
        if absent:
            error = b"No such container: " + identifier.encode("ascii")
            require(result.returncode == 1 and (not result.stdout or result.stdout.strip() == b"[]")
                and result.stderr.strip() in {error, b"Error: " + error, b"Error response from daemon: " + error},
                "RECOVERY_ORIGINAL_ABSENCE_NOT_CONFIRMED")
            return None
        require(result.returncode == 0, "RECOVERY_ORIGINAL_OBJECT_NOT_AVAILABLE")
        value = decode(result.stdout)
        require(type(value) is list and len(value) == 1 and type(value[0]) is dict, "RECOVERY_INSPECT_INVALID")
        return value[0]

    # 只有原请求一致且已存在签名证明才能重放；半途有目录无封套保持未核清，不再派发。
    def replay(self, request):
        original = decode(_read(self.folder / "request.json", limit=MAX_FILE_BYTES))
        require(original == request, "RECOVERY_COMMAND_CONFLICT")
        envelope_path = self.folder / "proof-envelope.json"
        require(envelope_path.exists(), "RECOVERY_ORIGINAL_MANAGEMENT_DISPATCH_UNRESOLVED")
        envelope = decode(_read(envelope_path, limit=MAX_FILE_BYTES))
        body = verify(envelope, self.settings["receipt_public_key"])
        require(body["request_digest"] == digest(request) and body["case_sha256"] == self.settings["case_sha256"], "RECOVERY_REPLAY_BINDING_INVALID")
        for item in body["files"]:
            require(item["path"] in PROOF_FILES, "RECOVERY_PROOF_PATH_INVALID")
            raw = _read(self.folder / item["path"], limit=MAX_FILE_BYTES)
            require(len(raw) == item["size_bytes"] and raw_digest(raw) == item["sha256"], "RECOVERY_REPLAY_BYTES_CHANGED")
        return {"envelope": envelope}

    # 管理request先落盘，原ID／名称各两次核验后只普通rm一次，再复查双方缺席；旧unknown与journal保留。
    def resolve(self, request):
        request = validate_request(request, self.case)
        with self.lock:
            if self.folder.exists():
                regular_path(self.folder, directory=True)
                return self.replay(request)
            self.folder.mkdir(mode=0o700, exist_ok=False)
            fsync_dir(self.folder.parent)
            self.store("request.json", request)  # Durable claim BEFORE all daemon access.
            attempts, error, resolved = [], None, False
            source = self.case["source_release"]
            try:
                for name, raw in self.original_bytes.items():
                    self.store(name, raw, raw=True)
                self.check_release(source["platform_root"], source["baseline_path"], source["baseline_sha256"])
                self.check_release(self.settings["platform_root"], self.settings["baseline_path"], self.management_baseline["baseline_sha256"])
                # Check bound live journal again; the old original is never updated.
                require(self.bound_file(self.case["original"]["journal"]) == self.original_bytes["journal.json"], "RECOVERY_JOURNAL_CHANGED")
                target = self.case["container"]
                image = self.inspect(target["image_id"], "original-image.json", image=True)
                before = self.inspect(target["container_id"], "container-before-id.json")
                named = self.inspect(target["name"], "container-before-name.json")
                binding = rebuild_binding(self.case, self.manifest, self.journal, before)
                verify_created(self.case, binding, image, before)
                verify_created(self.case, binding, image, named)
                require(same_original_inspect(before, named), "RECOVERY_NAME_ID_CONFLICT")
                self.store("expected-binding.json", binding)
                # Reinspect both exact identities immediately before dispatch.
                current = self.inspect(target["container_id"], "container-pre-remove-id.json")
                current_named = self.inspect(target["name"], "container-pre-remove-name.json")
                verify_created(self.case, binding, image, current)
                verify_created(self.case, binding, image, current_named)
                require(same_original_inspect(current, current_named), "RECOVERY_NAME_ID_CONFLICT")
                inventory_arguments = ["container", "ls", "--all", "--no-trunc"]
                for key in ("workspace_id", "scope_id", "run_id", "operation_id"):
                    inventory_arguments.extend(["--filter", "label=" + PREFIX + key + "=" + self.manifest[key]])
                inventory_arguments.extend(["--format", "{{.ID}}"])
                inventory = self.cli(inventory_arguments, "operation-inventory.json")
                require(inventory.returncode == 0 and inventory.stdout.decode("ascii").splitlines() == [target["container_id"]],
                    "RECOVERY_OPERATION_RESOURCE_INVENTORY_MISMATCH")
                self.store("remove-dispatch.json", {"operation_id": self.manifest["operation_id"], "container_id": target["container_id"],
                    "at": utcnow(), "command": ["container", "rm", target["container_id"]], "force": False, "volumes": False,
                    "proof_kind": "created_never_started", "spec_sha256": digest(binding)})
                acknowledgement = self.cli(["container", "rm", target["container_id"]], "remove-result.json")
                require(acknowledgement.returncode == 0 and acknowledgement.stdout.strip() == target["container_id"].encode("ascii"), "RECOVERY_REMOVE_ACK_UNCONFIRMED")
                self.inspect(target["container_id"], "container-after-id.json", absent=True)
                self.inspect(target["name"], "container-after-name.json", absent=True)
                attempts.append({"at": utcnow(), "resource": "container:" + target["container_id"],
                    "action": "严格核对原created_never_started，单次非强制移除并按原ID与名称复查不存在", "confirmed": True,
                    "original_processes": "never_started", "listener": "no_original_execution_network_namespace"})
                resolved = True
            except Exception as exc:
                code = getattr(exc, "code", None)
                error = code if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", code) else "RECOVERY_PROOF_UNCONFIRMED"
                attempts.append({"at": utcnow(), "resource": "operation:" + self.manifest["operation_id"],
                    "action": "有界复核原创建对象；未确认则保留未知责任且禁止重复移除", "confirmed": False, "error": error})
            files = [{"path": path.name, "size_bytes": path.stat().st_size, "sha256": raw_digest(_read(path, limit=MAX_FILE_BYTES))}
                for path in sorted(self.folder.iterdir()) if path.is_file()]
            require(all(item["path"] in PROOF_FILES for item in files), "RECOVERY_PROOF_PATH_INVALID")
            if resolved:
                require({item["path"] for item in files} == PROOF_FILES, "RECOVERY_RESOLVED_PROOF_FILES_INCOMPLETE")
            original_dispatches = self.journal.get("dispatches", [])
            original_dispatch = original_dispatches[0] if len(original_dispatches) == 1 and type(original_dispatches[0]) is dict else {}
            body = {"schema": PROOF_SCHEMA, "proof_kind": "created_never_started", "subject": {key: self.manifest[key] for key in BINDINGS},
                "run_id": self.manifest["run_id"], "operation_id": self.manifest["operation_id"], "action_id": self.case["bindings"]["action_id"],
                "unknown_digest": self.case["original"]["unknown"]["digest"], "manifest_digest": digest(self.manifest), "request_digest": digest(request),
                "approval_sha256": self.case["approval"]["sha256"], "case_sha256": self.settings["case_sha256"],
                "source_execution_platform_version": source["version"], "source_execution_baseline_sha256": source["baseline_sha256"],
                "management_platform_version": __version__, "management_baseline_sha256": self.management_baseline["baseline_sha256"],
                "original_received_at": self.original_body["received_at"], "observed_at": utcnow(), "new_business_actions": 0,
                "container": deepcopy(self.case["container"]), "status": "resolved" if resolved else "unknown", "error": error,
                "never_started": {"journal_sha256": self.case["original"]["journal"]["sha256"],
                    "create_attempted": original_dispatch.get("create_attempted"), "start_attempted": original_dispatch.get("start_attempted")},
                "cleanup": {"attempts": attempts, "confirmed": resolved}, "files": files}
            envelope = sign(body, self.settings["receipt_private_key"])
            require(len(canonical(envelope)) <= 256 * 1024, "RECOVERY_ENVELOPE_LIMIT")
            write_new(self.folder / "proof-envelope.json", canonical(envelope) + b"\n")
            return {"envelope": envelope}


# 仅具名管理模式和控制证书可调用，inspect仅回读原证明，不因查看自动继续未完成派发。
def create_app(settings, *, provider=None):
    if provider is None:
        if settings.get("mode") == "d4-stopped-removed-management/v1":
            from .d4_stopped_removed_proof import StoppedRemovedProof
            provider = StoppedRemovedProof(settings)
        else:
            provider = RecoveryProof(settings)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.recovery_proof = provider
    def authenticate(request):
        require(request.scope.get("tls_fingerprint") in settings["allowed_control_fingerprints"], "RECOVERY_CALLER_DENIED")
    @app.exception_handler(RecoveryProofError)
    async def rejected(_request, exc):
        return JSONResponse(status_code=409, content={"ok": False, "error": exc.code})
    route = "/management/resolve" if settings.get("mode") == "d4-stopped-removed-management/v1" else "/management/created-never-started"
    @app.post(route)
    async def resolve(request: Request):
        authenticate(request)
        body = decode(await request.body())
        return await asyncio.to_thread(provider.resolve, body)
    @app.post("/management/inspect")
    async def inspect(request: Request):
        authenticate(request)
        body = validate_request(decode(await request.body()), provider.case)
        require(provider.folder.exists(), "RECOVERY_NOT_CLAIMED")
        return provider.replay(body)
    if settings.get("mode") == "d4-stopped-removed-management/v1":
        @app.post("/shutdown")
        async def shutdown(request: Request):
            authenticate(request)
            fields(decode(await request.body()), set())
            require(provider.lock.acquire(blocking=False), "RECOVERY_RESOLVE_IN_PROGRESS")
            try:
                require((provider.folder / "proof-envelope.json").exists(), "RECOVERY_UNRESOLVED_RESPONSIBILITY")
                original = decode(_read(provider.folder / "request.json", limit=MAX_FILE_BYTES))
                envelope = provider.replay(validate_request(original, provider.case))["envelope"]
                body = verify(envelope, settings["receipt_public_key"])
                require(body["status"] == "resolved" and body["cleanup"]["confirmed"] is True, "RECOVERY_UNRESOLVED_RESPONSIBILITY")
                callback = getattr(app.state, "shutdown_callback", None)
                require(callback is not None, "RECOVERY_SHUTDOWN_UNAVAILABLE")
                callback()
                return {"ok": True}
            finally:
                provider.lock.release()
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True)
    args = parser.parse_args()
    settings = decode(_read(args.settings, limit=MAX_FILE_BYTES))
    app = create_app(settings)
    serve_mtls(app, settings["host"], settings["port"], settings["cert"], settings["key"], settings["ca"], settings["allowed_control_fingerprints"])


if __name__ == "__main__":
    main()
