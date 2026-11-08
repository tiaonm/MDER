# D4固定Docker资源边界只执行已获准的具名操作；不签发权限、重试业务派发或裁决核心状态。
"""Small Linux Docker CLI resource boundary; no scheduler or authority issuer.

Only the trusted resolver may call mutating methods after its existing action,
identity, Grant/CapabilityToken/Lease and budget checks. Its durable dispatch
journal must be written BEFORE create/start; after an uncertain dispatch or a
Supervisor restart, call with inspect_only=True. This backend never retries a
business dispatch, grants authority, decides core state, or treats stop ACK as
OS/cgroup cleanup proof. Labels are ownership bindings, not authorization.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import threading
import time
from uuid import UUID


PROFILE = "d4-docker-none-v1"
MAX_STREAM_BYTES = 2 * 1024 * 1024
_PREFIX = "quality-platform.d4."
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
_IMAGE_REF = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}\Z")
_ENV = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")
_CREATED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z\Z")
_DENIED_PROGRAMS = {"sh", "bash", "dash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_DENIED_FLAGS = {"-c", "-e", "--eval", "--execute", "--command", "-command", "-encodedcommand", "/c"}
_DENIED_ENV = {"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "BASH_ENV", "ENV", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONSTARTUP", "PYTHONINSPECT", "SSH_AUTH_SOCK"}
_BIND_KEYS = {"profile", "workspace_id", "scope_id", "run_id", "operation_id", "action_id", "role", "image_ref", "image_id", "command_sha256", "environment_sha256", "cwd", "mounts", "memory_bytes", "nano_cpus", "pids_limit", "network", "network_target"}


@dataclass(frozen=True)
class CLIResult:
    returncode: int | None
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False
    truncated: bool = False
    capture_error: bool = False


class DockerBackendError(ValueError):
    def __init__(self, code, *, result=None, lookup=None, diagnostic=None):
        self.code, self.result, self.lookup, self.diagnostic = code, result, lookup, diagnostic
        super().__init__(code)


class DockerUnknown(DockerBackendError):
    """Dispatch/state is unresolved; caller retains its liability and resource."""


def _error(code):
    raise DockerBackendError(code)


def _canonical(value):
    try:
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, UnicodeError):
        _error("DOCKER_NON_JSON_BINDING")
    if len(raw) > 65536:
        _error("DOCKER_BINDING_SIZE_LIMIT")
    return raw


def _sha(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _uuid(value):
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        _error("DOCKER_UUID_INVALID")
    return value


def _text(value, maximum=8192):
    if type(value) is not str or not value or len(value) > maximum or any(ord(char) < 32 or ord(char) == 127 for char in value):
        _error("DOCKER_TEXT_INVALID")
    return value


def _container_path(value):
    _text(value, 2048)
    path = PurePosixPath(value)
    if not path.is_absolute() or str(path) != value or "\\" in value or "," in value or any(part in {".", ".."} for part in path.parts):
        _error("DOCKER_CONTAINER_PATH_INVALID")
    return value


def _no_links(path):
    if not path.is_absolute():
        _error("DOCKER_HOST_PATH_INVALID")
    for part in reversed((path, *path.parents)):
        try:
            info = part.lstat()
        except OSError:
            _error("DOCKER_HOST_PATH_UNAVAILABLE")
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            _error("DOCKER_HOST_LINK_DENIED")
    return path


def _host_path(value, *, directory=False):
    _text(str(value), 4096)
    path = Path(value)
    if not path.is_absolute() or "," in str(path) or ".." in path.parts:
        _error("DOCKER_HOST_PATH_INVALID")
    _no_links(path)
    if directory and not path.is_dir() or not directory and not (path.is_dir() or path.is_file()):
        _error("DOCKER_HOST_PATH_KIND_DENIED")
    return path


# 双流实时限量并限制客户端时间；杀掉Docker客户端不证明daemon派发未发生，仍须查原稳定资源。
def run_cli(argv, *, timeout, max_bytes=MAX_STREAM_BYTES, environment):
    """Bound BOTH byte streams while the Docker client runs, shell=False.

    Killing/timing out the client says nothing about a daemon-side dispatch.
    The caller must inspect the original stable resource instead of retrying.
    """
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        _error("DOCKER_CLI_TIMEOUT_INVALID")
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, shell=False, env=environment,
                               close_fds=True)
    streams = [bytearray(), bytearray()]
    truncated = threading.Event()
    capture_error = threading.Event()
    stop_capture = threading.Event()
    stream_lock = threading.Lock()

    def capture(pipe, index):
        try:
            while True:
                if stop_capture.is_set() or time.monotonic() >= deadline:
                    break
                block = pipe.read(65536)
                if not block:
                    break
                if stop_capture.is_set():
                    break
                with stream_lock:
                    remaining = max_bytes - len(streams[index])
                    streams[index].extend(block[:max(remaining, 0)])
                if len(block) > remaining:
                    truncated.set()
                    try:
                        process.kill()
                    except OSError:
                        pass
        except OSError:
            capture_error.set()
            try:
                process.kill()
            except OSError:
                pass
        finally:
            try:
                pipe.close()
            except OSError:
                capture_error.set()

    threads = [threading.Thread(target=capture, args=(pipe, index), daemon=True)
               for index, pipe in enumerate((process.stdout, process.stderr))]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(argv, timeout)
        process.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            process.kill()
        except OSError:
            pass
        remaining = deadline - time.monotonic()
        if remaining > 0:
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                pass
    finally:
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        alive = any(thread.is_alive() for thread in threads)
        if alive or time.monotonic() >= deadline:
            timed_out = True
            stop_capture.set()
        for pipe in (process.stdout, process.stderr):
            if not alive:
                pipe.close()
    with stream_lock:
        captured = [bytes(stream) for stream in streams]
    return CLIResult(process.returncode, *captured, timed_out, truncated.is_set(), capture_error.is_set())


class DockerBackend:
    """One prepared trusted profile for one Scope/Run; injected CLI for tests.

    Mount roots and CLI configuration are trusted preparation inputs. Source
    trees must be sealed against concurrent modification/replacing mount paths;
    path checks alone cannot prevent a hostile host writer racing Docker.
    run_dir must already be prepared as runs_root/run/op/workspace for UID
    10001; initialize/SUT/pytest actions of that original operation can share
    it. Trusted helper commands/output instead use run/op/driver, never the
    SUT-writable workspace. No arbitrary subdirectory is accepted.
    """
    # 准备输入根、工作目录、程序／环境白名单及CLI配置相互隔离，宿主并发写者仍须由可信准备层约束。
    def __init__(self, *, workspace_id, scope_id, run_id, allowed_input_roots,
                 runs_root, forbidden_roots, allowed_programs, allowed_env_keys,
                 docker_config_dir, runner=None, docker_cli="/usr/bin/docker",
                 cli_timeout=15, stop_timeout=5, allowed_modules=("pytest",), stop_observer=None):
        self.workspace_id, self.scope_id, self.run_id = map(_uuid, (workspace_id, scope_id, run_id))
        self.inputs = tuple(_host_path(value, directory=True) for value in allowed_input_roots)
        self.runs_root = _host_path(runs_root, directory=True)
        self.forbidden = tuple(Path(value) for value in forbidden_roots)
        if not self.inputs or any(not path.is_absolute() or ".." in path.parts for path in self.forbidden):
            _error("DOCKER_ROOT_PROFILE_INVALID")
        for root in (*self.inputs, self.runs_root):
            if root == Path(root.anchor) or any(root == item or root.is_relative_to(item) or item.is_relative_to(root) for item in self.forbidden):
                _error("DOCKER_FORBIDDEN_ROOT")
        if any(self.runs_root == path or self.runs_root.is_relative_to(path) or path.is_relative_to(self.runs_root) for path in self.inputs):
            _error("DOCKER_ROOTS_OVERLAP")
        self.programs = frozenset(_container_path(program) for program in allowed_programs)
        if not self.programs or any(PurePosixPath(program).name.lower() in _DENIED_PROGRAMS for program in self.programs):
            _error("DOCKER_PROGRAM_PROFILE_INVALID")
        self.env_keys = frozenset(allowed_env_keys)
        if any(type(key) is not str or not _ENV.fullmatch(key) or key in _DENIED_ENV for key in self.env_keys):
            _error("DOCKER_ENV_PROFILE_INVALID")
        self.modules = frozenset(allowed_modules)
        if any(type(module) is not str or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", module) for module in self.modules):
            _error("DOCKER_MODULE_PROFILE_INVALID")
        config = _host_path(docker_config_dir, directory=True)
        if any(config == root or config.is_relative_to(root) or root.is_relative_to(config) for root in (*self.inputs, self.runs_root)):
            _error("DOCKER_CLI_CONFIG_EXPOSED")
        _container_path(docker_cli)
        if type(cli_timeout) not in (int, float) or not 0 < cli_timeout <= 60 or type(stop_timeout) is not int or not 1 <= stop_timeout <= 30:
            _error("DOCKER_TIMEOUT_PROFILE_INVALID")
        self.runner, self.cli, self.cli_timeout, self.stop_timeout = runner or run_cli, docker_cli, cli_timeout, stop_timeout
        self.stop_rpc_timeout = self.stop_timeout + self.cli_timeout
        self.cleanup_deadline, self.stop_observer, self._diagnostic_failed = None, stop_observer, False
        self._stop_sequence = 0
        self.cli_env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                        "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": str(config), "HOME": "/nonexistent"}
        self._creates, self._starts = set(), set()

    # 一次收尾总窗不可重置，防止每条命令重新获得完整超时而无限延长。
    def set_cleanup_deadline(self, deadline):
        if type(deadline) not in (int, float) or not math.isfinite(deadline):
            _error("DOCKER_CLEANUP_DEADLINE_INVALID")
        if self.cleanup_deadline is not None and self.cleanup_deadline != deadline:
            _error("DOCKER_CLEANUP_DEADLINE_CANNOT_RESET")
        self.cleanup_deadline = deadline

    # 收尾余量不足以覆盖daemon宽限就拒绝派发；超时、截断、采集异常区分未知，不静默重试。
    def _cli(self, args, *, unknown=False, lookup=None, timeout=None, dispatch_record=None):
        if self._diagnostic_failed and args[:2] in (["container", "stop"], ["container", "rm"], ["container", "start"], ["container", "create"]):
            raise DockerUnknown("DOCKER_STOP_DIAGNOSTIC_PERSISTENCE_FAILED")
        bound = self.cli_timeout if timeout is None else timeout
        if self.cleanup_deadline is not None:
            remaining = self.cleanup_deadline - time.monotonic()
            if remaining <= 0:
                raise DockerUnknown("DOCKER_CLEANUP_DEADLINE_EXCEEDED")
            bound = min(bound, remaining)
        if args[:2] == ["container", "stop"] and bound <= self.stop_timeout:
            # A short remaining budget must not make the client abandon a
            # deliberately longer daemon grace window that we just requested.
            raise DockerUnknown("DOCKER_STOP_BUDGET_INSUFFICIENT")
        try:
            if dispatch_record is not None:
                dispatch_record["stop_dispatched"] = True
            result = self.runner([self.cli, *args], timeout=bound,
                                 max_bytes=MAX_STREAM_BYTES, environment=dict(self.cli_env))
        except (OSError, subprocess.SubprocessError) as exc:
            kind = DockerUnknown if unknown else DockerBackendError
            raise kind("DOCKER_CLI_UNAVAILABLE", lookup=lookup) from exc
        if (not isinstance(result, CLIResult) or type(result.stdout) is not bytes or type(result.stderr) is not bytes):
            _error("DOCKER_CLI_RESULT_INVALID")
        if (result.returncode is not None and type(result.returncode) is not int
                or type(result.timed_out) is not bool or type(result.truncated) is not bool or type(result.capture_error) is not bool):
            _error("DOCKER_CLI_RESULT_INVALID")
        if result.capture_error:
            raise (DockerUnknown if unknown else DockerBackendError)("DOCKER_CLI_CAPTURE_ERROR", result=result, lookup=lookup)
        if result.truncated or len(result.stdout) > MAX_STREAM_BYTES or len(result.stderr) > MAX_STREAM_BYTES:
            raise (DockerUnknown if unknown else DockerBackendError)("DOCKER_CLI_OUTPUT_TRUNCATED", result=result, lookup=lookup)
        if result.timed_out:
            raise (DockerUnknown if unknown else DockerBackendError)("DOCKER_CLI_TIMEOUT", result=result, lookup=lookup)
        if self.cleanup_deadline is not None and time.monotonic() >= self.cleanup_deadline:
            raise DockerUnknown("DOCKER_CLEANUP_DEADLINE_EXCEEDED", result=result, lookup=lookup)
        return result

    # Python仅允许具名模块或只读输入挂载内脚本，不通过argv开放表达式执行。
    def _command_source(self, argv, cwd, mounts):
        if not PurePosixPath(argv[0]).name.startswith("python"):
            return
        index = 1
        simple_flags = {"-B", "-E", "-I", "-O", "-OO", "-P", "-q", "-s", "-S", "-u", "-v", "-x", "-Xutf8"}
        while index < len(argv):
            argument = argv[index]
            if argument in simple_flags:
                index += 1
                continue
            if argument == "-X" and index + 1 < len(argv) and argv[index + 1] == "utf8":
                index += 2
                continue
            if argument == "-m":
                if index + 1 >= len(argv) or argv[index + 1] not in self.modules:
                    _error("DOCKER_MODULE_DENIED")
                return
            if argument.startswith("-"):
                _error("DOCKER_PYTHON_OPTION_DENIED")
            script = PurePosixPath(argument) if argument.startswith("/") else PurePosixPath(cwd) / argument
            _container_path(str(script))
            for mount in mounts:
                target = PurePosixPath(mount["target"])
                if mount["readonly"] and script.is_relative_to(target):
                    source = Path(mount["source"]) / Path(*script.relative_to(target).parts)
                    if not _host_path(source).is_file():
                        _error("DOCKER_SCRIPT_SOURCE_DENIED")
                    return
            _error("DOCKER_SCRIPT_SOURCE_DENIED")
        _error("DOCKER_SCRIPT_SOURCE_REQUIRED")

    def _inspect(self, identifier):
        result = self._cli(["container", "inspect", identifier], unknown=True)
        if result.returncode != 0:
            missing = (b"No such container: " + identifier.encode())
            if result.returncode == 1 and result.stderr.strip() in {missing, b"Error: " + missing, b"Error response from daemon: " + missing}:
                return None
            raise DockerUnknown("DOCKER_INSPECT_UNRESOLVED", result=result)
        try:
            payload = json.loads(result.stdout)
            if type(payload) is not list or len(payload) != 1 or type(payload[0]) is not dict:
                raise ValueError()
            return payload[0]
        except (ValueError, UnicodeError):
            raise DockerUnknown("DOCKER_INSPECT_INVALID", result=result)

    @staticmethod
    def _name(binding):
        return "d4-" + _sha([binding[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id", "action_id")])[:40]

    @staticmethod
    def _labels(binding):
        fields = ("workspace_id", "scope_id", "run_id", "operation_id", "action_id", "role", "profile")
        return {_PREFIX + key: binding[key] for key in fields} | {_PREFIX + "spec_sha256": _sha(binding)}

    def _handle(self, binding, payload):
        handle = {"schema": "d4-docker-handle/v1", "container_id": payload.get("Id"),
                  "name": self._name(binding), "created_at": payload.get("Created"),
                  "binding": deepcopy(binding), "spec_sha256": _sha(binding)}
        self._verify(handle, payload)
        return handle

    def _validate_handle(self, handle):
        if type(handle) is not dict or set(handle) != {"schema", "container_id", "name", "created_at", "binding", "spec_sha256"}:
            _error("DOCKER_HANDLE_INVALID")
        binding = handle["binding"]
        if (handle["schema"] != "d4-docker-handle/v1" or type(binding) is not dict or set(binding) != _BIND_KEYS
                or binding.get("profile") != PROFILE or handle["spec_sha256"] != _sha(binding)
                or handle["name"] != self._name(binding)
                or type(handle["container_id"]) is not str or not _HEX.fullmatch(handle["container_id"])
                or type(handle["created_at"]) is not str or not _CREATED.fullmatch(handle["created_at"])):
            _error("DOCKER_HANDLE_INVALID")
        if any(binding[key] != getattr(self, key) for key in ("workspace_id", "scope_id", "run_id")):
            _error("DOCKER_SCOPE_MISMATCH")
        return binding

    # 完整核原ID／Created、标签摘要、命令、环境、权限、网络及挂载；挂载按目标排序比较，不依赖inspect数组顺序。
    def _verify(self, handle, payload):
        binding = self._validate_handle(handle)
        config, host = payload.get("Config", {}), payload.get("HostConfig", {})
        if type(config) is not dict or type(host) is not dict:
            _error("DOCKER_OWNERSHIP_CONFLICT")
        actual_labels = config.get("Labels", {})
        if (type(actual_labels) is not dict or {key: value for key, value in actual_labels.items() if key.startswith(_PREFIX)} != self._labels(binding)
                or payload.get("Id") != handle["container_id"] or payload.get("Name") != "/" + handle["name"]
                or payload.get("Created") != handle["created_at"] or payload.get("Image") != binding["image_id"]
                or config.get("Image") != binding["image_ref"]):
            _error("DOCKER_OWNERSHIP_CONFLICT")
        entrypoint, arguments = config.get("Entrypoint") or [], config.get("Cmd") or []
        if (type(entrypoint) is not list or type(arguments) is not list
                or any(type(item) is not str for item in entrypoint + arguments)):
            _error("DOCKER_SECURITY_PROFILE_CHANGED")
        command = entrypoint + arguments
        environment = config.get("Env")
        if type(environment) is not list or any(type(item) is not str or "=" not in item for item in environment):
            _error("DOCKER_SECURITY_PROFILE_CHANGED")
        env = dict(item.split("=", 1) for item in environment)
        if len(env) != len(environment):
            _error("DOCKER_SECURITY_PROFILE_CHANGED")
        opts = host.get("SecurityOpt") or []
        if (type(opts) is not list or any(type(item) is not str for item in opts)
                or type(host.get("CapDrop")) is not list or any(type(item) is not str for item in host["CapDrop"])
                or type(host.get("RestartPolicy")) is not dict
                or any(type(host.get(key)) is not int for key in ("PidsLimit", "Memory", "MemorySwap", "NanoCpus"))):
            _error("DOCKER_SECURITY_PROFILE_CHANGED")
        if (config.get("User") != "10001:10001" or config.get("Tty") is not False or config.get("OpenStdin") is not False
                or _sha(command) != binding["command_sha256"] or _sha(env) != binding["environment_sha256"]
                or config.get("WorkingDir") != binding["cwd"] or host.get("ReadonlyRootfs") is not True
                or host.get("Privileged") is not False or set(host.get("CapDrop") or []) != {"ALL"} or host.get("CapAdd")
                or len(opts) != 1 or opts[0] not in {"no-new-privileges", "no-new-privileges=true"}
                or host.get("PidsLimit") != binding["pids_limit"] or host.get("Memory") != binding["memory_bytes"]
                or host.get("NanoCpus") != binding["nano_cpus"] or host.get("NetworkMode") != binding["network"]
                or host.get("MemorySwap") != binding["memory_bytes"]
                or host.get("RestartPolicy", {}).get("Name") != "no" or host.get("AutoRemove") is not False
                or host.get("PidMode", "") or host.get("IpcMode") != "none" or host.get("CgroupnsMode") != "private"
                or host.get("UTSMode", "") or host.get("UsernsMode", "")
                or host.get("Devices") or host.get("DeviceRequests") or host.get("VolumesFrom") or host.get("PortBindings")
                or config.get("Volumes") or host.get("Tmpfs")):
            _error("DOCKER_SECURITY_PROFILE_CHANGED")
        network_settings = payload.get("NetworkSettings")
        networks = network_settings.get("Networks") if type(network_settings) is dict else None
        expected_networks = {"none"} if binding["network"] == "none" else set()
        if type(networks) is not dict or set(networks) != expected_networks:
            _error("DOCKER_SECURITY_PROFILE_CHANGED")
        mounts = payload.get("Mounts")
        if type(mounts) is not list or len(mounts) != len(binding["mounts"]):
            _error("DOCKER_MOUNT_PROFILE_CHANGED")
        actual = []
        for mount in mounts:
            if (type(mount) is not dict or mount.get("Type") != "bind" or mount.get("Propagation") != "rprivate"
                    or type(mount.get("RW")) is not bool):
                _error("DOCKER_MOUNT_PROFILE_CHANGED")
            actual.append({"source": mount.get("Source"), "target": mount.get("Destination"), "readonly": mount.get("RW") is False})
        if sorted(actual, key=lambda item: str(item["target"])) != binding["mounts"]:
            _error("DOCKER_MOUNT_PROFILE_CHANGED")
        return self._facts(payload)

    @staticmethod
    def _facts(payload):
        state = payload.get("State")
        if (type(state) is not dict or type(state.get("Running")) is not bool or type(state.get("Pid")) is not int
                or state["Pid"] < 0 or type(state.get("ExitCode")) is not int or type(state.get("Status")) is not str
                or state["Running"] and state["Pid"] == 0 or not state["Running"] and state["Pid"] != 0):
            raise DockerUnknown("DOCKER_STATE_UNRESOLVED")
        if type(state.get("Restarting", False)) is not bool or type(state.get("Paused", False)) is not bool:
            raise DockerUnknown("DOCKER_STATE_UNRESOLVED")
        return {"container_id": payload["Id"], "name": payload["Name"], "created_at": payload["Created"],
                "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "running": state["Running"], "pid": state["Pid"], "status": state["Status"],
                "exit_code": state["ExitCode"], "started_at": state.get("StartedAt"),
                "finished_at": state.get("FinishedAt"), "oom_killed": state.get("OOMKilled"),
                "restarting": state.get("Restarting", False), "paused": state.get("Paused", False)}

    # 完整ID和稳定名称均须指向同一原资源；缺一或冲突不能凭名称操作其他容器。
    def inspect_owned(self, handle):
        self._validate_handle(handle)
        payload = self._inspect(handle["container_id"])
        named = self._inspect(handle["name"])
        if payload is None and named is None:
            raise DockerBackendError("DOCKER_RESOURCE_ABSENT")
        if payload is None or named is None or payload.get("Id") != named.get("Id"):
            _error("DOCKER_OWNERSHIP_CONFLICT")
        return self._verify(handle, payload)

    # 只读核精确镜像及声明环境，无隐含卷或保留标签；create前仍重核，不缓存成授权。
    def preflight_image(self, image_digest, env):
        """Read-only prepared-image check, before the caller marks a dispatch.

        create() repeats the same check; this is never a cached authorization.
        """
        if type(image_digest) is not str or not (_IMAGE_ID.fullmatch(image_digest) or _IMAGE_REF.fullmatch(image_digest)):
            _error("DOCKER_IMMUTABLE_IMAGE_REQUIRED")
        if type(env) is not dict or set(env) - self.env_keys:
            _error("DOCKER_ENV_DENIED")
        image = self._cli(["image", "inspect", image_digest])
        try:
            images = json.loads(image.stdout)
            image_info = images[0]
            image_id = image_info["Id"]
            image_config = image_info.get("Config")
            if type(image_config) is not dict:
                raise ValueError()
            if image_config.get("Volumes"):
                _error("DOCKER_IMAGE_IMPLICIT_VOLUMES_DENIED")
            image_labels = image_config.get("Labels")
            if image_labels is None:
                image_labels = {}
            if type(image_labels) is not dict or any(type(key) is not str or type(value) is not str for key, value in image_labels.items()):
                _error("DOCKER_IMAGE_LABELS_INVALID")
            if any(key.startswith(_PREFIX) for key in image_labels):
                _error("DOCKER_IMAGE_EXECUTION_LABELS_RESERVED")
            image_env = image_config.get("Env") or []
            if (image.returncode != 0 or len(images) != 1 or not _IMAGE_ID.fullmatch(image_id)
                    or image_digest.startswith("sha256:") and image_id != image_digest
                    or "@" in image_digest and image_digest not in (image_info.get("RepoDigests") or [])
                    or any(type(item) is not str or "=" not in item or item.split("=", 1)[0] not in env for item in image_env)):
                raise ValueError()
        except DockerBackendError:
            raise
        except (ValueError, KeyError, TypeError, IndexError, UnicodeError):
            _error("DOCKER_IMAGE_NOT_PREPARED_OR_ENV_UNDECLARED")
        return image_id

    # 稳定名称最多派发一次；已写派发意图或重启恢复必须inspect_only，缺回执不准再次create。
    def create(self, *, role, operation_id, action_id, image_digest, argv, cwd,
               env, input_mounts, run_dir, memory_bytes, cpus, pids_limit,
               network_target=None, inspect_only=False):
        """Dispatch at most one create, or inspect the same stable name.

        inspect_only=True is REQUIRED when the caller's durable action journal
        says dispatch was attempted, including after a Supervisor restart.
        """
        _uuid(operation_id), _uuid(action_id)
        if role not in {"worker", "sut", "helper"} or type(inspect_only) is not bool:
            _error("DOCKER_ROLE_INVALID")
        if type(image_digest) is not str or not (_IMAGE_ID.fullmatch(image_digest) or _IMAGE_REF.fullmatch(image_digest)):
            _error("DOCKER_IMMUTABLE_IMAGE_REQUIRED")
        if type(argv) is not list or not 1 <= len(argv) <= 128 or argv[0] not in self.programs:
            _error("DOCKER_PROGRAM_DENIED")
        for argument in argv:
            _text(argument)
            if argument.lower() in _DENIED_FLAGS or any(argument.lower().startswith(flag + "=") for flag in _DENIED_FLAGS):
                _error("DOCKER_CODEGEN_FLAG_DENIED")
        if PurePosixPath(argv[0]).name.startswith("python"):
            for argument in argv[1:]:
                if argument == "-m" or not argument.startswith("-"):
                    break
                if argument == "-" or re.match(r"-[A-Za-z]*c", argument):
                    _error("DOCKER_CODEGEN_FLAG_DENIED")
        if type(env) is not dict or len(env) > 64 or set(env) - self.env_keys:
            _error("DOCKER_ENV_DENIED")
        for key, value in env.items():
            if type(key) is not str or not _ENV.fullmatch(key) or type(value) is not str or len(value) > 8192 or any(ord(char) < 32 or ord(char) == 127 for char in value):
                _error("DOCKER_ENV_DENIED")
        _canonical(env)
        if env.get("TMPDIR") != "/run-work/tmp":
            _error("DOCKER_TMPDIR_OUTSIDE_RUN")
        if (type(memory_bytes) is not int or not 16 * 1024 * 1024 <= memory_bytes <= 16 * 1024 ** 3
                or type(pids_limit) is not int or not 1 <= pids_limit <= 1024
                or type(cpus) not in (str, int) or type(cpus) is bool or not re.fullmatch(r"[0-9]+(?:\.[0-9]{1,3})?", str(cpus))):
            _error("DOCKER_RESOURCE_LIMIT_INVALID")
        cpu = Decimal(str(cpus))
        if not Decimal("0.1") <= cpu <= Decimal("16"):
            _error("DOCKER_RESOURCE_LIMIT_INVALID")
        network = "none"
        if network_target is not None:
            if role != "helper" or self._validate_handle(network_target)["role"] != "sut":
                _error("DOCKER_NETWORK_TARGET_DENIED")
            if not self.inspect_owned(network_target)["running"]:
                _error("DOCKER_NETWORK_TARGET_NOT_RUNNING")
            network = "container:" + network_target["container_id"]
        if type(input_mounts) is not list or not 1 <= len(input_mounts) <= 8:
            _error("DOCKER_INPUT_MOUNTS_INVALID")
        mounts = []
        for mount in input_mounts:
            if type(mount) is not dict or set(mount) != {"source", "target"}:
                _error("DOCKER_INPUT_MOUNTS_INVALID")
            source, target = _host_path(mount["source"]), _container_path(mount["target"])
            if (not any(source == root or source.is_relative_to(root) for root in self.inputs)
                    or any(source == root or source.is_relative_to(root) or root.is_relative_to(source) for root in self.forbidden)
                    or not (target in {"/source", "/platform"} or target.startswith("/inputs/"))
                    or "docker.sock" in source.parts or "docker.sock" in PurePosixPath(target).parts):
                _error("DOCKER_INPUT_MOUNT_DENIED")
            mounts.append({"source": str(source), "target": target, "readonly": True})
        run_path = _host_path(run_dir, directory=True)
        if run_path != self.runs_root / self.run_id / operation_id / ("driver" if role == "helper" else "workspace"):
            _error("DOCKER_RUN_DIRECTORY_NOT_OWNED")
        mounts.append({"source": str(run_path), "target": "/run-work", "readonly": False})
        mounts.sort(key=lambda item: item["target"])
        targets = [PurePosixPath(mount["target"]) for mount in mounts]
        if any(one == two or one.is_relative_to(two) or two.is_relative_to(one) for index, one in enumerate(targets) for two in targets[index + 1:]):
            _error("DOCKER_MOUNT_TARGET_OVERLAP")
        _container_path(cwd)
        if not any(cwd == mount["target"] or PurePosixPath(cwd).is_relative_to(mount["target"]) for mount in mounts):
            _error("DOCKER_CWD_OUTSIDE_MOUNTS")
        self._command_source(argv, cwd, mounts)
        image_id = self.preflight_image(image_digest, env)
        binding = {"profile": PROFILE, "workspace_id": self.workspace_id, "scope_id": self.scope_id,
                   "run_id": self.run_id, "operation_id": operation_id, "action_id": action_id, "role": role,
                   "image_ref": image_digest, "image_id": image_id, "command_sha256": _sha(argv), "environment_sha256": _sha(env),
                   "cwd": cwd, "mounts": mounts, "memory_bytes": memory_bytes, "nano_cpus": int(cpu * 1000000000),
                   "pids_limit": pids_limit, "network": network, "network_target": deepcopy(network_target)}
        name = self._name(binding)
        lookup = {"name": name, "operation_id": operation_id, "action_id": action_id, "spec_sha256": _sha(binding)}
        existing = self._inspect(name)
        if existing is not None:
            return {"handle": self._handle(binding, existing), "created": False, "facts": self._facts(existing)}
        if inspect_only or name in self._creates:
            raise DockerUnknown("DOCKER_CREATE_UNRESOLVED", lookup=lookup)
        args = ["container", "create", "--name", name, "--pull=never", "--user", "10001:10001", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges=true", "--pids-limit", str(pids_limit), "--memory", str(memory_bytes), "--memory-swap", str(memory_bytes),
                "--cpus", str(cpu), "--network", network, "--restart", "no", "--ipc", "none", "--cgroupns", "private", "--workdir", cwd, "--entrypoint", argv[0]]
        for key, value in sorted(self._labels(binding).items()):
            args.extend(["--label", key + "=" + value])
        for key, value in sorted(env.items()):
            args.extend(["--env", key + "=" + value])
        for mount in mounts:
            args.extend(["--mount", "type=bind,src=" + mount["source"] + ",dst=" + mount["target"] + ",bind-propagation=rprivate" + (",readonly" if mount["readonly"] else "")])
        args.extend([image_digest, *argv[1:]])
        self._creates.add(name)
        dispatch_diagnostics = []
        try:
            acknowledgement = self._cli(args, unknown=True, lookup=lookup)
        except DockerBackendError as exc:
            dispatch_diagnostics.append(exc.code)
            acknowledgement = None
        payload = self._inspect(name)
        if payload is None:
            raise DockerUnknown("DOCKER_CREATE_UNRESOLVED", result=acknowledgement, lookup=lookup)
        handle = self._handle(binding, payload)
        if acknowledgement is not None and acknowledgement.returncode == 0 and acknowledgement.stdout.strip() != handle["container_id"].encode():
            raise DockerUnknown("DOCKER_CREATE_ACK_ID_CONFLICT", result=acknowledgement, lookup=lookup)
        if acknowledgement is not None and acknowledgement.returncode != 0:
            dispatch_diagnostics.append("DOCKER_CREATE_ACK_NONZERO")
        return {"handle": handle, "created": True, "facts": self._facts(payload), "dispatch_diagnostics": dispatch_diagnostics}

    # 只对原created资源最多派发一次start，再inspect实际启动；ACK不直接当真实运行。
    def start(self, handle, *, inspect_only=False):
        if type(inspect_only) is not bool:
            _error("DOCKER_INSPECT_ONLY_FLAG_INVALID")
        binding = self._validate_handle(handle)
        facts = self.inspect_owned(handle)
        if facts["running"] or facts["status"] != "created":
            return {"dispatched": False, "facts": facts}
        if inspect_only or handle["container_id"] in self._starts:
            raise DockerUnknown("DOCKER_START_UNRESOLVED")
        if binding["network_target"] is not None and not self.inspect_owned(binding["network_target"])["running"]:
            _error("DOCKER_NETWORK_TARGET_NOT_RUNNING")
        self._starts.add(handle["container_id"])
        dispatch_diagnostics = []
        try:
            ack = self._cli(["container", "start", handle["container_id"]], unknown=True)
        except DockerBackendError as exc:
            dispatch_diagnostics.append(exc.code)
            ack = None
        after = self.inspect_owned(handle)
        if not after["running"] and (not after["started_at"] or after["started_at"].startswith("0001-")):
            raise DockerUnknown("DOCKER_START_UNRESOLVED", result=ack)
        if ack is not None and ack.returncode != 0:
            dispatch_diagnostics.append("DOCKER_START_ACK_NONZERO")
        return {"dispatched": True, "facts": after, "dispatch_diagnostics": dispatch_diagnostics}

    def logs(self, handle):
        self.inspect_owned(handle)
        result = self._cli(["container", "logs", handle["container_id"]])
        if result.returncode != 0:
            raise DockerBackendError("DOCKER_LOGS_UNAVAILABLE", result=result)
        return {"stdout": result.stdout, "stderr": result.stderr, "complete": True}

    # 原资源stop与诊断耐久记录相连；Docker已停仍要求监督OS核验，不等于cgroup或应用事务已关闭。
    def stop_owned(self, handle):
        if self._diagnostic_failed:
            raise DockerUnknown("DOCKER_STOP_DIAGNOSTIC_PERSISTENCE_FAILED")
        self._validate_handle(handle)
        self._stop_sequence += 1
        tick = time.monotonic()
        diagnostic = {"schema": "d4-stop-attempt/v1", "sequence": self._stop_sequence,
            **{key: handle["binding"][key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")},
            "container_id": handle["container_id"], "created_at": handle["created_at"],
            "action_id": handle["binding"]["action_id"], "started_at": datetime.now(timezone.utc).isoformat(),
            "cli_timeout_seconds": self.cli_timeout, "daemon_grace_seconds": self.stop_timeout,
            "stop_rpc_timeout_seconds": self.stop_rpc_timeout, "before": None, "after": None,
            "stop_dispatched": False, "cli": None, "dispatch_diagnostics": [], "confirmed": False, "error": None}
        def cli_fact(result):
            if result is None:
                return None
            return {"returncode": result.returncode, "timed_out": result.timed_out, "truncated": result.truncated,
                "capture_error": result.capture_error, "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
                "stderr_sha256": hashlib.sha256(result.stderr).hexdigest()}
        try:
            facts = self.inspect_owned(handle)
            diagnostic["before"] = deepcopy(facts)
            if facts["running"]:
                try:
                    ack = self._cli(["container", "stop", "--time", str(self.stop_timeout), handle["container_id"]],
                                    unknown=True, timeout=self.stop_rpc_timeout, dispatch_record=diagnostic)
                    diagnostic["cli"] = cli_fact(ack)
                    if ack.returncode != 0:
                        diagnostic["dispatch_diagnostics"].append("DOCKER_STOP_ACK_NONZERO")
                except DockerBackendError as exc:
                    diagnostic["cli"] = cli_fact(exc.result)
                    diagnostic["dispatch_diagnostics"].append(exc.code)
                facts = self.inspect_owned(handle)
            diagnostic["after"] = deepcopy(facts)
            if facts["running"] or facts["pid"] != 0 or facts["restarting"] or facts["status"] not in {"created", "exited", "dead"}:
                raise DockerUnknown("DOCKER_STOP_UNCONFIRMED")
            diagnostic["confirmed"] = True
            return {"container_stop_confirmed": True, "supervisor_os_confirmation_required": True, "facts": facts,
                    "stop_dispatched": diagnostic["stop_dispatched"], "dispatch_diagnostics": diagnostic["dispatch_diagnostics"]}
        except DockerBackendError as exc:
            diagnostic["error"] = exc.code
            exc.diagnostic = diagnostic
            raise
        finally:
            diagnostic.update(finished_at=datetime.now(timezone.utc).isoformat(), elapsed_seconds=time.monotonic() - tick)
            if self.stop_observer is not None:
                try:
                    self.stop_observer(deepcopy(diagnostic))
                except Exception as exc:
                    self._diagnostic_failed = True
                    raise DockerUnknown("DOCKER_STOP_DIAGNOSTIC_PERSISTENCE_FAILED", diagnostic=diagnostic) from exc

    # 只对已观察停止的原资源普通rm，复核ID与名称均缺席；不强制移除，不据此补OS退出事实。
    def remove_owned(self, handle):
        if self._diagnostic_failed:
            raise DockerUnknown("DOCKER_STOP_DIAGNOSTIC_PERSISTENCE_FAILED")
        try:
            facts = self.inspect_owned(handle)
        except DockerBackendError as exc:
            if exc.code == "DOCKER_RESOURCE_ABSENT":
                return {"container_absence_confirmed": True, "supervisor_os_confirmation_required": True}
            raise
        if facts["running"] or facts["pid"] != 0 or facts["restarting"] or facts["status"] not in {"created", "exited", "dead"}:
            _error("DOCKER_REMOVE_RUNNING_DENIED")
        dispatch_diagnostics = []
        try:
            ack = self._cli(["container", "rm", handle["container_id"]], unknown=True)
            if ack.returncode != 0:
                dispatch_diagnostics.append("DOCKER_REMOVE_ACK_NONZERO")
        except DockerBackendError as exc:
            dispatch_diagnostics.append(exc.code)
        try:
            self.inspect_owned(handle)
        except DockerBackendError as exc:
            if exc.code == "DOCKER_RESOURCE_ABSENT":
                return {"container_absence_confirmed": True, "supervisor_os_confirmation_required": True,
                        "dispatch_diagnostics": dispatch_diagnostics}
            raise
        raise DockerUnknown("DOCKER_REMOVE_UNCONFIRMED")
