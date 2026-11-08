# D1本机自有进程的启动／观察／终止工具，不是调度器、数据库资源锁或不可信代码沙箱。
"""Owned-process observations for the explicitly approved local D1 profile.

This local operator tool is not a Run scheduler, database target lock, security
sandbox, execution Grant or an interface for running untrusted customer code.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from uuid import UUID, uuid4

import psutil

from .recipe import load_recipe
from .release import ReleaseError, digest, regular_path, verify_release, verify_dependencies


# 错误携稳定码及可选实例ID，失败也能继续定位原责任记录。
class LifecycleError(RuntimeError):
    # 保留实例ID而不把完整底层异常透给CLI。
    def __init__(self, code, *, instance_id=None):
        self.code, self.instance_id = code, instance_id
        super().__init__(code)


# 事实时间使用UTC，等待上限另用单调时钟，不由墙钟跳变延长执行窗口。
def utc_now():
    return datetime.now(timezone.utc).isoformat()


# 同目录独占临时文件fsync后replace，让读者不见半截状态；此状态可更新，不是证据只追加API。
def write_json(path, body):
    # Runtime is outside the release; readers never see a partially written row.
    temporary = path.with_name("." + uuid4().hex + ".tmp")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(body, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


# 归属来自OS TCP表，不信HTTP自报PID；权限／读取失败是未知，不当作空监听。
def listeners(port):
    # The authority is the OS TCP table, not a PID returned by an HTTP service.
    try:
        return [{"pid": item.pid, "address": item.laddr.ip, "port": item.laddr.port}
            for item in psutil.net_connections(kind="tcp")
            if item.status == psutil.CONN_LISTEN and item.laddr and item.laddr.port == port]
    except (psutil.Error, OSError):
        raise LifecycleError("LISTENER_OWNERSHIP_UNAVAILABLE") from None


# 用规范大小写的实际解析路径比较，避免Windows路径拼写差异误判身份。
def _same_path(first, second):
    return os.path.normcase(str(Path(first).resolve())) == os.path.normcase(str(Path(second).resolve()))


# 同时核PID、创建时间、解释器、cwd及精确argv，防止PID复用；拒绝与不存在分开处理。
def process_identity(pid, expected):
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            command = proc.cmdline()
            actual = {"pid": proc.pid, "create_time": proc.create_time(), "exe": proc.exe(),
                "working_directory": proc.cwd(), "argv": command, "parent_pid": proc.ppid()}
        matches = (abs(actual["create_time"] - expected["create_time"]) < 0.0001
            and _same_path(actual["exe"], expected["interpreter"])
            and _same_path(actual["working_directory"], expected["working_directory"])
            and len(command) == 3 and command[1] == "-B"
            and _same_path(command[0], expected["interpreter"])
            and _same_path(command[2], expected["script_path"]))
        return proc, matches, actual
    except psutil.NoSuchProcess:
        return None, False, None
    except (psutil.Error, OSError, ValueError):
        raise LifecycleError("PROCESS_IDENTITY_UNAVAILABLE") from None


# 只GET固定实例health，核状态码、体大小、instance／target／pid与initialized，不把200单独当就绪。
def health_observation(state):
    connection = http.client.HTTPConnection(state["host"], state["port"], timeout=1)
    try:
        connection.request("GET", state["health_path"], headers={"Connection": "close"})
        response = connection.getresponse()
        raw = response.read(state["health_response_limit_bytes"] + 1)
        if len(raw) > state["health_response_limit_bytes"] or response.status != state["health_expected_status"]:
            raise LifecycleError("HEALTH_RESPONSE_INVALID")
        body = json.loads(raw.decode("utf-8"))
        if (not isinstance(body, dict) or body.get("instance_id") != state["instance_id"]
                or body.get("target_ref") != state["target_ref"] or type(body.get("pid")) is not int
                or body["pid"] != state["pid"] or body.get("initialized") is not True or body.get("status") != "ready"):
            raise LifecycleError("HEALTH_INSTANCE_MISMATCH")
        return {"received_at": utc_now(), "status_code": response.status,
            "body_sha256": hashlib.sha256(raw).hexdigest(), "body": body}
    except LifecycleError:
        raise
    except (OSError, http.client.HTTPException, UnicodeError, ValueError):
        raise LifecycleError("HEALTH_UNAVAILABLE") from None
    finally:
        connection.close()


# 每个实例固定状态目录及身份，操作只作用于这次自行启动的目标，不接管端口上的陌生服务。
class LocalLifecycle:
    # 运行根和发布目录必须互不包含，校验已有祖先后才创建，不能先mkdir再发现路径越界。
    def __init__(self, *, platform_root: Path, runtime_root: Path, baseline_path: Path):
        self.platform_root = regular_path(platform_root, directory=True)
        runtime_root = runtime_root.absolute()
        # Validate lexical ancestors before resolving '..' and junctions. No
        # directory may be created until canonical containment is checked.
        for ancestor in reversed(runtime_root.parents):
            if ancestor.exists():
                regular_path(ancestor, directory=True)
        runtime_root = runtime_root.resolve(strict=False)
        if runtime_root.is_relative_to(self.platform_root) or self.platform_root.is_relative_to(runtime_root):
            raise LifecycleError("RUNTIME_MUST_BE_OUTSIDE_RELEASE")
        runtime_root.mkdir(parents=True, exist_ok=True)
        self.runtime_root = regular_path(runtime_root, directory=True)
        if self.runtime_root.is_relative_to(self.platform_root) or self.platform_root.is_relative_to(self.runtime_root):
            raise LifecycleError("RUNTIME_MUST_BE_OUTSIDE_RELEASE")
        self.baseline_path = baseline_path.absolute()

    # 实例ID必须为规范UUID，不能把调用者文本拼成任意状态路径。
    def _state_path(self, instance_id):
        try:
            if str(UUID(instance_id)) != instance_id:
                raise ValueError
        except (ValueError, AttributeError, TypeError):
            raise LifecycleError("INSTANCE_ID_INVALID") from None
        return self.runtime_root / "instances" / instance_id / "state.json"

    # 读取原实例及固定profile绑定，PID／创建时间缺失不补造。
    def _read(self, instance_id):
        path = regular_path(self._state_path(instance_id))
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
            if state["instance_id"] != instance_id or state["profile"] != "d1-local-windows-v1":
                raise ValueError
            if type(state["pid"]) is not int or state["pid"] < 1 or type(state["create_time"]) not in (int, float):
                raise ValueError
        except (ValueError, TypeError, KeyError):
            raise LifecycleError("PROCESS_RECORD_INVALID") from None
        return path, state

    # 原PID不存在可如实返回缺席，身份不符则拒绝后续停止，不能当成同一个目标。
    def _verify_owned(self, state):
        proc, matches, actual = process_identity(state["pid"], state)
        if proc is None:
            return None, actual
        if not matches:
            raise LifecycleError("PROCESS_OWNERSHIP_MISMATCH", instance_id=state["instance_id"])
        return proc, actual

    # 先核精确宿主、发布、依赖和三份配置，再核端口空闲；真正目标仍须独占bind以处理竞争。
    # 创建后持久记录原进程身份，OS监听及health共同闭合才标ready；只观察健康不可用时允许有界重查。
    def start(self, config_path):
        if sys.platform != "win32":
            raise LifecycleError("APPROVED_PROFILE_REQUIRES_WINDOWS")
        if sys.version_info[:3] != (3, 12, 3):
            raise LifecycleError("APPROVED_PYTHON_VERSION_MISMATCH")
        release = verify_release(self.platform_root, self.baseline_path)
        dependencies = verify_dependencies(self.platform_root)
        if Path(config_path).name != "startup.yaml":
            raise LifecycleError("STARTUP_FILENAME_REQUIRED")
        recipe = load_recipe(Path(config_path), platform_root=self.platform_root)
        allowed_config_files = {"startup.yaml", "business_rules.yaml", "identity_data.yaml"}
        config_directory = regular_path(recipe.config_path.parent, directory=True)
        if {item.name for item in config_directory.iterdir()} != allowed_config_files:
            raise LifecycleError("PROJECT_CONFIG_FILE_SET_INVALID")
        for item in config_directory.iterdir():
            regular_path(item)
        if listeners(recipe.port):
            raise LifecycleError("PORT_ALREADY_IN_USE")
        # Preflight is only an availability observation. The target must perform
        # exclusive bind too; a race must fail rather than adopt another server.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind((recipe.host, recipe.port))
        except OSError:
            raise LifecycleError("PORT_ALREADY_IN_USE") from None
        instance_id = str(uuid4())
        folder = self.runtime_root / "instances" / instance_id
        folder.mkdir(parents=True, exist_ok=False)
        regular_path(folder, directory=True)
        state_path = folder / "state.json"
        # 子进程仅继承最小系统环境，再显式注入实例绑定，不把父进程所有环境秘密带进目标。
        env = {name: value for name, value in os.environ.items() if name.upper() in {
            "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
        env.update(PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1",
            QP_INSTANCE_ID=instance_id, QP_TARGET_REF=recipe.target_ref,
            QP_HOST=recipe.host, QP_PORT=str(recipe.port), QP_PARENT_PID=str(os.getpid()), QP_INITIALIZE="in_process")
        state = {"kind": "d1_owned_process", "profile": recipe.profile, "instance_id": instance_id,
            "target_ref": recipe.target_ref, "phase": "starting", "created_at": utc_now(),
            "interpreter": str(recipe.interpreter), "argv": list(recipe.argv),
            "working_directory": str(recipe.working_directory), "script_path": str(recipe.script_path),
            "script_sha256": recipe.script_sha256, "config_path": str(recipe.config_path),
            "config_sha256": recipe.config_sha256, "host": recipe.host, "port": recipe.port,
            "health_path": recipe.health_path, "health_expected_status": recipe.health_expected_status,
            "health_response_limit_bytes": recipe.health_response_limit_bytes,
            "stop_timeout_seconds": recipe.stop_timeout_seconds, "launcher_pid": os.getpid(), **release}
        state.update(runtime_dependencies=dependencies, python_version=sys.version.split()[0])
        process = None
        try:
            if digest(recipe.script_path) != recipe.script_sha256 or digest(recipe.config_path) != recipe.config_sha256:
                raise LifecycleError("RECIPE_OR_TARGET_CHANGED")
            with (folder / "stdout.log").open("xb") as output, (folder / "stderr.log").open("xb") as error:
                process = subprocess.Popen(recipe.argv, cwd=recipe.working_directory, env=env,
                    stdin=subprocess.DEVNULL, stdout=output, stderr=error, shell=False,
                    close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW)
            state.update(pid=process.pid, create_time=psutil.Process(process.pid).create_time())
            write_json(state_path, state)
            deadline = time.monotonic() + recipe.health_timeout_seconds
            last_error = "HEALTH_UNAVAILABLE"
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise LifecycleError("TARGET_EXITED_BEFORE_READY", instance_id=instance_id)
                proc, actual = self._verify_owned(state)
                if proc is None:
                    raise LifecycleError("TARGET_EXITED_BEFORE_READY", instance_id=instance_id)
                if actual["parent_pid"] != os.getpid():
                    raise LifecycleError("STARTED_PROCESS_PARENT_MISMATCH", instance_id=instance_id)
                ports = listeners(recipe.port)
                if any(item["pid"] != process.pid or item["address"] != recipe.host for item in ports):
                    raise LifecycleError("LISTENER_OWNERSHIP_MISMATCH", instance_id=instance_id)
                if ports:
                    try:
                        health = health_observation(state)
                        if digest(recipe.script_path) != recipe.script_sha256:
                            raise LifecycleError("TARGET_SOURCE_CHANGED")
                        verify_release(self.platform_root, self.baseline_path)
                        state.update(phase="ready", ready_at=utc_now(), process_observation=actual,
                            listener_observation=ports, health_observation=health)
                        write_json(state_path, state)
                        return {**state, "state_path": str(state_path)}
                    except LifecycleError as exc:
                        last_error = exc.code
                        if exc.code not in {"HEALTH_UNAVAILABLE"}:
                            raise
                time.sleep(recipe.health_interval_seconds)
            raise LifecycleError(last_error, instance_id=instance_id)
        # 失败只收尾本调用真实创建的子进程，不按端口或陈旧PID寻找替代目标；未停保留ownership_unverified。
        except BaseException as exc:
            # Startup failures only terminate the exact child this call created.
            # Unknown ownership never permits killing by port or stale PID.
            stopped = False
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=recipe.stop_timeout_seconds)
                    stopped = True
                except subprocess.TimeoutExpired:
                    stopped = False
            state.update(phase="startup_failed" if stopped or process is None else "ownership_unverified",
                failure_code=getattr(exc, "code", "STARTUP_FAILED"), child_stopped=stopped, failed_at=utc_now())
            write_json(state_path, state)
            if isinstance(exc, LifecycleError):
                raise
            raise LifecycleError("STARTUP_FAILED", instance_id=instance_id) from None

    # 只观察原进程／监听及实例health，旧phase记录不是当前仍就绪的证明。
    def status(self, instance_id):
        _, state = self._read(instance_id)
        proc, actual = self._verify_owned(state)
        ports = listeners(state["port"])
        if proc is None:
            return {"instance_id": instance_id, "phase": "not_running", "owned_process_alive": False,
                "listeners": ports, "recorded_phase": state["phase"]}
        if state["phase"] != "ready":
            raise LifecycleError("INSTANCE_NOT_READY", instance_id=instance_id)
        if not ports or any(p["pid"] != state["pid"] or p["address"] != state["host"] for p in ports):
            raise LifecycleError("LISTENER_OWNERSHIP_MISMATCH", instance_id=instance_id)
        return {"instance_id": instance_id, "phase": "ready", "owned_process_alive": True,
            "process_observation": actual, "listeners": ports, "health_observation": health_observation(state)}

    # 先核完整进程身份再terminate／有界wait，之后重查原进程和原PID监听；发送信号不等于确认退出。
    # 其他进程后来占同端口只记录为other_listeners，不误杀或假称整个端口空闲。
    def stop(self, instance_id):
        path, state = self._read(instance_id)
        proc, actual = self._verify_owned(state)
        if proc is not None:
            # Recheck creation time after lookup; psutil.terminate also protects
            # against PID reuse. Never terminate a process solely for its port.
            try:
                proc.terminate()
                proc.wait(timeout=state["stop_timeout_seconds"])
            except psutil.NoSuchProcess:
                pass
            except psutil.TimeoutExpired:
                state.update(phase="ownership_unverified", stop_requested_at=utc_now())
                write_json(path, state)
                raise LifecycleError("STOP_NOT_CONFIRMED", instance_id=instance_id) from None
        after, _ = self._verify_owned(state)
        ports = listeners(state["port"])
        original_listeners = [item for item in ports if item["pid"] == state["pid"]]
        if after is not None or original_listeners:
            raise LifecycleError("STOP_NOT_CONFIRMED", instance_id=instance_id)
        state.update(phase="stopped", stopped_at=utc_now(), stop_observation={
            "original_process_absent": True, "original_listener_absent": True,
            "all_port_listeners_absent": not ports, "other_listeners": ports,
            "prior_process_observation": actual})
        write_json(path, state)
        return {"instance_id": instance_id, "phase": "stopped", **state["stop_observation"]}
