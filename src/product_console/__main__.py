# 本地控制台生命周期入口：prepare/start/status/stop都有独立副作用边界。
# 归属以持久记录、进程创建时间、解释器、命令和会话实例共同核对，不按端口任意接管。
"""Prepare, start, inspect or stop the local D9 product console."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
from http import cookies
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid
from workspace_layout import workspace_root

import psutil

from . import __version__
from .environment import Environment, EnvironmentError, write_json

HTTP_PORT = 18769
HTTP_PROFILE = "d9-local-single-operator"


# 表示生命周期未能按归属/状态契约完成；由CLI转换成有限错误码，不自动强杀。
class ConsoleError(RuntimeError):
    pass


# 协调产品HTTP与自有数据库，持久保留owner与退出证明；未知状态不会因重试直接抹除。
class ConsoleLifecycle:
    # 绑定规范化根目录、固定回环端口、解释器和精确启动参数；这里只准备上下文，不起服务。
    def __init__(self, root, expected_version=None):
        self.expected_version = expected_version or __version__
        self.environment = Environment(root)
        self.root = self.environment.root
        self.runtime = self.environment.runtime
        self.owner_path = self.runtime / "http-owner.json"
        self.url = f"http://127.0.0.1:{HTTP_PORT}"
        self.workspace = hashlib.sha256(str(self.root).casefold().encode("utf-8")).hexdigest()
        self.python = self.root / "env/d2/Scripts/python.exe"
        self.base_python = Path(sys._base_executable).resolve()
        self.arguments = ["-X", "utf8", "-B", "-m", "product_console.server",
                          "--root", str(self.root), "--port", str(HTTP_PORT)]

    # 复用环境事件渠道并加http_前缀，使数据库和HTTP生命周期事件可区分。
    def event(self, action, **facts):
        self.environment.event("http_" + action, **facts)

    # PID需连同创建时间、解释器和命令保存；PID单值不能防止进程号复用。
    @staticmethod
    def identity(process):
        return {"pid": process.pid, "create_time": process.create_time(),
                "executable": process.exe(), "cmdline": process.cmdline()}

    # 核当前PID世代、真实解释器文件和完整参数；权限/查询失败归未知，不当作已退出。
    def verify_process(self, expected):
        try:
            process = psutil.Process(int(expected["pid"]))
            actual = self.identity(process)
            if abs(actual["create_time"] - float(expected["create_time"])) > 0.01:
                raise ConsoleError("D9_HTTP_PROCESS_GENERATION_MISMATCH")
            if not Path(actual["executable"]).samefile(self.base_python):
                raise ConsoleError("D9_HTTP_EXECUTABLE_MISMATCH")
            if actual["cmdline"][1:] != self.arguments:
                raise ConsoleError("D9_HTTP_COMMAND_BINDING_MISMATCH")
            if expected.get("cmdline") and actual["cmdline"] != expected["cmdline"]:
                raise ConsoleError("D9_HTTP_SAVED_COMMAND_MISMATCH")
            return process
        except psutil.Error as exc:
            raise ConsoleError("D9_HTTP_PROCESS_STATE_UNKNOWN") from exc

    # 委托Environment的世代保护缺席检查，复用相同的PID复用语义。
    @staticmethod
    def absent(expected):
        return Environment.process_absent(expected)

    # 短暂独占绑定回环端口，仅证明当前可占用；失败拒绝，不结束端口上的未知进程。
    def free_port(self):
        with socket.socket() as probe:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                probe.bind(("127.0.0.1", HTTP_PORT))
            except OSError as exc:
                raise ConsoleError("D9_HTTP_PORT_IN_USE_OR_UNKNOWN") from exc

    # 仅请求既定本地控制台，回执限制1MiB并要求200；Cookie/CSRF只在内存传递。
    # 连接在finally关闭，传输失败不说明此前控制动作必定未发生。
    def request(self, method, path, *, cookie=None, csrf=None, body=None, key=None):
        connection = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=2)
        headers = {}
        if cookie:
            headers["Cookie"] = cookie
        if body is not None:
            body = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers.update({"Content-Type": "application/json", "Origin": self.url,
                            "X-Console-CSRF": csrf or "", "Idempotency-Key": key or ""})
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ConsoleError("D9_HTTP_RESPONSE_TOO_LARGE")
            if response.status != 200:
                raise ConsoleError("D9_HTTP_HEALTH_OR_CONTROL_REJECTED")
            return data, response.getheader("Set-Cookie")
        finally:
            connection.close()

    # 经首页Cookie、session与可选DB health交叉核工作区、版本、profile和实际实例。
    # 停止允许跳过数据库健康投影，但保留HTTP身份/CSRF验证，避免DB异常使原HTTP永远无法排空。
    def handshake(self, *, require_database=True):
        _, raw_cookie = self.request("GET", "/")
        jar = cookies.SimpleCookie()
        jar.load(raw_cookie or "")
        if "d9_session" not in jar:
            raise ConsoleError("D9_HTTP_BOOTSTRAP_COOKIE_MISSING")
        cookie = "d9_session=" + jar["d9_session"].value
        raw, _ = self.request("GET", "/api/session", cookie=cookie)
        session = json.loads(raw.decode("utf-8"))
        health = None
        if require_database:
            raw, _ = self.request("GET", "/api/health", cookie=cookie)
            health = json.loads(raw.decode("utf-8"))
        for item in ([session, health] if health is not None else [session]):
            if (item.get("workspace") != self.workspace or item.get("version") != self.expected_version or
                    item.get("execution_enabled") is not False):
                raise ConsoleError("D9_HTTP_WORKSPACE_OR_VERSION_MISMATCH")
        if session.get("profile") != HTTP_PROFILE or (health is not None and health.get("database") != "ready"):
            raise ConsoleError("D9_HTTP_PROFILE_OR_DATABASE_MISMATCH")
        identity = {key: session.get(key) for key in ("pid", "create_time", "instance_id")}
        if not isinstance(identity["pid"], int) or not isinstance(identity["create_time"], (int, float)):
            raise ConsoleError("D9_HTTP_IDENTITY_MISSING")
        if health is not None and any(health.get(key) != value for key, value in identity.items()):
            raise ConsoleError("D9_HTTP_HEALTH_IDENTITY_MISMATCH")
        try:
            uuid.UUID(identity["instance_id"])
        except (ValueError, TypeError, AttributeError) as exc:
            raise ConsoleError("D9_HTTP_INSTANCE_ID_INVALID") from exc
        if not isinstance(session.get("csrf_token"), str) or not session["csrf_token"]:
            raise ConsoleError("D9_HTTP_CONTROL_TOKEN_MISSING")
        # Cookie and CSRF stay in memory; only the identity projection is persisted.
        return identity, cookie, session["csrf_token"]

    # 没有owner返回None；存在时核profile/端口/workspace/真实根目录，不能借别的项目记录接管。
    def read_owner(self):
        if not self.owner_path.exists():
            return None
        value = json.loads(self.owner_path.read_text(encoding="utf-8"))
        if (value.get("profile"), value.get("port"), value.get("workspace")) != (
                HTTP_PROFILE, HTTP_PORT, self.workspace):
            raise ConsoleError("D9_HTTP_OWNER_RECORD_MISMATCH")
        if not Path(value["root"]).samefile(self.root):
            raise ConsoleError("D9_HTTP_OWNER_WORKSPACE_MISMATCH")
        return value

    # 先核OS进程身份，再核当前会话实例与已存owner一致，返回仅本次控制所需的内存凭据。
    def verified_owner(self, owner, *, require_database=True):
        if not owner.get("server"):
            raise ConsoleError("D9_HTTP_START_NOT_YET_CONFIRMED")
        self.verify_process(owner["server"])
        identity, cookie, csrf = self.handshake(require_database=require_database)
        saved = owner["server"]
        if (identity["pid"] != saved["pid"] or
                abs(identity["create_time"] - saved["create_time"]) > 0.01 or
                identity["instance_id"] != owner.get("instance_id")):
            raise ConsoleError("D9_HTTP_HEALTH_SAVED_IDENTITY_MISMATCH")
        return identity, cookie, csrf

    # owner缺失仍检查端口；进程存在必须核身份，launcher未退出而server未知不能记stopped。
    def http_status(self, *, require_database=True):
        owner = self.read_owner()
        if owner is None:
            self.free_port()
            return {"state": "not_started", "port": HTTP_PORT}
        server = owner.get("server")
        if server and not self.absent(server):
            identity, _, _ = self.verified_owner(owner, require_database=require_database)
            return {"state": "running", "port": HTTP_PORT, "ownership_verified": True, **identity}
        launcher = owner.get("launcher")
        if launcher and not self.absent(launcher):
            raise ConsoleError("D9_HTTP_LAUNCHER_STILL_PRESENT_STATE_UNKNOWN")
        self.free_port()
        return {"state": "stopped", "port": HTTP_PORT, "original_processes_absent": True}

    # 组合数据库和HTTP两类现状；execution_enabled=False是通用入口投影，不替代各专用能力门。
    def status(self):
        return {"ok": True, "database": self.environment.status(), "http": self.http_status(),
                "url": self.url, "execution_enabled": False}

    # 必须有原实例耐久退出文件，并核PID/创建时间、请求排空与监听关闭；缺证据保留数据库。
    def verify_exit_journal(self, owner):
        if not owner.get("server") or not owner.get("instance_id"):
            raise ConsoleError("D9_HTTP_START_OR_EXIT_UNCONFIRMED_DATABASE_RETAINED")
        journal_path = self.runtime / "http-exits" / (owner["instance_id"] + ".json")
        if not journal_path.is_file():
            raise ConsoleError("D9_HTTP_EXIT_JOURNAL_MISSING_DATABASE_RETAINED")
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        if (journal.get("instance_id") != owner["instance_id"] or
                journal.get("pid") != owner["server"]["pid"] or
                abs(journal.get("create_time", 0) - owner["server"]["create_time"]) > 0.01):
            raise ConsoleError("D9_HTTP_EXIT_JOURNAL_IDENTITY_MISMATCH")
        if (journal.get("requests_drained") is not True or journal.get("active_requests") != 0 or
                journal.get("listener_closed") is not True):
            raise ConsoleError("D9_HTTP_DRAIN_UNCONFIRMED_DATABASE_RETAINED")

    # 核工具并先起自有DB；既有HTTP需身份一致才复用，新启动先耐久写starting owner再轮询。
    # 健康确认还核launcher到server的真实父子关系；15秒未确认保留责任，不自动kill。
    def start(self):
        self.environment.validate_tools()
        database = self.environment.start()
        current = self.http_status()
        if current["state"] == "running":
            self.event("start_reused", server=current)
            return {"ok": True, "database": database, "http": current, "url": self.url,
                    "execution_enabled": False}
        self.free_port()
        logs = self.runtime / "http-logs"
        logs.mkdir(parents=True, exist_ok=True)
        log = logs / ("server-" + uuid.uuid4().hex + ".log")
        self.event("start_requested", port=HTTP_PORT, log=str(log))
        with log.open("xb") as output:
            child = subprocess.Popen([str(self.python), *self.arguments], cwd=self.root,
                                     stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                     creationflags=subprocess.CREATE_NO_WINDOW, close_fds=True)
        launcher_process = psutil.Process(child.pid)
        launcher = self.identity(launcher_process)
        owner = {"profile": HTTP_PROFILE, "workspace": self.workspace, "root": str(self.root),
                 "port": HTTP_PORT, "url": self.url, "version": __version__, "active": True,
                 "phase": "starting", "launcher": launcher, "log": str(log),
                 "recorded_at": datetime.now(timezone.utc).isoformat()}
        write_json(self.owner_path, owner)
        deadline = time.monotonic() + 15
        last_error = "D9_HTTP_START_HEALTH_NOT_READY"
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise ConsoleError("D9_HTTP_LAUNCH_PROCESS_EXITED")
            try:
                identity, _, _ = self.handshake()
                server = self.verify_process(identity)
                if server.pid != child.pid and child.pid not in [parent.pid for parent in server.parents()]:
                    raise ConsoleError("D9_HTTP_SERVER_NOT_LAUNCH_DESCENDANT")
                saved = self.identity(server)
                owner.update(phase="running", server=saved, instance_id=identity["instance_id"],
                             confirmed_at=datetime.now(timezone.utc).isoformat())
                write_json(self.owner_path, owner)
                self.event("start_confirmed", launcher=launcher, server=saved,
                           instance_id=identity["instance_id"], port=HTTP_PORT)
                return {"ok": True, "database": database, "http": self.http_status(),
                        "url": self.url, "execution_enabled": False}
            except (OSError, ValueError, http.client.HTTPException, ConsoleError) as exc:
                last_error = str(exc) if isinstance(exc, ConsoleError) else type(exc).__name__.upper()
                time.sleep(0.1)
        self.event("start_unconfirmed", launcher=launcher, error=last_error,
                   unknown_responsibility_retained=True)
        raise ConsoleError("D9_HTTP_START_UNCONFIRMED_NO_AUTOMATIC_KILL")

    # 只对已核原实例发关闭请求，随后核原进程树、退出journal和端口，ACK本身不授权停DB。
    # 安全/测试/原生任务尚有活动或unknown锁时拒绝停止数据库；已经失联的实例也不绕过此责任门。
    def stop(self):
        self.environment.validate_tools()
        owner = self.read_owner()
        # Shutdown authority comes from the saved process generation and live
        # session identity. A failed DB health projection must not prevent the
        # same authenticated process from draining and releasing its listener.
        # Start/status still require a healthy database; no ownership check is
        # skipped, and database stop separately verifies the real data root.
        current = self.http_status(require_database=False)
        if current["state"] == "running":
            identity, cookie, csrf = self.verified_owner(owner, require_database=False)
            process = self.verify_process(owner["server"])
            tracked = [self.identity(item) for item in process.children(recursive=True)]
            tracked.append(owner["server"])
            if owner.get("launcher"):
                tracked.append(owner["launcher"])
            self.event("stop_requested", server=owner["server"], tracked_processes=tracked,
                       instance_id=identity["instance_id"])
            raw, _ = self.request("POST", "/api/local/shutdown", cookie=cookie, csrf=csrf,
                                  body={}, key="shutdown-" + uuid.uuid4().hex)
            receipt = json.loads(raw.decode("utf-8"))
            if receipt.get("stopping") is not True:
                raise ConsoleError("D9_HTTP_SHUTDOWN_RECEIPT_INVALID")
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if all(self.absent(item) for item in tracked):
                    break
                time.sleep(0.05)
            if not all(self.absent(item) for item in tracked):
                self.event("stop_unconfirmed", server=owner["server"],
                           unknown_responsibility_retained=True)
                raise ConsoleError("D9_HTTP_STOP_NOT_CONFIRMED_NO_AUTOMATIC_KILL")
            self.verify_exit_journal(owner)
            self.free_port()
            write_json(self.owner_path, {**owner, "phase": "stopped", "active": False,
                       "exit_observed_at": datetime.now(timezone.utc).isoformat()})
            self.event("stop_confirmed", server=owner["server"], original_processes_absent=True,
                       port_free=True, metadata_preserved=True)
        elif owner is not None and owner.get("active"):
            # A retry after an unconfirmed exit must not bypass the original
            # instance's drain evidence merely because its PID has since gone.
            self.verify_exit_journal(owner)
        # No database stop until original HTTP processes and listening port have
        # actually gone. A shutdown ACK alone cannot authorize this transition.
        self.free_port()
        from .imported_tests import has_retained_responsibility as imported_responsibility
        from .security.task_records import has_retained_responsibility as security_responsibility
        if security_responsibility(self.root):
            raise ConsoleError("SECURITY_TASK_RESPONSIBILITY_REMAINS_DATABASE_STOP_DENIED")
        if imported_responsibility(self.root):
            raise ConsoleError("D18_TEST_RESPONSIBILITY_REMAINS_DATABASE_STOP_DENIED")
        from .project_tests import has_retained_responsibility
        if has_retained_responsibility(self.root):
            raise ConsoleError("D14_TEST_RESPONSIBILITY_REMAINS_DATABASE_STOP_DENIED")
        if self.environment.status()["state"] == "running":
            # This check remains effective if HTTP was already absent. A lost
            # coordinator does not authorize stopping a database under a live
            # child or discarding an unknown execution's retained responsibility.
            from .store import Store
            with Store.from_root(self.root, "local-lifecycle").connect() as db:
                if db.execute("SELECT to_regclass('d12_core.locks') AS table_ref").fetchone()["table_ref"]:
                    if db.execute("SELECT 1 FROM d12_core.locks LIMIT 1").fetchone():
                        raise ConsoleError("D12_NATIVE_RESPONSIBILITY_REMAINS_DATABASE_STOP_DENIED")
        database = self.environment.stop()
        return {"ok": True, "database": database, "http": self.http_status(),
                "metadata_preserved": True, "execution_enabled": False}


# 显式选择四种动作；expected-version仅用于指定旧实例停止，不用旧版本参数启动新服务。
# 仅输出有限结构化错误并记失败事件，未确认的生命周期不伪装成功。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "start", "stop", "status"))
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    parser.add_argument("--expected-version", choices=("0.15.0rc1", "0.16.0rc1", "0.16.0rc2", "0.16.0rc3", "0.17.0rc1", "0.17.0rc2", "0.17.0rc3", "0.17.0rc4", "0.18.0rc1", "0.18.0rc2", "0.18.0rc3", "0.18.0rc4", "0.19.0rc1", "0.19.0rc2", "0.20.0rc1", "0.21.0rc1", "0.21.0rc2", "0.23.0rc1", "0.24.0rc1", "0.24.0rc2", __version__))
    args = parser.parse_args()
    lifecycle = None
    try:
        if args.expected_version and args.action != "stop":
            raise ConsoleError("EXPECTED_VERSION_ONLY_FOR_EXPLICIT_STOP")
        lifecycle = ConsoleLifecycle(args.root, expected_version=args.expected_version)
        result = lifecycle.environment.prepare() if args.action == "prepare" else getattr(lifecycle, args.action)()
    except Exception as exc:
        error = str(exc) if isinstance(exc, (ConsoleError, EnvironmentError)) else "D9_" + type(exc).__name__.upper()
        if lifecycle is not None and args.action != "status":
            lifecycle.event("action_failed", requested_action=args.action, error=error,
                            unknown_responsibility_retained=True)
        print(json.dumps({"ok": False, "action": args.action, "error": error}, ensure_ascii=True))
        return 1
    print(json.dumps({"action": args.action, **result}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
