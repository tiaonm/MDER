# D2独立监督端只有固定loopback目标及收尾权限，不持DB凭据或Grant签发私钥。
"""Independent, bounded D2 provider; no database or Grant signing authority.

Only the approved loopback health target is supported. Durable action claims are
obtained before every real action; uncertain dispatch is never replayed as work.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import threading
import time
from uuid import UUID, uuid4

import psutil
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .d2_common import canonical, mtls_post, serve_mtls, sha, sign, utcnow, verify, write_json
from .release import regular_path, verify_release


class SupervisorError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def uuid_text(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise SupervisorError("SUPERVISOR_UUID_INVALID") from None
    return value


def certificate_fingerprint(path):
    pem = regular_path(Path(path)).read_text(encoding="ascii")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def same_path(left, right):
    return os.path.normcase(str(Path(left).resolve())) == os.path.normcase(str(Path(right).resolve()))


# 固定host／port／脚本摘要与解释器身份，源代码须在平台发布目录外；不从配方开放任意命令。
def validate_manifest(manifest):
    if not isinstance(manifest, dict) or manifest.get("profile") != "d2-local-windows-v1":
        raise SupervisorError("SUPERVISOR_PROFILE_DENIED")
    for name in ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id", "operation_id", "target_snapshot_id", "instance_id"):
        uuid_text(manifest.get(name))
    if type(manifest.get("generation")) is not int or manifest["generation"] < 1:
        raise SupervisorError("SUPERVISOR_GENERATION_INVALID")
    for name in ("driver_revision", "provenance_ref", "source_assurance_ref", "identity_ref"):
        if not isinstance(manifest.get(name), str) or not manifest[name] or len(manifest[name]) > 256:
            raise SupervisorError("SUPERVISOR_REFERENCE_MISSING")
    recipe = manifest.get("recipe")
    if not isinstance(recipe, dict) or set(recipe) != {
            "interpreter", "script_path", "script_sha256", "cwd", "host", "port", "target_ref"}:
        raise SupervisorError("SUPERVISOR_RECIPE_INVALID")
    if recipe.get("host") != "127.0.0.1" or type(recipe.get("port")) is not int or recipe["port"] != 18761:
        raise SupervisorError("SUPERVISOR_TARGET_DENIED")
    uuid_text(recipe.get("target_ref"))
    if (not isinstance(recipe.get("script_sha256"), str) or len(recipe["script_sha256"]) != 64
            or any(char not in "0123456789abcdef" for char in recipe["script_sha256"])):
        raise SupervisorError("SUPERVISOR_SOURCE_DIGEST_INVALID")
    interpreter = regular_path(Path(recipe["interpreter"]))
    script = regular_path(Path(recipe["script_path"]))
    cwd = regular_path(Path(recipe["cwd"]), directory=True)
    # The Windows venv redirector creates an extra launcher/child process. This
    # fixed stdlib SUT uses the base interpreter so its parent/PID is the actual
    # independently supervised child, while the Supervisor stays in its venv.
    base_interpreter = getattr(sys, "_base_executable", None) or sys.executable
    if not same_path(interpreter, base_interpreter) or script.parent != cwd or script.suffix != ".py":
        raise SupervisorError("SUPERVISOR_COMMAND_DENIED")
    if sha(script) != recipe["script_sha256"]:
        raise SupervisorError("SUPERVISOR_TARGET_CHANGED")
    return recipe


# 签名与完整绑定始终必需；active=false只供读取／重贴旧事实，不授权过期新动作。
def validate_token(token, manifest, settings, *, active=True):
    try:
        body = verify(token, Path(settings["grant_public_key"]))
        digest = hashlib.sha256(canonical(manifest)).hexdigest()
        expected = {name: manifest[name] for name in (
            "workspace_id", "scope_id", "run_id", "attempt_id", "operation_id", "generation")}
        expected.update(manifest_digest=digest, audience="d2-supervisor",
            holder_fingerprint=certificate_fingerprint(settings["cert"]))
        if any(body.get(name) != value for name, value in expected.items()):
            raise SupervisorError("SUPERVISOR_TOKEN_BINDING_DENIED")
        expires = datetime.fromisoformat(body["expires_at"])
        if expires.tzinfo is None:
            raise SupervisorError("SUPERVISOR_TOKEN_INVALID")
        if active and expires <= datetime.now(timezone.utc):
            raise SupervisorError("SUPERVISOR_TOKEN_EXPIRED")
        return body
    except SupervisorError:
        raise
    except Exception:
        raise SupervisorError("SUPERVISOR_TOKEN_INVALID") from None


def tcp_listeners(port):
    try:
        return [{"pid": c.pid, "host": c.laddr.ip, "port": c.laddr.port}
            for c in psutil.net_connections(kind="tcp")
            if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port]
    except (psutil.Error, OSError):
        raise SupervisorError("SUPERVISOR_LISTENER_UNAVAILABLE") from None


# 用PID、创建时间、解释器、argv及cwd核原进程世代，权限不足不当作不存在。
def observe_process(pid, expected):
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            observed = {"pid": pid, "create_time": proc.create_time(), "exe": proc.exe(),
                "argv": proc.cmdline(), "cwd": proc.cwd(), "parent_pid": proc.ppid()}
        matches = (abs(observed["create_time"] - expected["create_time"]) < 0.0001
            and same_path(observed["exe"], expected["interpreter"])
            and same_path(observed["cwd"], expected["cwd"])
            and len(observed["argv"]) == 3 and observed["argv"][1] == "-B"
            and same_path(observed["argv"][0], expected["interpreter"])
            and same_path(observed["argv"][2], expected["script_path"]))
        return proc, matches, observed
    except psutil.NoSuchProcess:
        return None, False, None
    except (psutil.Error, OSError, ValueError):
        raise SupervisorError("SUPERVISOR_PROCESS_IDENTITY_UNKNOWN") from None


# 只对匹配原身份的自有进程停止并核进程／监听缺席，PID复用不授权动新进程。
def cleanup_owned(expected):
    """A separate service management authority, restricted to this owned handle."""
    attempt = {"resource": "target", "action": "stop_owned_process", "at": utcnow(),
        "source": "supervisor_os_observation", "confirmed": False, "observation": {}}
    try:
        proc, matches, before = observe_process(expected["pid"], expected)
        if proc is not None and not matches:
            raise SupervisorError("SUPERVISOR_PROCESS_OWNERSHIP_MISMATCH")
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except psutil.NoSuchProcess:
                pass
        after, after_matches, after_observation = observe_process(expected["pid"], expected)
        # PID reuse belongs to someone else. It must not authorize any action.
        original_absent = after is None or not after_matches
        ports = tcp_listeners(expected["port"])
        original_ports = [item for item in ports if item["pid"] == expected["pid"]]
        attempt["confirmed"] = original_absent and not original_ports
        attempt["observation"] = {"pid": expected["pid"], "create_time": expected["create_time"],
            "prior_process_observation": before, "original_process_absent": original_absent,
            "original_listener_absent": not original_ports, "all_port_listeners_absent": not ports,
            "other_listeners": [item for item in ports if item["pid"] != expected["pid"]],
            "pid_reused_observation": after_observation if after is not None and not after_matches else None}
    except Exception as exc:
        attempt["observation"] = {"pid": expected.get("pid"), "create_time": expected.get("create_time"),
            "error": getattr(exc, "code", "SUPERVISOR_CLEANUP_UNKNOWN")}
    return {"attempts": [attempt], "confirmed": attempt["confirmed"] is True}


# 单次已获动作准入的有界请求；连接失败为未发送，写入阶段失败保持发送未知。
def read_health(recipe):
    """One already-authorized bounded request; no redirects or proxy fallback."""
    request = {"method": "GET", "url": "http://127.0.0.1:18761/health",
        "headers": {"Connection": "close"}, "body": None, "actually_sent": False}
    result = {"request": request, "response": {"received": False, "status": None, "headers": {},
        "body_sha256": None, "captured_bytes": 0, "body_complete": False, "body_available": False},
        "response_body_b64": None}
    connection = http.client.HTTPConnection("127.0.0.1", recipe["port"], timeout=2)
    try:
        connection.connect()
        # Failed connect proves no HTTP write; a failed write is uncertain.
        request["actually_sent"] = None
        connection.request("GET", "/health", headers=request["headers"])
        request["actually_sent"] = True
        response = connection.getresponse()
        result["response"].update(received=True, status=response.status,
            headers={key.lower(): value for key, value in response.getheaders()
                if key.lower() in {"content-type", "content-length"}})
        raw = response.read(4097)
        complete = len(raw) <= 4096
        captured = raw[:4096]
        result["response"].update(body_sha256=hashlib.sha256(captured).hexdigest(),
            captured_bytes=len(captured), body_complete=complete, body_available=True)
        result["response_body_b64"] = base64.b64encode(captured).decode("ascii")
        result["response"]["capture_state"] = "complete" if complete else "truncated"
    except (OSError, http.client.HTTPException) as exc:
        result["response"]["missing_reason"] = type(exc).__name__
    finally:
        connection.close()
    result["received_at"] = utcnow()
    return result


def require_health(result, expected):
    response = result["response"]
    if (response["received"] is not True or response["status"] != 200
            or response["body_complete"] is not True or response["body_available"] is not True):
        raise SupervisorError("SUPERVISOR_HEALTH_UNAVAILABLE")
    try:
        body = json.loads(base64.b64decode(result["response_body_b64"], validate=True).decode("utf-8"))
        if body != {"status": "ready", "instance_id": expected["instance_id"],
                "target_ref": expected["target_ref"], "pid": expected["pid"], "initialized": True}:
            raise ValueError
    except (ValueError, TypeError, UnicodeError):
        raise SupervisorError("SUPERVISOR_HEALTH_BINDING_MISMATCH") from None


class Supervisor:
    def __init__(self, settings):
        if any(key in settings for key in ("db_file", "db", "database", "db_password", "grant_private_key")):
            raise SupervisorError("SUPERVISOR_FORBIDDEN_CREDENTIAL_CONFIGURATION")
        self.settings = settings
        self.runtime = Path(settings["runtime_root"]).absolute()
        self.runtime.mkdir(parents=True, exist_ok=True)
        self.runtime = regular_path(self.runtime, directory=True)
        self.platform_root = regular_path(Path(settings["platform_root"]), directory=True)
        if self.runtime.is_relative_to(self.platform_root):
            raise SupervisorError("SUPERVISOR_RUNTIME_INSIDE_RELEASE")
        self.lock = threading.Lock()

    def control(self, path, payload):
        return mtls_post(self.settings["control_url"], path, payload,
            self.settings["cert"], self.settings["key"], self.settings["ca"])

    # 先取得耐久动作准入并记journal；旧动作execute=false时拒绝二次执行。
    def action(self, manifest, token, journal, folder, kind, ordinal):
        key = f"{manifest['operation_id']}:{kind}:{ordinal}"
        response = self.control("/supervisor/action", {"operation_id": manifest["operation_id"],
            "token": token, "kind": kind, "action_key": key})
        entry = {"kind": kind, "ordinal": ordinal, "action_key": key, "authorized_at": utcnow(),
            "action_id": response.get("action_id"), "allowed": response.get("allowed") is True,
            "execute": response.get("execute") is True}
        journal["actions"].append(entry)
        write_json(folder / "journal.json", journal)
        if response.get("allowed") is not True or response.get("execute") is not True:
            # A replayed debit receipt cannot authorize a second network send.
            raise SupervisorError("SUPERVISOR_ACTION_NOT_EXECUTABLE")
        return entry

    # 只读已有回执或unknown阶段，不通过查看自动启动／核清。
    def inspect(self, operation_id):
        operation_id = uuid_text(operation_id)
        folder = self.runtime / operation_id
        if not folder.exists():
            return {"ok": True, "operation_id": operation_id, "status": "not_registered"}
        regular_path(folder, directory=True)
        receipt = folder / "receipt.json"
        if receipt.exists():
            envelope = json.loads(regular_path(receipt).read_text(encoding="utf-8"))
            return {"ok": True, "operation_id": operation_id,
                "status": envelope["body"]["status"], "envelope": envelope}
        journal = json.loads(regular_path(folder / "journal.json").read_text(encoding="utf-8"))
        return {"ok": True, "operation_id": operation_id, "status": "unknown",
            "phase": journal.get("phase"), "process": journal.get("process")}

    # 旧operation只检查与重贴原事实；全新operation才核当前配方／发布、领取一次执行权。
    def dispatch(self, manifest, token):
        with self.lock:
            # Existing immutable facts can be inspected/reposted after an action
            # Grant expires. Signature and full binding are still mandatory.
            validate_token(token, manifest, self.settings, active=False)
            digest = hashlib.sha256(canonical(manifest)).hexdigest()
            operation = uuid_text(manifest["operation_id"])
            folder = self.runtime / operation
            if folder.exists():
                regular_path(folder, directory=True)
                journal = json.loads(regular_path(folder / "journal.json").read_text(encoding="utf-8"))
                if journal.get("manifest_digest") != digest:
                    raise SupervisorError("SUPERVISOR_OPERATION_PAYLOAD_CONFLICT")
                old = self.inspect(operation)
                if "envelope" in old:
                    self.control("/supervisor/receipt", {"envelope": old["envelope"]})
                return old
            # Only a genuinely new operation reaches current recipe, release,
            # authorization and claim checks. There is no expired-work fallback.
            recipe = validate_manifest(manifest)
            validate_token(token, manifest, self.settings, active=True)
            if regular_path(Path(recipe["script_path"])).is_relative_to(self.platform_root):
                raise SupervisorError("SUPERVISOR_TARGET_INSIDE_RELEASE")
            verify_release(self.platform_root, Path(self.settings["baseline_path"]))
            registration = self.control("/supervisor/register", {"token": token, "manifest": manifest})
            if registration.get("operation_id") != operation:
                raise SupervisorError("SUPERVISOR_REGISTRATION_MISMATCH")
            if registration.get("claim") is not True:
                return {"ok": True, "operation_id": operation, "status": "unknown",
                    "reason": "STABLE_OPERATION_ALREADY_CLAIMED"}
            folder.mkdir(exist_ok=False)
            journal = {"operation_id": operation, "manifest_digest": digest, "phase": "claimed",
                "claimed_at": utcnow(), "actions": []}
            write_json(folder / "journal.json", journal)
            return self.execute(manifest, token, recipe, journal, folder)

    # 启动、就绪与单次检查各先记账；finally独立核清，缺进程身份或收尾不明一律unknown。
    def execute(self, manifest, token, recipe, journal, folder):
        process = None
        expected = None
        capture = {"request": {"method": "GET", "url": "http://127.0.0.1:18761/health",
                "headers": {}, "body": None, "actually_sent": False},
            "response": {"received": False, "status": None, "headers": {}, "body_sha256": None,
                "captured_bytes": 0, "body_complete": False, "body_available": False,
                "missing_reason": "CHECK_NOT_EXECUTED"}, "response_body_b64": None}
        cleanup = {"attempts": [], "confirmed": False}
        probe_count = 0
        check_count = 0
        started_at = None
        ready_at = None
        status = "failed"
        error = None
        try:
            if tcp_listeners(recipe["port"]):
                raise SupervisorError("SUPERVISOR_PORT_OCCUPIED")
            self.action(manifest, token, journal, folder, "start", 1)
            if sha(Path(recipe["script_path"])) != recipe["script_sha256"]:
                raise SupervisorError("SUPERVISOR_TARGET_CHANGED")
            env = {key: value for key, value in os.environ.items()
                if key.upper() in {"SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
            instance_id = manifest["instance_id"]
            env.update(PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1",
                QP_INSTANCE_ID=instance_id, QP_TARGET_REF=recipe["target_ref"],
                QP_HOST=recipe["host"], QP_PORT=str(recipe["port"]),
                QP_PARENT_PID=str(os.getpid()), QP_INITIALIZE="in_process")
            journal.update(phase="start_claimed", instance_id=instance_id)
            write_json(folder / "journal.json", journal)
            with (folder / "stdout.log").open("xb") as output, (folder / "stderr.log").open("xb") as stderr:
                process = subprocess.Popen([recipe["interpreter"], "-B", recipe["script_path"]],
                    cwd=recipe["cwd"], env=env, stdin=subprocess.DEVNULL, stdout=output,
                    stderr=stderr, shell=False, close_fds=True,
                    **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}))
            expected = {**recipe, "pid": process.pid,
                "create_time": psutil.Process(process.pid).create_time(), "instance_id": instance_id}
            started_at = utcnow()
            journal.update(phase="started", process=expected, started_at=started_at)
            write_json(folder / "journal.json", journal)
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise SupervisorError("SUPERVISOR_TARGET_EXITED")
                ports = tcp_listeners(recipe["port"])
                if ports:
                    if any(item["pid"] != process.pid or item["host"] != "127.0.0.1" for item in ports):
                        raise SupervisorError("SUPERVISOR_LISTENER_OWNERSHIP_MISMATCH")
                    break
                time.sleep(0.05)
            else:
                raise SupervisorError("SUPERVISOR_TARGET_NOT_LISTENING")
            proc, matches, observed = observe_process(process.pid, expected)
            if proc is None or not matches or observed["parent_pid"] != os.getpid():
                raise SupervisorError("SUPERVISOR_STARTED_IDENTITY_MISMATCH")
            journal["started_observation"] = observed
            journal["listener_observation"] = ports
            for ordinal in range(1, 6):
                action = self.action(manifest, token, journal, folder, "probe", ordinal)
                probe_count += 1
                probe = read_health(recipe)
                action.update(observed_at=probe["received_at"], received=probe["response"]["received"],
                    response_body_sha256=probe["response"]["body_sha256"])
                write_json(folder / "journal.json", journal)
                try:
                    require_health(probe, expected)
                    ready_at = utcnow()
                    break
                except SupervisorError as exc:
                    if exc.code == "SUPERVISOR_HEALTH_BINDING_MISMATCH" or ordinal == 5:
                        raise
                    time.sleep(0.05)
            self.action(manifest, token, journal, folder, "check", 1)
            check_count += 1
            capture = read_health(recipe)
            require_health(capture, expected)
            journal.update(phase="captured", ready_at=ready_at, capture=capture)
            write_json(folder / "journal.json", journal)
            status = "finished"
        except Exception as exc:
            error = getattr(exc, "code", "SUPERVISOR_EXECUTION_FAILED")
            status = "unknown" if process is not None and expected is None else "failed"
        finally:
            if expected is not None:
                cleanup = cleanup_owned(expected)
            elif process is None:
                cleanup = {"attempts": [{"resource": "target", "action": "not_started", "at": utcnow(),
                    "source": "supervisor_journal", "confirmed": True,
                    "observation": {"process_created": False}}], "confirmed": True}
            else:
                cleanup = {"attempts": [{"resource": "target", "action": "identity_unavailable", "at": utcnow(),
                    "source": "supervisor_journal", "confirmed": False,
                    "observation": {"pid": process.pid}}], "confirmed": False}
            if cleanup["confirmed"] is not True:
                status = "unknown"
        finished_at = utcnow()
        bundle = {name: manifest[name] for name in ("workspace_id", "scope_id", "run_id", "task_id",
            "attempt_id", "operation_id", "target_snapshot_id", "driver_revision", "provenance_ref",
            "source_assurance_ref", "identity_ref", "generation")}
        bundle.update(profile="d2-local-windows-v1", manifest_digest=journal["manifest_digest"],
            instance_id=journal.get("instance_id"), target_ref=recipe["target_ref"],
            started_at=started_at, ready_at=ready_at, finished_at=finished_at, status=status,
            process={"ownership": expected, "started_observation": journal.get("started_observation"),
                "listener_observation": journal.get("listener_observation"),
                "exit_code": process.poll() if process is not None else None},
            cleanup=cleanup, probe_count=probe_count, check_count=check_count,
            actions=journal["actions"], error=error, **capture)
        # received_at is this service's fixed receipt time, not target-provided.
        bundle["received_at"] = finished_at
        envelope = sign(bundle, Path(self.settings["receipt_private_key"]))
        write_json(folder / "receipt.json", envelope)
        journal.update(phase="receipted", status=status, finished_at=finished_at)
        write_json(folder / "journal.json", journal)
        self.control("/supervisor/receipt", {"envelope": envelope})
        return {"ok": True, "operation_id": manifest["operation_id"], "status": status, "envelope": envelope}


# 只有固定控制证书可派发／查看；关闭服务前核所有历史操作有已确认清理回执。
def create_app(settings):
    supervisor = Supervisor(settings)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.supervisor = supervisor

    def authenticated(request):
        if request.scope.get("tls_fingerprint") not in settings["allowed_control_fingerprints"]:
            raise SupervisorError("SUPERVISOR_CALLER_DENIED")

    @app.exception_handler(SupervisorError)
    async def error_response(_request, exc):
        return JSONResponse(status_code=409, content={"ok": False, "error": exc.code})

    @app.post("/dispatch")
    async def dispatch(request: Request):
        authenticated(request)
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {"manifest", "token"}:
            raise SupervisorError("SUPERVISOR_DISPATCH_INVALID")
        return await asyncio.to_thread(supervisor.dispatch, body["manifest"], body["token"])

    @app.post("/inspect")
    async def inspect(request: Request):
        authenticated(request)
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {"operation_id"}:
            raise SupervisorError("SUPERVISOR_INSPECT_INVALID")
        return supervisor.inspect(body["operation_id"])

    @app.post("/shutdown")
    async def shutdown(request: Request):
        authenticated(request)
        if supervisor.lock.locked():
            raise SupervisorError("SUPERVISOR_ACTIVE_OPERATION")
        for folder in supervisor.runtime.iterdir():
            if folder.is_dir():
                uuid_text(folder.name)
                record = supervisor.inspect(folder.name)
                if "envelope" not in record or record["envelope"]["body"].get("cleanup", {}).get("confirmed") is not True:
                    raise SupervisorError("SUPERVISOR_UNRESOLVED_RESOURCE")
        callback = getattr(app.state, "shutdown_callback", None)
        if callback is None:
            raise SupervisorError("SUPERVISOR_SHUTDOWN_UNAVAILABLE")
        threading.Timer(0.1, callback).start()
        return {"ok": True}

    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True)
    args = parser.parse_args(argv)
    settings = json.loads(regular_path(args.settings).read_text(encoding="utf-8"))
    if settings.get("host") != "127.0.0.1":
        raise SupervisorError("SUPERVISOR_LOOPBACK_ONLY")
    app = create_app(settings)
    serve_mtls(app, settings["host"], settings["port"], settings["cert"], settings["key"],
        settings["ca"], settings["allowed_control_fingerprints"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
