# 受限域内固定launcher／HTTP及解析helper；不持Control／DB／签名权限，输出不能自行裁决核心状态。
"""Frozen, stdlib-only launcher/HTTP helper inside the restricted D4 domain.

This file is invoked directly with Python -I; it imports no project, Control,
database, signing material or Docker client. It executes only a fixed original
Python command or individually delivered loopback HTTP requests. A fresh nonce
gate lets the external Supervisor record real process identity before work.
Nothing written here authorizes an action or decides a core execution state.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlencode, unquote, urlsplit
from uuid import UUID


MAX_BYTES = 2 * 1024 * 1024
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
_HASH = re.compile(r"[0-9a-f]{64}\Z")
PARSER_DEPENDENCIES = "/opt/d4-parser"


class WorkerError(ValueError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def encoded(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _uuid(value):
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise WorkerError("WORKER_UUID_INVALID") from None


def _write(path, raw):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _json_file(path, value):
    _write(path, encoded(value) + b"\n")


def _read(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise WorkerError("WORKER_INPUT_FILE_INVALID")
    raw = path.read_bytes()
    def pairs(items):
        output = {}
        for key, value in items:
            if key in output:
                raise WorkerError("WORKER_DUPLICATE_KEY")
            output[key] = value
        return output
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=lambda token: (_ for _ in ()).throw(WorkerError("WORKER_NONFINITE_JSON")))
    except (ValueError, UnicodeError, RecursionError):
        raise WorkerError("WORKER_INPUT_JSON_INVALID") from None


# 只加载只读平台内登记解析器及固定解析依赖，不从项目目录或应用site取同名模块。
def _component(name):
    """Load a fixed RO platform parser, never import from the project/site."""
    if name not in {"d4_junit", "d4_openapi", "d4_flow"}:
        raise WorkerError("WORKER_COMPONENT_DENIED")
    module_name = "_d4_isolated_" + name
    if module_name in sys.modules:
        return sys.modules[module_name]
    if name == "d4_openapi" and PARSER_DEPENDENCIES not in sys.path:
        # This prepared image directory contains the frozen platform PyYAML
        # only. It is separate from app dependencies and never executes .pth.
        sys.path.insert(0, PARSER_DEPENDENCIES)
    path = Path(__file__).absolute().parent / (name + ".py")
    specification = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(specification)
    sys.modules[module_name] = module
    try:
        specification.loader.exec_module(module)
    except Exception:
        del sys.modules[module_name]
        raise
    return module


# 4MiB例外只供schema_document用途，普通HTTP／XML／解析原件仍按2MiB读取。
def _raw(path, *, schema_document=False):
    # Only contract_compile selects this fixed document limit. Ordinary HTTP,
    # XML, command facts and parser outputs retain their existing 2 MiB bound.
    if type(schema_document) is not bool:
        raise WorkerError("WORKER_RAW_PURPOSE_INVALID")
    limit = MAX_DOCUMENT_BYTES if schema_document else MAX_BYTES
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise WorkerError("WORKER_RAW_FILE_INVALID")
    raw = path.read_bytes()
    if len(raw) > limit:
        raise WorkerError("WORKER_RAW_FILE_LIMIT")
    return raw


# 在原受限域内解析JUnit，结果绑定原XML及execution字节摘要；解析失败保留原件与错误。
def parse_pytest(output):
    """Parse original XML inside this same nonroot, no-network domain."""
    output = Path(output)
    execution_raw = _raw(output / "execution.json")
    execution = _read(output / "execution.json")
    xml_path = output / "junit.xml"
    raw = _raw(xml_path) if xml_path.exists() else None
    fact = {"schema": "d4-pytest-parser/v1", "execution_sha256": hashlib.sha256(execution_raw).hexdigest(),
        "junit_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None, "error": None, "observation": None}
    try:
        fact["observation"] = _component("d4_junit").observe_pytest(
            execution.get("exit_code"), raw, exit_reason=execution.get("exit_reason", "unavailable"))
        if len(encoded(fact)) > MAX_BYTES:
            raise WorkerError("WORKER_PARSER_OUTPUT_LIMIT")
    except Exception as exc:
        fact.update(observation=None, error={"code": getattr(exc, "code", "WORKER_ISOLATED_JUNIT_PARSER_ERROR")})
    _json_file(output / "parser-observation.json", fact)
    return fact


# 仅固定编译／比较／流程观察命令，输入序号及正文摘要闭合，缓存不是额外抓取或执行权限。
def parser_command(command, output, cache):
    """Two fixed response-parser operations; no file/URL/reference fetching."""
    kind = command["kind"]
    common = {"kind", "operation_id", "sequence", "port", "action_id"}
    extras = {"contract_compile": {"source_sequence", "media_type", "method", "path_template"},
              "contract_compare": {"response_sequence", "expected_status"},
              "flow_observe": {"response_sequence", "expectation", "data"}}
    if kind not in extras:
        raise WorkerError("WORKER_PARSER_COMMAND_INVALID")
    required = common | extras[kind]
    if set(command) != required:
        raise WorkerError("WORKER_PARSER_COMMAND_INVALID")
    _uuid(command["action_id"])
    inputs, result, error = [], None, None
    try:
        component = _component("d4_flow" if kind == "flow_observe" else "d4_openapi")
        if kind == "contract_compile":
            sequence = command["source_sequence"]
            if type(sequence) is not int or not 1 <= sequence < command["sequence"] or cache:
                raise WorkerError("WORKER_PARSER_SEQUENCE_INVALID")
            raw = _raw(output / "responses" / f"{sequence:04d}" / "wire.body", schema_document=True)
            source = {"sequence": sequence, "body_sha256": hashlib.sha256(raw).hexdigest()}
            inputs = [source]
            compiled = component.compile_operation(component.load_openapi_document(raw, command["media_type"]),
                command["method"], command["path_template"])
            cache.update(compiled=compiled, source=source)
            result = {"compiled_sha256": hashlib.sha256(encoded(compiled)).hexdigest()}
        elif kind == "contract_compare":
            sequence = command["response_sequence"]
            if type(sequence) is not int or not 1 <= sequence < command["sequence"] or set(cache) != {"compiled", "source"}:
                raise WorkerError("WORKER_PARSER_SEQUENCE_INVALID")
            folder = output / "responses" / f"{sequence:04d}"
            raw, response = _raw(folder / "wire.body"), _read(folder / "response.json")
            inputs = [cache["source"], {"sequence": sequence, "body_sha256": hashlib.sha256(raw).hexdigest()}]
            result = component.compare_response(cache["compiled"], response["status"], raw, response["headers"].get("content-type", ""))
            if response["status"] != command["expected_status"]:
                result["issues"].append({"code": "FROZEN_EXPECTED_STATUS_MISMATCH", "location": "/status",
                    "expected": command["expected_status"], "actual": response["status"]})
                result["observation"] = "观察不一致"
        elif kind == "flow_observe":
            sequence = command["response_sequence"]
            if type(sequence) is not int or not 1 <= sequence < command["sequence"]:
                raise WorkerError("WORKER_PARSER_SEQUENCE_INVALID")
            folder = output / "responses" / f"{sequence:04d}"
            raw, response = _raw(folder / "wire.body"), _read(folder / "response.json")
            inputs = [{"sequence": sequence, "body_sha256": hashlib.sha256(raw).hexdigest()}]
            body = component.parse_response_json(raw) if raw else None
            result = {"json_body": body, "status_code": response["status"],
                "comparison": component.compare_expectation(command["expectation"], response["status"], body, command["data"])}
    except Exception as exc:
        code = getattr(exc, "code", None)
        error = {"code": code if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", code) else "WORKER_ISOLATED_OPENAPI_PARSER_ERROR",
                 "location": str(getattr(exc, "location", ""))[:1024], "detail": str(getattr(exc, "detail", ""))[:1024]}
    fact = {"schema": "d4-parser-fact/v1", "operation_id": command["operation_id"], "action_id": command["action_id"],
        "sequence": command["sequence"], "kind": kind, "inputs": inputs, "error": error, "result": result}
    if len(encoded(fact)) > MAX_BYTES:
        fact.update(result=None, error={"code": "WORKER_PARSER_OUTPUT_LIMIT"})
    return fact


def process_starttime(pid, *, proc_root=Path("/proc")):
    text = (proc_root / str(pid) / "stat").read_text(encoding="ascii")
    # comm can contain spaces and ')'; the final ')' terminates field 2.
    fields = text[text.rfind(")") + 2:].split()
    return int(fields[19])  # Linux proc(5), field 22: clock ticks since boot.


# nonce和动作ID绑定ready事实；外部监督记录实际身份并重核动作后才放行工作。
def _gate(output, nonce, action_id, *, seconds, monotonic=time.monotonic, sleep=time.sleep):
    if type(nonce) is not str or not _HASH.fullmatch(nonce):
        raise WorkerError("WORKER_NONCE_INVALID")
    _uuid(action_id)
    _json_file(output / "ready.json", {"schema": "d4-worker-ready/v1", "action_id": action_id,
               "nonce_sha256": hashlib.sha256(nonce.encode()).hexdigest(), "pid": os.getpid(),
               "starttime": process_starttime(os.getpid()), "at": now()})
    end = monotonic() + seconds
    while monotonic() < end:
        if (output / "gate.json").exists():
            if _read(output / "gate.json") != {"nonce": nonce, "action_id": action_id}:
                raise WorkerError("WORKER_GATE_BINDING_MISMATCH")
            return
        sleep(.02)
    raise WorkerError("WORKER_GATE_TIMEOUT")


def _safe_path(value):
    if (type(value) is not str or not value.startswith("/") or len(value) > 4096
            or any(char in value for char in ("\\", "?", "#")) or "//" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or re.search(r"%(?![0-9a-fA-F]{2})", value)):
        raise WorkerError("WORKER_LOOPBACK_PATH_DENIED")
    try:
        decoded = unquote(value, encoding="utf-8", errors="strict")
    except UnicodeError:
        raise WorkerError("WORKER_LOOPBACK_PATH_DENIED") from None
    if ("%" in decoded or "//" in decoded or any(char in decoded for char in "\\?#")
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
            or any(part in {".", ".."} for part in decoded.split("/"))
            or re.search(r"%(?:2f|5c)", value, re.I)):
        raise WorkerError("WORKER_LOOPBACK_PATH_DENIED")
    return value


def _redact(value):
    if type(value) is dict:
        return {key: "[redacted]" if key.lower() in {"password", "token", "authorization", "cookie", "secret"}
                else _redact(child) for key, child in value.items()}
    if type(value) is list:
        return [_redact(child) for child in value]
    return value


# 只执行监督逐条交付的loopback请求，purpose决定固定字节上限而非授权，凭据不写进公开请求头。
def capture_http(command, output, *, connector=http.client.HTTPConnection):
    """One request; only an authorized Supervisor selects schema_document.

    Purpose selects a fixed byte bound, never an authorization or caller-supplied
    limit. The Supervisor must derive it from its existing schema action. A URL,
    Accept header or missing purpose always keeps the ordinary response bound.
    """
    required = {"schema", "operation_id", "action_id", "sequence", "kind", "port", "method", "path", "query", "json_body", "identity_ref", "credential", "headers", "timeout_seconds"}
    if (type(command) is not dict or not required <= set(command) or set(command) - required - {"purpose"}
            or command["schema"] != "d4-http-command/v1" or command["kind"] != "http"):
        raise WorkerError("WORKER_HTTP_COMMAND_INVALID")
    purpose = command.get("purpose", "http_response")
    if (type(purpose) is not str or purpose not in {"schema_document", "http_response"}
            or purpose == "schema_document" and (command["method"] != "GET" or command["json_body"] is not None)):
        raise WorkerError("WORKER_HTTP_PURPOSE_INVALID")
    body_limit = MAX_DOCUMENT_BYTES if purpose == "schema_document" else MAX_BYTES
    _uuid(command["operation_id"]), _uuid(command["action_id"])
    if (type(command["port"]) is not int or not 1024 <= command["port"] <= 65535
            or command["method"] not in {"GET", "POST", "PUT", "PATCH", "DELETE"}
            or type(command["timeout_seconds"]) not in (int, float) or not 0 < command["timeout_seconds"] <= 60
            or type(command["query"]) is not dict or type(command["headers"]) is not dict
            or set(command["headers"]) - {"Accept"} or type(command["identity_ref"]) is not str):
        raise WorkerError("WORKER_HTTP_COMMAND_INVALID")
    path = _safe_path(command["path"])
    if command["query"]:
        if any(type(key) is not str or type(value) not in (str, int, float, bool, type(None)) for key, value in command["query"].items()):
            raise WorkerError("WORKER_QUERY_INVALID")
        path += "?" + urlencode(command["query"])
    headers = {"Connection": "close", **command["headers"]}
    if any(type(value) is not str or "\r" in value or "\n" in value for value in headers.values()):
        raise WorkerError("WORKER_HEADER_INVALID")
    credential = command["credential"]
    if type(credential) is not dict or credential.get("scheme") not in {"basic", "token"}:
        raise WorkerError("WORKER_CREDENTIAL_INVALID")
    if credential["scheme"] == "basic":
        if set(credential) != {"scheme", "username", "password"} or any(type(credential[key]) is not str for key in ("username", "password")) or ":" in credential["username"]:
            raise WorkerError("WORKER_CREDENTIAL_INVALID")
        headers["Authorization"] = "Basic " + base64.b64encode((credential["username"] + ":" + credential["password"]).encode()).decode("ascii")
    else:
        if set(credential) != {"scheme", "token"} or type(credential["token"]) is not str or any(char in credential["token"] for char in "\r\n"):
            raise WorkerError("WORKER_CREDENTIAL_INVALID")
        headers["Authorization"] = "Token " + credential["token"]
    payload = None if command["json_body"] is None else encoded(command["json_body"])
    if payload is not None:
        if len(payload) > 65536:
            raise WorkerError("WORKER_REQUEST_BODY_LIMIT")
        headers["Content-Type"] = "application/json"
    started = now()
    request = {"host": "127.0.0.1", "port": command["port"], "method": command["method"], "path": path,
               "headers": {key: value for key, value in headers.items() if key != "Authorization"},
               "identity_ref": command["identity_ref"], "body": _redact(command["json_body"]),
               "body_sha256": hashlib.sha256(payload).hexdigest() if payload is not None else None, "actually_sent": False}
    response = {"received": False, "status": None, "headers": {}, "body_sha256": None,
                "body_available": False, "body_complete": False, "captured_bytes": 0}
    body, error, connected, available = b"", None, False, False
    connection = connector("127.0.0.1", command["port"], timeout=command["timeout_seconds"])
    try:
        connection.connect()
        connected = True
        request["actually_sent"] = None
        connection.request(command["method"], path, body=payload, headers=headers)
        request["actually_sent"] = True
        wire = connection.getresponse()
        response.update(received=True, status=wire.status,
                        headers={key.lower(): value for key, value in wire.getheaders() if key.lower() in {"content-type", "content-length"}})
        available = True
        raw = wire.read(body_limit + 1)
        body = raw[:body_limit]
        response["body_complete"] = len(raw) <= body_limit
        if not response["body_complete"]:
            error = "WORKER_HTTP_BODY_TRUNCATED"
    except http.client.IncompleteRead as exc:
        available, body, error = True, exc.partial[:body_limit], "WORKER_HTTP_BODY_INCOMPLETE"
    except (TimeoutError, socket.timeout):
        error = "WORKER_HTTP_TIMEOUT" if connected else "WORKER_CONNECT_TIMEOUT"
    except (OSError, http.client.HTTPException):
        error = "WORKER_HTTP_INTERRUPTED" if connected else "WORKER_CONNECT_FAILED"
    finally:
        connection.close()
    if available:
        response.update(body_available=True, body_sha256=hashlib.sha256(body).hexdigest(), captured_bytes=len(body))
    response["missing_reason"] = error if error else None
    meta = {"schema": "d4-http-capture/v1", "operation_id": command["operation_id"], "action_id": command["action_id"],
            "sequence": command["sequence"], "started_at": started, "finished_at": now(), "error": error,
            "body_available": available, "body_complete": response["body_complete"], "body_sha256": response["body_sha256"]}
    output = Path(output)
    _json_file(output / "request.json", request)
    _json_file(output / "response.json", response)
    _write(output / "body.sha256", (response["body_sha256"] + "\n").encode() if available else b"")
    _json_file(output / "meta.json", meta)
    # Working bytes are not an exported fifth HTTP evidence file. Supervisor
    # compares these bytes, retains schema source separately, then binds only
    # the registered four HTTP files into its private intake.
    if available:
        _write(output / "wire.body", body)
    return meta


def listener_snapshot(port, *, proc_root=Path("/proc/net")):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise WorkerError("WORKER_PORT_INVALID")
    listeners = []
    for filename in ("tcp", "tcp6"):
        path = proc_root / filename
        if not path.exists() and filename == "tcp6":
            continue
        for line in path.read_text(encoding="ascii").splitlines()[1:]:
            fields = line.split()
            address, raw_port = fields[1].split(":")
            if fields[3] == "0A" and int(raw_port, 16) == port:
                listeners.append({"family": filename, "address_hex": address, "port": port, "inode": fields[9]})
    return {"schema": "d4-listener-fact/v1", "port": port, "listener_absent": not listeners,
            "listeners": listeners, "observed_at": now()}


def _validate_original_command(argv):
    if type(argv) is not list or not 2 <= len(argv) <= 128 or argv[0] != sys.executable:
        raise WorkerError("WORKER_ORIGINAL_COMMAND_DENIED")
    if any(type(argument) is not str or "\x00" in argument for argument in argv):
        raise WorkerError("WORKER_ORIGINAL_COMMAND_DENIED")
    args = argv[1:]
    while args and args[0] in {"-B", "-I", "-E", "-s", "-u"}:
        args = args[1:]
    if args[:2] == ["-m", "pytest"]:
        return
    if not args or args[0].startswith("-") or not args[0].startswith("/source/") or not args[0].endswith(".py") or ".." in PurePosixPath(args[0]).parts:
        raise WorkerError("WORKER_ORIGINAL_COMMAND_DENIED")


# 固定原argv只运行一次，双流增量采集并分别限制；执行退出与测试观察各留事实。
def execute_original(argv, output, *, timeout_seconds, popen=subprocess.Popen):
    """Run original argv once; preserve independent process and tool facts."""
    _validate_original_command(argv)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    started, reason, code, process = now(), "exited", None, None
    truncated, capture_error = threading.Event(), threading.Event()
    streams = [output / "stdout.log", output / "stderr.log"]
    files = []
    try:
        for path in streams:
            files.append(path.open("xb"))
    except OSError:
        for stream in files:
            stream.close()
        raise
    def collect(pipe, stream):
        size = 0
        try:
            while True:
                # A pipe's read(n) can wait for n bytes or EOF. Preserve each
                # available block while the original process is still alive.
                chunk = pipe.read1(65536)
                if not chunk:
                    break
                remaining = MAX_BYTES - size
                stream.write(chunk[:max(0, remaining)])
                stream.flush()
                size += min(len(chunk), max(remaining, 0))
                if len(chunk) > remaining:
                    truncated.set()
                    process.kill()
        except OSError:
            capture_error.set()
    threads = []
    try:
        process = popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        shell=False, env=dict(os.environ), start_new_session=True)
        _json_file(output / "child.json", {"pid": process.pid, "at": now()})
        threads = [threading.Thread(target=collect, args=(pipe, stream), daemon=True)
                   for pipe, stream in zip((process.stdout, process.stderr), files)]
        for thread in threads:
            thread.start()
        try:
            code = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            reason = "timeout"
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                code = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                reason = "stop_unconfirmed"
        for thread in threads:
            thread.join(timeout=5)
        if any(thread.is_alive() for thread in threads) or capture_error.is_set():
            reason = "capture_error"
            capture_error.set()
        if truncated.is_set():
            reason = "capture_truncated"
    except OSError:
        reason = "launch_error"
        capture_error.set()
    finally:
        if not any(thread.is_alive() for thread in threads):
            for stream in files:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
    result = {"schema": "d4-command-result/v1", "argv_sha256": hashlib.sha256(encoded(argv)).hexdigest(),
              "started_at": started, "finished_at": now(), "exit_code": code, "exit_reason": reason,
              "stdout_complete": not truncated.is_set() and not capture_error.is_set(),
              "stderr_complete": not truncated.is_set() and not capture_error.is_set()}
    _json_file(output / "execution.json", result)
    return result


# 命令按operation／端口／连续序号串行消费；完成后保留原网络命名空间供外部监听核验。
def http_loop(output, *, operation_id, nonce, action_id, port, seconds, max_commands=40):
    _uuid(operation_id)
    _gate(output, nonce, action_id, seconds=5)
    # At most 16 flow HTTP + 16 local comparisons, 5 readiness requests and two
    # original-namespace listener observations fit this fixed finite bound.
    end, sequence, cache = time.monotonic() + seconds, 1, {}
    while time.monotonic() < end and sequence <= max_commands:
        command_path = output / "commands" / f"{sequence:04d}.json"
        if not command_path.exists():
            time.sleep(.02)
            continue
        command = _read(command_path)
        if type(command) is not dict or command.get("operation_id") != operation_id or command.get("sequence") != sequence or command.get("port") != port:
            raise WorkerError("WORKER_COMMAND_BINDING_DENIED")
        folder = output / "responses" / f"{sequence:04d}"
        if command.get("kind") == "http":
            capture_http(command, folder)
        elif command.get("kind") == "listener" and set(command) == {"kind", "operation_id", "sequence", "port"}:
            _json_file(folder / "listener.json", listener_snapshot(port))
        elif command.get("kind") in {"contract_compile", "contract_compare", "flow_observe"}:
            _json_file(folder / "parser.json", parser_command(command, output, cache))
        else:
            raise WorkerError("WORKER_COMMAND_KIND_DENIED")
        _json_file(folder / "done.json", {"sequence": sequence, "finished_at": now()})
        sequence += 1
    # The external Supervisor stops this domain after collecting facts. Keeping
    # the namespace alive permits management listener inspection after SUT stop.
    while time.monotonic() < end:
        time.sleep(.05)


# 工作根必须在本次/run-work，异常只给固定错误标识；真实收尾仍由外部监督负责。
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("exec", "http-loop"))
    parser.add_argument("--output", required=True)
    parser.add_argument("--action-id", required=True)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--seconds", required=True, type=float)
    parser.add_argument("--port", type=int, default=18786)
    parser.add_argument("--command-json")
    parser.add_argument("--parse-junit", action="store_true")
    args = parser.parse_args()
    output = Path(args.output)
    if not output.is_absolute() or not output.is_relative_to("/run-work") or ".." in output.parts or not 0 < args.seconds <= 3600:
        raise WorkerError("WORKER_OUTPUT_OR_LIFETIME_INVALID")
    _uuid(args.operation_id)
    if args.mode == "http-loop":
        http_loop(output, operation_id=args.operation_id, nonce=args.nonce, action_id=args.action_id,
                  port=args.port, seconds=args.seconds)
    else:
        _gate(output, args.nonce, args.action_id, seconds=5)
        if args.command_json is None:
            raise WorkerError("WORKER_ORIGINAL_COMMAND_DENIED")
        command = json.loads(args.command_json)
        execute_original(command, output, timeout_seconds=args.seconds)
        if args.parse_junit:
            parse_pytest(output)
        # Execution/optional parser facts are durable. The initial PID was
        # already captured before its gate; the Supervisor verifies this exit.


if __name__ == "__main__":
    try:
        main()
    except (WorkerError, OSError, ValueError):
        # No raw exception/credential is echoed. The Supervisor retains missing
        # or partial output and performs actual owned-domain cleanup.
        print("D4_WORKER_ERROR", file=sys.stderr)
        raise SystemExit(2)
