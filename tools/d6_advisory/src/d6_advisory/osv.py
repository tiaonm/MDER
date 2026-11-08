"""Fixed-host OSV transport with append-only original exchange evidence."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time

HOST = "api.osv.dev"
CONNECT_SECONDS, READ_SECONDS, RPC_SECONDS = 5, 30, 35
COMPONENT_SECONDS, MAX_PAGES, MAX_BODY_BYTES = 90, 5, 2 * 1024 * 1024
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}\Z", re.ASCII)
_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z", re.ASCII)
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*\Z", re.ASCII)
_CLEANUP_RESERVE = 2.0


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def write_new(path, raw):
    path = Path(path)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def json_value(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def finite(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ValueError("NONFINITE_JSON")
        return parsed
    return json.loads(raw, object_pairs_hook=pairs, parse_float=finite,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))


def _validate_call(path, payload):
    if payload is None:
        if not isinstance(path, str) or not path.startswith("/v1/vulns/") or not ID.fullmatch(path[10:]):
            raise ValueError("BOUNDED_ADVISORY_ID_REQUIRED")
        return
    if path != "/v1/query" or type(payload) is not dict or set(payload) - {"package", "version", "page_token"} or not {"package", "version"} <= set(payload):
        raise ValueError("FIXED_OSV_QUERY_REQUIRED")
    package, version = payload["package"], payload["version"]
    if (type(package) is not dict or set(package) != {"ecosystem", "name"} or package["ecosystem"] != "PyPI"
            or type(package["name"]) is not str or not 1 <= len(package["name"]) <= 200 or not _NAME.fullmatch(package["name"])
            or type(version) is not str or not 1 <= len(version) <= 200 or not _VERSION.fullmatch(version)):
        raise ValueError("CANONICAL_PYPI_RELEASE_REQUIRED")
    token = payload.get("page_token")
    if token is not None and (type(token) is not str or not 1 <= len(token) <= 8192):
        raise ValueError("PAGE_TOKEN_INVALID_OR_REPEATED")


def _error_code(exc):
    if isinstance(exc, ValueError) and re.fullmatch(r"[A-Z_0-9]+", str(exc)):
        return str(exc)
    return type(exc).__name__


def _rpc_worker(request_path):
    """One stdlib-only RPC. The owning parent bounds DNS and all blocking I/O.

    Raw bytes are flushed incrementally, so termination keeps the captured prefix.
    This worker never spawns another process, follows a redirect or loads a plugin.
    """
    request_path = Path(request_path)
    request = json_value(request_path.read_bytes())
    expected = {"schema", "host", "port", "tls_verification", "method", "path", "body", "started_at", "retry", "target_access", "rpc_timeout_seconds"}
    if (type(request) is not dict or set(request) != expected or request["schema"] != "d6-osv-request/v1"
            or request["host"] != HOST or request["port"] != 443 or request["tls_verification"] is not True
            or request["retry"] is not False or request["target_access"] is not False
            or type(request["rpc_timeout_seconds"]) not in {int, float}
            or not 0 < request["rpc_timeout_seconds"] <= RPC_SECONDS):
        raise ValueError("FIXED_OSV_REQUEST_REQUIRED")
    _validate_call(request["path"], request["body"])
    method = "GET" if request["body"] is None else "POST"
    if request["method"] != method:
        raise ValueError("FIXED_OSV_METHOD_REQUIRED")
    end = time.monotonic() + request["rpc_timeout_seconds"]
    connection, status, headers, code, declared = None, None, {}, None, None
    captured, truncated = 0, False
    raw_path = request_path.parent / "response.raw"
    with raw_path.open("xb", buffering=0) as stream:
        try:
            connection = http.client.HTTPSConnection(HOST, 443, timeout=min(CONNECT_SECONDS, request["rpc_timeout_seconds"]), context=ssl.create_default_context())
            connection.connect()
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise ValueError("RPC_TIME_LIMIT")
            connection.sock.settimeout(min(READ_SECONDS, remaining))
            body = None if request["body"] is None else json.dumps(request["body"], separators=(",", ":")).encode("utf-8")
            connection.request(method, request["path"], body=body, headers={
                "Accept": "application/json", "Accept-Encoding": "identity", "Content-Type": "application/json", "User-Agent": "d6-advisory/0.1.0rc4"})
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise ValueError("RPC_TIME_LIMIT")
            connection.sock.settimeout(min(READ_SECONDS, remaining))
            response = connection.getresponse()
            status = response.status
            headers = {name.lower(): value for name, value in response.getheaders()
                       if name.lower() in {"date", "content-type", "content-length", "etag", "last-modified", "retry-after"}}
            if response.getheader("Content-Encoding", "identity") != "identity":
                raise ValueError("CONTENT_ENCODING_UNSUPPORTED")
            size = response.getheader("Content-Length")
            if size is not None:
                if not size.isdecimal() or int(size) > MAX_BODY_BYTES:
                    raise ValueError("RESPONSE_SIZE_LIMIT")
                declared = int(size)
            while True:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise ValueError("RPC_TIME_LIMIT")
                if connection.sock is not None:
                    connection.sock.settimeout(min(READ_SECONDS, remaining))
                chunk = response.read1(min(65536, MAX_BODY_BYTES + 1 - captured))
                if not chunk:
                    break
                kept = chunk[:MAX_BODY_BYTES + 1 - captured]
                stream.write(kept)
                captured += len(kept)
                if captured > MAX_BODY_BYTES:
                    truncated = True
                    raise ValueError("RESPONSE_SIZE_LIMIT")
            if declared is not None and captured != declared:
                raise ValueError("CONTENT_LENGTH_MISMATCH")
            if time.monotonic() > end:
                raise ValueError("RPC_TIME_LIMIT")
            if status != 200:
                raise ValueError("HTTP_STATUS_" + str(status))
            value = json_value(raw_path.read_bytes())
            if type(value) is not dict:
                raise ValueError("JSON_OBJECT_REQUIRED")
        except (OSError, http.client.HTTPException, ValueError, UnicodeError, RecursionError) as exc:
            code = _error_code(exc)
        finally:
            if connection is not None:
                connection.close()
            os.fsync(stream.fileno())
    write_new(request_path.parent / "worker-result.json", encoded({
        "schema": "d6-osv-worker-result/v1", "status": status, "headers": headers, "error": code,
        "body_complete": code is None, "body_truncated": truncated, "declared_content_length": declared,
        "finished_at": utc()}))
    return 0


def _helper_command(request_path):
    return [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()), "--rpc-worker", str(request_path)]


def _run_helper(request_path, end):
    """Only the Popen handle created here may be terminated; no PID lookup/guess."""
    facts = {"started": False, "pid": None, "exit_code": None, "exit_confirmed": True,
             "timed_out": False, "termination_attempts": [], "argv": _helper_command(request_path)}
    process = None
    with (request_path.parent / "helper.stdout").open("xb") as stdout, (request_path.parent / "helper.stderr").open("xb") as stderr:
        remaining = end - time.monotonic()
        if remaining <= 0:
            facts["timed_out"] = True
            return facts
        try:
            process = subprocess.Popen(facts["argv"], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, close_fds=True)
            facts.update(started=True, pid=process.pid, started_at=utc(), exit_confirmed=False)
            remaining = max(0, end - time.monotonic())
            reserve = min(_CLEANUP_RESERVE, remaining / 3)
            try:
                process.wait(timeout=max(0, remaining - reserve))
            except subprocess.TimeoutExpired:
                facts["timed_out"] = True
            if process.poll() is None and time.monotonic() < end:
                for action, grace in (("terminate", 1.0), ("kill", None)):
                    if process.poll() is not None or time.monotonic() >= end:
                        break
                    attempt = {"action": action, "started_at": utc()}
                    facts["termination_attempts"].append(attempt)
                    try:
                        getattr(process, action)()
                        wait = max(0, end - time.monotonic())
                        process.wait(timeout=wait if grace is None else min(grace, wait))
                        attempt["exit_confirmed"] = True
                    except subprocess.TimeoutExpired:
                        attempt["exit_confirmed"] = False
                    except OSError as exc:
                        attempt.update(exit_confirmed=process.poll() is not None, error=type(exc).__name__)
            facts.update(exit_code=process.poll(), exit_confirmed=process.poll() is not None, finished_at=utc())
        except OSError as exc:
            facts["start_error"] = type(exc).__name__
            facts["exit_confirmed"] = process is None or process.poll() is not None
    return facts


class SourceFailure(Exception):
    def __init__(self, code, exchange_ref):
        self.code, self.exchange_ref = code, exchange_ref
        super().__init__(code)


class OSV:
    """No user-selected URL, redirect, proxy, credential, retry or target client."""
    def __init__(self, evidence_root):
        self.root = Path(evidence_root)
        self.root.mkdir(parents=True, exist_ok=False)
        self.started = time.monotonic()
        self.deadline = self.started + COMPONENT_SECONDS
        self.exchanges = []
        self.halted = False

    def exchange(self, path, payload, label):
        if self.halted:
            raise SourceFailure("RPC_HELPER_EXIT_UNCONFIRMED", self.exchanges[-1]["label"])
        _validate_call(path, payload)
        if not re.fullmatch(r"[a-z0-9-]{1,64}", label):
            raise ValueError("FIXED_EVIDENCE_LABEL_REQUIRED")
        folder = self.root / label
        folder.mkdir(exist_ok=False)
        method = "GET" if payload is None else "POST"
        begin = time.monotonic()
        end = min(self.deadline, begin + RPC_SECONDS)
        request = {"schema": "d6-osv-request/v1", "host": HOST, "port": 443,
                   "tls_verification": True, "method": method, "path": path,
                   "body": payload, "started_at": utc(), "retry": False,
                   "target_access": False, "rpc_timeout_seconds": max(.001, end - begin)}
        write_new(folder / "request.json", encoded(request))
        helper = _run_helper(folder / "request.json", end)
        self.halted = helper["exit_confirmed"] is not True
        raw_path, raw_ref = folder / "response.raw", "response.raw"
        if not raw_path.exists() and not self.halted:
            write_new(raw_path, b"")
        raw = raw_path.read_bytes() if raw_path.exists() else b""
        if len(raw) > MAX_BODY_BYTES + 1:
            raise ValueError("HELPER_RAW_SIZE_INVALID")
        if self.halted:
            raw_ref = "response-unconfirmed-snapshot.raw"
            write_new(folder / raw_ref, raw)
        worker = None
        worker_path = folder / "worker-result.json"
        if worker_path.exists() and not self.halted:
            try:
                worker = json_value(worker_path.read_bytes())
            except (ValueError, UnicodeError, RecursionError):
                pass
        code = ("RPC_HELPER_EXIT_UNCONFIRMED" if self.halted else "RPC_TIME_LIMIT" if helper["timed_out"]
                else "RPC_HELPER_START_FAILED" if not helper["started"] else "RPC_HELPER_FAILED" if helper["exit_code"] != 0
                else "RPC_HELPER_RESULT_MISSING" if type(worker) is not dict or worker.get("schema") != "d6-osv-worker-result/v1"
                else worker.get("error"))
        value = None
        if code is None:
            try:
                if worker.get("status") != 200 or worker.get("body_complete") is not True or worker.get("declared_content_length") not in (None, len(raw)):
                    raise ValueError("RPC_HELPER_COMPLETENESS_INVALID")
                value = json_value(raw)
                if type(value) is not dict:
                    raise ValueError("JSON_OBJECT_REQUIRED")
            except (ValueError, UnicodeError, RecursionError) as exc:
                code = _error_code(exc)
        meta = {"schema": "d6-osv-response/v1", "finished_at": utc(),
                "elapsed_seconds": time.monotonic() - begin, "status": worker.get("status") if type(worker) is dict else None,
                "headers": worker.get("headers", {}) if type(worker) is dict else {}, "bytes": len(raw), "sha256": digest(raw),
                "error": code, "body_complete": code is None,
                "source_version": "OSV API v1", "endpoint_host": HOST,
                "request_ref": "request.json", "body_ref": raw_ref, "helper": helper,
                "raw_snapshot_only": self.halted, "worker_result_ref": "worker-result.json" if worker_path.exists() else None}
        write_new(folder / "response.json", encoded(meta))
        self.exchanges.append({"label": label, **meta})
        if code:
            raise SourceFailure(code, label)
        return value

    def query(self, name, version):
        advisories, tokens, token, pages = {}, set(), None, []
        for index in range(1, MAX_PAGES + 1):
            payload = {"package": {"ecosystem": "PyPI", "name": name}, "version": version}
            if token is not None:
                payload["page_token"] = token
            label = "query-page-" + str(index).zfill(2)
            value = self.exchange("/v1/query", payload, label)
            if set(value) - {"vulns", "next_page_token"}:
                raise SourceFailure("QUERY_RESPONSE_FIELDS_INVALID", label)
            rows = value.get("vulns", [])
            if not isinstance(rows, list) or len(rows) > 5000:
                raise SourceFailure("VULNERABILITY_LIST_INVALID", label)
            for advisory in rows:
                identifier = advisory.get("id") if isinstance(advisory, dict) else None
                if not isinstance(identifier, str) or not ID.fullmatch(identifier):
                    raise SourceFailure("ADVISORY_ID_INVALID", label)
                if identifier in advisories and advisories[identifier] != advisory:
                    raise SourceFailure("ADVISORY_CHANGED_BETWEEN_PAGES", label)
                advisories[identifier] = advisory
            pages.append({"label": label, "advisory_ids": [row["id"] for row in rows]})
            next_token = value.get("next_page_token")
            if next_token is None or next_token == "":
                return {"complete": True, "advisories": advisories, "pages": pages}
            if not isinstance(next_token, str) or len(next_token) > 8192 or next_token in tokens:
                raise SourceFailure("PAGE_TOKEN_INVALID_OR_REPEATED", label)
            tokens.add(next_token)
            token = next_token
        raise SourceFailure("PAGE_LIMIT_INCOMPLETE", pages[-1]["label"])

    def detail(self, identifier, *, label="expected-advisory-detail"):
        if not isinstance(identifier, str) or not ID.fullmatch(identifier):
            raise ValueError("BOUNDED_ADVISORY_ID_REQUIRED")
        value = self.exchange("/v1/vulns/" + identifier, None, label)
        if value.get("id") != identifier:
            raise SourceFailure("DETAIL_ID_MISMATCH", label)
        return value


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--rpc-worker":
        raise SystemExit("internal fixed OSV RPC worker only")
    raise SystemExit(_rpc_worker(sys.argv[2]))
