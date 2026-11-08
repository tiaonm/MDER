"""Single-threaded, trusted D7 teaching fixture. It always queries real SQLite.

This instrumentation belongs to the target process, not an independent auditor.
The operator alone supplies D7_TRACE_DELIVERY before the process starts.
"""

from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import time
from urllib.parse import parse_qs, urlsplit


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class JsonlJournal:
    def __init__(self, path: Path):
        self.handle = path.open("x", encoding="utf-8", newline="\n")
        self.sequence = 0

    def append(self, data: dict) -> None:
        self.sequence += 1
        record = {"sequence": self.sequence, **data}
        self.handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.handle.flush()
        os.fsync(self.handle.fileno())

    def close(self) -> None:
        self.handle.close()


def readonly_authorizer(action: int, arg1, arg2, database, origin) -> int:
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and arg1 == "items" and arg2 in {"id", "marker"} and database == "main":
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def connect_readonly(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True,
                                 isolation_level=None, cached_statements=0)
    connection.set_authorizer(readonly_authorizer)
    return connection


def execute_observed(connection: sqlite3.Connection, query_spec, raw_input: str,
                     request_id: str, instance_nonce: str) -> dict:
    started_at = utc_now()
    started = time.monotonic()
    sql, parameters = query_spec(raw_input)
    trace: list[str] = []
    callback_errors: list[str] = []

    def on_trace(statement: str) -> None:
        try:
            if len(trace) >= 8 or len(statement.encode("utf-8")) > 4096:
                raise ValueError("trace_limit_exceeded")
            trace.append(statement)
        except Exception as error:
            callback_errors.append(type(error).__name__)

    connection.set_trace_callback(on_trace)
    items = None
    error = None
    try:
        rows = connection.execute(sql, parameters).fetchall()
        items = [{"id": row[0], "marker": row[1]} for row in rows]
        if callback_errors or len(trace) != 1:
            raise RuntimeError("incomplete_sqlite_execution_trace")
    except Exception as caught:
        error = type(caught).__name__ + ": " + str(caught)
    finally:
        connection.set_trace_callback(None)
    return {"schema": "d7-sql-query/v1", "request_id": request_id,
            "instance_nonce": instance_nonce, "input": raw_input,
            "sql_template": sql, "parameters": list(parameters), "trace": trace,
            "items": items, "error": error, "started_at": started_at,
            "finished_at": utc_now(), "elapsed_seconds": time.monotonic() - started,
            "trace_complete": not callback_errors and len(trace) == 1 and error is None}


class Runtime:
    def __init__(self, database: Path, sql_dir: Path, query_module: str,
                 nonce: str, trace_delivery: str):
        if query_module not in {"normal", "vulnerable", "fixed"}:
            raise ValueError("unsupported_query_module")
        if trace_delivery not in {"enabled", "withheld"}:
            raise ValueError("external_trace_delivery_setting_required")
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce):
            raise ValueError("invalid_instance_nonce")
        sql_dir.mkdir(parents=True, exist_ok=True)
        self.nonce = nonce
        self.trace_delivery = trace_delivery
        self.query_spec = importlib.import_module(query_module).query_spec
        self.journal = JsonlJournal(sql_dir / "journal.jsonl")
        self.queries = JsonlJournal(sql_dir / "queries.jsonl") if trace_delivery == "enabled" else None
        self.connection = connect_readonly(database)
        self.journal.append({"event": "started", "at": utc_now(), "instance_nonce": nonce,
                             "trace_delivery": trace_delivery,
                             "trace_setting_source": "operator_environment",
                             "pid": os.getpid(), "sqlite_version": sqlite3.sqlite_version})

    def query(self, raw_input: str, request_id: str) -> dict:
        observed = execute_observed(self.connection, self.query_spec, raw_input, request_id, self.nonce)
        if self.queries is not None:
            self.queries.append(observed)
        return observed

    def close(self) -> None:
        pending_transaction = self.connection.in_transaction
        temporary_files = sorted(str(p) for p in Path("/tmp").rglob("*") if p.is_file())
        self.connection.close()
        if self.queries is not None:
            self.queries.close()
        self.journal.append({"event": "exit_intent", "at": utc_now(),
                             "instance_nonce": self.nonce, "database_closed": True,
                             "pending_transaction_before_close": pending_transaction,
                             "temporary_files": temporary_files})
        self.journal.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args) -> None:
        pass

    def do_GET(self) -> None:
        self.connection.settimeout(5)
        runtime = self.server.runtime
        request_id = self.headers.get("X-D7-Request-ID", "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", request_id) or len(self.path) > 2048:
            self.send_error(400)
            return
        parsed = urlsplit(self.path)
        status = 200
        body = {"instance_nonce": runtime.nonce, "request_id": request_id, "items": []}
        if parsed.path == "/health" and not parsed.query:
            body["initialized"] = True
        elif parsed.path == "/items":
            try:
                query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True,
                                 max_num_fields=2)
            except ValueError:
                query = {}
            if set(query) != {"id"} or len(query["id"]) != 1 or len(query["id"][0].encode("utf-8")) > 128:
                status = 400
                body["error"] = "invalid_input_shape"
            else:
                observed = runtime.query(query["id"][0], request_id)
                body["items"] = observed["items"] if observed["items"] is not None else []
                if observed["error"] is not None:
                    status = 500
                    body["error"] = "query_or_instrumentation_failed"
        else:
            status = 404
            body["error"] = "unsupported_path"
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)


def main() -> None:
    runtime = Runtime(Path(os.environ["D7_DB"]), Path(os.environ["D7_SQL_DIR"]),
                      os.environ["D7_QUERY_MODULE"], os.environ["D7_INSTANCE_NONCE"],
                      os.environ["D7_TRACE_DELIVERY"])
    server = HTTPServer(("0.0.0.0", 8080), Handler)
    server.runtime = runtime
    server.timeout = 0.2
    exit_requests = []

    def request_exit(signum, frame) -> None:
        # Handler only latches in-memory facts; the main loop performs durable I/O.
        exit_requests.append((signum, time.time_ns()))

    signal.signal(signal.SIGTERM, request_exit)
    signal.signal(signal.SIGINT, request_exit)
    try:
        while not exit_requests:
            server.handle_request()
        for signum, received_ns in exit_requests:
            runtime.journal.append({"event": "signal_received", "signal": signal.Signals(signum).name,
                                    "received_unix_ns": received_ns, "at": utc_now(),
                                    "instance_nonce": runtime.nonce})
    finally:
        server.server_close()
        runtime.close()


if __name__ == "__main__":
    main()
