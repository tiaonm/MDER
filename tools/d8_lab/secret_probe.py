"""No-network stdin canary check. Raw canaries live only in memory."""
import base64
import hashlib
import json
from pathlib import Path
import signal
import sqlite3
import sys
import time
from common import (JsonJournal, disable_core_dumps, read_message, scan_records,
                    stdout_event, token_bytes, utc_now, write_new)

STOP_REQUESTS = []


def validate_canaries(bootstrap):
    if type(bootstrap) is not dict or set(bootstrap) != {"password_canary", "session_canary"}:
        raise ValueError("probe_schema")
    values = [bootstrap["password_canary"], bootstrap["session_canary"]]
    for value in values:
        token_bytes(value)
    if values[0] == values[1]:
        raise ValueError("probe_canaries_must_differ")
    return values


def scan_candidate(files, values, owned_tmp=Path("/tmp")):
    if type(files) is not list or not files:
        raise ValueError("actual_candidate_files_required")
    combined = list(files)
    for path in sorted(owned_tmp.rglob("*")):
        if path.is_file() and not path.is_symlink():
            combined.append({"path": "owned-tmp/" + path.relative_to(owned_tmp).as_posix(),
                             "base64": base64.b64encode(path.read_bytes()).decode("ascii")})
    result = scan_records(combined, values)
    result["raw_canaries_absent_from_scanned_bytes"] = result["passed"]
    return result


def main():
    if not disable_core_dumps():
        raise RuntimeError("linux_required")
    STOP_REQUESTS.clear()
    def stop(number, frame):
        STOP_REQUESTS.append((number, time.time_ns()))
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    journal = JsonJournal(Path("/runfacts/journal.jsonl"))
    values, connection, scan_passed = [], None, False
    try:
        bootstrap = read_message(sys.stdin.buffer, limit=65536, stop=lambda: bool(STOP_REQUESTS), timeout=30)
        values = validate_canaries(bootstrap)
        bootstrap.clear()
        # This SQLite file contains a verifier only, never either canary.
        connection = sqlite3.connect(Path("/tmp/d8-channel-probe.db"))
        connection.execute("CREATE TABLE verifier (digest TEXT NOT NULL)")
        connection.execute("INSERT INTO verifier VALUES (?)", (hashlib.sha256(values[0].encode()).hexdigest(),))
        connection.commit()
        connection.close()
        connection = None
        write_new(Path("/runfacts/ready.json"), {"schema": "d8-secret-channel-ready/v1", "canaries_received_in_memory": True})
        stdout_event("ready")
        command = read_message(sys.stdin.buffer, stop=lambda: bool(STOP_REQUESTS), timeout=60)
        if set(command) != {"operation", "files"} or command["operation"] != "scan":
            raise ValueError("probe_scan_required")
        result = scan_candidate(command["files"], values)
        command.clear()
        values.clear()
        result["canary_reference_slots_cleared"] = not values
        scan_passed = result["passed"]
        write_new(Path("/runfacts/secret-channel-scan.json"), result)
        stdout_event("scan_complete", passed=scan_passed)
        if not scan_passed:
            return 2
        if read_message(sys.stdin.buffer, limit=65536, stop=lambda: bool(STOP_REQUESTS), timeout=30) != {"operation": "finish"}:
            raise ValueError("probe_finish_required")
        return 0
    finally:
        values.clear()
        if connection is not None:
            connection.close()
        for number, received in STOP_REQUESTS:
            journal.append({"event": "signal_received", "signal": signal.Signals(number).name,
                            "received_unix_ns": received, "at": utc_now()})
        journal.append({"event": "exit_intent", "at": utc_now(), "scan_passed": scan_passed,
                        "canary_reference_slots_cleared": not values})
        journal.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException as exc:
        stdout_event("failed", error_type=type(exc).__name__)
        raise SystemExit(2)
