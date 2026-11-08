"""Finite HTTP evidence collector for one operator-bound D7 container address."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import signal
import time
from urllib.parse import urlencode
import uuid

SEQUENCE = ("M", "B", "T", "Fp", "B", "Fp", "T", "B", "T", "Fp", "B", "M")
INPUTS = {"M": "9", "B": "7", "T": "7 AND (1=1)", "Fp": "7 AND (1=2)"}
MAX_BODY_BYTES = 65536
REQUEST_SECONDS = 5
STOP_REQUESTS = []


def wait_start_gate(path: Path, binding: dict) -> None:
    if str(path) != "/gate/start.json":
        raise ValueError("only_operator_start_gate_is_allowed")
    deadline = time.monotonic() + 30
    while not path.exists():
        if STOP_REQUESTS or time.monotonic() >= deadline:
            raise RuntimeError("operator_start_not_confirmed")
        time.sleep(0.02)
    gate = json.loads(path.read_text(encoding="utf-8"))
    if gate != {"analysis_id": binding["analysis_id"], "instance_nonce": binding["instance_nonce"], "os_identity_confirmed": True}:
        raise ValueError("operator_start_binding_mismatch")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_new(path: Path, value: dict) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, sort_keys=True, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def validate_binding(binding: dict) -> None:
    for key in ("analysis_id", "host", "port", "instance_nonce"):
        if key not in binding:
            raise ValueError("missing_binding_field_" + key)
    host = ipaddress.ip_address(binding["host"])
    if host.version != 4 or not host.is_private or host.is_loopback or host.is_unspecified or host.is_multicast:
        raise ValueError("only_bound_private_container_ipv4_is_allowed")
    if binding["port"] != 8080:
        raise ValueError("unsupported_bound_port")
    for key in ("analysis_id", "instance_nonce"):
        value = binding[key]
        if not isinstance(value, str) or not value or len(value) > 128:
            raise ValueError("invalid_binding_identifier")


def request_once(binding: dict, output: Path, phase: str, symbol: str, path: str) -> dict:
    request_id = uuid.uuid4().hex
    directory = output / request_id
    directory.mkdir()
    started_at = utc_now()
    started = time.monotonic()
    deadline = started + REQUEST_SECONDS
    request = {"schema": "d7-http-request/v1", "analysis_id": binding["analysis_id"],
               "method": "GET", "host": binding["host"], "port": binding["port"],
               "path": path, "phase": phase, "symbol": symbol, "request_id": request_id,
               "instance_nonce": binding["instance_nonce"], "started_at": started_at,
               "headers": {"X-D7-Request-ID": request_id, "Connection": "close",
                           "Host": binding["host"] + ":" + str(binding["port"]),
                           "Accept-Encoding": "identity"}}
    write_new(directory / "request.json", request)
    body = bytearray()
    status = None
    error = None
    headers = []
    shape_valid = False
    instance_binding_valid = False
    connection = http.client.HTTPConnection(binding["host"], binding["port"], timeout=REQUEST_SECONDS)
    try:
        connection.connect()
        transport_socket = connection.sock
        transport_socket.settimeout(max(0.001, deadline - time.monotonic()))
        connection.request("GET", path, headers=request["headers"])
        transport_socket.settimeout(max(0.001, deadline - time.monotonic()))
        response = connection.getresponse()
        status = response.status
        headers = response.getheaders()
        content_length = response.getheader("Content-Length")
        if content_length is None or not content_length.isdigit() or int(content_length) > MAX_BODY_BYTES:
            raise ValueError("missing_invalid_or_oversized_content_length")
        expected_bytes = int(content_length)
        while len(body) < expected_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request_total_deadline_exceeded")
            transport_socket.settimeout(remaining)
            chunk = response.read1(min(4096, expected_bytes - len(body)))
            if not chunk:
                raise ValueError("truncated_body")
            body.extend(chunk)
        if time.monotonic() > deadline:
            raise TimeoutError("request_total_deadline_exceeded")
        parsed = json.loads(body.decode("utf-8"))
        expected_keys = {"instance_nonce", "request_id", "items"}
        if phase == "readiness":
            expected_keys.add("initialized")
        shape_valid = (isinstance(parsed, dict) and set(parsed) == expected_keys and isinstance(parsed.get("items"), list)
                       and all(isinstance(item, dict) and set(item) == {"id", "marker"}
                               and type(item["id"]) is int and isinstance(item["marker"], str)
                               for item in parsed["items"]))
        if phase == "readiness":
            shape_valid = shape_valid and parsed.get("initialized") is True
        instance_binding_valid = (isinstance(parsed, dict)
                                  and parsed.get("instance_nonce") == binding["instance_nonce"]
                                  and parsed.get("request_id") == request_id)
        if status != 200:
            raise ValueError("unexpected_http_status")
        if not shape_valid or not instance_binding_valid:
            raise ValueError("response_shape_or_instance_binding_failed")
    except Exception as caught:
        error = type(caught).__name__ + ": " + str(caught)
    finally:
        connection.close()
    with (directory / "body.bin").open("xb") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())
    finished_at = utc_now()
    elapsed_seconds = time.monotonic() - started
    response_record = {"schema": "d7-http-response/v1", "status": status, "error": error,
                       "headers": headers, "body_sha256": hashlib.sha256(body).hexdigest(),
                       "body_bytes": len(body), "started_at": started_at, "finished_at": finished_at,
                       "elapsed_seconds": elapsed_seconds, "shape_valid": shape_valid,
                       "instance_binding_valid": instance_binding_valid}
    write_new(directory / "response.json", response_record)
    return {"phase": phase, "symbol": symbol, "request_id": request_id,
            "relative_dir": request_id, "status": status, "error": error,
            "started_at": started_at, "finished_at": finished_at, "elapsed_seconds": elapsed_seconds}


def collect(binding: dict, output: Path) -> dict:
    validate_binding(binding)
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("evidence_directory_must_be_empty")
    started_at = utc_now()
    started = time.monotonic()
    requests = []
    ready = False
    for index in range(3):
        if STOP_REQUESTS:
            break
        record = request_once(binding, output, "readiness", "health", "/health")
        requests.append(record)
        if record["error"] is None:
            ready = True
            break
        if index < 2:
            time.sleep(1)
    if ready:
        for symbol in SEQUENCE:
            if STOP_REQUESTS:
                break
            path = "/items?" + urlencode({"id": INPUTS[symbol]})
            record = request_once(binding, output, "formal", symbol, path)
            requests.append(record)
            if record["error"] is not None:
                break
    formal = [request for request in requests if request["phase"] == "formal"]
    result = {"schema": "d7-http-collection/v1", "analysis_id": binding["analysis_id"],
              "instance_nonce": binding["instance_nonce"], "started_at": started_at,
              "finished_at": utc_now(), "elapsed_seconds": time.monotonic() - started,
              "readiness_confirmed": ready, "formal_requests_started": len(formal),
              "completed": len(formal) == len(SEQUENCE) and all(r["error"] is None for r in formal),
              "requests": requests}
    write_new(output / "collection.json", result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--start-gate", type=Path)
    arguments = parser.parse_args()
    binding = json.loads(arguments.binding.read_text(encoding="utf-8"))
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda number, frame: STOP_REQUESTS.append((number, time.time_ns())))
    if arguments.start_gate:
        wait_start_gate(arguments.start_gate, binding)
    summary = collect(binding, arguments.output)
    print(json.dumps({"completed": summary["completed"],
                      "formal_requests_started": summary["formal_requests_started"]}))
    raise SystemExit(0 if summary["completed"] else 2)
