"""Small, secret-safe primitives shared by the finite D8 laboratory processes."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import select
import sys
import time
from urllib.parse import quote

METHOD_ID = "d8-server-session-logout-v1"
TTL_SECONDS = 1800
DOMAIN = b"d8-session-fp-v1\0"
MAX_BODY_BYTES = 65536


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def disable_core_dumps():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        return True
    except ImportError:
        return False


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def token_bytes(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("invalid_session_shape")
    return bytes.fromhex(value)


def session_fingerprint(value, salt_hex):
    return digest(DOMAIN + token_bytes(salt_hex) + token_bytes(value))


def strict_object(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite_json")))
    if type(value) is not dict:
        raise ValueError("object_required")
    return value


def read_message(stream, *, limit=16 * 1024 * 1024, stop=None, timeout=180):
    """Read one typed JSON message without echoing its content on any failure."""
    deadline = time.monotonic() + timeout
    raw = bytearray()
    descriptor = stream.fileno()
    while True:
        if stop and stop():
            raise RuntimeError("stopping")
        if time.monotonic() >= deadline:
            raise TimeoutError("input_deadline")
        ready, _, _ = select.select([descriptor], [], [], 0.2)
        if not ready:
            continue
        # An unbuffered byte-wise reader prevents BufferedReader read-ahead from
        # hiding a second controller line from select(). Bootstrap is small;
        # scans may use a bounded larger payload on this same private pipe.
        part = os.read(descriptor, 65536)
        if not part:
            raise EOFError("controller_closed")
        raw.extend(part)
        if len(raw) > limit:
            raise ValueError("input_byte_limit")
        if b"\n" in raw:
            line, remainder = raw.split(b"\n", 1)
            if remainder:
                # The operator sends one message then waits for its receipt;
                # pipelined commands are outside the frozen protocol.
                raise ValueError("pipelined_input_not_allowed")
            return strict_object(line)


def write_new(path, value):
    path = Path(path)
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                      allow_nan=False) + "\n").encode("utf-8")
    with path.open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())


class JsonJournal:
    def __init__(self, path):
        self.handle = Path(path).open("xb")
        self.sequence = 0

    def append(self, value):
        self.sequence += 1
        value = {"journal_sequence": self.sequence, **value}
        raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        if self.handle.tell() + len(raw) > 2 * 1024 * 1024:
            raise RuntimeError("journal_limit")
        self.handle.write(raw)
        self.handle.flush()
        os.fsync(self.handle.fileno())

    def close(self):
        self.handle.close()


def secret_patterns(values):
    patterns = set()
    for value in values:
        if type(value) is not str or not value:
            continue
        raw = value.encode("utf-8")
        patterns.update((raw, quote(value, safe="").encode("ascii"),
                         json.dumps(value)[1:-1].encode("ascii"), base64.b64encode(raw)))
        if re.fullmatch(r"[0-9a-f]{64}", value):
            decoded = bytes.fromhex(value)
            patterns.update((decoded, base64.b64encode(decoded), base64.urlsafe_b64encode(decoded).rstrip(b"=")))
    return patterns


def scan_records(files, values):
    if type(files) is not list or len(files) > 4096:
        raise ValueError("scan_file_count_limit")
    patterns = secret_patterns(values)
    fingerprint = hashlib.sha256()
    total = 0
    findings = []
    for index, item in enumerate(files):
        if type(item) is not dict or set(item) != {"path", "base64"} or type(item["path"]) is not str:
            raise ValueError("scan_shape")
        raw = base64.b64decode(item["base64"], validate=True)
        total += len(raw)
        if total > 16 * 1024 * 1024:
            raise ValueError("scan_byte_limit")
        name = item["path"].encode("utf-8")
        if any(pattern in raw or pattern in name for pattern in patterns):
            findings.append(index)
        fingerprint.update(len(name).to_bytes(8, "big") + name + len(raw).to_bytes(8, "big") + hashlib.sha256(raw).digest())
    return {"schema": "d8-secret-scan/v1", "scan_profile": "runtime-literal-json-url-base64-and-session-bytes-v1",
            "passed": not findings, "files_scanned": len(files), "bytes_scanned": total,
            "content_set_sha256": fingerprint.hexdigest(), "finding_indexes": findings,
            "secret_slots_checked": len(set(values)), "finished_at": utc_now()}


def stdout_event(event, **fields):
    print(json.dumps({"event": event, **fields}, separators=(",", ":")), flush=True)
