"""Finite, secret-preserving D8 HTTP collector with a private stdin scan phase."""
from __future__ import annotations

import hashlib
import http.client
from http.cookies import SimpleCookie
import ipaddress
import json
from pathlib import Path
import signal
import sys
import time
from uuid import uuid4

from common import (JsonJournal, MAX_BODY_BYTES, disable_core_dumps, read_message,
                    scan_records, secret_patterns, session_fingerprint, stdout_event,
                    token_bytes, utc_now, write_new)

FORMAL_SEQUENCE = [("anon_initial", 0), ("login_bad", 0)]
for _round in (1, 2, 3):
    FORMAL_SEQUENCE.extend((action, _round) for action in ("login", "me", "logout", "replay", "anon"))
FORMAL_SEQUENCE.extend((action, 4) for action in ("login_final", "me_final", "logout_final"))
STOP_REQUESTS = []


def validate_bootstrap(value, *, local_profile=False):
    required = {"schema", "analysis_id", "instance_nonce", "fp_salt_hex", "password", "bad_password",
                "binding", "public_dir", "runfacts_dir"}
    if set(value) != required or value["schema"] != "d8-collector-bootstrap/v1":
        raise ValueError("bootstrap_shape")
    binding = value["binding"]
    if type(binding) is not dict or set(binding) != {"host", "port"}:
        raise ValueError("binding_shape")
    if local_profile:
        if binding != {"host":"127.0.0.1", "port":18768}:
            raise ValueError("fixed_loopback_binding_required")
    elif binding["port"] != 8080:
        raise ValueError("binding_shape")
    address = ipaddress.ip_address(binding["host"])
    if not local_profile and (address.version != 4 or not address.is_private or address.is_loopback or address.is_multicast or address.is_unspecified):
        raise ValueError("only_operator_bound_private_ipv4")
    for key in ("analysis_id", "instance_nonce"):
        if type(value[key]) is not str or not 1 <= len(value[key]) <= 128:
            raise ValueError("identifier_shape")
    for key in ("password", "bad_password"):
        if type(value[key]) is not str or not 24 <= len(value[key]) <= 256:
            raise ValueError("credential_shape")
    if value["password"] == value["bad_password"]:
        raise ValueError("negative_credential_must_differ")
    token_bytes(value["fp_salt_hex"])


class Collector:
    def __init__(self, bootstrap, *, local_profile=False):
        validate_bootstrap(bootstrap, local_profile=local_profile)
        self.analysis_id = bootstrap["analysis_id"]
        self.nonce = bootstrap["instance_nonce"]
        self.fp_salt = bootstrap["fp_salt_hex"]
        self.password = bootstrap["password"]
        self.bad_password = bootstrap["bad_password"]
        self.binding = bootstrap["binding"]
        self.output = Path(bootstrap["public_dir"])
        self.runfacts = Path(bootstrap["runfacts_dir"])
        self.output.mkdir(parents=True, exist_ok=True)
        self.runfacts.mkdir(parents=True, exist_ok=True)
        if any(self.output.iterdir()):
            raise ValueError("http_directory_not_empty")
        self.journal = JsonJournal(self.runfacts / "journal.jsonl")
        self.tokens = []
        self.complete = False
        self.scan_passed = False
        self.scan_count = 0

    def _patterns(self):
        return secret_patterns([self.password, self.bad_password, *self.tokens])

    def request(self, action, round_number, *, token=None, login_completed=None, phase="formal"):
        rid = uuid4().hex
        folder = self.output / rid
        folder.mkdir()
        method = "POST" if action in {"login_bad", "login", "login_final", "logout", "logout_final"} else "GET"
        path = "/health" if phase == "readiness" else "/login" if action.startswith("login") else "/logout" if action.startswith("logout") else "/me"
        credential_ref = "invalid_account" if action == "login_bad" else "valid_account" if action.startswith("login") else None
        headers = {"X-D8-Request-ID": rid}
        request_body = None
        if credential_ref:
            request_body = json.dumps({"username": "u-alice", "password": self.bad_password if action == "login_bad" else self.password}, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token is not None:
            token_bytes(token)
            headers["Cookie"] = "D8SID=" + token
        started_at = utc_now()
        started = time.monotonic()
        deadline = started + 5
        replay_age = started - login_completed if action == "replay" and login_completed is not None else None
        observation = {"schema": "d8-http-observation/v1", "observation_kind": "sanitized_at_capture",
                       "raw_http_bytes_retained": False, "analysis_id": self.analysis_id,
                       "instance_nonce": self.nonce, "request_id": rid, "phase": phase,
                       "action": action, "round": round_number, "started_at": started_at,
                       "replay_age_seconds_from_login": replay_age,
                       "replay_age_origin": "successful_login_response_completed" if action == "replay" else None,
                       "request": {"method": method, "path": path,
                                   "host": self.binding["host"], "port": self.binding["port"],
                                   "cookie_present": token is not None,
                                   "session_fp": session_fingerprint(token, self.fp_salt) if token else None,
                                   "credential_ref": credential_ref},
                       "response": {"status": None, "body_sha256": None, "body_bytes": None,
                                    "set_cookie_present": False, "set_cookie_session_fp": None,
                                    "set_cookie_attributes": {}}, "error": None}
        body = bytearray()
        new_token = None
        body_safe = False
        connection = http.client.HTTPConnection(self.binding["host"], self.binding["port"], timeout=5)
        try:
            connection.connect()
            transport_socket = connection.sock
            transport_socket.settimeout(max(0.001, deadline - time.monotonic()))
            connection.request(method, path, body=request_body, headers=headers)
            transport_socket.settimeout(max(0.001, deadline - time.monotonic()))
            response = connection.getresponse()
            observation["response"]["status"] = response.status
            raw_headers = response.getheaders()
            lengths = [value for key, value in raw_headers if key.lower() == "content-length"]
            if len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= MAX_BODY_BYTES:
                raise ValueError("response_length_domain")
            cookie_headers = [value for key, value in raw_headers if key.lower() == "set-cookie"]
            if len(cookie_headers) > 1:
                raise ValueError("set_cookie_shape")
            if cookie_headers:
                cookie = SimpleCookie()
                cookie.load(cookie_headers[0])
                if set(cookie) != {"D8SID"}:
                    raise ValueError("set_cookie_shape")
                morsel = cookie["D8SID"]
                value = morsel.value
                observation["response"]["set_cookie_present"] = True
                attrs = {"path": morsel["path"], "httponly": bool(morsel["httponly"]),
                         "samesite": morsel["samesite"], "max_age": morsel["max-age"]}
                if attrs["path"] != "/" or attrs["samesite"] != "Strict" or not attrs["httponly"]:
                    raise ValueError("cookie_attribute_domain")
                if value:
                    token_bytes(value)
                    if attrs["max_age"] != "1800" or not action.startswith("login") or response.status != 200:
                        raise ValueError("unexpected_session_issuance")
                    new_token = value
                    self.tokens.append(new_token)
                    observation["response"]["set_cookie_session_fp"] = session_fingerprint(value, self.fp_salt)
                elif attrs["max_age"] != "0" or not action.startswith("logout"):
                    raise ValueError("unexpected_cookie_clear")
                observation["response"]["set_cookie_attributes"] = attrs
            expected_bytes = int(lengths[0])
            while len(body) < expected_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("request_total_limit")
                transport_socket.settimeout(remaining)
                part = response.read1(min(4096, expected_bytes - len(body)))
                if not part:
                    raise ValueError("truncated_response")
                body.extend(part)
            if time.monotonic() > deadline:
                raise TimeoutError("request_total_limit")
            # This gate precedes every persistent body or observation write.
            if any(pattern in body for pattern in self._patterns()):
                raise ValueError("response_contains_secret_material")
            body_safe = True
            parsed = json.loads(body.decode("utf-8"))
            if type(parsed) is not dict or parsed.get("instance_nonce") != self.nonce or parsed.get("request_id") != rid:
                raise ValueError("response_instance_binding")
            if phase == "readiness":
                if set(parsed) != {"instance_nonce", "request_id", "initialized"} or parsed["initialized"] is not True or response.status != 200:
                    raise ValueError("readiness_shape")
            elif response.status not in (200, 401):
                raise ValueError("unexpected_status")
            elif set(parsed) - {"instance_nonce", "request_id", "authenticated", "user_ref", "protected_marker", "logged_out", "error"}:
                raise ValueError("response_body_domain")
            if action.startswith("login") and action != "login_bad" and (response.status != 200 or new_token is None):
                raise ValueError("normal_login_prerequisite_failed")
            if action == "login_bad" and (response.status != 401 or new_token is not None):
                raise ValueError("wrong_credential_control_failed")
            if action in {"anon_initial", "anon"} and response.status != 401:
                raise ValueError("anonymous_control_failed")
            if action in {"me", "me_final"} and response.status != 200:
                raise ValueError("authenticated_control_failed")
            if action in {"logout", "logout_final"} and response.status != 200:
                raise ValueError("logout_prerequisite_failed")
        except Exception as exc:
            observation["error"] = "request_failed:" + type(exc).__name__
        finally:
            connection.close()
            request_body = None
            headers.clear()
        finished_at = utc_now()
        completed_monotonic = time.monotonic()
        observation.update(finished_at=finished_at, elapsed_seconds=completed_monotonic - started)
        if body_safe:
            observation["response"].update(body_sha256=hashlib.sha256(body).hexdigest(), body_bytes=len(body))
            with (folder / "body.bin").open("xb") as handle:
                handle.write(body)
                handle.flush()
                __import__("os").fsync(handle.fileno())
        else:
            observation["response"]["body_retained"] = False
        write_new(folder / "observation.json", observation)
        record = {"phase": phase, "action": action, "round": round_number, "request_id": rid,
                  "relative_dir": rid, "status": observation["response"]["status"], "error": observation["error"],
                  "session_fp": observation["request"]["session_fp"],
                  "set_cookie_session_fp": observation["response"]["set_cookie_session_fp"],
                  "replay_age_seconds_from_login": replay_age,
                  "started_at": started_at, "finished_at": finished_at,
                  "elapsed_seconds": completed_monotonic - started}
        return record, new_token, completed_monotonic

    def collect(self):
        started_at, started = utc_now(), time.monotonic()
        records = []
        ready = False
        for attempt in range(3):
            if STOP_REQUESTS:
                break
            record, _, _ = self.request("health", 0, phase="readiness")
            records.append(record)
            if record["error"] is None:
                ready = True
                break
            if attempt < 2:
                time.sleep(1)
        current = None
        login_completed = None
        if ready:
            for action, round_number in FORMAL_SEQUENCE:
                if STOP_REQUESTS:
                    break
                use_token = current if action in {"me", "logout", "replay", "me_final", "logout_final"} else None
                record, new_token, completed = self.request(action, round_number, token=use_token,
                                                            login_completed=login_completed if action == "replay" else None)
                records.append(record)
                if record["error"] is not None:
                    break
                if action in {"login", "login_final"}:
                    current, login_completed = new_token, completed
                # logout intentionally does not overwrite the memory copy:
                # the next request must manually replay the exact old cookie.
        formal = [entry for entry in records if entry["phase"] == "formal"]
        self.complete = len(formal) == 20 and all(entry["error"] is None for entry in formal)
        summary = {"schema": "d8-http-collection/v1", "analysis_id": self.analysis_id,
                   "instance_nonce": self.nonce, "method_id": "d8-server-session-logout-v1",
                   "observation_kind": "sanitized_at_capture", "raw_http_bytes_retained": False,
                   "started_at": started_at, "finished_at": utc_now(), "elapsed_seconds": time.monotonic() - started,
                   "readiness_confirmed": ready, "formal_requests_started": len(formal),
                   "completed": self.complete, "requests": records}
        write_new(self.output / "collection.json", summary)
        self.journal.append({"event": "collection_complete", "at": utc_now(), "formal_requests_started": len(formal),
                             "completed": self.complete})
        stdout_event("collected", formal_requests_started=len(formal), completed=self.complete)
        return summary

    def scan(self, files):
        if self.scan_count:
            raise ValueError("one_scan_per_candidate")
        self.scan_count += 1
        receipt = scan_records(files, [self.password, self.bad_password, *self.tokens])
        self.scan_passed = receipt["passed"]
        write_new(self.runfacts / "publicscanreceipt.json", receipt)
        self.journal.append({"event": "public_candidate_scan", "at": utc_now(), "passed": receipt["passed"],
                             "files_scanned": receipt["files_scanned"], "content_set_sha256": receipt["content_set_sha256"]})
        stdout_event("scan_complete", passed=self.scan_passed, files_scanned=receipt["files_scanned"])
        return receipt

    def close(self):
        self.tokens.clear()
        self.password = None
        self.bad_password = None
        self.journal.append({"event": "exit_intent", "at": utc_now(), "collection_completed": self.complete,
                             "public_candidate_scan_passed": self.scan_passed,
                             "memory_secret_slots_released": not self.tokens and self.password is None and self.bad_password is None})
        self.journal.close()


def main():
    if not disable_core_dumps():
        raise RuntimeError("linux_runtime_required")
    def stop(number, frame):
        STOP_REQUESTS.append((number, time.time_ns()))
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    bootstrap = read_message(sys.stdin.buffer, limit=65536, stop=lambda: bool(STOP_REQUESTS), timeout=30)
    if bootstrap["public_dir"] != "/http" or bootstrap["runfacts_dir"] != "/runfacts":
        raise ValueError("fixed_paths_required")
    collector = Collector(bootstrap)
    bootstrap.clear()
    write_new(collector.runfacts / "ready.json", {"schema": "d8-collector-ready/v1", "analysis_id": collector.analysis_id,
              "instance_nonce": collector.nonce, "core_dump_limit_zero": True, "at": utc_now()})
    stdout_event("ready", instance_nonce=collector.nonce)
    try:
        run = read_message(sys.stdin.buffer, limit=4096, stop=lambda: bool(STOP_REQUESTS), timeout=30)
        if run != {"operation": "run"}:
            raise ValueError("operator_run_gate_required")
        collector.collect()
        scan = read_message(sys.stdin.buffer, stop=lambda: bool(STOP_REQUESTS), timeout=180)
        if set(scan) != {"operation", "files"} or scan["operation"] != "scan":
            raise ValueError("scan_required")
        collector.scan(scan["files"])
        scan.clear()
        finish = read_message(sys.stdin.buffer, limit=4096, stop=lambda: bool(STOP_REQUESTS), timeout=30)
        if finish != {"operation": "finish"}:
            raise ValueError("operator_finish_required")
    finally:
        for number, received in STOP_REQUESTS:
            collector.journal.append({"event": "signal_received", "signal": signal.Signals(number).name,
                                      "received_unix_ns": received, "at": utc_now()})
        collector.close()
    return 0 if collector.complete and collector.scan_passed else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException as exc:
        stdout_event("failed", error_type=type(exc).__name__)
        raise SystemExit(2)
