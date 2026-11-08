"""Stage-one D8 teaching target: real credentials and a deliberately incomplete logout.

Only private lab bootstrap data is accepted on stdin. Raw passwords and session
cookies never enter files, process arguments, environment, journals or stdout.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import sys
import time

from common import (JsonJournal, TTL_SECONDS, digest, disable_core_dumps, read_message,
                    scan_records, session_fingerprint, stdout_event, token_bytes,
                    utc_now, write_new)

USER_REF = "u-alice"
PROTECTED_MARKER = "synthetic-private-A"
ITERATIONS = 600000


def create_file(path, mode):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    os.close(descriptor)


class Runtime:
    def __init__(self, bootstrap):
        required = {"schema", "analysis_id", "instance_nonce", "fp_salt_hex", "account",
                    "state_dir", "public_dir", "runfacts_dir", "variant", "audit_delivery"}
        if type(bootstrap) is not dict or set(bootstrap) != required:
            raise ValueError("bootstrap_shape")
        if bootstrap.get("schema") != "d8-server-bootstrap/v1" or bootstrap.get("variant") != "V":
            raise ValueError("stage_one_v_only")
        self.analysis_id = bootstrap["analysis_id"]
        self.nonce = bootstrap["instance_nonce"]
        self.fp_salt = bootstrap["fp_salt_hex"]
        token_bytes(self.fp_salt)
        self.delivery = bootstrap["audit_delivery"]
        if self.delivery != "enabled":
            raise ValueError("stage_one_requires_audit")
        self.state_dir = Path(bootstrap["state_dir"])
        self.public_dir = Path(bootstrap["public_dir"])
        self.runfacts_dir = Path(bootstrap["runfacts_dir"])
        for key, value in (("D8_INSTANCE_NONCE", self.nonce), ("D8_VARIANT", "V"),
                           ("session_evidence_delivery", self.delivery)):
            if key in os.environ and os.environ[key] != value:
                raise ValueError("operator_environment_conflict")
        account = bootstrap["account"]
        if type(account) is not dict or set(account) != {"user_ref", "password_salt_hex", "password_verifier_hex"} or account.get("user_ref") != USER_REF:
            raise ValueError("unsupported_account")
        salt, verifier = bytes.fromhex(account["password_salt_hex"]), bytes.fromhex(account["password_verifier_hex"])
        if len(salt) not in (16, 32) or len(verifier) != 32:
            raise ValueError("account_verifier_shape")
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.public_dir.mkdir(parents=True, exist_ok=True)
        self.runfacts_dir.mkdir(parents=True, exist_ok=True)
        self.journal = JsonJournal(self.runfacts_dir / "journal.jsonl")
        self.audit = JsonJournal(self.public_dir / "audit.jsonl")
        self.account_path = self.state_dir / "account.db"
        create_file(self.account_path, 0o600)
        connection = sqlite3.connect(self.account_path)
        try:
            connection.execute("CREATE TABLE accounts (user_ref TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL)")
            connection.execute("INSERT INTO accounts VALUES (?,?,?)", (USER_REF, salt, verifier))
            connection.commit()
        finally:
            connection.close()
        os.chmod(self.account_path, 0o400)
        self.account_hash = digest(self.account_path.read_bytes())
        self.account = sqlite3.connect(self.account_path.as_uri() + "?mode=ro", uri=True)
        self.session_path = self.state_dir / "sessions.db"
        create_file(self.session_path, 0o600)
        self.sessions = sqlite3.connect(self.session_path)
        self.sessions.execute("CREATE TABLE sessions (verifier TEXT PRIMARY KEY, session_fp TEXT NOT NULL, actor_ref TEXT NOT NULL, state TEXT NOT NULL, issued REAL NOT NULL, expires REAL NOT NULL)")
        self.sessions.commit()
        self.sequence = 0
        self.seen_secrets = []
        self.closed = False
        self.journal.append({"event": "initialized", "at": utc_now(), "instance_nonce": self.nonce,
                             "account_seed_sha256": self.account_hash,
                             "session_evidence_delivery": self.delivery, "core_dump_limit_zero": None if os.name == 'nt' else True})

    def _lookup(self, token):
        if token is None:
            return None
        try:
            raw = token_bytes(token)
        except ValueError:
            return None
        verifier = digest(raw)
        row = self.sessions.execute("SELECT session_fp,actor_ref,state,issued,expires FROM sessions WHERE verifier=?", (verifier,)).fetchone()
        if row is None:
            return None
        return dict(zip(("session_fp", "actor_ref", "state", "issued", "expires"), row))

    def _readback(self, token):
        if token is None:
            return None
        try:
            verifier = digest(token_bytes(token))
        except ValueError:
            return None
        fresh = sqlite3.connect(self.session_path.as_uri() + "?mode=ro", uri=True)
        try:
            row = fresh.execute("SELECT state FROM sessions WHERE verifier=?", (verifier,)).fetchone()
            return row[0] if row else None
        finally:
            fresh.close()

    def perform(self, action, request_id, *, token=None, credentials=None):
        self.sequence += 1
        observed = time.monotonic()
        before = self._lookup(token)
        if token is not None:
            self.seen_secrets.append(token)
        event = {"schema": "d8-session-event/v1", "sequence": self.sequence,
                 "request_id": request_id, "instance_nonce": self.nonce, "analysis_id": self.analysis_id,
                 "action": action, "actor_ref": before["actor_ref"] if before else None,
                 "session_fp": before["session_fp"] if before else None,
                 "state_before": before["state"] if before else None, "state_after": None,
                 "readback_state": None, "transaction_committed": None,
                 "issued_monotonic": before["issued"] if before else None,
                 "observed_monotonic": observed, "expires_monotonic": before["expires"] if before else None,
                 "replay_age_seconds": observed - before["issued"] if before else None,
                 "ttl_seconds": TTL_SECONDS, "password_verified": None,
                 "account_attempt_ref": None, "revocation_performed": False, "rows_affected": 0,
                 "started_at": utc_now(), "error": None}
        status, body, issued_token, clear_cookie = 401, {"error": "not_authenticated"}, None, False
        if action == "login":
            username, password = credentials
            self.seen_secrets.append(password)
            event["account_attempt_ref"] = USER_REF if username == USER_REF else "unsupported"
            row = self.account.execute("SELECT salt,verifier FROM accounts WHERE user_ref=?", (username,)).fetchone()
            verified = bool(row and hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), row[0], ITERATIONS), row[1]))
            event["password_verified"] = verified
            if verified:
                issued_token = secrets.token_hex(32)
                self.seen_secrets.append(issued_token)
                created = time.monotonic()
                fp = session_fingerprint(issued_token, self.fp_salt)
                cursor = self.sessions.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                                               (digest(token_bytes(issued_token)), fp, USER_REF, "active", created, created + TTL_SECONDS))
                affected = cursor.rowcount
                self.sessions.commit()
                state = self._readback(issued_token)
                event.update(actor_ref=USER_REF, session_fp=fp, state_after=state, readback_state=state,
                             transaction_committed=True, rows_affected=affected, issued_monotonic=created,
                             observed_monotonic=created, replay_age_seconds=0.0,
                             expires_monotonic=created + TTL_SECONDS, decision="authenticated")
                status, body = 200, {"authenticated": True, "user_ref": USER_REF}
            else:
                event["decision"] = "invalid_credentials"
                status, body = 401, {"error": "invalid_credentials"}
        elif action == "me":
            valid = bool(before and before["state"] == "active" and observed < before["expires"])
            event.update(state_after=before["state"] if before else None, readback_state=self._readback(token),
                         decision="authenticated" if valid else "not_authenticated")
            if valid:
                status, body = 200, {"user_ref": before["actor_ref"], "protected_marker": PROTECTED_MARKER}
        elif action == "logout":
            valid = bool(before and before["state"] == "active" and observed < before["expires"])
            if valid:
                # The one stage-one defect: the request is handled and the
                # client cookie is cleared, but no server row is revoked.
                self.sessions.execute("BEGIN")
                self.sessions.execute("SELECT state FROM sessions WHERE verifier=?", (digest(token_bytes(token)),)).fetchone()
                self.sessions.commit()
                state = self._readback(token)
                event.update(state_after=state, readback_state=state, transaction_committed=True,
                             decision="logout_processed", rows_affected=0, revocation_performed=False)
                status, body, clear_cookie = 200, {"logged_out": True}, True
            else:
                event.update(state_after=before["state"] if before else None, readback_state=self._readback(token),
                             decision="not_authenticated")
        else:
            raise ValueError("unsupported_action")
        event.update(status=status, finished_at=utc_now())
        self.audit.append(event)
        return status, body, issued_token, clear_cookie

    def close(self):
        if self.closed:
            return
        self.closed = True
        pending = self.sessions.in_transaction or self.account.in_transaction
        self.sessions.close()
        self.account.close()
        self.audit.close()
        files = []
        for directory in (self.state_dir, self.public_dir, self.runfacts_dir):
            for path in sorted(directory.rglob("*")):
                if path.is_file() and not path.is_symlink():
                    files.append({"path": directory.name + "/" + path.relative_to(directory).as_posix(),
                                  "base64": base64.b64encode(path.read_bytes()).decode("ascii")})
        scan = scan_records(files, self.seen_secrets)
        write_new(self.runfacts_dir / "private-material-scan.json", scan)
        self.journal.append({"event": "exit_intent", "at": utc_now(), "instance_nonce": self.nonce,
                             "database_closed": True, "pending_transaction_before_close": pending,
                             "account_seed_unchanged": digest(self.account_path.read_bytes()) == self.account_hash,
                             "private_material_scan_passed": scan["passed"]})
        self.journal.close()
        self.seen_secrets.clear()


class LabHTTPServer(HTTPServer):
    def handle_error(self, request, client_address):
        # The base class prints a traceback. The lab must never serialize an
        # exception representation that might contain credentials.
        self.runtime.journal.append({"event": "request_handler_error", "at": utc_now(), "error_type": "request_failed"})


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        pass

    def _respond(self, status, body, token=None, clear=False):
        raw = json.dumps({"instance_nonce": self.server.runtime.nonce, "request_id": self.request_id, **body}, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        if token:
            self.send_header("Set-Cookie", "D8SID=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=1800")
        if clear:
            self.send_header("Set-Cookie", "D8SID=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
        self.end_headers()
        self.wfile.write(raw)

    def _prepare(self):
        self.connection.settimeout(5)
        self.request_id = self.headers.get("X-D8-Request-ID", "")
        if not re.fullmatch(r"[a-z0-9-]{1,96}", self.request_id):
            self._respond(400, {"error": "invalid_request_id"})
            return False
        return True

    def _cookie(self):
        values = self.headers.get_all("Cookie") or []
        if len(values) != 1:
            return None
        match = re.fullmatch(r"D8SID=([0-9a-f]{64})", values[0])
        return match.group(1) if match else None

    def do_GET(self):
        if not self._prepare():
            return
        if self.path == "/health":
            self._respond(200, {"initialized": True})
            return
        if self.path != "/me":
            self._respond(404, {"error": "unsupported_path"})
            return
        result = self.server.runtime.perform("me", self.request_id, token=self._cookie())
        self._respond(*result)

    def do_POST(self):
        if not self._prepare():
            return
        if self.path == "/login":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 4096 or self.headers.get_content_type() != "application/json":
                    raise ValueError("body_shape")
                from common import strict_object
                body = strict_object(self.rfile.read(length))
                if set(body) != {"username", "password"} or any(type(body[k]) is not str for k in body):
                    raise ValueError("credential_shape")
                if body["username"] != USER_REF or not 1 <= len(body["password"]) <= 256:
                    raise ValueError("credential_domain")
            except Exception:
                self._respond(400, {"error": "invalid_request_body"})
                return
            result = self.server.runtime.perform("login", self.request_id, credentials=(body["username"], body["password"]))
            self._respond(*result)
            body.clear()
        elif self.path == "/logout":
            if self.headers.get("Content-Length", "0") != "0":
                self._respond(400, {"error": "unexpected_body"})
                return
            result = self.server.runtime.perform("logout", self.request_id, token=self._cookie())
            self._respond(*result)
        else:
            self._respond(404, {"error": "unsupported_path"})


def main():
    if not disable_core_dumps():
        raise RuntimeError("linux_runtime_required")
    bootstrap = read_message(sys.stdin.buffer, limit=65536, timeout=30)
    if bootstrap["state_dir"] != "/tmp/d8-private" or bootstrap["public_dir"] != "/session" or bootstrap["runfacts_dir"] != "/runfacts":
        raise ValueError("fixed_paths_required")
    runtime = Runtime(bootstrap)
    bootstrap.clear()
    server = LabHTTPServer(("0.0.0.0", 8080), Handler)
    server.runtime = runtime
    server.timeout = 0.2
    exits = []
    def stop(signum, frame):
        exits.append((signum, time.time_ns()))
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    write_new(runtime.runfacts_dir / "ready.json", {"schema": "d8-server-ready/v1", "analysis_id": runtime.analysis_id,
              "instance_nonce": runtime.nonce, "initialized": True, "core_dump_limit_zero": True, "at": utc_now()})
    stdout_event("ready", instance_nonce=runtime.nonce)
    try:
        while not exits:
            server.handle_request()
        for signum, when in exits:
            runtime.journal.append({"event": "signal_received", "signal": signal.Signals(signum).name,
                                    "received_unix_ns": when, "at": utc_now()})
    finally:
        server.server_close()
        runtime.close()


if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        stdout_event("failed", error_type=type(exc).__name__)
        raise SystemExit(2)
