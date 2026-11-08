# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""No-network D8 producer checks. These do not replace the Kali HTTP V run."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/d8_lab"))
import common
import collector
import lab_server


class FakeSocket:
    def __init__(self):
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)


class FakeResponse:
    def __init__(self, raw, status, headers):
        self.raw = raw
        self.status = status
        self.headers = headers
        self.offset = 0

    def getheaders(self):
        return self.headers

    def read1(self, size):
        part = self.raw[self.offset:self.offset + size]
        self.offset += len(part)
        return part


class LabComponents(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="d8-components-"))
        self.password = secrets.token_hex(32)
        self.bad_password = secrets.token_hex(32)
        self.salt = secrets.token_hex(16)
        self.fp_salt = secrets.token_hex(32)
        self.bootstrap = {"schema": "d8-server-bootstrap/v1", "analysis_id": "component-only",
                          "instance_nonce": "component-nonce", "fp_salt_hex": self.fp_salt,
                          "account": {"user_ref": "u-alice", "password_salt_hex": self.salt,
                                      "password_verifier_hex": hashlib.pbkdf2_hmac("sha256", self.password.encode(), bytes.fromhex(self.salt), 600000).hex()},
                          "state_dir": str(self.directory / "private"), "public_dir": str(self.directory / "session"),
                          "runfacts_dir": str(self.directory / "target-runfacts"), "variant": "V", "audit_delivery": "enabled"}
        self.runtime = None
        self.driver = None

    def tearDown(self):
        if self.driver is not None:
            self.driver.close()
        if self.runtime is not None:
            self.runtime.close()
        resolved = self.directory.resolve()
        if resolved.parent != Path(tempfile.gettempdir()).resolve() or not resolved.name.startswith("d8-components-") or self.directory.is_symlink():
            raise RuntimeError("unsafe_test_cleanup_target")
        for item in resolved.rglob("*"):
            if item.is_file():
                os.chmod(item, 0o600)
        shutil.rmtree(resolved)

    def make_runtime(self):
        self.runtime = lab_server.Runtime(self.bootstrap)
        return self.runtime

    def make_driver(self):
        bootstrap = {"schema": "d8-collector-bootstrap/v1", "analysis_id": "component-only", "instance_nonce": "component-nonce",
                     "fp_salt_hex": self.fp_salt, "password": self.password, "bad_password": self.bad_password,
                     "binding": {"host": "172.30.0.2", "port": 8080}, "public_dir": str(self.directory / "http"),
                     "runfacts_dir": str(self.directory / "collector-runfacts")}
        self.driver = collector.Collector(bootstrap)
        return self.driver

    def test_actual_sqlite_login_and_fixed_bad_credential_controls(self):
        runtime = self.make_runtime()
        anon = runtime.perform("me", "anon")
        wrong = runtime.perform("login", "bad", credentials=("u-alice", self.bad_password))
        self.assertTrue(anon[0] == 401 and wrong[0] == 401)
        self.assertTrue(runtime.sessions.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0)
        valid = runtime.perform("login", "good", credentials=("u-alice", self.password))
        self.assertTrue(valid[0] == 200 and len(valid[2]) == 64)
        self.assertTrue(runtime.perform("me", "accepted", token=valid[2])[0] == 200)

    def test_v_three_real_logouts_commit_without_revoking_and_replay_same_sessions(self):
        runtime = self.make_runtime()
        fingerprints = []
        for round_number in (1, 2, 3):
            login = runtime.perform("login", "login-" + str(round_number), credentials=("u-alice", self.password))
            token = login[2]
            fingerprints.append(common.session_fingerprint(token, self.fp_salt))
            before = runtime.perform("me", "before-" + str(round_number), token=token)
            logout = runtime.perform("logout", "logout-" + str(round_number), token=token)
            replay = runtime.perform("me", "replay-" + str(round_number), token=token)
            self.assertTrue(before[0] == logout[0] == replay[0] == 200)
            self.assertTrue(replay[1]["protected_marker"] == "synthetic-private-A")
        self.assertTrue(len(set(fingerprints)) == 3)
        records = [json.loads(line) for line in (self.directory / "session/audit.jsonl").read_text().splitlines()]
        logouts = [entry for entry in records if entry["action"] == "logout"]
        self.assertTrue(all(entry["transaction_committed"] is True and entry["readback_state"] == "active" and entry["revocation_performed"] is False for entry in logouts))

    def test_public_fingerprint_cannot_authenticate_as_a_cookie(self):
        runtime = self.make_runtime()
        token = runtime.perform("login", "login", credentials=("u-alice", self.password))[2]
        fp = common.session_fingerprint(token, self.fp_salt)
        self.assertTrue(runtime.perform("me", "fp-is-not-credential", token=fp)[0] == 401)

    def test_fingerprint_encoding_is_exact_and_noncanonical_session_is_rejected(self):
        token = secrets.token_hex(32)
        expected = hashlib.sha256(b"d8-session-fp-v1\0" + bytes.fromhex(self.fp_salt) + bytes.fromhex(token)).hexdigest()
        self.assertTrue(common.session_fingerprint(token, self.fp_salt) == expected)
        with self.assertRaises(ValueError):
            common.token_bytes(token.upper())

    def test_account_database_is_readonly_while_session_writes_are_real(self):
        runtime = self.make_runtime()
        seed_before = common.digest(runtime.account_path.read_bytes())
        session_before = common.digest(runtime.session_path.read_bytes())
        with self.assertRaises(sqlite3.OperationalError):
            runtime.account.execute("DELETE FROM accounts")
        runtime.perform("login", "login", credentials=("u-alice", self.password))
        self.assertTrue(common.digest(runtime.account_path.read_bytes()) == seed_before)
        self.assertTrue(common.digest(runtime.session_path.read_bytes()) != session_before)

    def test_raw_password_and_session_never_enter_private_or_public_files(self):
        runtime = self.make_runtime()
        token = runtime.perform("login", "login", credentials=("u-alice", self.password))[2]
        runtime.perform("logout", "logout", token=token)
        runtime.perform("me", "replay", token=token)
        runtime.close()
        all_bytes = [p.read_bytes() for p in self.directory.rglob("*") if p.is_file()]
        patterns = common.secret_patterns([self.password, self.bad_password, token])
        self.assertTrue(not any(pattern in raw for raw in all_bytes for pattern in patterns))
        scan = json.loads((self.directory / "target-runfacts/private-material-scan.json").read_text())
        self.assertTrue(scan["passed"] is True)

    def test_stage_one_does_not_claim_unimplemented_n_f_or_withheld_variants(self):
        for name in ("N", "F", "I"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                lab_server.Runtime({**self.bootstrap, "variant": name})
        with self.assertRaises(ValueError):
            lab_server.Runtime({**self.bootstrap, "audit_delivery": "withheld"})

    def test_scan_detects_literal_raw_session_and_encoded_forms_without_echo(self):
        value = secrets.token_hex(32)
        files = [{"path": "candidate.bin", "base64": base64.b64encode(bytes.fromhex(value)).decode()}]
        receipt = common.scan_records(files, [value])
        self.assertTrue(receipt["passed"] is False and receipt["finding_indexes"] == [0])
        self.assertTrue(value not in json.dumps(receipt))

    def test_fixed_formal_sequence_has_twenty_requests_and_three_replay_steps(self):
        sequence = collector.FORMAL_SEQUENCE
        self.assertTrue(len(sequence) == 20)
        self.assertTrue(sum(action == "replay" for action, _ in sequence) == 3)
        self.assertTrue(sum(action == "login_bad" for action, _ in sequence) == 1)

    def test_collector_refuses_public_loopback_or_nonfixed_destination(self):
        for host in ("8.8.8.8", "127.0.0.1", "0.0.0.0", "example.invalid"):
            value = {"schema": "d8-collector-bootstrap/v1", "analysis_id": "a", "instance_nonce": "n",
                     "fp_salt_hex": self.fp_salt, "password": self.password, "bad_password": self.bad_password,
                     "binding": {"host": host, "port": 8080}, "public_dir": "unused", "runfacts_dir": "unused"}
            with self.assertRaises(ValueError):
                collector.validate_bootstrap(value)

    def _fake_connection(self, driver, *, body_secret=False):
        issued = secrets.token_hex(32)
        outside = self
        class Connection:
            def __init__(self, *args, **kwargs):
                self.sock = FakeSocket()
                self.saved = self.sock
            def connect(self):
                pass
            def request(self, method, path, body, headers):
                self.request_id = headers["X-D8-Request-ID"]
            def getresponse(self):
                raw = json.dumps({"instance_nonce": driver.nonce, "request_id": self.request_id,
                                  "authenticated": True, "user_ref": "u-alice",
                                  **({"debug": outside.password} if body_secret else {})}).encode()
                headers = [("Content-Length", str(len(raw))), ("Set-Cookie", "D8SID=" + issued + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=1800")]
                self.sock = None  # Real HTTP/1.0 can clear this in getresponse().
                return FakeResponse(raw, 200, headers)
            def close(self):
                pass
        return Connection, issued

    def test_collector_sanitizes_cookie_at_first_persistence_and_keeps_http10_socket(self):
        driver = self.make_driver()
        connection, issued = self._fake_connection(driver)
        with patch.object(collector.http.client, "HTTPConnection", connection):
            record, token, _ = driver.request("login", 1)
        self.assertTrue(record["error"] is None and token == issued)
        folder = driver.output / record["request_id"]
        observed = json.loads((folder / "observation.json").read_text())
        self.assertTrue(observed["observation_kind"] == "sanitized_at_capture" and observed["raw_http_bytes_retained"] is False)
        self.assertEqual((observed["request"]["host"], observed["request"]["port"]),
                         (driver.binding["host"], driver.binding["port"]))
        self.assertTrue(observed["response"]["set_cookie_session_fp"] == common.session_fingerprint(issued, self.fp_salt))
        data = b"".join(p.read_bytes() for p in self.directory.rglob("*") if p.is_file())
        self.assertTrue(not any(pattern in data for pattern in common.secret_patterns([self.password, self.bad_password, issued])))

    def test_secret_in_response_body_never_gets_a_body_file_or_exception_repr(self):
        driver = self.make_driver()
        connection, issued = self._fake_connection(driver, body_secret=True)
        with patch.object(collector.http.client, "HTTPConnection", connection):
            record, _, _ = driver.request("login", 1)
        self.assertTrue(record["error"] is not None)
        self.assertTrue(not (driver.output / record["request_id"] / "body.bin").exists())
        data = b"".join(p.read_bytes() for p in self.directory.rglob("*") if p.is_file())
        self.assertTrue(self.password.encode() not in data and issued.encode() not in data)

    def test_scan_receipt_requires_the_actual_candidate_bytes(self):
        driver = self.make_driver()
        token = secrets.token_hex(32)
        driver.tokens.append(token)
        receipt = driver.scan([{"path": "safe.json", "base64": base64.b64encode(b"{}").decode()}])
        self.assertTrue(receipt["passed"] is True and receipt["files_scanned"] == 1)
        self.assertTrue(len(receipt["content_set_sha256"]) == 64)
        with self.assertRaises(ValueError):
            driver.scan([])


if __name__ == "__main__":
    unittest.main()
