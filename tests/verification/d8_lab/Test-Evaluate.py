# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline D8 evidence-contract checks; no HTTP, VM or real experiment runs."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/d8_lab"))
import delivery
import evaluate
import lab_server


def utc():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True), encoding="utf-8")


class EvaluateContract(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="d8-evaluate-"))
        self.case = self.work / "case"
        self.case.mkdir()
        self.aid = "offline-evidence-fixture"
        self.nonce = secrets.token_hex(16)
        self.salt = secrets.token_hex(32)
        self.password = secrets.token_hex(32)
        self.bad_password = secrets.token_hex(32)
        psalt = secrets.token_hex(16)
        self.runtime = lab_server.Runtime({
            "schema": "d8-server-bootstrap/v1", "analysis_id": self.aid,
            "instance_nonce": self.nonce, "fp_salt_hex": self.salt,
            "account": {"user_ref": "u-alice", "password_salt_hex": psalt,
                        "password_verifier_hex": hashlib.pbkdf2_hmac("sha256", self.password.encode(), bytes.fromhex(psalt), 600000).hex()},
            "state_dir": str(self.work / "private"), "public_dir": str(self.case / "original/session"),
            "runfacts_dir": str(self.work / "runfacts"), "variant": "V", "audit_delivery": "enabled"})
        self.scope = {"analysis_id": self.aid, "instance_nonce": self.nonce,
                      "method_id": evaluate.METHOD_ID, "ttl_seconds": 1800,
                      "source_baseline_sha256": "1" * 64, "profile_sha256": "2" * 64,
                      "account_seed_sha256": self.runtime.account_hash, "fingerprint_salt_hex": self.salt,
                      "audit_delivery": "enabled"}
        self.binding = {"analysis_id": self.aid, "instance_nonce": self.nonce, "host": "172.30.0.2", "port": 8080}
        write_json(self.case / "original/scope.json", self.scope)
        write_json(self.case / "original/inputs/binding.json", self.binding)
        self.collection = {"schema": "d8-http-collection/v1", "analysis_id": self.aid,
                           "instance_nonce": self.nonce, "method_id": evaluate.METHOD_ID,
                           "observation_kind": "sanitized_at_capture", "raw_http_bytes_retained": False,
                           "started_at": utc(), "readiness_confirmed": True,
                           "formal_requests_started": 20, "completed": True, "requests": []}
        self.start = time.monotonic()
        self._request("health", 0, "readiness")
        self.current = None
        self.login_finished = None
        for action, round_number in evaluate.SEQUENCE:
            self._request(action, round_number, "formal")
        self.collection.update(finished_at=utc(), elapsed_seconds=time.monotonic() - self.start)
        self.save_collection()
        self.runtime.close()

    def tearDown(self):
        self.runtime.close()
        resolved = self.work.resolve()
        if resolved.parent != Path(tempfile.gettempdir()).resolve() or not resolved.name.startswith("d8-evaluate-") or self.work.is_symlink():
            raise RuntimeError("unsafe_test_cleanup")
        for path in resolved.rglob("*"):
            if path.is_file():
                os.chmod(path, 0o600)
        shutil.rmtree(resolved)

    def _request(self, action, round_number, phase):
        rid = "offline-" + str(len(self.collection["requests"]) + 1)
        started_at, started = utc(), time.monotonic()
        token = None if action.startswith("login") or action in {"health", "anon", "anon_initial"} else self.current
        age = started - self.login_finished if action == "replay" else None
        if action == "health":
            status, body, issued, clear = 200, {"initialized": True}, None, False
        else:
            method, path, server_action = evaluate.endpoint(action)
            credentials = ("u-alice", self.bad_password if action == "login_bad" else self.password) if server_action == "login" else None
            status, body, issued, clear = self.runtime.perform(server_action, rid, token=token, credentials=credentials)
        finished_at, finished = utc(), time.monotonic()
        if issued:
            self.current, self.login_finished = issued, finished
        body = {"instance_nonce": self.nonce, "request_id": rid, **body}
        raw = json.dumps(body, separators=(",", ":")).encode()
        request_fp = lab_server.session_fingerprint(token, self.salt) if token else None
        issued_fp = lab_server.session_fingerprint(issued, self.salt) if issued else None
        method, path = ("GET", "/health") if action == "health" else evaluate.endpoint(action)[:2]
        obs = {"schema": "d8-http-observation/v1", "analysis_id": self.aid, "instance_nonce": self.nonce,
               "observation_kind": "sanitized_at_capture", "raw_http_bytes_retained": False,
               "request_id": rid, "phase": phase, "action": action, "round": round_number,
               "started_at": started_at, "finished_at": finished_at, "elapsed_seconds": finished - started,
               "replay_age_seconds_from_login": age,
               "request": {"host": self.binding["host"], "port": 8080, "method": method, "path": path,
                           "cookie_present": token is not None, "session_fp": request_fp},
               "response": {"status": status, "body_sha256": hashlib.sha256(raw).hexdigest(), "body_bytes": len(raw),
                            "set_cookie_present": issued is not None or clear, "set_cookie_session_fp": issued_fp}, "error": None}
        folder = self.case / "original/http" / rid
        write_json(folder / "observation.json", obs)
        (folder / "body.bin").write_bytes(raw)
        self.collection["requests"].append({"request_id": rid, "phase": phase, "action": action, "round": round_number,
                                            "relative_dir": rid, "status": status, "error": None,
                                            "started_at": started_at, "finished_at": finished_at, "elapsed_seconds": finished - started})

    def save_collection(self):
        write_json(self.case / "original/http/collection.json", self.collection)

    def observation_path(self, index):
        return self.case / "original/http" / self.collection["requests"][index]["request_id"] / "observation.json"

    def change_observation(self, index, change):
        path = self.observation_path(index)
        value = json.loads(path.read_text(encoding="utf-8"))
        change(value)
        write_json(path, value)

    def change_audit(self, change):
        path = self.case / "original/session/audit.jsonl"
        events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        change(events)
        path.write_text("".join(json.dumps(event, sort_keys=True) + "\n" for event in events), encoding="utf-8")

    def assert_reason(self, reason):
        result = evaluate.evaluate_case(self.case)
        self.assertEqual(result["normalized_code"], "inconclusive")
        self.assertIn(reason, result["reasons"])

    def test_complete_offline_evidence_fixture_confirms_without_running_http(self):
        result = evaluate.evaluate_case(self.case)
        self.assertEqual(result["normalized_code"], "finding", result["reasons"])
        self.assertEqual(result["formal_requests_executed"], 20)
        self.assertEqual(len(result["replay_observations"]), 3)
        self.assertFalse(result["raw_http_bytes_retained"])

    def test_collection_schema_and_method_are_required(self):
        self.collection["schema"] = "other"
        self.save_collection()
        self.assert_reason("collection_instance_binding_mismatch")

    def test_observation_analysis_id_cannot_cross_bind(self):
        self.change_observation(5, lambda obs: obs.update(analysis_id="different"))
        self.assert_reason("observation_request_binding_mismatch")

    def test_missing_producer_endpoint_is_not_filled_from_binding(self):
        self.change_observation(5, lambda obs: obs["request"].pop("host"))
        self.assert_reason("observation_endpoint_mismatch")

    def test_audit_analysis_id_cannot_cross_bind(self):
        self.change_audit(lambda events: events[4].update(analysis_id="different"))
        self.assert_reason("server_request_instance_or_sequence_mismatch")

    def test_arbitrary_nonempty_decision_cannot_confirm(self):
        self.change_audit(lambda events: events[4].update(decision="looks-good"))
        self.assert_reason("server_authentication_decision_or_error_invalid")

    def test_error_event_cannot_confirm_despite_successful_http(self):
        self.change_audit(lambda events: events[4].update(error="commit-failed"))
        self.assert_reason("server_authentication_decision_or_error_invalid")

    def test_server_utc_event_must_be_within_matching_request(self):
        self.change_audit(lambda events: events[4].update(finished_at="2099-01-01T00:00:00Z"))
        self.assert_reason("server_event_not_within_request")

    def test_same_fingerprint_cannot_acquire_a_different_lifetime(self):
        def change(events):
            event = events[4]
            event["issued_monotonic"] -= 1
            event["expires_monotonic"] -= 1
            event["replay_age_seconds"] += 1
        self.change_audit(change)
        self.assert_reason("same_session_lifetime_changed")

    def test_missing_server_evidence_preserves_candidate_without_confirmation(self):
        (self.case / "original/session/audit.jsonl").unlink()
        result = evaluate.evaluate_case(self.case)
        self.assertEqual(result["normalized_code"], "inconclusive")
        self.assertTrue(result["candidate"])
        self.assertIn("server_session_evidence_missing", result["reasons"])

    def test_saved_result_and_role_label_do_not_replace_server_evidence(self):
        (self.case / "original/session/audit.jsonl").unlink()
        write_json(self.case / "result.json", {"verdict": "发现", "normalized_code": "finding"})
        self.scope["sample_role"] = "V"
        write_json(self.case / "original/scope.json", self.scope)
        self.assert_reason("server_session_evidence_missing")

    def test_readiness_failure_followed_by_bound_success_is_preserved(self):
        old_ready = self.collection["requests"][0]
        rid = "offline-ready-failed"
        original = json.loads(self.observation_path(0).read_text(encoding="utf-8"))
        original.update(request_id=rid, error="request_failed:ConnectionRefusedError")
        earlier = (evaluate.timestamp(old_ready["started_at"]) - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
        original.update(started_at=earlier, finished_at=earlier, elapsed_seconds=0.0)
        original["response"].update(status=None, body_sha256=None, body_bytes=None, body_retained=False)
        write_json(self.case / "original/http" / rid / "observation.json", original)
        failed = {**old_ready, "request_id": rid, "relative_dir": rid, "status": None,
                  "error": "request_failed:ConnectionRefusedError", "started_at": earlier,
                  "finished_at": earlier, "elapsed_seconds": 0.0}
        self.collection["requests"].insert(0, failed)
        self.save_collection()
        result = evaluate.evaluate_case(self.case)
        self.assertEqual(result["normalized_code"], "finding", result["reasons"])
        self.assertEqual(result["readiness_requests"], 2)

    def test_no_formal_request_is_not_run(self):
        self.collection["requests"] = self.collection["requests"][:1]
        self.collection.update(formal_requests_started=0, completed=False)
        self.save_collection()
        self.assertEqual(evaluate.evaluate_case(self.case)["normalized_code"], "not_run")

    def test_no_delivery_without_actual_producer_contract_even_with_pass_flags(self):
        output = self.work / "must-not-exist"
        with self.assertRaises(delivery.DeliveryBlocked):
            delivery.deliver_case(self.case, output, {"cleanup_confirmed": True, "scan_passed": True})
        self.assertFalse(output.exists())
        self.assertFalse(output.with_suffix(".zip").exists())
        status = delivery.delivery_status(self.case)
        self.assertEqual(status["status"], "blocked")
        self.assertFalse(status["full_package_secret_scan_confirmed"])


if __name__ == "__main__":
    unittest.main()
