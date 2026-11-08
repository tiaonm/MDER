# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D2 evidence byte, binding and atomic-placement boundary regressions."""
from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d2_evidence import EvidenceError, EvidenceStore, render_report


def fixture():
    fields = ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id", "operation_id",
        "target_snapshot_id", "instance_id", "target_ref", "provenance_ref", "source_assurance_ref", "identity_ref")
    body = {key: str(uuid4()) for key in fields}
    raw = json.dumps({"status": "ready", "instance_id": body["instance_id"],
        "target_ref": body["target_ref"], "pid": 12345, "initialized": True}).encode("utf-8")
    body.update(driver_revision="d2-http-driver/0.2.0", received_at="2026-10-22T11:00:00+00:00",
        request={"method": "GET", "url": "http://127.0.0.1:18761/health", "headers": {"Connection": "close"},
            "body": None, "actually_sent": True},
        response={"received": True, "status": 200, "headers": {"Content-Type": "application/json"},
            "body_sha256": hashlib.sha256(raw).hexdigest(), "captured_bytes": len(raw),
            "body_complete": True, "body_available": True},
        response_body_b64=base64.b64encode(raw).decode("ascii"),
        process={"pid": 12345, "create_time": 1792666800.0},
        cleanup={"attempts": [{"resource": "target", "action": "stop_and_verify",
            "at": "2026-10-22T11:00:01+00:00", "confirmed": True}], "confirmed": True})
    return body


class EvidenceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = EvidenceStore(self.root)

    def assert_code(self, code, callback):
        with self.assertRaises(EvidenceError) as captured:
            callback()
        self.assertEqual(captured.exception.code, code)

    def test_four_actual_files_bind_subject_and_raw_body_digest_without_retaining_body(self):
        bundle = fixture()
        staged = self.store.stage(bundle)
        self.assertFalse(self.store.verify(staged)["available"])
        reference = self.store.finish(staged)
        self.assertNotIn("stage_path", reference)
        self.assertNotIn("committed", reference)
        verified = self.store.verify(reference)
        self.assertTrue(verified["available"])
        self.assertEqual(len(verified["files"]), 4)
        task = self.root / reference["final_relative_path"] / bundle["task_id"]
        self.assertEqual((task / "body.sha256").read_text(encoding="ascii").strip(), bundle["response"]["body_sha256"])
        meta = json.loads((task / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["attempt_id"], bundle["attempt_id"])
        self.assertEqual(meta["source_assurance_ref"], bundle["source_assurance_ref"])
        self.assertFalse(meta["body_retained"])
        self.assertEqual(meta["body_retention_scope"], "four_file_artifact_set")
        self.assertEqual(meta["original_capture_retained_in"], "scope_restricted_signed_supervisor_receipt")
        self.assertFalse(meta["offline_original_body_reconstruction"])
        all_stored = b"".join(path.read_bytes() for path in task.iterdir())
        self.assertNotIn(base64.b64decode(bundle["response_body_b64"]), all_stored)
        for item in reference["files"]:
            actual = (self.root / reference["final_relative_path"] / item["path"]).read_bytes()
            self.assertEqual(len(actual), item["size_bytes"])
            self.assertEqual(hashlib.sha256(actual).hexdigest(), item["sha256"])

    def test_tamper_or_missing_committed_bytes_makes_report_unavailable(self):
        reference = self.store.finish(self.store.stage(fixture()))
        path = self.root / reference["final_relative_path"] / reference["files"][0]["path"]
        path.write_bytes(path.read_bytes() + b" ")
        verification = self.store.verify(reference)
        self.assertFalse(verification["available"])
        self.assertEqual(verification["reason"], "EVIDENCE_FILE_DIGEST_MISMATCH")
        report = render_report(reference, {"observation_id": str(uuid4())}, verification)
        self.assertIn("证据当前不可用", report)
        path.unlink()
        self.assertFalse(self.store.verify(reference)["available"])

    def test_extra_files_directories_and_duplicate_manifest_entries_are_rejected(self):
        for extra in ("extra.txt", "another/extra.txt"):
            with self.subTest(extra=extra):
                staged = self.store.stage(fixture())
                path = Path(staged["stage_path"]) / extra
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"unexpected")
                self.assert_code("EVIDENCE_FILE_SET_INVALID", lambda: self.store.finish(staged))
        staged = self.store.stage(fixture())
        staged["files"][1] = deepcopy(staged["files"][0])
        self.assert_code("EVIDENCE_FILE_SET_INVALID", lambda: self.store.finish(staged))

    def test_unavailable_body_and_genuine_zero_byte_body_remain_distinct(self):
        missing = fixture()
        missing["response"] = {"received": False, "status": None, "headers": {}, "body_sha256": None,
            "captured_bytes": 0, "body_complete": False, "body_available": False}
        missing["response_body_b64"] = None
        missing_reference = self.store.finish(self.store.stage(missing))
        missing_file = self.root / missing_reference["final_relative_path"] / missing["task_id"] / "body.sha256"
        self.assertEqual(missing_file.read_bytes(), b"")
        empty = fixture()
        empty["response"].update(captured_bytes=0, body_sha256=hashlib.sha256(b"").hexdigest())
        empty["response_body_b64"] = ""
        empty_reference = self.store.finish(self.store.stage(empty))
        empty_file = self.root / empty_reference["final_relative_path"] / empty["task_id"] / "body.sha256"
        self.assertEqual(empty_file.read_text(encoding="ascii"), hashlib.sha256(b"").hexdigest() + "\n")

    def test_wrong_original_digest_capture_size_or_oversized_capture_is_rejected(self):
        for change in ({"body_sha256": "0" * 64}, {"captured_bytes": 0}, {"captured_bytes": 4097}):
            with self.subTest(change=change):
                bundle = fixture()
                bundle["response"].update(change)
                with self.assertRaises(EvidenceError):
                    self.store.stage(bundle)

    def test_credentials_or_nonprofile_request_never_reach_evidence(self):
        secret = "do-not-store-this-secret"
        for mutation in (
            lambda b: b["request"].update(url="http://localhost:18761/health"),
            lambda b: b["request"].update(url="http://127.0.0.1:18761/health?token=" + secret),
            lambda b: b["request"].update(method="POST", body=secret),
            lambda b: b["request"]["headers"].update(Authorization="Bearer " + secret),
            lambda b: b["response"]["headers"].update({"Set-Cookie": secret}),
            lambda b: b["process"].update(password=secret),
        ):
            bundle = fixture()
            mutation(bundle)
            with self.assertRaises(EvidenceError) as captured:
                self.store.stage(bundle)
            self.assertNotIn(secret, str(captured.exception))
        self.assertEqual(list(self.store.staging.iterdir()), [])

    def test_missing_source_reference_or_aware_service_time_is_rejected(self):
        for field in ("attempt_id", "scope_id", "provenance_ref", "source_assurance_ref", "identity_ref", "received_at"):
            with self.subTest(field=field):
                bundle = fixture()
                bundle.pop(field)
                with self.assertRaises(EvidenceError):
                    self.store.stage(bundle)
        bundle = fixture()
        bundle["received_at"] = "2026-10-22T11:00:00"
        self.assert_code("EVIDENCE_SERVICE_TIME_REQUIRED", lambda: self.store.stage(bundle))

    def test_reference_path_escape_wrong_scope_and_foreign_stage_are_rejected(self):
        staged = self.store.stage(fixture())
        for path in ("../outside", "staging/" + staged["run_id"], "evidence/../../outside"):
            forged = {**staged, "final_relative_path": path}
            self.assert_code("EVIDENCE_REFERENCE_PATH_INVALID", lambda: self.store.finish(forged))
        forged = {**staged, "stage_path": str(self.root)}
        self.assert_code("EVIDENCE_STAGE_PATH_INVALID", lambda: self.store.finish(forged))
        reference = self.store.finish(staged)
        forged = {**reference, "scope_id": str(uuid4())}
        result = self.store.verify(forged)
        self.assertFalse(result["available"])
        self.assertEqual(result["reason"], "EVIDENCE_MANIFEST_BINDING_MISMATCH")

    def test_existing_run_directory_including_orphan_cannot_be_overwritten(self):
        bundle = fixture()
        first = self.store.finish(self.store.stage(bundle))
        second = self.store.stage(bundle)
        self.assert_code("EVIDENCE_OVERWRITE_DENIED", lambda: self.store.finish(second))
        self.assertTrue(self.store.verify(first)["available"])
        # There is deliberately no database Observation for this real directory.
        report = render_report(first, None, self.store.verify(first))
        self.assertIn("没有数据库已提交的 Observation", report)
        self.assertNotIn("存储文件 SHA256", report)

    def test_missing_response_cannot_be_filled_with_success_or_digest(self):
        bundle = fixture()
        bundle["response"]["received"] = False
        self.assert_code("EVIDENCE_MISSING_RESPONSE_INVALID", lambda: self.store.stage(bundle))
        bundle = fixture()
        bundle["request"]["actually_sent"] = False
        self.assert_code("EVIDENCE_HTTP_CAPTURE_INVALID", lambda: self.store.stage(bundle))

    def test_report_preserves_cleanup_attempts_and_escapes_active_markup(self):
        bundle = fixture()
        reference = self.store.finish(self.store.stage(bundle))
        run = {**reference, "execution_state": "collecting", "cleanup": bundle["cleanup"]}
        observation = {"observation_id": "<script>bad()</script>", "payload": {"response": bundle["response"]},
            "origin_kind": "platform_execution", "provenance_ref": bundle["provenance_ref"],
            "source_assurance_ref": bundle["source_assurance_ref"]}
        report = render_report(run, observation, self.store.verify(reference))
        self.assertIn("stop_and_verify", report)
        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertIn("四文件证据只保留响应体摘要", report)
        self.assertIn("监督签名回执", report)
        self.assertNotIn("原始响应体未留存", report)
        self.assertIn("没有正式质量/安全判定", report)


if __name__ == "__main__":
    unittest.main()
