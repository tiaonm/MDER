# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D3 HTTP capture/report boundary checks; no database, target or network."""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
from quality_platform import d2_evidence as evidence
from test_d2_evidence import fixture as d2_fixture
from test_report_v3 import fixture as report_fixture


def fixture(*, path="/slow", port=18761, timeout=6):
    body = d2_fixture()
    body.update(profile="d3-local-windows-v1",
        check={"method": "GET", "path": path, "port": port, "request_timeout_seconds": timeout},
        execution_platform_version="0.3.0rc1", execution_baseline_sha256="a" * 64,
        deadline_at="2026-10-22T11:00:06Z")
    body["request"]["url"] = "http://127.0.0.1:" + str(port) + path
    return body


def missing_capture(body, *, sent=False, reason="SUPERVISOR_CONNECTION_FAILED"):
    body["request"]["actually_sent"] = sent
    body.update(response={"received": False, "status": None, "headers": {},
        "body_sha256": None, "captured_bytes": 0, "body_complete": False,
        "body_available": False, "missing_reason": reason}, response_body_b64=None)
    return body


class D3EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = evidence.EvidenceStore(self.root / "store")

    def records(self, body):
        reference = self.store.finish(self.store.stage(body))
        folder = self.store.root / reference["final_relative_path"] / body["task_id"]
        return reference, {name: json.loads((folder / name).read_text(encoding="utf-8"))
            for name in ("request.json", "response.json", "meta.json")}, folder

    def test_only_three_declared_endpoint_pairs_and_two_timeouts_are_supported(self):
        for port, path in ((18761, "/health"), (18761, "/slow"), (18762, "/health")):
            for timeout in (1, 6):
                with self.subTest(port=port, path=path, timeout=timeout):
                    body = fixture(port=port, path=path, timeout=timeout)
                    reference, records, _folder = self.records(body)
                    self.assertTrue(self.store.verify(reference)["available"])
                    self.assertEqual(records["request.json"]["url"], body["request"]["url"])
                    self.assertEqual(records["meta.json"]["check"], body["check"])

    def test_url_must_exactly_match_bound_method_path_port_without_alias_or_query(self):
        for url in ("http://localhost:18761/slow", "http://127.0.0.1:18762/slow",
            "http://127.0.0.1:18761/health", "http://127.0.0.1:18761/slow?x=1",
            "http://127.0.0.1:18761/slow/", "http://127.0.0.1:18761/%73low",
            "https://127.0.0.1:18761/slow"):
            with self.subTest(url=url):
                body = fixture()
                body["request"]["url"] = url
                with self.assertRaises(evidence.EvidenceError):
                    self.store.stage(body)
        self.assertEqual(list(self.store.staging.iterdir()), [])

    def test_missing_extra_or_unsupported_check_binding_is_refused(self):
        for check in (None, {}, {"method": "GET"},
            {"method": "GET", "path": "/slow", "port": 18762, "request_timeout_seconds": 6},
            {"method": "POST", "path": "/slow", "port": 18761, "request_timeout_seconds": 6},
            {"method": "GET", "path": ["/slow"], "port": 18761, "request_timeout_seconds": 6},
            {"method": "GET", "path": {"path": "/slow"}, "port": 18761, "request_timeout_seconds": 6},
            {"method": "GET", "path": "/slow", "port": 18761, "request_timeout_seconds": 2},
            {"method": "GET", "path": "/slow", "port": 18761, "request_timeout_seconds": True},
            {"method": "GET", "path": "/slow", "port": 18761, "request_timeout_seconds": 6, "code": "arbitrary"}):
            with self.subTest(check=check):
                body = fixture()
                body["check"] = check
                with self.assertRaises(evidence.EvidenceError):
                    self.store.stage(body)

    def test_wrong_profile_does_not_unlock_d3_request_surface(self):
        for profile in (None, "d2-local-windows-v1", "d3-local-windows-v2", "d3"):
            with self.subTest(profile=profile):
                body = fixture()
                body["profile"] = profile
                with self.assertRaises(evidence.EvidenceError):
                    self.store.stage(body)

    def test_unknown_write_remains_null_and_no_response_body_is_fabricated(self):
        body = missing_capture(fixture(), sent=None, reason="SUPERVISOR_HTTP_INTERRUPTED")
        _reference, records, folder = self.records(body)
        self.assertIsNone(records["request.json"]["actually_sent"])
        response = records["response.json"]
        self.assertFalse(response["received"])
        self.assertIsNone(response["status"])
        self.assertEqual(response["missing_reason"], "SUPERVISOR_HTTP_INTERRUPTED")
        self.assertEqual((folder / "body.sha256").read_bytes(), b"")
        self.assertEqual(records["meta.json"]["response_body_state"], "unavailable")

    def test_unknown_write_cannot_accompany_received_success(self):
        body = fixture()
        body["request"]["actually_sent"] = None
        with self.assertRaises(evidence.EvidenceError):
            self.store.stage(body)
        body = missing_capture(d2_fixture(), sent=None)
        with self.assertRaises(evidence.EvidenceError):
            self.store.stage(body)

    def test_send_and_response_flags_are_strict_booleans_or_explicit_unknown_write(self):
        for field, value in (("sent", 0), ("sent", 1), ("sent", "false"), ("received", 0), ("received", 1)):
            with self.subTest(field=field, value=value):
                body = missing_capture(fixture())
                if field == "sent":
                    body["request"]["actually_sent"] = value
                else:
                    body["response"]["received"] = value
                with self.assertRaises(evidence.EvidenceError):
                    self.store.stage(body)
        body = missing_capture(fixture())
        body["request"].pop("actually_sent")
        with self.assertRaises(evidence.EvidenceError):
            self.store.stage(body)

    def test_actual_connection_and_timeout_error_codes_are_preserved(self):
        for reason, sent in (("SUPERVISOR_CONNECTION_FAILED", False), ("SUPERVISOR_HTTP_TIMEOUT", True),
                ("CHECK_NOT_EXECUTED", False)):
            with self.subTest(reason=reason):
                _reference, records, _folder = self.records(missing_capture(fixture(), reason=reason, sent=sent))
                self.assertEqual(records["response.json"]["missing_reason"], reason)

    def test_missing_or_unbounded_error_text_is_refused_without_storing_secret_text(self):
        for reason in (None, "", "A" * 129, "error\nsecret", "socket failure at C:/private", {"code": "failed"}):
            with self.subTest(reason=reason):
                body = missing_capture(fixture(), reason=reason)
                with self.assertRaises(evidence.EvidenceError) as caught:
                    self.store.stage(body)
                self.assertNotIn("private", str(caught.exception))
        self.assertEqual(list(self.store.staging.iterdir()), [])

    def test_body_read_failure_keeps_received_headers_and_actual_failure_reason(self):
        body = fixture()
        body["response"].update(body_sha256=None, captured_bytes=0, body_available=False,
            body_complete=False, missing_reason="SUPERVISOR_HTTP_INTERRUPTED")
        body["response_body_b64"] = None
        _reference, records, folder = self.records(body)
        self.assertTrue(records["response.json"]["received"])
        self.assertEqual(records["response.json"]["status"], 200)
        self.assertEqual(records["response.json"]["missing_reason"], "SUPERVISOR_HTTP_INTERRUPTED")
        self.assertEqual((folder / "body.sha256").read_bytes(), b"")

    def test_meta_binds_actual_d3_execution_version_baseline_deadline_and_redaction(self):
        body = fixture()
        _reference, records, _folder = self.records(body)
        meta = records["meta.json"]
        for key in ("profile", "check", "execution_platform_version", "execution_baseline_sha256", "deadline_at"):
            self.assertEqual(meta[key], body[key])
        self.assertEqual(meta["redaction"]["profile"], "d3-controlled-http-no-credentials/v1")
        self.assertNotIn("d2-health", json.dumps(meta))

    def test_missing_invalid_execution_metadata_is_rejected_before_staging(self):
        for key, value in (("execution_platform_version", None), ("execution_platform_version", "../../other"),
                ("execution_baseline_sha256", "a" * 63), ("execution_baseline_sha256", "not-a-digest"),
                ("deadline_at", "2026-10-22T11:00:00")):
            with self.subTest(key=key, value=value):
                body = fixture()
                body[key] = value
                with self.assertRaises(evidence.EvidenceError):
                    self.store.stage(body)
        body = fixture()
        body.pop("deadline_at")
        with self.assertRaises(evidence.EvidenceError):
            self.store.stage(body)
        self.assertEqual(list(self.store.staging.iterdir()), [])

    def test_d2_five_artifact_bytes_remain_identical_to_frozen_rc4(self):
        frozen_path = ROOT / "releases/platform-0.2.0rc4/src/quality_platform/d2_evidence.py"
        spec = importlib.util.spec_from_file_location("quality_platform._frozen_rc4_evidence", frozen_path)
        frozen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(frozen)
        original = d2_fixture()
        original["profile"] = "d2-local-windows-v1"
        fixed_ids = [UUID(int=number) for number in range(1, 6)]
        all_payloads = []
        for module, directory in ((frozen, "frozen"), (evidence, "current")):
            with patch.object(module, "_now", return_value="2026-10-22T12:00:00Z"), patch.object(module, "uuid4", side_effect=fixed_ids):
                store = module.EvidenceStore(self.root / directory)
                staged = store.stage(deepcopy(original))
            folder = Path(staged["stage_path"])
            all_payloads.append({p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()})
        self.assertEqual(all_payloads[0], all_payloads[1])

    def test_d3_connection_error_reports_one_executed_check_without_fabricated_values(self):
        run, observation, verification = report_fixture()
        run["report_context"].update(profile="d3-local-windows-v1", check_name="connection_failure")
        run["report_context"]["actual"].update(status=None, initialized=None, instance_matches=None,
            actually_sent=False, received=False, capture_complete=False)
        observation["payload"]["response"].update(received=False, status=None, body_sha256=None,
            captured_bytes=0, body_complete=False, body_available=False)
        observation["payload"]["request"]["actually_sent"] = False
        report = evidence.render_report(run, observation, verification)
        self.assertIn("本报告执行 1 项 / 当前已实现 1 项", report)
        self.assertIn("| connection_failure |", report)
        self.assertIn("| 未提供 + initialized=未提供 | 错误 |", report)
        self.assertIn("响应正文摘要（SHA256，实际捕获字节）：不可用", report)
        self.assertNotIn("：None", report)

    def test_cancel_first_late_200_is_error_and_retains_cancellation_and_deadline_facts(self):
        run, observation, verification = report_fixture()
        run.update(execution_state="cancelled", deadline_at="2026-10-22T11:00:01Z",
            deadline_exceeded_at="2026-10-22T11:00:01.010Z")
        run["report_context"].update(profile="d3-local-windows-v1", check_name="slow",
            execution_details={"display_reason": "deadline_exceeded", "cancel_reason": "deadline_exceeded",
                "cancel_outcome": "cancelled_before_completion", "cancel_sequence": 10, "ended_sequence": 12})
        run["report_context"]["expected"]["path"] = "/slow"
        run["report_context"]["actual"]["check_failure"] = "CANCELLED_BEFORE_COMPLETION"
        report = evidence.render_report(run, observation, verification)
        row = next(line for line in report.splitlines() if line.startswith("| slow |"))
        self.assertIn("200 + initialized=true", row)
        self.assertIn("| 错误 |", row)
        self.assertIn("观察一致 0", report)
        self.assertIn("| execution_state | cancelled |", report)
        self.assertIn("| deadline_exceeded_at | 2026-10-22T11:00:01.010Z |", report)
        self.assertIn("| 展示原因 | deadline_exceeded |", report)
        self.assertIn("| 取消原因 | deadline_exceeded |", report)
        self.assertIn("| 取消事实序号 | 10 |", report)
        self.assertIn("CANCELLED_BEFORE_COMPLETION", report)

    def test_template_v1_bytes_are_unchanged_from_frozen_rc4(self):
        archived = ROOT / "releases/platform-0.2.0rc4/src/quality_platform/templates/customer_observation_v1.md"
        retained = evidence.REPORT_TEMPLATE_PATH.parent / "customer_observation_v1.md"
        self.assertEqual(retained.read_bytes(), archived.read_bytes())
        self.assertEqual(hashlib.sha256(retained.read_bytes()).hexdigest(), "065f1260d212e75330432b8d89185213b97c1fdceb26664db59e40fdaf5d69d9")

    def test_template_v2_changes_only_the_approved_execution_explanation(self):
        retained = evidence.REPORT_TEMPLATE_PATH.parent / "customer_observation_v1.md"
        old = retained.read_bytes()
        phrase = '执行数统计已提交观察中实际启动的检查，readiness 不计；未发出 HTTP 不等于检查未执行。'.encode('utf-8')
        replacement = '「执行」指检查已启动；连接失败时未发出 HTTP，但该检查仍计为已执行、判定为**错误**。'.encode('utf-8')
        self.assertEqual(old.count(phrase), 1)
        self.assertEqual(evidence.REPORT_TEMPLATE_PATH.read_bytes(), old.replace(phrase, replacement))
        metadata = evidence.report_template_metadata()
        self.assertEqual(metadata['version'], 'v2')
        self.assertEqual(metadata['sha256'], hashlib.sha256(evidence.REPORT_TEMPLATE_PATH.read_bytes()).hexdigest())

    def test_stop_resolution_metadata_preserves_original_execution_and_new_observation_provenance(self):
        body = missing_capture(fixture(), sent=True, reason="SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE")
        body.update(kind="stop_resolution", status="failed", resolution={
            "schema": "d3-stop-resolution/v1", "original_status": "unknown",
            "original_unknown_digest": "b" * 64, "observed_at": "2026-10-22T13:20:00Z",
            "producer_version": "0.3.0rc3", "source": "supervisor_original_operation_reinspection",
            "new_business_actions": 0})
        _reference, records, _folder = self.records(body)
        meta = records["meta.json"]
        self.assertEqual(meta["execution_platform_version"], "0.3.0rc1")
        self.assertEqual(meta["stop_resolution"], body["resolution"])
        self.assertIsNone(records["response.json"]["body_sha256"])

    def test_stop_resolution_metadata_rejects_missing_digest_or_nonzero_business_actions(self):
        valid = {"schema": "d3-stop-resolution/v1", "original_status": "unknown",
            "original_unknown_digest": "b" * 64, "new_business_actions": 0}
        for changes in ({"original_unknown_digest": None}, {"original_status": "finished"},
                {"new_business_actions": 1}, {"new_business_actions": False}):
            with self.subTest(changes=changes):
                body = fixture(); body.update(kind="stop_resolution", resolution={**valid, **changes})
                with self.assertRaises(evidence.EvidenceError): self.store.stage(body)

    def test_stop_reinspection_is_reported_separately_from_original_execution_version(self):
        run, observation, verification = report_fixture()
        run["report_context"].update(profile="d3-local-windows-v1", execution_platform_version="0.3.0rc2",
            execution_details={"resolution_producer_version": "0.3.0rc3",
                "resolution_observed_at": "2026-10-22T13:20:00Z", "original_unknown_digest": "b" * 64,
                "resolution_source": "supervisor_original_operation_reinspection"})
        report = evidence.render_report(run, observation, verification)
        self.assertIn("| 停止复核生产者版本 | 0.3.0rc3 |", report)
        self.assertIn("| 追加停止复核时间 | 2026-10-22T13:20:00Z |", report)
        self.assertIn("| 原 unknown 回执摘要（规范化JSON） | " + "b" * 64 + " |", report)
        self.assertIn("执行平台 v0.3.0rc2", report)


if __name__ == "__main__":
    unittest.main()
