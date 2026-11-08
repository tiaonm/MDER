# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Customer report contract checks; no database, process or network activity."""
from __future__ import annotations

from pathlib import Path
import re
import sys
import unittest
from urllib.parse import unquote
from uuid import NAMESPACE_URL, uuid5

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d2_evidence import EvidenceError, render_report


def named_id(name):
    return str(uuid5(NAMESPACE_URL, "report-v2-regression/" + name))


def report_fixture():
    run_id, task_id = named_id("run"), named_id("task")
    body_digest = "a" * 64
    stored_digest = "b" * 64
    run = {
        "run_id": run_id, "task_id": task_id, "attempt_id": named_id("attempt"),
        "operation_id": named_id("operation"), "execution_state": "completed",
        "cleanup_state": "cleaned",
        "cleanup": {"confirmed": True, "attempts": [{"resource": "target",
            "action": "stop_owned_process", "at": "2026-10-22T11:00:02.500000+00:00",
            "source": "supervisor_os_observation", "confirmed": True}]},
        "report_context": {
            "target_name": "d1_http",
            "target_ref": "bac78dd0-3ebc-4c08-a4ca-728afcbbe135",
            "target_snapshot_id": named_id("snapshot"),
            "target_snapshot_at": "2026-10-22T10:45:00+00:00",
            "target_revision_digest": "c" * 64,
            "profile": "d2-local-windows-v1", "identity_ref": named_id("identity"),
            "started_at": "2026-10-22T11:00:00+00:00",
            "finished_at": "2026-10-22T11:00:02.500000+00:00",
            "expected": {"method": "GET", "path": "/health", "status": 200,
                "initialized": True, "source_ref": named_id("expected-source")},
            "actual": {"status": 200, "initialized": True, "instance_matches": True,
                "capture_complete": True, "actually_sent": True, "received": True},
            "retest": {"baseline_run_id": None, "reason": "首次运行，无可对比对象"},
        },
    }
    observation = {
        "observation_id": named_id("observation"), "origin_kind": "platform_execution",
        "provenance_ref": named_id("provenance"), "source_assurance_ref": named_id("assurance"),
        "committed_at": "2026-10-22T11:00:03+00:00",
        "payload": {"check_key": "controlled_health_observation", "probe_count": 1, "check_count": 1,
            "request": {"method": "GET", "url": "http://127.0.0.1:18761/health", "actually_sent": True},
            "response": {"received": True, "status": 200, "body_sha256": body_digest,
                "captured_bytes": 150, "body_complete": True, "body_available": True}},
    }
    verification = {
        "available": True,
        # Old machine paths must never become report links, or even leak into
        # the exported Markdown. Only the checked IDs/relative layout may link.
        "manifest_path": "C:/Users/hegua/private-workspace/runtime/d2/store/evidence/" + run_id + "/manifest.json",
        "evidence_directory": "C:/Users/hegua/private-workspace/runtime/d2/store/evidence/" + run_id,
        "manifest": {"run_id": run_id, "task_id": task_id},
        "files": [{"path": task_id + "/" + name, "size_bytes": 65 if name == "body.sha256" else 150,
            "sha256": stored_digest} for name in ("request.json", "response.json", "body.sha256", "meta.json")],
    }
    return run, observation, verification


def evidence_links(report):
    # Ignore escaped Markdown-looking source text; links emitted by the report
    # itself must resolve inside its portable evidence tree.
    return [unquote(target.strip("<>")) for target in
        re.findall(r"(?<!\\)\[[^\]]+\]\(([^)]+)\)", report)]


def check_row(report):
    candidates = [line for line in report.splitlines()
        if line.startswith("|") and "/health" in line]
    if len(candidates) != 1:
        raise AssertionError("Expected exactly one detailed GET /health check row, got: " + repr(candidates))
    return candidates[0]


class ReportV2Tests(unittest.TestCase):
    def assert_count(self, report, label, count):
        self.assertRegex(report, re.escape(label) + r"[\s：:]*" + str(count) + r"(?!\d)")

    def assert_verdict(self, run, observation, verification, verdict):
        rendered = render_report(run, observation, verification)
        self.assertIn(verdict, check_row(rendered))
        self.assert_count(rendered, verdict, 1)
        if verdict != "观察一致":
            self.assert_count(rendered, "观察一致", 0)
        return rendered

    def test_report_links_are_portable_and_resolve_inside_run_evidence(self):
        run, observation, verification = report_fixture()
        report = render_report(run, observation, verification)
        targets = evidence_links(report)
        expected_root = "./evidence/" + run["run_id"] + "/"
        self.assertEqual(set(targets), {expected_root + "manifest.json"} | {
            expected_root + entry["path"] for entry in verification["files"]})
        self.assertTrue(all(target.startswith(expected_root) for target in targets))
        self.assertNotIn("C:/", report)
        self.assertNotIn("private-workspace", report)
        self.assertNotIn("file://", report)

    def test_target_snapshot_environment_and_identity_are_on_report_face(self):
        run, observation, verification = report_fixture()
        report = render_report(run, observation, verification)
        front = report.split("## 2", 1)[0]
        context = run["report_context"]
        for value in (context["target_name"], context["target_ref"], context["target_snapshot_id"],
                context["profile"], context["identity_ref"], context["target_revision_digest"]):
            self.assertIn(value, front)
        self.assertIn("2026-10-22T10:45", front)
        self.assertIn("目标", front)

    def test_body_and_stored_file_digests_have_distinct_customer_labels(self):
        run, observation, verification = report_fixture()
        report = render_report(run, observation, verification)
        self.assertIn("响应正文摘要", report)
        self.assertIn("证据文件摘要", report)
        self.assertIn("a" * 64, report)
        self.assertIn("b" * 64, report)
        self.assertNotIn("body_sha256=", report)
        file_row = next(line for line in report.splitlines() if "body.sha256" in line)
        self.assertIn("b" * 64, file_row)
        self.assertNotIn("a" * 64, file_row)

    def test_real_span_detail_expectation_and_observation_are_visible(self):
        run, observation, verification = report_fixture()
        report = self.assert_verdict(run, observation, verification, "观察一致")
        self.assertIn("2026-10-22T11:00:00", report)
        self.assertIn("2026-10-22T11:00:02.5", report)
        self.assertRegex(report, r"耗时[^\n]{0,30}2\.5(?:0*)\s*秒")
        row = check_row(report)
        self.assertIn("GET /health", row)
        self.assertGreaterEqual(row.count("200"), 2)
        self.assertGreaterEqual(row.lower().count("initialized"), 2)
        self.assertIn("期望", report)
        self.assertIn("实际", report)
        self.assert_count(report, "观察不一致", 0)
        self.assert_count(report, "错误", 0)
        self.assert_count(report, "未执行", 0)

    def test_explicit_observation_only_coverage_gap_and_first_retest_fields(self):
        run, observation, verification = report_fixture()
        report = render_report(run, observation, verification)
        self.assertIn("只记录观察，不做质量/安全判定", report)
        self.assertIn("未经独立复核", report)
        self.assertIn("复测对比", report)
        self.assertIn("首次运行，无可对比对象", report)
        self.assertRegex(report, r"未执行[：:][^\n]+")
        self.assertRegex(report, r"不覆盖[：:][^\n]+")
        self.assertIn("D3", report)
        self.assertIn("OpenAPI", report)

    def test_absent_committed_observation_is_not_inferred_from_completed(self):
        run, _observation, verification = report_fixture()
        report = self.assert_verdict(run, None, verification, "未执行")
        self.assertEqual(evidence_links(report), [])
        self.assertIn("没有数据库已提交的 Observation", report)

    def test_unbound_independent_run_is_not_mislabeled_as_first_run(self):
        run, observation, verification = report_fixture()
        reason = "本次为独立运行，无已绑定对比对象"
        run["report_context"]["retest"] = {"baseline_run_id": None, "reason": reason}
        report = render_report(run, observation, verification)
        self.assertIn(reason, report)
        self.assertNotIn("首次运行，无可对比对象", report)

    def test_missing_or_corrupted_evidence_is_error_and_never_consistent(self):
        run, observation, verification = report_fixture()
        verification.update(available=False, reason="EVIDENCE_FILE_DIGEST_MISMATCH")
        report = self.assert_verdict(run, observation, verification, "错误")
        self.assertEqual(evidence_links(report), [])
        self.assertIn("证据当前不可用", report)

    def test_missing_time_or_expected_source_never_gets_fabricated_values(self):
        run, observation, verification = report_fixture()
        run["report_context"].pop("started_at")
        run["report_context"]["expected"].pop("source_ref")
        report = self.assert_verdict(run, observation, verification, "错误")
        self.assertIn("未提供", report)
        self.assertNotRegex(report, r"耗时[^\n]{0,30}0(?:\.0*)?\s*秒")
        self.assertNotIn("2026-10-22T11:00:00", report)

    def test_incomplete_capture_or_missing_received_response_is_error(self):
        for mutation in ("capture", "response", "instance_fact"):
            with self.subTest(mutation=mutation):
                run, observation, verification = report_fixture()
                actual = run["report_context"]["actual"]
                response = observation["payload"]["response"]
                if mutation == "capture":
                    actual["capture_complete"] = False
                    response.update(body_complete=False, body_available=False)
                elif mutation == "response":
                    actual.update(received=False, status=None, initialized=None)
                    response.update(received=False, status=None, body_complete=False, body_available=False)
                else:
                    actual.pop("instance_matches")
                self.assert_verdict(run, observation, verification, "错误")

    def test_status_initialization_or_instance_mismatch_is_observation_difference(self):
        for change in ({"status": 503}, {"initialized": False}, {"instance_matches": False}):
            with self.subTest(change=change):
                run, observation, verification = report_fixture()
                run["report_context"]["actual"].update(change)
                if "status" in change:
                    observation["payload"]["response"]["status"] = change["status"]
                self.assert_verdict(run, observation, verification, "观察不一致")

    def test_check_count_zero_is_unexecuted_without_claiming_response_success(self):
        run, observation, verification = report_fixture()
        run["report_context"]["actual"].update(actually_sent=False, received=False, status=None,
            initialized=None, instance_matches=None, capture_complete=False)
        observation["payload"]["request"]["actually_sent"] = False
        observation["payload"]["response"].update(received=False, status=None, body_complete=False, body_available=False)
        observation["payload"]["check_count"] = 0
        self.assert_verdict(run, observation, verification, "未执行")

    def test_evidence_path_escape_or_absolute_path_is_never_linked(self):
        for forged in ("../../control-secrets/db.json", "/tmp/private.json", "C:/Users/private.json",
                "evidence/../../outside.json", report_fixture()[0]["task_id"] + "/../private.json"):
            with self.subTest(forged=forged):
                run, observation, verification = report_fixture()
                verification["files"][0]["path"] = forged
                try:
                    report = render_report(run, observation, verification)
                except EvidenceError:
                    continue
                for link in evidence_links(report):
                    self.assertTrue(link.startswith("./evidence/" + run["run_id"] + "/"))
                    self.assertNotIn("..", link)
                    self.assertNotIn("private.json", link)

    def test_markup_in_target_or_source_is_displayed_without_active_injection(self):
        run, observation, verification = report_fixture()
        run["report_context"]["target_name"] = '<script>alert(1)</script> [click](https://outside.invalid) | fake\n## injected'
        observation["observation_id"] = '<img src=x onerror="bad()">'
        report = render_report(run, observation, verification)
        self.assertNotIn("<script>", report)
        self.assertNotIn("<img", report)
        self.assertNotIn("\n## injected", report)
        self.assertFalse(any(link.startswith("https://outside.invalid") for link in evidence_links(report)))


if __name__ == "__main__":
    unittest.main()
