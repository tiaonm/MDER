# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D4 report v3 projection tests; no DB, target, VM, service or network."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform import __version__
from quality_platform import d4_report as reports


def fixture():
    return {
        "run": {"run_id": "current-run", "task_id": "task-one", "attempt_id": "attempt-one", "operation_id": "operation-one",
                "execution_state": "completed", "started_at": "2026-10-22T12:00:00Z", "finished_at": "2026-10-22T12:00:00.537Z",
                "execution_platform_version": "0.3.0rc3", "execution_version_source": "original-run-baseline:sha256",
                "cleanup": {"confirmed": True, "attempts": [{"resource": "own-process", "action": "inspect-stop", "at": "2026-10-22T12:00:00.537Z", "confirmed": True, "source": "signed-stop-fact"}]}},
        "target": {"name": "unit-project", "target_ref": "fixed-target-ref", "snapshot_id": "fixed-source-commit", "snapshot_at": "2026-10-22T11:00:00Z",
                   "revision_digest": "a" * 64, "profile": "unit-profile-v1", "identity_ref": "credential:unit-operator"},
        "observation": {"observation_id": "observation-one", "committed_at": "2026-10-22T12:00:01Z", "provenance_ref": "provenance-one",
                        "source_assurance_ref": "assurance-one", "verified": True, "verification_ref": "verified-manifest-one"},
        "coverage": {"source_ref": "frozen-input:coverage", "nodes": {"planned": 1, "started": 1, "implemented": 3},
                     "pytest": {"records": 8, "failures": 1, "errors": 2, "skipped": 3},
                     "oas": {"registered": 200, "selected": 1, "supported": 1, "executed": 1}, "flow": {"planned": 6, "started": 4, "blocked": 2}},
        "checks": [{"name": "label-flow", "unit": "节点", "target": "POST /api/tags/", "expected": {"status": 201},
                    "actual": {"status": 201}, "observation": "观察一致", "started": True,
                    "source": {"ref": "unit-fixture:source", "sha256": "b" * 64, "locator": "test:tag-create"}}],
        "gaps": {"unexecuted": ["后续两个流程步骤已阻断"], "not_covered": ["不覆盖文档上传、OCR和独立复核"]},
        "evidence": {"manifest": {"path": "./evidence/current-run/manifest.json", "size_bytes": 20, "sha256": "c" * 64},
                     "files": [{"label": "response body digest file", "path": "./evidence/current-run/task-one/body.sha256", "size_bytes": 64, "sha256": "d" * 64}],
                     "response_bodies": [{"check_ref": "label-flow", "sha256": "e" * 64}]},
        "retest": {"kind": "independent"},
    }


def section(report, number, next_number=None):
    value = report.split("## " + str(number) + " ", 1)[1]
    return value.split("## " + str(next_number) + " ", 1)[0] if next_number else value


class D4ReportTests(unittest.TestCase):
    def test_six_sections_target_snapshot_source_identity_and_real_duration_present(self):
        report = reports.render_report(fixture())
        self.assertEqual(re.findall(r"^## ([1-6]) ", report, re.MULTILINE), ["1", "2", "3", "4", "5", "6"])
        for text in ("目标：unit-project · fixed-target-ref", "快照 2026-10-22T11:00:00.000Z", "fixed-source-commit", "a" * 64,
                     "环境：unit-profile-v1", "身份引用：credential:unit-operator", "耗时 0.537 秒"):
            self.assertIn(text, report)

    def test_subtitle_explicitly_excludes_quality_security_and_independent_review(self):
        report = reports.render_report(fixture())
        self.assertIn("自测（未经独立复核）· 只记录观察，不做质量/安全判定", report)
        self.assertIn("没有正式质量/安全判定，也未签发 AVR/CAT", report)
        self.assertIn("退出码 0 不表示质量通过", report)

    def test_denominators_remain_four_distinct_units_and_current_capacity_three(self):
        summary = section(reports.render_report(fixture()), 2, 3)
        self.assertIn("本报告启动 1 节点 / 本报告计划 1 节点；当前已实现 3 类入口能力", summary)
        self.assertIn("JUnit 记录 8；失败记录 1 / 错误记录 2 / 跳过记录 3", summary)
        self.assertIn("登记 200 / 所选 1 / 完整支持 1 / 实际执行 1 个操作", summary)
        self.assertIn("计划 6 / 实际启动 4 / 前置阻断 2 个步骤", summary)
        self.assertIn("不能相加", summary)
        self.assertNotIn("检查 15", summary)

    def test_missing_coverage_source_never_creates_a_denominator(self):
        context = fixture()
        del context["coverage"]["source_ref"]
        report = reports.render_report(context)
        self.assertIn("本报告启动 未提供 节点 / 本报告计划 未提供 节点", report)
        self.assertIn("覆盖口径来源未提供，分母不可核对", report)

    def test_bool_negative_and_missing_counts_are_not_inferred_as_integers(self):
        context = fixture()
        context["coverage"]["nodes"] = {"started": True, "planned": -1}
        report = reports.render_report(context)
        self.assertIn("本报告启动 未提供 节点 / 本报告计划 未提供 节点；当前已实现 未提供 类入口能力", report)

    def test_observation_summary_is_grouped_by_unit_without_combined_total(self):
        context = fixture()
        context["checks"].append({**deepcopy(context["checks"][0]), "name": "step-one", "unit": "流程步骤", "observation": "观察不一致"})
        summary = section(reports.render_report(context), 2, 3)
        self.assertIn("| 节点 | 1 | 0 | 0 | 0 |", summary)
        self.assertIn("| 流程步骤 | 0 | 1 | 0 | 0 |", summary)
        self.assertNotIn("合计", summary)

    def test_only_four_observation_labels_are_accepted(self):
        self.assertEqual(reports.REPORT_OBSERVATIONS, ("观察一致", "观察不一致", "错误", "未执行"))
        for label in ("通过", "失败", "passed", "completed", None):
            context = fixture()
            context["checks"][0]["observation"] = label
            with self.subTest(label=label), self.assertRaisesRegex(reports.D4ReportError, "OBSERVATION_LABEL_INVALID"):
                reports.render_report(context)

    def test_missing_source_is_explicit_and_cannot_keep_consistency_label(self):
        for missing in ("ref", "sha256", "locator"):
            context = fixture()
            del context["checks"][0]["source"][missing]
            report = reports.render_report(context)
            with self.subTest(missing=missing):
                self.assertIn("期望来源未提供完整引用/摘要/定位", report)
                self.assertIn("| 节点 | 0 | 0 | 1 | 0 |", section(report, 2, 3))
                self.assertIn("未提供", section(report, 3, 4))

    def test_no_observation_proof_does_not_publish_staging_or_infer_completion(self):
        context = fixture()
        del context["observation"]
        context["evidence"]["files"][0]["path"] = "./staging/task-one/body.sha256"
        report = reports.render_report(context)
        evidence = section(report, 5, 6)
        self.assertNotIn("](", evidence)
        self.assertIn("staging、孤立文件及未提交文件不进入报告", evidence)
        self.assertIn("不推断未留存的外部动作", report)
        self.assertIn("| 节点 | 0 | 0 | 1 | 0 |", section(report, 2, 3))

    def test_each_commit_provenance_field_and_verified_boolean_is_required_for_links(self):
        for key in ("observation_id", "committed_at", "provenance_ref", "source_assurance_ref", "verification_ref", "verified"):
            context = fixture()
            context["observation"].pop(key)
            with self.subTest(key=key):
                self.assertNotIn("](", section(reports.render_report(context), 5, 6))
        context = fixture()
        context["observation"]["verified"] = "true"
        self.assertNotIn("](", section(reports.render_report(context), 5, 6))

    def test_relative_evidence_links_and_both_digest_objects_are_distinct(self):
        evidence = section(reports.render_report(fixture()), 5, 6)
        self.assertIn("](./evidence/current-run/manifest.json)", evidence)
        self.assertIn("](./evidence/current-run/task-one/body.sha256)", evidence)
        self.assertIn("响应正文摘要（SHA256，实际捕获字节）：label-flow · " + "e" * 64, evidence)
        self.assertIn("证据文件摘要（SHA256）", evidence)
        self.assertIn("d" * 64, evidence)
        self.assertIn("不同对象，不应被当作同一个摘要", evidence)

    def test_absolute_unc_uri_traversal_encoded_and_staging_paths_never_become_links(self):
        paths = ("../secret", "/etc/passwd", "C:/private/file", "C:\\private\\file", "\\\\server\\share\\file", "//server/share/file",
                 "https://example.invalid/file", "file:///tmp/file", "./evidence/../secret", "./evidence/%2e%2e/file", "./evidence/x?y", "./evidence/x#y",
                 "./staging/run/file", "./.staging/run/file", "./evidence/orphans/file", "./evidence//file", "./evidence/x\r\n")
        for path in paths:
            context = fixture()
            context["evidence"] = {"files": [{"path": path, "label": "invalid-input", "size_bytes": 1, "sha256": "a" * 64}]}
            report = reports.render_report(context)
            with self.subTest(path=path):
                self.assertNotIn("](", section(report, 5, 6))
                self.assertIn("证据链接未生成", section(report, 4, 5))
                self.assertNotIn(path, section(report, 5, 6))

    def test_windows_trailing_dot_space_and_device_paths_are_not_portable_links(self):
        for path in ("./evidence/.. /secret", "./evidence/name./file", "./evidence/name /file", "./evidence/NUL", "./evidence/com1.xml"):
            context = fixture()
            context["evidence"] = {"files": [{"path": path, "size_bytes": 1, "sha256": "a" * 64}]}
            with self.subTest(path=path):
                self.assertNotIn("](", section(reports.render_report(context), 5, 6))

    def test_portable_unicode_space_and_parenthesis_names_are_encoded_in_link_destination(self):
        context = fixture()
        context["evidence"] = {"files": [{"path": "evidence/中文 file(1).xml", "label": "JUnit [original]", "size_bytes": 1, "sha256": "a" * 64}]}
        evidence = section(reports.render_report(context), 5, 6)
        self.assertIn("](./evidence/%E4%B8%AD%E6%96%87%20file%281%29.xml)", evidence)
        self.assertIn("JUnit \\[original\\]", evidence)

    def test_invalid_file_digest_size_and_duplicate_paths_do_not_get_duplicate_links(self):
        for change in ({"sha256": "bad"}, {"size_bytes": True}, {"size_bytes": -1}):
            context = fixture()
            context["evidence"]["files"][0].update(change)
            with self.subTest(change=change):
                self.assertNotIn("task-one/body.sha256)", section(reports.render_report(context), 5, 6))
        context = fixture()
        context["evidence"]["files"].append(deepcopy(context["evidence"]["files"][0]))
        report = reports.render_report(context)
        self.assertEqual(report.count("](./evidence/current-run/task-one/body.sha256)"), 1)
        self.assertIn("PATH_DUPLICATE", report)

    def test_absent_body_digest_is_unavailable_not_a_fake_empty_response_hash(self):
        context = fixture()
        context["evidence"]["response_bodies"][0]["sha256"] = None
        evidence = section(reports.render_report(context), 5, 6)
        self.assertIn("不可用（未提供已捕获正文摘要）", evidence)
        self.assertNotIn(hashlib.sha256(b"").hexdigest(), evidence)

    def test_pytest_evidence_is_not_described_as_http_four_files(self):
        context = fixture()
        context["evidence"].pop("response_bodies")
        evidence = section(reports.render_report(context), 5, 6)
        self.assertIn("pytest/JUnit 文件不套用 HTTP 正文模型", evidence)
        self.assertNotIn("四文件", evidence)

    def test_html_table_markdown_and_template_injection_are_escaped(self):
        context = fixture()
        malicious = '<img src=x onerror="bad">\n| fake | [click](javascript:bad) {{generator_version}}'
        context["target"]["name"] = malicious
        context["checks"][0]["actual"] = malicious
        context["gaps"]["not_covered"] = [malicious]
        context["evidence"]["files"][0]["label"] = malicious
        report = reports.render_report(context)
        self.assertNotIn("<img", report)
        self.assertNotIn("[click](javascript:", report)
        self.assertNotIn("\n| fake |", report)
        self.assertIn("&lt;img", report)
        self.assertIn("\\{\\{generator\\_version\\}\\}", report)

    def test_execution_generator_template_versions_and_template_digest_are_separate(self):
        report = reports.render_report(fixture())
        footer = report.rsplit("\n---\n", 1)[1]
        self.assertIn("执行平台 v0.3.0rc3", footer)
        self.assertIn("报告生成器 v" + __version__, footer)
        self.assertIn("报告模板 v3", footer)
        self.assertIn("original-run-baseline:sha256", footer)
        raw = reports.REPORT_TEMPLATE_PATH.read_bytes()
        metadata = reports.report_template_metadata()
        self.assertEqual(metadata["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertIn("模板文件摘要（SHA256）：" + metadata["sha256"], footer)

    def test_generation_uses_actual_utc_clock_and_not_context_or_run_time(self):
        context = fixture()
        context["generated_at"] = "1999-01-01T00:00:00Z"
        before = datetime.now(timezone.utc)
        report = reports.render_report(context)
        after = datetime.now(timezone.utc)
        generated = re.search(r"生成于 (\S+)", report)[1]
        value = datetime.fromisoformat(generated.replace("Z", "+00:00"))
        self.assertTrue(generated.endswith("Z"))
        self.assertLessEqual(before.timestamp() - .001, value.timestamp())
        self.assertLessEqual(value, after)

    def test_missing_execution_version_is_not_filled_with_generator_version(self):
        context = fixture()
        context["run"].pop("execution_platform_version")
        report = reports.render_report(context)
        self.assertIn("执行平台 未提供 · 报告生成器 v" + __version__, report)

    def test_unknown_or_malformed_template_tokens_fail_instead_of_partial_render(self):
        raw = reports.REPORT_TEMPLATE_PATH.read_bytes()
        for replacement in (b"{{unknown_field}}", b"{{target_name}", b"fixed-name"):
            changed = raw.replace(b"{{target_name}}", replacement)
            with self.subTest(replacement=replacement), patch.object(Path, "read_bytes", return_value=changed):
                with self.assertRaisesRegex(reports.D4ReportError, "PLACEHOLDER_INVALID"):
                    reports.render_report(fixture())

    def test_missing_gaps_stay_nonempty_and_do_not_claim_zero(self):
        context = fixture()
        context["gaps"] = {"unexecuted": [], "not_covered": []}
        gaps = section(reports.render_report(context), 4, 5)
        self.assertIn("未执行：未提供未执行清单，不能推断为零", gaps)
        self.assertIn("不覆盖：未提供完整覆盖边界", gaps)

    def test_independent_unbound_run_is_not_mislabeled_first_run(self):
        context = fixture()
        context.pop("retest")
        retest = section(reports.render_report(context), 6)
        self.assertIn("本次为独立运行，无已绑定对比对象", retest)
        self.assertNotIn("首次运行，无可对比对象", retest)
        context["retest"] = {"kind": "first"}
        self.assertNotIn("首次运行，无可对比对象", section(reports.render_report(context), 6))

    def test_first_run_requires_explicit_source_and_retest_requires_different_run(self):
        context = fixture()
        context["retest"] = {"kind": "first", "source_ref": "owner:first-run-registration"}
        self.assertIn("首次运行，无可对比对象", section(reports.render_report(context), 6))
        context["retest"] = {"kind": "retest", "baseline_run_id": "current-run"}
        with self.assertRaisesRegex(reports.D4ReportError, "RETEST_SAME_RUN_DENIED"):
            reports.render_report(context)

    def test_bound_retest_preserves_source_and_never_invents_difference_calculation(self):
        context = fixture()
        context["retest"] = {"kind": "retest", "baseline_run_id": "original-run", "source_ref": "owner:baseline-binding"}
        retest = section(reports.render_report(context), 6)
        self.assertIn("已登记对比对象 Run：original-run", retest)
        self.assertIn("未提供已计算差异，不据此声称改善", retest)
        context["retest"]["comparison"] = "所选状态和字段观察相同，两个Run的证据独立保留"
        self.assertIn("两个Run的证据独立保留", section(reports.render_report(context), 6))

    def test_started_connection_failure_is_error_and_still_counted_started(self):
        context = fixture()
        context["checks"][0].update(observation="错误", actual="连接失败，未发出HTTP", started=True)
        report = reports.render_report(context)
        self.assertIn("本报告启动 1 节点", report)
        self.assertIn("连接失败时未发出 HTTP，但该检查仍计为已执行、判定为**错误**", report)
        self.assertIn("| 节点 | 0 | 0 | 1 | 0 |", section(report, 2, 3))

    def test_contradictory_started_and_unexecuted_facts_are_not_silently_reconciled(self):
        context = fixture()
        context["checks"][0].update(observation="未执行", started=True)
        report = reports.render_report(context)
        self.assertIn("检查启动事实与观察标签矛盾", report)
        self.assertIn("| 节点 | 0 | 0 | 1 | 0 |", section(report, 2, 3))

    def test_missing_invalid_and_reverse_run_times_do_not_create_duration(self):
        for value in (None, "2026-10-22T12:00:00", "2026-10-22T11:59:59Z", "bad"):
            context = fixture()
            context["run"]["finished_at"] = value
            report = reports.render_report(context)
            with self.subTest(value=value):
                self.assertIn("耗时 未提供", report)
                self.assertIn("真实开始/结束跨度未提供或先后顺序无效", report)

    def test_cleanup_attempts_keep_failure_and_success_in_same_shape(self):
        context = fixture()
        context["run"]["cleanup"]["attempts"].insert(0, {"resource": "own-process", "action": "inspect-stop", "at": "2026-10-22T12:00:00.400Z", "confirmed": False, "source": "first-stop-fact"})
        retest = section(reports.render_report(context), 6)
        self.assertIn("清理整体确认：true", retest)
        self.assertIn("| 1 | own-process | inspect-stop", retest)
        self.assertIn("false | first-stop-fact", retest)
        self.assertIn("true | signed-stop-fact", retest)

    def test_original_v1_v2_template_bytes_remain_their_known_sha256(self):
        directory = reports.REPORT_TEMPLATE_PATH.parent
        self.assertEqual(hashlib.sha256((directory / "customer_observation_v1.md").read_bytes()).hexdigest(), "065f1260d212e75330432b8d89185213b97c1fdceb26664db59e40fdaf5d69d9")
        self.assertEqual(hashlib.sha256((directory / "customer_observation_v2.md").read_bytes()).hexdigest(), "6a0e09099d486ad9da570be217440fc85c4a3361030f8ec252409b4582a89652")

    def test_renderer_does_not_mutate_immutable_fact_context(self):
        context = fixture()
        original = deepcopy(context)
        reports.render_report(context)
        self.assertEqual(context, original)

    def test_local_wheel_keeps_input_builder_output_and_fixed_epoch_separate(self):
        context = fixture()
        context["environment_sources"] = [{"name": "unit-dependency", "version": "1.0",
            "source": "locally-built from sdist", "builder_image_digest": "sha256:" + "1" * 64,
            "sdist_sha256": "2" * 64, "wheel_sha256": "3" * 64, "source_date_epoch": 1761091200}]
        original = deepcopy(context)
        text = section(reports.render_report(context), 1, 2)
        for value in ("source: locally-built from sdist", "builder: sha256:" + "1" * 64,
                      "sdist sha256: " + "2" * 64, "wheel sha256: " + "3" * 64,
                      "SOURCE_DATE_EPOCH: 1761091200"):
            self.assertIn(value, text)
        self.assertEqual(context, original)

    def test_incomplete_or_claimed_upstream_local_source_is_never_promoted(self):
        context = fixture()
        for source in ({"name": "unit-dependency", "source": "official PyPI wheel"},
                       {"name": "unit-dependency", "source": "locally-built from sdist", "wheel_sha256": "bad"}):
            context["environment_sources"] = [source]
            text = section(reports.render_report(context), 1, 2)
            self.assertIn("本地构建来源记录不完整", text)
            self.assertNotIn("source: official", text)

    def test_missing_environment_source_does_not_claim_all_packages_are_upstream(self):
        self.assertIn("本地构建来源未提供", section(reports.render_report(fixture()), 1, 2))
        context = fixture()
        context["environment_sources"] = []
        self.assertIn("不代表依赖或供应链质量判定", section(reports.render_report(context), 1, 2))

    def test_unknown_preserves_recorded_error_and_cleanup_without_evidence_promotion(self):
        context = fixture()
        context["run"].update(execution_state="execution_unknown", execution_error="CONTROL_QUERY_UNKNOWN",
                              responsibility_retained=True, receipt_fact_source="d4_unknowns")
        context["observation"] = {"verified": False}
        context["run"]["cleanup"] = {"confirmed": False, "attempts": [
            {"resource": "owned-container", "action": "inspect-stop", "at": "2026-10-22T12:00:00Z",
             "confirmed": False, "source": "signed-unknown-fact"}]}
        report = reports.render_report(context)
        tail = section(report, 6)
        for field in ("CONTROL\\_QUERY\\_UNKNOWN", "responsibility_retained | true", "d4\\_unknowns", "signed-unknown-fact"):
            self.assertIn(field, tail)
        self.assertNotIn("](./evidence/", section(report, 5, 6))


if __name__ == "__main__":
    unittest.main(verbosity=2)
