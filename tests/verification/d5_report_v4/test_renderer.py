# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline template-v4 projection checks; no execution, collect-only or network.

Fixtures are customer-projection stimuli, not new project observations. Real
seven-ZIP contexts below are read only and never rewritten or re-executed.
"""
from copy import deepcopy
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tomllib
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[3]
STAGE = ROOT / "_work/d5-report-v4/platform"
ORIGINAL = ROOT / "releases/platform-0.4.0rc7"
PACKAGE_ROOT = ROOT / "runtime/d4/rc7-gpg-final-public/20261024T121650Z-normal-a093b7c6/originals/normal"


def load_renderer(name, root):
    package = root / "src/quality_platform"
    spec = importlib.util.spec_from_file_location(name, package / "__init__.py", submodule_search_locations=[str(package)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return importlib.import_module(name + ".d4_report")


reports = load_renderer("_d5_v4_candidate", STAGE)
original_reports = load_renderer("_d4_original_v3", ORIGINAL)


def base_context():
    return {
        "run": {"run_id": "run-one", "task_id": "task-one", "attempt_id": "attempt-one", "operation_id": "operation-one",
                "execution_state": "completed", "started_at": "2026-10-22T12:00:00Z", "finished_at": "2026-10-22T12:00:00.537Z",
                "execution_platform_version": "0.4.0rc7", "execution_version_source": "original-baseline:" + "b" * 64,
                "cleanup": {"confirmed": True, "attempts": [{"resource": "own-process", "action": "inspect-stop",
                    "at": "2026-10-22T12:00:00.537Z", "confirmed": True, "source": "signed-stop-fact"}]}},
        "target": {"name": "unit-project", "target_ref": "target:unit", "snapshot_id": "snapshot-one",
                   "snapshot_at": "2026-10-22T11:00:00Z", "revision_digest": "a" * 64,
                   "profile": "unit-profile", "identity_ref": "identity:unit"},
        "observation": {"observation_id": "observation-one", "committed_at": "2026-10-22T12:00:01Z", "verified": True,
                        "provenance_ref": "provenance-one", "source_assurance_ref": "assurance-one", "verification_ref": "c" * 64,
                        "payload": {"report": {"original": "immutable original fact"}, "formal_verdict": None}},
        "coverage": {"source_ref": "manifest:original", "nodes": {"planned": 1, "started": 1, "implemented": 3},
                     "pytest": {"records": 1, "failures": 0, "errors": 0, "skipped": 0},
                     "oas": {"registered": 0, "selected": 0, "supported": 0, "executed": 0},
                     "flow": {"planned": 0, "started": 0, "blocked": 0}},
        "checks": [{"name": "test_unit", "unit": "JUnit记录", "target": "suite.UnitTest", "expected": "pytest 原用例的记录状态",
                    "actual": "passed", "observation": "观察一致", "started": True,
                    "source": {"ref": "upstream:unit", "sha256": "d" * 64, "locator": "tests/test_unit.py::UnitTest::test_unit"}}],
        "gaps": {"unexecuted": ["other tests"], "not_covered": ["quality/security judgment"]},
        "evidence": {"manifest": {"path": "evidence/run-one/manifest.json", "sha256": "e" * 64, "size_bytes": 123},
                     "files": [{"path": "evidence/run-one/task-one/pytest/junit.xml", "sha256": "f" * 64, "size_bytes": 234}]},
        "environment_sources": [], "retest": {"baseline_run_id": "baseline-run", "source_ref": "registered manifest", "comparison": "unchanged"},
    }


def binding(context):
    return {"run_id": context["run"]["run_id"], "target_snapshot_id": context["target"]["snapshot_id"],
            "verification_ref": context["observation"]["verification_ref"]}


def source():
    return {"ref": "source:public-original", "sha256": "1" * 64, "locator": "frozen original record"}


def selection(context):
    return {"binding": binding(context), "selectors": ["tests/test_unit.py::UnitTest::test_unit"], "source": source()}


def systems(context):
    return {"binding": binding(context), "environment_ref": "environment:unit-v1", "image_digest": "sha256:" + "2" * 64,
            "source": source(), "completeness": "approved_increment_only",
            "packages": [{"name": "system-tool", "version": "1.2.3-4", "architecture": "amd64",
                          "source": "upstream distribution binary package", "sha256": "3" * 64}]}


def enriched():
    context = base_context()
    context["pytest_selection"] = selection(context)
    context["system_dependencies"] = systems(context)
    return context


def section(report, begin, end):
    return report.split("## " + str(begin) + " ", 1)[1].split("## " + str(end) + " ", 1)[0]


class RendererV4Tests(unittest.TestCase):
    def test_known_selector_does_not_create_project_collection_total_or_node_coverage(self):
        report = reports.render_report(enriched())
        self.assertIn("本报告登记的 pytest 选择器：1 个", report)
        self.assertIn("tests/test\\_unit.py::UnitTest::test\\_unit", report)
        self.assertIn("选择器数不等于已执行唯一测试节点数或 JUnit 记录数", report)
        self.assertIn("pytest 全量收集：无全量收集事实，总数未知，覆盖率不可计算", report)
        self.assertIn("JUnit 记录 1；失败记录 0 / 错误记录 0 / 跳过记录 0", report)

    def test_a_file_selector_and_multiple_junit_phase_records_do_not_infer_unique_nodes(self):
        context = enriched()
        context["pytest_selection"]["selectors"] = ["tests/test_unit.py"]
        context["coverage"]["pytest"] = {"records": 2, "failures": 1, "errors": 1, "skipped": 0}
        report = reports.render_report(context)
        self.assertIn("选择器：1 个", report)
        self.assertIn("JUnit 记录 2；失败记录 1 / 错误记录 1", report)
        self.assertIn("总数未知，覆盖率不可计算", report)
        self.assertNotIn("已执行 2 个测试节点", report)

    def test_caller_fabricated_n_and_percentage_are_never_rendered(self):
        context = enriched()
        context["pytest_total"] = 987654321
        context["coverage"]["pytest"].update(collected_total=987654321, unique_nodes=987654321, coverage_percent="99.999%")
        report = reports.render_report(context)
        self.assertNotIn("987654321", report)
        self.assertNotIn("99.999", report)
        self.assertIn("总数未知，覆盖率不可计算", report)
        context["pytest_selection"]["collected_total"] = 987654321
        report = reports.render_report(context)
        self.assertIn("pytest 选择器：未知", report)
        self.assertNotIn("987654321", report)

    def test_old_native_context_missing_both_new_blocks_stays_honestly_unknown(self):
        report = reports.render_report(base_context())
        self.assertIn("pytest 选择器：未知", report)
        self.assertIn("系统依赖：未知", report)
        self.assertIn("不将缺失清单解释为无系统依赖", report)
        self.assertIn("总数未知，覆盖率不可计算", report)

    def test_each_cross_run_snapshot_or_original_verification_binding_is_denied(self):
        for block in ("pytest_selection", "system_dependencies"):
            for key in ("run_id", "target_snapshot_id", "verification_ref"):
                context = enriched()
                context[block]["binding"][key] = "other-context"
                with self.subTest(block=block, key=key):
                    report = reports.render_report(context)
                    self.assertIn("绑定不一致", report)
                    self.assertNotIn("本报告登记的 pytest 选择器：1 个" if block == "pytest_selection" else "| system-tool |", report)

    def test_each_original_commit_verification_requirement_gates_both_additions(self):
        for key in ("verified", "committed_at", "observation_id", "verification_ref", "provenance_ref", "source_assurance_ref"):
            context = enriched()
            context["observation"].pop(key)
            with self.subTest(key=key):
                report = reports.render_report(context)
                self.assertIn("pytest 选择器：未知", report)
                self.assertIn("系统依赖：未知", report)
                self.assertNotIn("| system-tool |", report)

    def test_string_true_cannot_promote_unverified_source_additions(self):
        context = enriched()
        context["observation"]["verified"] = "true"
        report = reports.render_report(context)
        self.assertIn("pytest 选择器：未知", report)
        self.assertIn("系统依赖：未知", report)

    def test_missing_source_ref_digest_or_locator_cannot_publish_known_selection_or_packages(self):
        for block in ("pytest_selection", "system_dependencies"):
            for key in ("ref", "sha256", "locator"):
                context = enriched()
                context[block]["source"].pop(key)
                with self.subTest(block=block, key=key):
                    report = reports.render_report(context)
                    self.assertIn("pytest 选择器：未知" if block == "pytest_selection" else "系统依赖：未知", report)

    def test_system_increment_lists_version_architecture_origin_and_package_file_digest(self):
        report = reports.render_report(enriched())
        self.assertIn("系统依赖环境：environment:unit-v1；镜像 sha256:" + "2" * 64, report)
        self.assertIn("已批准系统依赖增量（仅以下 1 项）", report)
        self.assertIn("| system-tool | 1.2.3-4 | amd64 | upstream distribution binary package | " + "3" * 64 + " |", report)
        self.assertIn("| --- | --- | --- | --- | --- |\n| system-tool |", report)
        self.assertIn("不是完整系统依赖清单、SBOM、准入或质量/安全判定", report)
        self.assertIn("不能据此认定所列包是通用 pytest 依赖", report)

    def test_known_image_with_not_inventoried_empty_packages_does_not_claim_zero_dependencies(self):
        context = enriched()
        context["system_dependencies"].update(packages=[], completeness="not_inventoried")
        report = reports.render_report(context)
        self.assertIn("镜像 sha256:" + "2" * 64, report)
        self.assertIn("系统依赖未全量盘点，条目未知；空列表不能解释为无系统依赖", report)
        self.assertNotIn("仅以下 0 项", report)

    def test_empty_increment_unknown_completeness_or_bad_package_keeps_unknown_not_partial_success(self):
        for mutate in (lambda b: b.update(packages=[]), lambda b: b.update(completeness="complete_sbom"),
                       lambda b: b["packages"][0].pop("sha256"), lambda b: b["packages"][0].update(sha256="invalid"),
                       lambda b: b["packages"].append({**b["packages"][0], "name": "SYSTEM-TOOL"})):
            context = enriched()
            mutate(context["system_dependencies"])
            report = reports.render_report(context)
            self.assertIn("增量条目不完整或未提供，条目未知", report)
            self.assertNotIn("| system-tool |", report)

    def test_bad_environment_or_unbound_extra_fields_do_not_print_package_rows(self):
        for key, value in (("image_digest", "latest"), ("environment_ref", ""), ("unverified_total", 3)):
            context = enriched()
            context["system_dependencies"][key] = value
            report = reports.render_report(context)
            self.assertIn("系统依赖：未知", report)
            self.assertNotIn("| system-tool |", report)

    def test_bounded_unique_selector_list_rejects_missing_duplicate_and_boolean_entries(self):
        for value in ([], ["same.py", "same.py"], [True], [""], "tests.py", ["x.py"] * 17):
            context = enriched()
            context["pytest_selection"]["selectors"] = value
            report = reports.render_report(context)
            self.assertIn("pytest 选择器：未知", report)

    def test_relative_projection_attachment_link_uses_portable_encoding_and_original_source_sha(self):
        context = enriched()
        for key in ("pytest_selection", "system_dependencies"):
            context[key]["source"]["path"] = "projection_sources/来源 (1).json"
        report = reports.render_report(context)
        self.assertIn("](./projection_sources/%E6%9D%A5%E6%BA%90%20%281%29.json)", report)
        self.assertIn("选择器来源原件", report)
        self.assertIn("系统依赖来源原件", report)
        self.assertIn("SHA256 " + "1" * 64, report)

    def test_missing_optional_attachment_path_keeps_source_reference_without_fabricated_link(self):
        report = reports.render_report(enriched())
        self.assertIn("引用 source:public-original；SHA256 " + "1" * 64, report)
        self.assertNotIn("projection_sources/", report)

    def test_absolute_escaped_staging_foreign_namespace_and_active_url_never_link_as_sources(self):
        invalid = ("../secret", "projection_sources/../secret", "/etc/passwd", "C:/secret", "file:///secret", "javascript:bad",
                   "https://example.invalid/source", "projection_sources/%2e%2e/source", "projection_sources/.staging/a.json",
                   "evidence/foreign/source.json", "projection_sources//source.json", "projection_sources/secret\n.md")
        for path in invalid:
            context = enriched()
            for key in ("pytest_selection", "system_dependencies"):
                context[key]["source"]["path"] = path
            report = reports.render_report(context)
            with self.subTest(path=path):
                self.assertIn("投影来源附件链接未生成", report)
                self.assertNotIn("选择器来源原件](", report)
                self.assertNotIn("系统依赖来源原件](", report)

    def test_source_text_selectors_and_package_columns_cannot_inject_html_links_or_table_rows(self):
        context = enriched()
        attack = '<img src=x>\n| forged | [go](javascript:bad) {{generator_version}}'
        context["pytest_selection"]["selectors"] = [attack]
        context["pytest_selection"]["source"]["locator"] = attack
        context["system_dependencies"]["packages"][0]["source"] = attack
        report = reports.render_report(context)
        self.assertNotIn("<img", report)
        self.assertNotIn("\n| forged |", report)
        self.assertNotIn("[go](javascript:", report)
        self.assertIn("&lt;img", report)
        self.assertIn("\\{\\{generator\\_version\\}\\}", report)

    def test_render_does_not_mutate_original_observation_checks_evidence_or_new_metadata(self):
        context = enriched()
        before = deepcopy(context)
        reports.render_report(context)
        self.assertEqual(context, before)

    def test_execution_original_version_generator_version_and_v4_template_digest_are_separate(self):
        report = reports.render_report(enriched())
        self.assertIn("执行平台 v0.4.0rc7 · 报告生成器 v0.5.0rc1 · 报告模板 v4", report)
        self.assertIn("报告生成时间不代表目标重跑；执行跨度按原运行记录", report)
        self.assertIn("original-baseline:", report)
        metadata = reports.report_template_metadata()
        self.assertEqual(metadata["version"], "v4")
        self.assertEqual(metadata["generator_version"], "0.5.0rc1")
        self.assertEqual(metadata["sha256"], hashlib.sha256(reports.REPORT_TEMPLATE_PATH.read_bytes()).hexdigest())
        self.assertIn(metadata["sha256"], report)

    def test_original_v1_v2_v3_template_bytes_are_not_replaced(self):
        for version in (1, 2, 3):
            relative = "src/quality_platform/templates/customer_observation_v" + str(version) + ".md"
            self.assertEqual((STAGE / relative).read_bytes(), (ORIGINAL / relative).read_bytes())

    def test_generator_package_version_is_consistent_without_changing_dependencies_or_build_tools(self):
        candidate = tomllib.loads((STAGE / "pyproject.toml").read_text(encoding="utf-8"))
        original = tomllib.loads((ORIGINAL / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(candidate["project"]["version"], reports.report_template_metadata()["generator_version"])
        self.assertEqual(candidate["project"]["version"], "0.5.0rc1")
        original["project"]["version"] = "0.5.0rc1"
        self.assertEqual(candidate, original)

    def test_four_labels_relative_evidence_body_file_digests_and_retest_keep_original_projection(self):
        context = enriched()
        report = reports.render_report(context)
        old = original_reports.render_report(context)
        self.assertEqual(section(report, 3, 4), section(old, 3, 4))
        self.assertEqual(section(report, 5, 6), section(old, 5, 6))
        self.assertEqual(report.split("## 6 ", 1)[1].split("\n---\n", 1)[0], old.split("## 6 ", 1)[1].split("\n---\n", 1)[0])
        self.assertIn("判定值固定为：观察一致 / 观察不一致 / 错误 / 未执行", report)
        self.assertIn("](./evidence/run-one/manifest.json)", report)
        self.assertIn("不是完整系统依赖清单", report)
        self.assertIn("耗时 0.537 秒", report)

    def test_bad_template_token_still_fails_without_partial_render(self):
        raw = reports.REPORT_TEMPLATE_PATH.read_bytes().replace(b"{{pytest_selection}}", b"{{pytest_total}}")
        with patch.object(Path, "read_bytes", return_value=raw), self.assertRaises(reports.D4ReportError):
            reports.render_report(enriched())

    def test_real_seven_original_contexts_render_unknown_totals_without_becoming_new_observations(self):
        paths = sorted(PACKAGE_ROOT.rglob("*.zip"))
        self.assertEqual(len(paths), 7)
        for path in paths:
            original_bytes = path.read_bytes()
            with zipfile.ZipFile(path) as package:
                context = json.loads(package.read("report_context.json"))
            before = deepcopy(context)
            report = reports.render_report(context)
            with self.subTest(package=path.name):
                self.assertIn("总数未知，覆盖率不可计算", report)
                self.assertIn("系统依赖：未知", report)
                self.assertIn("执行平台 v0.4.0rc7 · 报告生成器 v0.5.0rc1 · 报告模板 v4", report)
                self.assertEqual(context, before)
                self.assertEqual(path.read_bytes(), original_bytes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
