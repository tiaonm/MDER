# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Frozen report-template and report-provenance contracts, without services."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'platform/src'))
from quality_platform import __version__
from quality_platform import d2_evidence as reports
from test_report_v2 import report_fixture, check_row


def fixture():
    run, observation, verification = report_fixture()
    run['report_context'].update(
        execution_platform_version='0.2.0rc2',
        execution_platform_version_source='本机 D2 验收记录与原始冻结基线映射',
        coverage={'implemented_check_count': 1, 'scope': '当前已实现 HTTP 检查能力',
                  'source_ref': 'controlled-health-driver-registered-revision'})
    return run, observation, verification


class ReportV3Tests(unittest.TestCase):
    def test_footer_distinguishes_historical_execution_generator_and_template_versions(self):
        report = reports.render_report(*fixture())
        footer = report.rsplit('\n---\n', 1)[1]
        self.assertIn('执行平台 v0.2.0rc2', footer)
        self.assertIn('报告生成器 v' + __version__, footer)
        self.assertIn('报告模板 ' + reports.REPORT_TEMPLATE_VERSION, footer)
        self.assertIn('本机 D2 验收记录与原始冻结基线映射', footer)

    def test_report_generation_uses_real_utc_clock_separate_from_historical_run_span(self):
        before = datetime.now(timezone.utc)
        report = reports.render_report(*fixture())
        after = datetime.now(timezone.utc)
        generated = re.search(r'生成于 (\S+)', report)[1]
        value = datetime.fromisoformat(generated)
        self.assertTrue(generated.endswith('Z'))
        # Millisecond formatting rounds down the actual generation instant.
        self.assertLessEqual(before.timestamp() - .001, value.timestamp())
        self.assertLessEqual(value, after)
        self.assertIn('开始 2026-10-22T11:00:00', report)
        self.assertIn('结束 2026-10-22T11:00:02.500Z', report)

    def test_missing_historical_version_is_not_filled_from_current_generator(self):
        run, observation, verification = fixture()
        run['report_context'].pop('execution_platform_version')
        report = reports.render_report(run, observation, verification)
        self.assertIn('执行平台 未提供 · 报告生成器 v' + __version__, report)

    def test_footer_template_digest_is_of_the_actual_bundled_template_bytes(self):
        report = reports.render_report(*fixture())
        raw = reports.REPORT_TEMPLATE_PATH.read_bytes()
        self.assertIn('{{target_name}}', raw.decode('utf-8'))
        self.assertIn('模板文件摘要（SHA256）：' + hashlib.sha256(raw).hexdigest(), report)
        self.assertNotIn('{{target_name}}', report)

    def test_unknown_malformed_or_missing_template_placeholder_is_refused(self):
        raw = reports.REPORT_TEMPLATE_PATH.read_bytes()
        for replacement in (b'{{unknown_field}}', b'{{target_name}', b'fixed target'):
            with self.subTest(replacement=replacement):
                changed = raw.replace(b'{{target_name}}', replacement)
                with patch.object(reports, '_read', return_value=changed):
                    with self.assertRaises(reports.EvidenceError) as captured:
                        reports.render_report(*fixture())
                self.assertEqual(captured.exception.code, 'REPORT_TEMPLATE_PLACEHOLDER_INVALID')

    def test_tokens_in_customer_values_are_displayed_and_not_recursively_evaluated(self):
        run, observation, verification = fixture()
        run['report_context']['target_name'] = '{{generator_version}}'
        report = reports.render_report(run, observation, verification)
        self.assertIn('# 检查报告 · {{generator_version}}', report)
        self.assertIn('报告生成器 v' + __version__, report)

    def test_consistency_rule_and_exact_four_observation_values_are_explicit(self):
        report = reports.render_report(*fixture())
        detail = report.split('## 3 检查明细', 1)[1].split('## 4 缺口', 1)[0]
        self.assertIn('状态码与所列字段全部相等', detail)
        self.assertIn('本次实例绑定已核实', detail)
        self.assertIn('不做业务正确性判断', detail)
        self.assertEqual(reports.REPORT_VERDICTS, ('观察一致', '观察不一致', '错误', '未执行'))
        self.assertIn('判定值固定为：观察一致 / 观察不一致 / 错误 / 未执行。', detail)

    def test_denominator_is_registered_http_capability_and_probes_do_not_inflate_it(self):
        run, observation, verification = fixture()
        observation['payload']['probe_count'] = 99
        report = reports.render_report(run, observation, verification)
        self.assertIn('本报告执行 1 项 / 当前已实现 1 项（当前已实现 HTTP 检查能力）', report)
        self.assertIn('覆盖口径来源：controlled-health-driver-registered-revision', report)
        self.assertIn('readiness 探测次数：99', report)
        self.assertIn('未实现能力和验收测试不计入此分母', report)

    def test_unsent_request_has_zero_executed_items_and_unexecuted_verdict(self):
        run, observation, verification = fixture()
        run['report_context']['actual'].update(actually_sent=False, received=False)
        observation['payload']['request']['actually_sent'] = False
        observation['payload']['check_count'] = 0
        report = reports.render_report(run, observation, verification)
        self.assertIn('本报告执行 0 项 / 当前已实现 1 项', report)
        self.assertIn('未执行', check_row(report))

    def test_absent_observation_counts_zero_reported_executions_without_external_claim(self):
        run, _observation, verification = fixture()
        report = reports.render_report(run, None, verification)
        self.assertIn('本报告执行 0 项 / 当前已实现 1 项', report)
        self.assertIn('不推断未留存的外部动作', report)

    def test_unknown_check_count_is_never_filled_with_one_execution(self):
        run, observation, verification = fixture()
        run['report_context']['actual'].pop('actually_sent')
        observation['payload']['request'].pop('actually_sent')
        observation['payload'].pop('check_count')
        report = reports.render_report(run, observation, verification)
        self.assertIn('本报告执行 未提供 项 / 当前已实现 1 项', report)
        self.assertIn('错误', check_row(report))

    def test_connection_failure_is_one_executed_check_and_error_without_extra_start_flag(self):
        run, observation, verification = fixture()
        run['report_context']['actual'].update(actually_sent=False, received=False, status=None, initialized=None,
            capture_complete=False, instance_matches=None)
        observation['payload']['request']['actually_sent'] = False
        observation['payload']['response'].update(received=False, status=None)
        observation['payload']['check_count'] = 1
        report = reports.render_report(run, observation, verification)
        self.assertIn('本报告执行 1 项 / 当前已实现 1 项', report)
        self.assertIn('错误', check_row(report))
        self.assertIn('「执行」指检查已启动；连接失败时未发出 HTTP，但该检查仍计为已执行、判定为**错误**。', report)

    def test_start_flag_or_send_facts_conflicting_with_actual_check_count_are_error(self):
        for count, started, sent, received in ((1, False, True, True), (0, True, False, False),
                (1, 1, True, True), (0, False, True, True)):
            with self.subTest(count=count, started=started, sent=sent, received=received):
                run, observation, verification = fixture()
                observation['payload']['check_count'] = count
                run['report_context']['actual'].update(check_started=started,
                    actually_sent=sent, received=received)
                observation['payload']['request']['actually_sent'] = sent
                observation['payload']['response']['received'] = received
                report = reports.render_report(run, observation, verification)
                self.assertIn('错误', check_row(report))
                self.assertIn('矛盾', report)

    def test_unregistered_or_invalid_denominator_is_never_fabricated(self):
        for coverage in ({}, {'implemented_check_count': True, 'source_ref': 'driver'},
                {'implemented_check_count': -1, 'source_ref': 'driver'},
                {'implemented_check_count': 1}):
            with self.subTest(coverage=coverage):
                run, observation, verification = fixture()
                run['report_context']['coverage'] = coverage
                report = reports.render_report(run, observation, verification)
                self.assertIn('当前已实现 未提供 项', report)

    def test_context_specific_gaps_do_not_change_frozen_template_or_leave_empty_gap_section(self):
        run, observation, verification = fixture()
        digest = reports.report_template_metadata()['sha256']
        run['report_context']['gaps'] = {'unexecuted': ['OpenAPI', '安全方法检查'],
                                        'not_covered': ['业务质量或安全结论']}
        report = reports.render_report(run, observation, verification)
        self.assertIn('未执行：OpenAPI；安全方法检查', report)
        self.assertNotIn('未执行：D3', report)
        self.assertEqual(reports.report_template_metadata()['sha256'], digest)
        run['report_context']['gaps'] = {'unexecuted': [], 'not_covered': ['']}
        report = reports.render_report(run, observation, verification)
        self.assertRegex(report, r'未执行：[^\n]+')
        self.assertRegex(report, r'不覆盖：[^\n]+')


if __name__ == '__main__':
    unittest.main()
