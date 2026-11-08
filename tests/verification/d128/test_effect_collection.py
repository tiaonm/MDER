"""项目效果失败集中采集工程例；不启动平台、引擎、容器或任何模型。"""
from pathlib import Path
import json
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d126 import platform as p


class EffectCollection(unittest.TestCase):
    def setUp(self):
        self.out = ROOT / 'runtime/d128/unit-inputs' / ('effects-' + uuid.uuid4().hex)
        self.out.mkdir(parents=True); self.checks = []
        self.cleanup = {'native_threads_exited': True, 'native_resources_released': True,
            'platform': {'platform_thread_exited': True, 'requests_drained': True, 'listener_closed': True}}

    @staticmethod
    def effect(name, okay):
        return {'name': name, 'ok': okay, 'detail': {'expected': '原冻结预期', 'observed': '实际差异'}}

    def passed(self, *, completed=True, errors=None, cleanup=None):
        return p.acceptance_passed(completed, self.checks, errors or [],
            self.cleanup if cleanup is None else cleanup, platform_started=True)

    def saved(self):
        return [json.loads(path.read_bytes()) for path in sorted(self.out.glob('check-*.json'))]

    def test_one_effect_failure_preserved_and_next_project_recorded(self):
        p.record_effects(self.out, self.checks, 'PyGoat', [self.effect('new_positive', False)])
        p.fatal_check(self.out, self.checks, 'NodeGoat_exact_binding', True)
        p.record_effects(self.out, self.checks, 'NodeGoat', [self.effect('fixed_path_negative', True)])
        self.assertEqual([row['ok'] for row in self.saved()], [False, True, True])
        self.assertEqual(self.checks[0]['detail']['expected'], '原冻结预期')
        self.assertEqual(self.checks[-1]['name'], 'NodeGoat_fixed_path_negative')
        self.assertFalse(self.passed())

    def test_multiple_failures_not_overwritten_by_later_successes(self):
        p.record_effects(self.out, self.checks, 'PyGoat', [self.effect('path', False), self.effect('ssrf', False)])
        p.record_effects(self.out, self.checks, 'NodeGoat', [self.effect('negative', False)])
        p.record_effects(self.out, self.checks, 'Goof', [self.effect('exact_gap', True)])
        self.assertEqual([row['ok'] for row in self.saved()], [False, False, False, True])
        self.assertFalse(self.passed())

    def test_all_effects_pass_and_cleanup_closed_allows_pass(self):
        p.fatal_check(self.out, self.checks, 'source_set_exact', True)
        p.record_effects(self.out, self.checks, 'project', [self.effect('positive', True)])
        self.assertTrue(self.passed())

    def test_completed_flow_does_not_erase_false(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('missing_positive', False)])
        for i in range(3): p.fatal_check(self.out, self.checks, 'later_projection_' + str(i), True)
        self.assertFalse(self.passed(completed=True))
        self.assertFalse(self.saved()[0]['ok'])

    def test_identity_failure_still_raises_and_blocks_next_statement(self):
        reached = []
        with self.assertRaises(AssertionError):
            p.fatal_check(self.out, self.checks, 'exact_source_set_project', False)
            reached.append('next_project')
        self.assertEqual(reached, []); self.assertFalse(self.saved()[0]['ok'])

    def test_protocol_failure_still_raises(self):
        with self.assertRaises(AssertionError):
            p.fatal_check(self.out, self.checks, 'exact_I3_platform_projection', False)
        self.assertFalse(self.passed())

    def test_resource_failure_keeps_named_deferred_type(self):
        with self.assertRaises(p.ResourceDeferred):
            p.fatal_check(self.out, self.checks, 'memory_before_admission', False, {'minimum_bytes': 4294967296})
        self.assertEqual(self.saved()[0]['detail']['minimum_bytes'], 4294967296)

    def test_fatal_failure_after_nonfatal_effect_still_stops(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('expected_missing', False)])
        with self.assertRaises(AssertionError):
            p.fatal_check(self.out, self.checks, 'unchanged_frozen_scope', False)
        self.assertEqual([row['ok'] for row in self.saved()], [False, False])

    def test_unknown_resource_cleanup_prevents_pass(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('positive', True)])
        for key in ('native_threads_exited', 'native_resources_released'):
            cleanup = {**self.cleanup, key: False}
            self.assertFalse(self.passed(cleanup=cleanup))

    def test_unknown_server_cleanup_prevents_pass(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('positive', True)])
        for key in ('platform_thread_exited', 'requests_drained'):
            cleanup = {**self.cleanup, 'platform': {**self.cleanup['platform'], key: False}}
            self.assertFalse(self.passed(cleanup=cleanup))

    def test_listener_missing_or_open_prevents_pass(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('positive', True)])
        for value in (None, False):
            platform = {k: v for k, v in self.cleanup['platform'].items() if k != 'listener_closed'}
            if value is not None: platform['listener_closed'] = value
            self.assertFalse(self.passed(cleanup={**self.cleanup, 'platform': platform}))

    def test_owned_database_exact_stopped_receipt_and_nonowned_absence_allowed(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('positive', True)])
        self.assertTrue(self.passed())  # 未自启DB，不要求关闭其他运行中的数据库。
        self.assertTrue(self.passed(cleanup={**self.cleanup,
            'database': {'ok': True, 'data_preserved': True, 'state': 'stopped'}}))

    def test_owned_database_missing_false_or_running_receipt_prevents_pass(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('positive', True)])
        good = {'ok': True, 'data_preserved': True, 'state': 'stopped'}
        for key, wrong in (('ok', False), ('data_preserved', False), ('state', 'running')):
            self.assertFalse(self.passed(cleanup={**self.cleanup, 'database': {**good, key: wrong}}))
            self.assertFalse(self.passed(cleanup={**self.cleanup, 'database': {k: v for k, v in good.items() if k != key}}))
        self.assertFalse(self.passed(cleanup={**self.cleanup, 'database': None}))

    def test_exception_and_incomplete_flow_prevent_pass(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('positive', True)])
        self.assertFalse(self.passed(completed=False))
        self.assertFalse(self.passed(errors=[{'phase': 'cleanup', 'type': 'RuntimeError', 'message': '未知'}]))

    def test_failure_detail_and_JUnit_remain_false(self):
        p.record_effects(self.out, self.checks, 'project', [self.effect('正例缺失', False), self.effect('负例', True)])
        target = self.out / 'junit.xml'; p.write_junit(target, self.checks, [])
        import xml.etree.ElementTree as ET
        suite = ET.parse(target).getroot()
        self.assertEqual(suite.get('failures'), '1')
        self.assertEqual(len(suite.findall('testcase/failure')), 1)
        self.assertEqual(len(suite.findall('testcase')), 2)
        self.assertFalse(self.passed())


if __name__ == '__main__': unittest.main(verbosity=2)
