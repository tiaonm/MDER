"""独立评估外层工程检查：用自造记录验证资源与收尾，不运行引擎。"""
import contextlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d134 import acceptance as a


class AcceptanceTests(unittest.TestCase):
    def scope(self):
        return {'workspace': 'engineering-workspace', 'projects': [{'name': 'one'}, {'name': 'two'}],
                'budget': {'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648,
                           'host_minimum_bytes': 4294967296}}

    def gate(self, c_free=2147483648, d_free=2147483648, memory=4294967296):
        with patch.object(a.shutil, 'disk_usage', side_effect=[SimpleNamespace(free=c_free), SimpleNamespace(free=d_free)]), \
                patch.object(a.psutil, 'virtual_memory', return_value=SimpleNamespace(available=memory)):
            return a.resource_gate(self.scope())

    def test_exact_original_resource_gates_ready(self):
        self.assertEqual(self.gate()['state'], 'ready')

    def test_C_below_original_reserve_blocks(self):
        self.assertEqual(self.gate(c_free=2147483647)['blockers'], ['C_free_bytes'])

    def test_D_below_original_reserve_blocks(self):
        self.assertEqual(self.gate(d_free=2147483647)['blockers'], ['D_free_bytes'])

    def test_memory_below_original_gate_blocks(self):
        self.assertEqual(self.gate(memory=4294967295)['blockers'], ['available_memory_bytes'])

    def test_material_catalog_does_not_invent_execution_state(self):
        from product_console.security.engine_evaluation_library import material_catalog
        value = material_catalog(a.ROOT, '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0')
        self.assertEqual(len(value['materials']), 3)
        self.assertFalse(any(row['qualification']['independent_eligible'] for row in value['materials']))
        self.assertNotIn('尚未在这些资料上执行', ''.join(value['requirements']))
        self.assertIn('以相应运行和审核原件为准', ''.join(value['requirements']))

    def test_health_helper_is_not_required_to_have_a_container_receipt(self):
        with tempfile.TemporaryDirectory(prefix='d134-health-unit-') as directory:
            home = Path(directory)
            mgmt = home / 'run-native-unit/health/management'
            mgmt.mkdir(parents=True)
            (mgmt / 'one.intent.json').write_text('{}')
            with patch.object(a, 'HOME', home), patch.object(a.native, 'assert_native_resources_released'), \
                    patch.object(a.task_records, 'has_retained_responsibility', return_value=False), \
                    patch.object(a.runner, 'validate_helpers', return_value=1) as helper:
                self.assertTrue(a.released())
                helper.assert_called_once_with(mgmt.parent, success_required=False)

    def test_unknown_health_helper_keeps_responsibility(self):
        with tempfile.TemporaryDirectory(prefix='d134-health-unit-') as directory:
            home = Path(directory)
            mgmt = home / 'run-native-unit/health/management'
            mgmt.mkdir(parents=True)
            (mgmt / 'one.intent.json').write_text('{}')
            with patch.object(a, 'HOME', home), patch.object(a.native, 'assert_native_resources_released'), \
                    patch.object(a.task_records, 'has_retained_responsibility', return_value=False), \
                    patch.object(a.runner, 'validate_helpers', side_effect=ValueError('unknown helper')):
                self.assertFalse(a.released())

    def test_orphan_project_management_intent_is_not_released(self):
        with tempfile.TemporaryDirectory(prefix='d134-orphan-unit-') as directory:
            home = Path(directory)
            mgmt = home / 'run-native-unit/projects/one/management'
            mgmt.mkdir(parents=True)
            (mgmt / 'one.intent.json').write_text('{}')
            with patch.object(a, 'HOME', home), patch.object(a.native, 'assert_native_resources_released'), \
                    patch.object(a.task_records, 'has_retained_responsibility', return_value=False):
                self.assertFalse(a.released())

    def exercise(self, *, blocked=False, rows=None, exit_error=False, deleted=True):
        with tempfile.TemporaryDirectory(prefix='d134-outer-unit-') as directory:
            home = Path(directory)
            class Lease:
                run_id, path = 'unit-only-no-D-directory', home / 'not_created_D'
                @contextlib.contextmanager
                def environment(self):
                    yield
                    if exit_error:
                        raise RuntimeError('unit context exit failure')
                def cleanup(self, **kwargs):
                    return {'deleted': deleted, 'resources_released': kwargs['resources_released']}
            execution = {'passed': True, 'status': 'completed', 'projects': rows if rows is not None else [
                {'name': 'one', 'directory': str(home / 'job-one')},
                {'name': 'two', 'directory': str(home / 'job-two')}]}
            gate = {'state': 'blocked_resource' if blocked else 'ready',
                    'actual': {}, 'required': {}, 'blockers': ['C_free_bytes'] if blocked else []}
            fake_ref = {'path': 'runtime/d134/unit-not-a-source.json', 'bytes': 0, 'sha256': '0' * 64}
            with patch.object(a, 'HOME', home), patch.object(a, 'checked_scope', return_value=self.scope()), \
                    patch.object(a, 'resource_gate', return_value=gate), patch.object(a, 'released', return_value=True), \
                    patch.object(a, 'ref', return_value=fake_ref), patch.object(a, 'ScratchLease', return_value=Lease()) as lease, \
                    patch.object(a.runner, 'run', return_value=execution) as run, \
                    patch.object(a.report, 'compare_project', return_value={'reference_only': True, 'precision': None}) as compare:
                code = a.main()
                result = json.loads(next(home.glob('run-*/result.json')).read_bytes())
                return code, result, run.call_count, compare.call_count, lease.call_count

    def test_disk_block_never_constructs_lease_or_calls_runner(self):
        code, result, calls, reports, leases = self.exercise(blocked=True)
        self.assertEqual((code, result['status'], calls, reports, leases), (2, 'blocked_resource', 0, 0, 0))
        self.assertFalse(result['passed'])

    def test_completed_reference_is_not_accuracy_or_platform_intake(self):
        code, result, calls, reports, _ = self.exercise()
        self.assertEqual((code, calls, reports), (0, 1, 2))
        self.assertTrue(result['passed'])
        self.assertFalse(result['independent_accuracy_accepted'])
        self.assertFalse(result['platform_import'])
        self.assertFalse(result['source_capacity_changed'])

    def test_empty_success_cannot_replace_two_expected_projects(self):
        code, result, _, reports, _ = self.exercise(rows=[])
        self.assertEqual((code, reports), (1, 0))
        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'D134_EMPTY_OR_DIFFERENT_PROJECT_EXECUTION')

    def test_context_exit_exception_keeps_outer_failure(self):
        code, result, _, reports, _ = self.exercise(exit_error=True)
        self.assertEqual((code, reports), (1, 2))
        self.assertFalse(result['passed'])
        self.assertEqual(result['status'], 'failed')

    def test_cleanup_hold_keeps_nonzero_launcher_exit(self):
        code, result, _, _, _ = self.exercise(deleted=False)
        self.assertEqual(code, 3)
        self.assertEqual(result['status'], 'scratch_retained_pending_cleanup')
        self.assertFalse(result['passed'])


if __name__ == '__main__':
    unittest.main()
