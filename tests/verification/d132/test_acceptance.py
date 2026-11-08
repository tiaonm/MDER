"""D盘接续层的纯替身用例：不运行引擎、浏览器、Docker或真实D盘删除。"""
from contextlib import contextmanager, ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import io
import json
import os
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d132 import acceptance as a


class FakeLease:
    instances = []
    deleted = True

    def __init__(self, workspace, observer):
        self.path = Path('D:/SecurityRuns/test/run-fake')
        self.temp = self.path / 'tmp'; self.run_id = 'run-fake'
        self.receipt_directory = Path(workspace) / 'runtime/d132/mock-receipt'
        self.instances.append(self)

    @contextmanager
    def environment(self):
        yield self

    def cleanup(self, **kwargs):
        self.cleanup_arguments = kwargs
        return {'deleted': self.deleted, 'state': 'deleted' if self.deleted else 'retained'}


class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.home = ROOT / 'runtime/d132/unit-wrapper' / uuid.uuid4().hex
        self.native_home = self.home / 'native'; self.native_home.mkdir(parents=True)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        FakeLease.instances = []; FakeLease.deleted = True
        self.stack.enter_context(patch.object(a, 'HOME', self.home))
        self.stack.enter_context(patch.object(a.native, 'HOME', self.native_home))
        self.scope = {'budget': {'disk_reserve_bytes': 2147483648}}
        self.policy = {'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648}
        self.stack.enter_context(patch.object(a, 'check_binding', return_value=(self.scope, self.policy)))
        self.disk = self.stack.enter_context(patch.object(a.shutil, 'disk_usage',
            return_value=SimpleNamespace(free=4*1073741824)))
        self.lease = self.stack.enter_context(patch.object(a, 'ScratchLease', side_effect=FakeLease))
        self.proof = self.stack.enter_context(patch.object(a, 'resource_proof', return_value={'released': True}))
        self.stack.enter_context(patch.object(a.native, 'docker_count', return_value=1430))
        self.inner = {'passed': True, 'status': 'passed'}; self.inner_code = 0
        self.old_binding = a.previous.BINDING
        def execute():
            self.assertEqual(a.previous.BINDING, a.BINDING)
            directory = self.native_home / 'run-owned'; directory.mkdir()
            a.put(directory / 'result.json', self.inner)
            return self.inner_code
        self.execute = self.stack.enter_context(patch.object(a.previous, 'main', side_effect=execute))

    def run_wrapper(self):
        with redirect_stdout(io.StringIO()): code = a.main()
        path, = self.home.glob('run-*/result.json')
        return code, json.loads(path.read_bytes())

    def test_success_uses_D_lease_retains_C_result_and_restores_binding(self):
        code, result = self.run_wrapper()
        self.assertEqual(code, 0); self.assertTrue(result['passed'])
        self.assertTrue(FakeLease.instances[0].cleanup_arguments['evidence_saved'])
        self.assertEqual(result['Docker_commands_cumulative'], 1430)
        self.assertIs(a.previous.BINDING, self.old_binding)

    def test_C_reserve_not_replaced_by_D_free_space(self):
        self.disk.side_effect = [SimpleNamespace(free=1), SimpleNamespace(free=99999999999)]
        code, result = self.run_wrapper()
        self.assertEqual(code, 2); self.assertEqual(result['status'], 'blocked_disk_C')
        self.lease.assert_not_called(); self.execute.assert_not_called()

    def test_D_reserve_also_enforced(self):
        self.disk.side_effect = [SimpleNamespace(free=99999999999), SimpleNamespace(free=1)]
        code, result = self.run_wrapper()
        self.assertEqual(code, 2); self.assertEqual(result['status'], 'blocked_disk_D')
        self.execute.assert_not_called()

    def test_resource_block_with_durable_result_can_remove_unused_scratch(self):
        self.inner = {'passed': False, 'status': 'blocked_resource'}; self.inner_code = 2
        code, result = self.run_wrapper()
        self.assertEqual(code, 2); self.assertFalse(result['passed'])
        self.assertTrue(FakeLease.instances[0].cleanup_arguments['evidence_saved'])

    def test_analysis_failure_keeps_unclassified_temporary_evidence(self):
        self.inner = {'passed': False, 'status': 'failed'}; self.inner_code = 1
        FakeLease.deleted = False
        code, result = self.run_wrapper()
        self.assertEqual(code, 1); self.assertFalse(result['passed'])
        self.assertFalse(FakeLease.instances[0].cleanup_arguments['evidence_saved'])

    def test_unknown_resource_does_not_authorize_cleanup(self):
        self.proof.return_value = {'released': False}; FakeLease.deleted = False
        code, result = self.run_wrapper()
        self.assertEqual(code, 3); self.assertFalse(result['passed'])
        self.assertFalse(FakeLease.instances[0].cleanup_arguments['resources_released'])

    def test_cleanup_refusal_never_promotes_exit_zero_to_complete(self):
        FakeLease.deleted = False
        code, result = self.run_wrapper()
        self.assertEqual(code, 3); self.assertEqual(result['status'], 'scratch_retained_pending_cleanup')
        self.assertFalse(result['passed'])
        self.assertEqual(result['acceptance_exit_code'], 0)
        self.assertEqual(result['launcher_exit_code'], 3)
        self.assertTrue(result['core_acceptance_passed'])
        self.assertFalse(result['scratch_cleanup_complete'])

    def test_missing_child_result_is_not_saved_evidence(self):
        self.execute.side_effect = None; self.execute.return_value = 0; FakeLease.deleted = False
        code, result = self.run_wrapper()
        self.assertEqual(code, 3); self.assertFalse(result['passed'])
        self.assertFalse(FakeLease.instances[0].cleanup_arguments['evidence_saved'])

    def test_exception_restores_binding_and_retains_lease(self):
        self.execute.side_effect = RuntimeError('ordinary diagnostic'); FakeLease.deleted = False
        code, result = self.run_wrapper()
        self.assertEqual(code, 1); self.assertFalse(result['passed'])
        self.assertIn('RuntimeError', result['error'])
        self.assertIs(a.previous.BINDING, self.old_binding)

    def test_inner_success_does_not_hide_environment_exit_failure(self):
        @contextmanager
        def broken_exit(lease):
            yield lease
            raise RuntimeError('fixture environment restoration failed')
        with patch.object(FakeLease, 'environment', broken_exit):
            code, result = self.run_wrapper()
        self.assertEqual(code, 1)
        self.assertFalse(result['passed']); self.assertEqual(result['status'], 'failed')
        self.assertTrue(result['outer_failure'])
        self.assertEqual(result['acceptance_exit_code'], 0)
        self.assertEqual(result['launcher_exit_code'], 1)
        self.assertTrue(result['core_acceptance_passed'])
        self.assertTrue(result['scratch_cleanup_complete'])
        self.assertIn('environment restoration failed', result['error'])
        self.assertIs(a.previous.BINDING, self.old_binding)
        execution, = self.home.glob('run-*/execution.json')
        original = json.loads(execution.read_bytes())
        self.assertEqual(original['status'], 'failed')
        self.assertEqual(original['acceptance_exit_code'], 0)
        self.assertTrue(original['outer_failure'])

    def test_binding_failure_never_constructs_D_directory(self):
        with patch.object(a, 'check_binding', side_effect=ValueError('identity changed')):
            code, result = self.run_wrapper()
        self.assertEqual(code, 1); self.assertFalse(result['passed'])
        self.lease.assert_not_called(); self.execute.assert_not_called()


class ObserverTests(unittest.TestCase):
    def observe(self, children=(), rows=(), error=None):
        lease = SimpleNamespace(path=Path('D:/SecurityRuns/work/run-owned'))
        with patch.object(a.psutil, 'Process', return_value=SimpleNamespace(children=lambda recursive:list(children))), \
             patch.object(a.psutil, 'process_iter', side_effect=error, return_value=rows), \
             patch.object(a.threading, 'enumerate', return_value=[]):
            return a.process_observer(100.0, {1}, set())(lease)

    def test_closed_scan_released(self):
        self.assertTrue(self.observe()['released'])

    def test_live_child_retained(self):
        child = SimpleNamespace(pid=77, is_running=lambda:True)
        self.assertFalse(self.observe(children=[child])['released'])

    def test_live_scratch_path_retained(self):
        row = SimpleNamespace(info={'pid':88,'create_time':101.0,'cmdline':['edge','--user-data-dir=D:/SecurityRuns/work/run-owned/tmp']})
        self.assertFalse(self.observe(rows=[row])['released'])

    def test_new_process_unreadable_is_unknown(self):
        # 保留“真实归属候选不可读=>unknown”断言；补实际owned-parent依据，不用无关系统PID。
        row = SimpleNamespace(info={'pid':88,'ppid':os.getpid(),'create_time':101.0,'cmdline':None})
        self.assertTrue(self.observe(rows=[row])['unknown'])

    def test_scan_error_is_unknown(self):
        self.assertTrue(self.observe(error=PermissionError('not readable'))['unknown'])

    def test_unrelated_new_system_process_unreadable_does_not_block(self):
        row = SimpleNamespace(info={'pid':88,'ppid':4,'create_time':101.0,'cmdline':None})
        result = self.observe(rows=[row])
        self.assertTrue(result['released']); self.assertFalse(result['unknown'])
        self.assertEqual(result['ignored'][0]['reason'], 'unrelated_unreadable_no_owner_evidence')
        self.assertEqual(result['ignored'][0]['association'], 'none')

    def test_unrelated_process_exit_does_not_stop_later_path_match(self):
        class Gone:
            pid = 90
            @property
            def info(self): raise a.psutil.NoSuchProcess(self.pid)
        row = SimpleNamespace(info={'pid':88,'ppid':4,'create_time':101.0,
            'cmdline':['edge','--user-data-dir=D:/SecurityRuns/work/run-owned/tmp']})
        result = self.observe(rows=[Gone(), row])
        self.assertFalse(result['released']); self.assertFalse(result['unknown'])
        self.assertEqual(result['owned_live'][0]['pid'], 88)
        self.assertEqual(result['ignored'][0]['reason'], 'process_exited_during_observation')

    def test_unrelated_process_exit_alone_is_not_unknown(self):
        class Gone:
            pid = 90
            @property
            def info(self): raise a.psutil.NoSuchProcess(self.pid)
        result = self.observe(rows=[Gone()])
        self.assertTrue(result['released']); self.assertFalse(result['unknown'])

    def test_unrelated_metadata_access_denied_keeps_ignore_basis(self):
        class Unreadable:
            pid = 90
            @property
            def info(self): raise a.psutil.AccessDenied(self.pid)
        result = self.observe(rows=[Unreadable()])
        self.assertTrue(result['released'])
        self.assertEqual(result['ignored'][0]['reason'], 'unrelated_metadata_unreadable_no_owner_evidence')

    def test_actual_descendant_access_denied_still_unknown(self):
        child = SimpleNamespace(pid=90, is_running=lambda:True)
        class Unreadable:
            pid = 90
            @property
            def info(self): raise a.psutil.AccessDenied(self.pid)
        result = self.observe(children=[child], rows=[Unreadable()])
        self.assertFalse(result['released']); self.assertTrue(result['unknown'])
        self.assertEqual(result['diagnostics'][0]['association'], 'actual_descendant')

    def test_owned_parent_readable_nonpath_process_still_live(self):
        row = SimpleNamespace(info={'pid':88,'ppid':os.getpid(),'create_time':101.0,'cmdline':['node']})
        result = self.observe(rows=[row])
        self.assertFalse(result['released'])
        self.assertEqual(result['owned_live'][0]['association'], 'owned_parent')

    def test_baseline_pid_cannot_exempt_exact_lease_path(self):
        row = SimpleNamespace(info={'pid':1,'ppid':4,'create_time':50.0,
            'cmdline':['edge','--user-data-dir=D:/SecurityRuns/work/run-owned/tmp']})
        result = self.observe(rows=[row])
        self.assertFalse(result['released'])
        self.assertEqual(result['owned_live'][0]['association'], 'exact_lease_path')

    def test_similar_lease_prefix_is_not_exact_path(self):
        row = SimpleNamespace(info={'pid':88,'ppid':4,'create_time':101.0,
            'cmdline':['edge','--user-data-dir=D:/SecurityRuns/work/run-owned-neighbor/tmp']})
        result = self.observe(rows=[row])
        self.assertTrue(result['released'])

    def test_root_child_enumeration_error_still_unknown(self):
        lease = SimpleNamespace(path=Path('D:/SecurityRuns/work/run-owned'))
        def broken(recursive): raise PermissionError('owned root inaccessible')
        with patch.object(a.psutil, 'Process', return_value=SimpleNamespace(children=broken)), \
             patch.object(a.psutil, 'process_iter', return_value=[]), \
             patch.object(a.threading, 'enumerate', return_value=[]):
            result = a.process_observer(100.0, {1}, set())(lease)
        self.assertTrue(result['unknown'])
        self.assertEqual(result['diagnostics'][0]['reason'], 'owned_children_enumeration_failed')

    def test_no_unrelated_full_command_saved(self):
        row = SimpleNamespace(info={'pid':88,'ppid':4,'create_time':101.0,
            'cmdline':['service','--secret=must-not-be-recorded']})
        result = self.observe(rows=[row])
        self.assertTrue(result['released'])
        self.assertNotIn('must-not-be-recorded', json.dumps(result))


if __name__ == '__main__': unittest.main(verbosity=2)
