"""接续协调的纯契约：只用良性元数据/mocks，绝不派发native或Docker。"""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d143 import entry as e


class EntryChecks(unittest.TestCase):
    def test_parent_entry_exact_sha_rejects_changed_source_before_compile(self):
        with tempfile.TemporaryDirectory(prefix='d143-parent-pure-') as name:
            path = Path(name) / e.PARENT_ENTRY['path']; path.parent.mkdir(parents=True)
            path.write_bytes(b'raise AssertionError("not run")')
            with self.assertRaisesRegex(ValueError, 'FROZEN_PARENT_ENTRY_CHANGED'):
                e.load_parent(name)

    def test_parent_runtime_keeps_native_identity_budget_and_new_output_namespace(self):
        r, a = e.runtime()
        self.assertEqual(r.HOME, ROOT / 'runtime/d142')
        self.assertEqual(a.HOME, ROOT / 'runtime/d143')
        self.assertEqual(r.VERSION, '0.35.0rc4')
        self.assertEqual(r.BUDGET['docker_commands_maximum'], 720)
        self.assertEqual(r.BUDGET['cleanup_reserve'], 60)
        self.assertEqual(r.BUDGET['host_minimum_bytes'], 4 * 1024**3)
        self.assertEqual(r.BUDGET['file_deadline_ms'], 5000)

    def test_launcher_only_accepts_exact_unique_sha_slot(self):
        slot = 'a' * 64; before = b'python --binding ' + slot.encode() + b'\r\n'
        masked = hashlib.sha256(before.replace(slot.encode(), b'0' * 64)).hexdigest()
        self.assertTrue(e.launcher_matches(before, slot, masked))
        self.assertFalse(e.launcher_matches(before + slot.encode(), slot, masked))
        self.assertFalse(e.launcher_matches(before + b'x', slot, masked))

    def test_retained_api_has_no_native_dispatch_path(self):
        _, a = e.runtime()
        with patch.object(a, 'phase', return_value={'passed': True}) as phase, \
             patch.object(a, 'load_plan', return_value={}), patch.object(a, 'resource_gate', side_effect=AssertionError('must not gate')):
            rows = a.strict_retained('a' * 64, deadline=9)
        self.assertEqual(len(rows), 2)
        self.assertEqual([c.args[0] for c in phase.call_args_list], ['targeted', 'mechanisms'])

    def test_existing_wall_is_not_reset_or_accumulated_twice_on_read(self):
        r = SimpleNamespace(read_ref=Mock(return_value=b'{}'), document=Mock(return_value={'seconds':149.76600000006147}))
        value = {'prior_wall_ref': {'path':'bound-wall'}}
        self.assertEqual(e.inherited_wall(r, value), 149.76600000006147)
        self.assertEqual(e.inherited_wall(r, value), 149.76600000006147)


class RevalidationChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d143-retained-pure-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.home = self.root / 'runtime/d143'
        self.parent = e.load_parent(); self.r, _ = self.parent.runtime(ROOT)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(self.r, 'ROOT', self.root))
        self.stack.enter_context(patch.object(self.r, 'HOME', self.root / 'runtime/d142'))
        self.native = SimpleNamespace(validate_scope=Mock(), checked_method=Mock(return_value=({},None,None,None)), run=Mock())
        self.stack.enter_context(patch.object(self.r, 'core', return_value=(self.native, {'projects':[]})))
        self.a = SimpleNamespace(verify_binding=Mock(), _strict_prior=Mock(),
            phase_state=lambda phase, binding: self.home / 'phase-state' / binding / phase,
            phase_checks=Mock(return_value={'passed':True, 'cases':[]}))
        self.cont = {'prior_phases':{}}

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.r.encoded(value))

    def fixture(self, phase='targeted'):
        count = 2 if phase == 'targeted' else 12
        path = self.r.HOME / phase / 'evaluation-scope.json'; self.write(path, {'source':'unchanged'})
        original = {'passed':True,'resources_released':True,'projects':[
            {'name':'project-'+str(i),'task_id':'task-'+str(i),'snapshot_id':'snapshot-'+str(i),
             'directory':str(self.r.HOME/('actual-'+str(i)))} for i in range(count)]}
        if phase == 'mechanisms':
            original.update(case_isolated=True)
        source = self.r.HOME / phase / 'original-execution.json'; self.write(source, original)
        self.cont['prior_phases'][phase] = {'execution_ref':self.r.ref(source)}
        fresh = [{**row,'passed':True,'completed':True,'reused':True} for row in original['projects']]
        self.a._strict_prior.return_value = fresh
        return source, fresh

    def check(self, phase='targeted'):
        return e.revalidated_phase(self.parent,self.r,self.a,phase,{},'b'*64,self.cont,deadline=time.monotonic()+30)

    def test_true_projects_are_revalidated_and_never_run_again(self):
        source,_ = self.fixture(); value = self.check()
        self.assertTrue(value['passed']); self.assertEqual(value['newly_executed'],0)
        self.assertEqual(value['reused_projects'],2)
        self.assertEqual(value['parent_execution_ref'],self.r.ref(source))
        self.native.run.assert_not_called()

    def test_all_twelve_cases_revalidate_original_task_set_and_do_not_rerun(self):
        self.fixture('mechanisms'); value = self.check('mechanisms')
        self.assertEqual(value['reused_projects'],12)
        actual = json.loads(self.r.read_ref(value['execution_ref']))
        self.assertTrue(actual['case_isolated']); self.assertEqual(actual['native_dispatches_this_phase'],0)
        self.native.run.assert_not_called()

    def test_final_eight_only_revalidate_same_two_projects_without_gate_or_run(self):
        source,_=self.fixture('targeted')
        self.write(self.r.HOME/'regression/evaluation-scope.json',{'source':'unchanged'})
        value=self.check('regression')
        self.assertEqual(value['parent_execution_ref'],self.r.ref(source))
        self.assertEqual(value['newly_executed'],0)
        self.assertTrue(value['revalidated_from_originals'])
        self.assertEqual(self.a.phase_checks.call_args.args[0],'regression')
        self.native.run.assert_not_called()

    def test_missing_prior_is_failure_not_fallback_native(self):
        self.fixture(); self.a._strict_prior.side_effect = ValueError('actual ABI missing')
        with self.assertRaisesRegex(ValueError,'actual ABI missing'):
            self.check()
        self.native.run.assert_not_called()

    def test_changed_task_set_cannot_inherit_old_success(self):
        _,fresh = self.fixture(); fresh[0]['task_id']='different-task'
        with self.assertRaisesRegex(ValueError,'EXACT_PRIOR_TASKS_REQUIRED'):
            self.check()
        self.native.run.assert_not_called()

    def test_same_tasks_in_other_directory_or_swapped_name_snapshot_are_refused(self):
        _,fresh=self.fixture(); original=deepcopy(fresh)
        for field in ('directory','name','snapshot_id'):
            with self.subTest(field=field):
                changed=deepcopy(original)
                changed[0][field],changed[1][field]=changed[1][field],changed[0][field]
                self.a._strict_prior.return_value=changed
                with self.assertRaisesRegex(ValueError,'EXACT_PRIOR_TASKS_REQUIRED'):
                    self.check()
        self.native.run.assert_not_called()

    def test_partial_or_nonreused_native_row_is_not_accepted(self):
        _,fresh = self.fixture(); fresh[0]['reused']=False
        with self.assertRaisesRegex(ValueError,'EXACT_PRIOR_TASKS_REQUIRED'):
            self.check()
        self.native.run.assert_not_called()

    def test_typed_check_failure_is_saved_and_not_retried(self):
        self.fixture('mechanisms'); self.a.phase_checks.return_value={'passed':False,'cases':[]}
        with self.assertRaisesRegex(ValueError,'REVALIDATED_EXPECTATIONS_NOT_MET'):
            self.check('mechanisms')
        state=self.a.phase_state('mechanisms','b'*64)
        self.assertTrue((state/'checks.json').is_file()); self.assertFalse((state/'completed.json').exists())
        with self.assertRaisesRegex(ValueError,'NO_UNCHANGED_CHECK_RETRY'):
            self.check('mechanisms')
        self.native.run.assert_not_called()

    def test_completed_revalidation_rechecks_current_originals_and_checks(self):
        self.fixture(); first=self.check(); second=self.check()
        self.assertEqual(first['checks_ref'],second['checks_ref'])
        self.assertEqual(self.a._strict_prior.call_count,2)
        self.assertTrue(self.a.phase_checks.call_args.kwargs['reuse'])
        self.native.run.assert_not_called()

    def test_changed_completed_checks_are_refused_without_rerun(self):
        self.fixture(); first=self.check()
        path=self.root/first['checks_ref']['path']; path.write_bytes(b'{}')
        with self.assertRaises(ValueError):
            self.check()
        self.native.run.assert_not_called()

    def test_new_binding_rejection_happens_before_retained_lookup(self):
        self.fixture(); self.a.verify_binding.side_effect=ValueError('new binding changed')
        with self.assertRaisesRegex(ValueError,'new binding changed'):
            self.check()
        self.a._strict_prior.assert_not_called(); self.native.run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
