"""协调层纯正负例：只用良性临时字节与替身，不派发原生分析或Docker。"""
from contextlib import ExitStack, nullcontext, redirect_stdout
from copy import deepcopy
import hashlib
import io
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
from verification.d141 import acceptance as a, runner as r


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value if type(value) is bytes else r.encoded(value))


class TemporaryWorkspace(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d141-coordination-pure-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / 'runtime/d141'
        self.home.mkdir(parents=True)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        for module in (r, a):
            self.stack.enter_context(patch.object(module, 'ROOT', self.root))
            self.stack.enter_context(patch.object(module, 'HOME', self.home))


class ScopeAndBudgetChecks(TemporaryWorkspace):
    def test_budget_is_new_180_including_40_cleanup(self):
        self.assertEqual(r.BUDGET['docker_commands_maximum'], 180)
        self.assertEqual(r.BUDGET['cleanup_reserve'], 40)
        self.assertEqual(r.BUDGET['wall_seconds_maximum'], 10800)

    def test_original_resource_gates_unchanged(self):
        self.assertEqual(r.BUDGET['host_minimum_bytes'], 4 * 1024**3)
        self.assertEqual(r.BUDGET['file_deadline_ms'], 5000)
        self.assertEqual(r.BUDGET['C_reserve_bytes'], 2 * 1024**3)
        self.assertEqual(r.BUDGET['D_reserve_bytes'], 2 * 1024**3)

    def test_revision_and_pack_explicit(self):
        self.assertEqual(r.REVISION, 'e0014-i3')
        self.assertEqual(r.PACK, 'e-development-mechanisms/0.2.2-rc1')

    def test_counter_does_not_borrow_old_53(self):
        for i in range(53):
            write(self.root / ('runtime/d140/run-old/health/management/%d.intent.json' % i), {})
        write(self.home / 'models/run-new/health/management/a.intent.json', {})
        write(self.home / 'unknown/management/orphan.intent.json', {})
        self.assertEqual(r.count(), 2)

    def test_regression_uses_targeted_canonical_home(self):
        self.assertEqual(r.canonical_phase('regression'), 'targeted')
        self.assertEqual(r.canonical_phase('targeted'), 'targeted')
        self.assertEqual(r.canonical_phase('models'), 'models')

    def test_unknown_phase_has_no_fallback(self):
        with self.assertRaisesRegex(ValueError, 'D141_PHASE'):
            r.canonical_phase('unapproved')

    def test_reference_verifies_actual_byte_identity(self):
        path = self.home / 'benign.txt'; write(path, b'benign')
        identity = r.ref(path)
        self.assertEqual(r.read_ref(identity), b'benign')
        write(path, b'change')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            r.read_ref(identity)

    def test_reference_boolean_length_rejected(self):
        with self.assertRaisesRegex(ValueError, 'REFERENCE'):
            r.read_ref({'path': 'x', 'bytes': True, 'sha256': 'a' * 64})

    def test_duplicate_json_keys_and_nonfinite_rejected(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                r.document(raw)

    def test_target_ids_are_original_three_without_label_rewrite(self):
        self.assertEqual(r.TARGET_CASE_IDS, ('bf-sql-query', 'dvna-command', 'dvna-raw-sql'))

    def test_wall_ledger_counts_prior_launch_only(self):
        old = self.home / 'run-20261107-140000-abcdef'
        write(old / 'wall-accounting.json', {'schema': 'd141-wall-accounting/1', 'seconds': 21.5})
        (self.home / 'run-readiness-synthetic').mkdir()
        self.assertEqual(a.wall_spent(self.home / 'run-current'), 21.5)

    def test_missing_prior_wall_accounting_cannot_reset_budget(self):
        (self.home / 'run-20261107-140000-abcdef').mkdir()
        with self.assertRaisesRegex(ValueError, 'PRIOR_LAUNCH_WALL_UNKNOWN'):
            a.wall_spent(self.home / 'run-current')

    def test_wall_boolean_seconds_rejected(self):
        write(self.home / 'run-20261107-140000-abcdef/wall-accounting.json',
              {'schema': 'd141-wall-accounting/1', 'seconds': True})
        with self.assertRaisesRegex(ValueError, 'WALL_ACCOUNTING'):
            a.wall_spent(self.home / 'run-current')


class BindingChecks(TemporaryWorkspace):
    def fixture(self):
        plan = self.home / 'phase-plan.json'; write(plan, {})
        launcher = b'python acceptance.py --binding-sha256 ' + b'0' * 64 + b'\r\n'
        binding = {'schema': 'd141-targeted-regression-binding/1', 'version': r.VERSION,
                   'files': [], 'inputs': [r.ref(plan)],
                   'launcher_masked_sha256': hashlib.sha256(launcher).hexdigest()}
        path = self.home / 'actual-binding.json'; write(path, binding)
        digest = r.sha(path)
        write(self.root / 'Run-Semantic-Acceptance.cmd', launcher.replace(b'0' * 64, digest.encode()))
        return binding, digest

    def test_actual_binding_and_masked_entry_valid(self):
        binding, digest = self.fixture()
        self.assertEqual(a.verify_binding(digest), binding)

    def test_changed_entry_rejected(self):
        _, digest = self.fixture()
        with (self.root / 'Run-Semantic-Acceptance.cmd').open('ab') as stream:
            stream.write(b'echo changed')
        with self.assertRaisesRegex(ValueError, 'LAUNCHER_CHANGED'):
            a.verify_binding(digest)

    def test_changed_bound_plan_rejected(self):
        _, digest = self.fixture(); write(self.home / 'phase-plan.json', {'changed': True})
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            a.verify_binding(digest)

    def test_binding_own_sha_mismatch_rejected(self):
        self.fixture()
        with self.assertRaisesRegex(ValueError, 'BINDING_CHANGED'):
            a.verify_binding('f' * 64)


class PlanChecks(TemporaryWorkspace):
    def setUp(self):
        super().setUp()
        before_model = {'projects': [{'name': 'python'}, {'name': 'javascript'}], 'expected_case_count': 20,
                        'budget': {}, 'method_ref': {'old': True}, 'primary_revision': 'e0013-i3'}
        before_real = {'projects': [{'name': 'breakableflask'}, {'name': 'dvna'}],
                       'unchanged_expected': ['positive', 'normal'], 'budget': {},
                       'method_ref': {'old': True}, 'primary_revision': 'e0013-i3'}
        old_refs = {}
        for key, path, value in (('original_model_scope', 'runtime/d140/models/evaluation-scope.json', before_model),
                                 ('original_regression_scope', 'runtime/d140/evaluation-scope.json', before_real)):
            write(self.root / path, value); old_refs[key] = r.ref(self.root / path)
        self.stack.enter_context(patch.object(r, 'ORIGINAL_SCOPES', old_refs))
        self.plan = {'schema': 'd141-targeted-regression-plan/1', 'version': r.VERSION,
                     'revision': r.REVISION, 'rule_pack': r.PACK, 'budget': deepcopy(r.BUDGET),
                     'target_case_ids': list(r.TARGET_CASE_IDS), **old_refs, 'scopes': {}}
        for name in r.PHASES:
            value = deepcopy(before_real if name in ('targeted', 'regression') else before_model)
            value.update(budget=deepcopy(r.BUDGET), method_ref={'new': True}, primary_revision=r.REVISION)
            write(r.scope_path(name), value)
            self.plan['scopes'][name] = r.ref(r.scope_path(name))

    def change_scope(self, name, update):
        value = json.loads(r.scope_path(name).read_bytes()); update(value)
        write(r.scope_path(name), value); self.plan['scopes'][name] = r.ref(r.scope_path(name))

    def test_original_metadata_unchanged_with_explicit_new_method(self):
        self.assertEqual(r.validate_plan(self.plan), self.plan)

    def test_resource_budget_change_rejected(self):
        self.plan['budget']['file_deadline_ms'] = 6000
        with self.assertRaisesRegex(ValueError, 'PLAN_IDENTITY'):
            r.validate_plan(self.plan)

    def test_target_case_selection_not_silently_rewritten(self):
        self.plan['target_case_ids'] = ['bf-command-wrapper']
        with self.assertRaisesRegex(ValueError, 'TARGET_CASES'):
            r.validate_plan(self.plan)

    def test_original_model_count_cannot_be_reduced(self):
        self.change_scope('models', lambda value: value.update(expected_case_count=19))
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_SCOPE_CHANGED'):
            r.validate_plan(self.plan)

    def test_real_original_expected_label_cannot_change(self):
        self.change_scope('regression', lambda value: value.update(unchanged_expected=['normal', 'normal']))
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_SCOPE_CHANGED'):
            r.validate_plan(self.plan)

    def test_targeted_and_full_real_project_scope_must_be_byte_identical(self):
        self.change_scope('targeted', lambda value: value.update(extra='not the same'))
        with self.assertRaisesRegex(ValueError, 'REAL_PROJECT_SCOPE_MUST_MATCH'):
            r.validate_plan(self.plan)

    def test_arbitrary_old_scope_reference_not_accepted(self):
        self.plan['original_model_scope'] = self.plan['scopes']['models']
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_SCOPE_REFERENCE'):
            r.validate_plan(self.plan)

    def test_missing_phase_not_filled_from_other_source(self):
        del self.plan['scopes']['targeted-models']
        with self.assertRaisesRegex(ValueError, 'PLAN_PHASES'):
            r.validate_plan(self.plan)


class CoreChecks(TemporaryWorkspace):
    def setUp(self):
        super().setUp()
        # 良性最小监督器替身，只检查新的加载/规范签名接线，不运行实际源码分析。
        code = (b'class Meter:\n def __init__(self,value): self.deadline=999999999\n'
                b'def validate_scope(value):\n assert len(value["projects"])==2\n'
                b'def project_signature(project,value,install):\n return {"name":project["name"],"revision":REVISION}\n')
        original = self.root / 'tests/verification/d134/runner.py'; write(original, code)
        binding = self.root / 'runtime/d134/actual-binding.json'; write(binding, {'files': [r.ref(original)]})
        self.stack.enter_context(patch.object(r, 'ORIGINAL_BINDING_SHA256', r.sha(binding)))
        value = {'projects': [{'name': 'one'}, {'name': 'two'}], 'budget': deepcopy(r.BUDGET),
                 'data_use': 'development_regression'}
        for name in r.PHASES:
            write(r.scope_path(name), value)

    def test_targeted_regression_share_home_and_signature(self):
        target, scope = r.core(r.scope_path('targeted'))
        regression, other = r.core(r.scope_path('regression'))
        self.assertEqual(target.HOME, regression.HOME)
        self.assertEqual(target.project_signature(scope['projects'][0], scope, {}),
                         regression.project_signature(other['projects'][0], other, {}))

    def test_original_validator_still_called(self):
        module, scope = r.core(r.scope_path('models'))
        scope['projects'] = []
        with self.assertRaisesRegex(ValueError, 'SCOPE_CHANGED'):
            module.validate_scope(scope)

    def test_original_supervisor_preimage_changed_rejected(self):
        write(self.root / 'tests/verification/d134/runner.py', b'changed')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            r.core(r.scope_path('models'))

    def test_core_rejects_phase_scope_mutation_between_real_views(self):
        with r.scope_path('regression').open('ab') as stream:
            stream.write(b' ')
        with self.assertRaisesRegex(ValueError, 'REAL_PROJECT_SCOPE_MUST_MATCH'):
            r.core(r.scope_path('targeted'))


class PhaseChecks(TemporaryWorkspace):
    def setUp(self):
        super().setUp()
        self.stack.enter_context(patch.object(a, 'verify_binding', return_value={}))
        self.scope = {'projects': [{'name': 'one'}, {'name': 'two'}]}
        self.install = {'revision': r.REVISION, 'rule_pack': r.PACK}
        self.rows = [{'name': name, 'task_id': name, 'passed': True, 'completed': True,
                      'reused': False} for name in ('one', 'two')]
        self.module = SimpleNamespace(HOME=self.home / 'targeted', validate_scope=Mock(),
            checked_method=Mock(return_value=(self.install, None, None, None)),
            run=Mock(return_value={'passed': True, 'resources_released': True, 'projects': self.rows}),
            prior_project=Mock(side_effect=lambda project, *_: {**next(row for row in self.rows if row['name'] == project['name']), 'reused': True}))
        self.module.HOME.mkdir()
        for name in r.PHASES:
            write(r.scope_path(name), {'synthetic': name})
        self.stack.enter_context(patch.object(r, 'core', return_value=(self.module, self.scope)))
        self.checker = self.stack.enter_context(patch.object(a, 'phase_checks', return_value={'passed': True, 'cases': []}))

    def invoke(self, name):
        return a.phase(name, {}, 'a' * 64, deadline=time.monotonic() + 60)

    def test_new_phase_dispatched_once(self):
        result = self.invoke('targeted')
        self.assertEqual(result['newly_executed'], 2)
        self.module.run.assert_called_once()

    def test_completed_phase_strictly_reuses_without_dispatch(self):
        self.invoke('targeted'); result = self.invoke('targeted')
        self.assertTrue(result['reused']); self.assertEqual(result['newly_executed'], 0)
        self.module.run.assert_called_once()
        self.assertEqual(self.module.prior_project.call_count, 2)

    def test_completed_phase_recomputes_checks_not_saved_pass_boolean(self):
        self.invoke('targeted'); self.checker.return_value = {'passed': False, 'cases': []}
        with self.assertRaisesRegex(ValueError, 'COMPLETED_CHECKS_CHANGED'):
            self.invoke('targeted')

    def test_failed_phase_no_same_identity_automatic_retry(self):
        self.checker.return_value = {'passed': False, 'cases': []}
        with self.assertRaisesRegex(ValueError, 'CANDIDATE_EXPECTATIONS_NOT_MET'):
            self.invoke('targeted')
        with self.assertRaisesRegex(ValueError, 'NO_AUTO_RETRY'):
            self.invoke('targeted')
        self.module.run.assert_called_once()

    def test_approved_changed_binding_does_not_reuse_old_completed_slot(self):
        self.invoke('targeted')
        result = a.phase('targeted', {}, 'b' * 64, deadline=time.monotonic() + 60)
        self.assertFalse(result['reused'])
        self.assertEqual(self.module.run.call_count, 2)
        self.assertTrue((a.phase_state('targeted', 'a' * 64) / 'completed.json').exists())
        self.assertTrue((a.phase_state('targeted', 'b' * 64) / 'completed.json').exists())

    def test_regression_cannot_dispatch_missing_targeted_project(self):
        self.module.prior_project.side_effect = None; self.module.prior_project.return_value = None
        with self.assertRaisesRegex(ValueError, 'EXACT_SUCCESSFUL_PROJECTS_REQUIRED'):
            self.invoke('regression')
        self.module.run.assert_not_called()
        self.assertFalse((a.phase_state('regression') / 'attempt.json').exists())

    def test_expired_deadline_rejects_before_dispatch(self):
        with self.assertRaisesRegex(ValueError, 'WALL_BUDGET_EXHAUSTED'):
            a.phase('models', {}, 'a' * 64, deadline=time.monotonic() - 1)
        self.module.run.assert_not_called()


class ModeChecks(TemporaryWorkspace):
    def test_all_orders_new_models_then_three_then_original_group(self):
        calls = []
        with patch.object(a, 'phase', side_effect=lambda name, *_args, **_kw: calls.append(name) or {'phase': name}):
            a.execute_mode('all', {}, 'a' * 64, deadline=1)
        self.assertEqual(calls, ['targeted-models', 'targeted', 'models', 'regression'])

    def test_targeted_does_not_enter_original_full_group(self):
        with patch.object(a, 'phase', return_value={}) as operation:
            a.execute_mode('targeted', {}, 'a' * 64, deadline=1)
        self.assertEqual([c.args[0] for c in operation.call_args_list], ['targeted-models', 'targeted'])

    def test_regression_cannot_bypass_targeted_seal(self):
        with patch.object(a, 'phase') as operation, self.assertRaisesRegex(ValueError, 'TARGETED_PREREQUISITE'):
            a.execute_mode('regression', {}, 'a' * 64, deadline=1)
        operation.assert_not_called()

    def test_first_difference_stops_later_group_but_preserves_progress(self):
        progress = []
        with patch.object(a, 'phase', side_effect=[{'phase': 'targeted-models'}, ValueError('three missing')]):
            with self.assertRaises(ValueError):
                a.execute_mode('all', {}, 'a' * 64, deadline=1, progress=progress)
        self.assertEqual(progress, [{'phase': 'targeted-models'}])

    def test_unknown_mode_has_no_fallback(self):
        with self.assertRaisesRegex(ValueError, 'D141_MODE'):
            a.execute_mode('other', {}, 'a' * 64, deadline=1)


class FinalizationChecks(TemporaryWorkspace):
    def setUp(self):
        super().setUp()
        self.lease = SimpleNamespace(run_id='run-' + 'a' * 32, path=self.root / 'scratch',
            environment=lambda: nullcontext(), cleanup=Mock(return_value={'deleted': True}))
        for module, name, value in ((a, 'launcher_lock', lambda: nullcontext()),
                                   (a, 'verify_binding', Mock(return_value={})),
                                   (a, 'load_plan', Mock(return_value={})),
                                   (a, 'wall_spent', Mock(return_value=0)),
                                   (a, 'resource_gate', Mock(return_value={'blockers': []})),
                                   (r, 'released', Mock(return_value=True)),
                                   (r, 'count', Mock(return_value=0)),
                                   (a, 'ScratchLease', Mock(return_value=self.lease)),
                                   (a, 'process_observer', Mock(return_value=None))):
            self.stack.enter_context(patch.object(module, name, value))
        self.execute = self.stack.enter_context(patch.object(a, 'execute_mode', return_value=[]))
        self.save = self.stack.enter_context(patch.object(a, 'save_diagnostics', return_value=True))

    def run_and_read(self):
        with redirect_stdout(io.StringIO()):
            code = a.run('all', 'a' * 64)
        paths = list(self.home.glob('run-*/result.json'))
        return code, json.loads(paths[0].read_bytes())

    def test_success_requires_real_closure_and_saved_evidence(self):
        code, result = self.run_and_read()
        self.assertEqual(code, 0); self.assertTrue(result['passed'])
        self.assertEqual(result['D140_Docker_audit_only_not_reset'], 53)

    def test_failed_candidate_does_not_claim_evidence_unsaved(self):
        self.execute.side_effect = ValueError('three original candidate points missing')
        code, result = self.run_and_read()
        self.assertEqual(code, 1); self.assertFalse(result['passed'])
        self.assertEqual(result['primary_status'], 'failed')
        self.assertIn('three original', result['error'])
        self.assertTrue(result['evidence_saved'])
        self.lease.cleanup.assert_called_once_with(resources_released=True, evidence_saved=True)

    def test_cleanup_hold_does_not_mask_primary_failure(self):
        self.execute.side_effect = ValueError('original mismatch')
        self.lease.cleanup.return_value = {'deleted': False, 'state': 'retained'}
        _, result = self.run_and_read()
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(result['error'], 'original mismatch')
        self.assertEqual(result['scratch_cleanup']['state'], 'retained')

    def test_success_with_cleanup_hold_is_not_pass(self):
        self.lease.cleanup.return_value = {'deleted': False}
        code, result = self.run_and_read()
        self.assertEqual(code, 3); self.assertFalse(result['passed'])
        self.assertTrue(result['primary_passed'])
        self.assertEqual(result['status'], 'primary_passed_closure_pending')

    def test_saving_failure_retains_scratch_and_primary_reason(self):
        self.execute.side_effect = ValueError('candidate mismatch')
        self.save.side_effect = OSError('synthetic disk write refused')
        _, result = self.run_and_read()
        self.assertEqual(result['error'], 'candidate mismatch')
        self.assertFalse(result['evidence_saved'])
        self.lease.cleanup.assert_called_once_with(resources_released=True, evidence_saved=False)

    def test_unknown_resource_blocks_deletion_and_pass(self):
        r.released.side_effect = [True, False]
        self.lease.cleanup.return_value = {'deleted': False}
        code, result = self.run_and_read()
        self.assertEqual(code, 3); self.assertFalse(result['resources_released'])
        self.lease.cleanup.assert_called_once_with(resources_released=False, evidence_saved=True)

    def test_final_write_failure_uses_new_emergency_original(self):
        original = r.put
        def save(path, value):
            if Path(path).name == 'result.json':
                raise OSError('synthetic final write failure')
            return original(path, value)
        with patch.object(r, 'put', side_effect=save), redirect_stdout(io.StringIO()):
            code = a.run('all', 'a' * 64)
        result = json.loads(next(self.home.glob('run-*/emergency-result.json')).read_bytes())
        self.assertEqual(code, 3); self.assertFalse(result['passed'])
        self.assertEqual(result['launcher_exit_code'], 3)

    def test_primary_error_saved_when_budget_readback_fails(self):
        self.execute.side_effect = ValueError('primary unchanged')
        r.count.side_effect = OSError('counter unreadable')
        _, result = self.run_and_read()
        self.assertEqual(result['error'], 'primary unchanged')
        self.assertIn('counter unreadable', result['budget_readback_error'])


class SourceIdentityChecks(unittest.TestCase):
    def test_worker_only_two_declared_identity_replacements(self):
        old = (ROOT / 'tools/native_i3_v2/worker.py').read_bytes()
        expected = old.replace(b'e-development-mechanisms/0.2.1-rc1', b'e-development-mechanisms/0.2.2-rc1').replace(
            b'tools/native_i3_v2/worker.py', b'tools/native_i3_v3/worker.py')
        self.assertEqual((ROOT / 'tools/native_i3_v3/worker.py').read_bytes(), expected)

    def test_composer_preserves_parent_archive_member_checks(self):
        old = (ROOT / 'tools/native_i3_v2/compose.py').read_bytes()
        expected = old.replace(b'e-development-mechanisms/0.2.1-rc1', b'e-development-mechanisms/0.2.2-rc1').replace(
            b'tools/native_i3_v2/worker.py', b'tools/native_i3_v3/worker.py').replace(b'e0013-i3', b'e0014-i3').replace(
            b'D140_', b'D141_').replace(b'd140-new-pack-composition/1', b'd141-new-pack-composition/1')
        self.assertEqual((ROOT / 'tools/native_i3_v3/compose.py').read_bytes(), expected)


class DiagnosticArchiveChecks(TemporaryWorkspace):
    def setUp(self):
        super().setUp()
        self.out = self.home / 'run-20261107-140000-abcdef'
        self.out.mkdir()
        self.scratch = self.root / 'temporary-lease'
        write(self.scratch / 'tmp/benign.log', b'benign diagnostic bytes\n')
        self.lease = SimpleNamespace(path=self.scratch, run_id='synthetic-lease', validate=Mock())

    def test_failed_run_preserves_actual_temp_bytes_before_cleanup_permission(self):
        self.assertTrue(a.save_diagnostics(self.out, {'primary_status': 'failed', 'error': 'old mismatch'}, self.lease))
        import zipfile
        with zipfile.ZipFile(self.out / 'scratch-diagnostics.zip') as archive:
            self.assertEqual(archive.read('tmp/benign.log'), b'benign diagnostic bytes\n')
        self.assertTrue((self.scratch / 'tmp/benign.log').exists())
        index = json.loads((self.out / 'evidence-index.json').read_bytes())
        self.assertEqual(index['primary_status'], 'failed')
        for item in index['files']:
            r.read_ref(item)

    def test_diagnostic_limit_holds_without_deleting_source(self):
        with patch.object(a, 'MAX_SCRATCH_BYTES', 1), self.assertRaisesRegex(ValueError, 'SCRATCH_DIAGNOSTIC_BYTE_LIMIT'):
            a.save_diagnostics(self.out, {'primary_status': 'failed'}, self.lease)
        self.assertEqual((self.scratch / 'tmp/benign.log').read_bytes(), b'benign diagnostic bytes\n')
        self.assertFalse((self.out / 'scratch-diagnostics.zip').exists())

    def test_archive_create_new_does_not_overwrite_failure_original(self):
        write(self.out / 'scratch-diagnostics.zip', b'old failure original')
        with self.assertRaises(FileExistsError):
            a.save_diagnostics(self.out, {'primary_status': 'failed'}, self.lease)
        self.assertEqual((self.out / 'scratch-diagnostics.zip').read_bytes(), b'old failure original')

    def test_changed_source_during_capture_is_not_saved_proof(self):
        with patch.object(r, 'sha', return_value='0' * 64), self.assertRaisesRegex(ValueError, 'SCRATCH_CHANGED_DURING_CAPTURE'):
            a.save_diagnostics(self.out, {'primary_status': 'failed'}, self.lease)
        self.assertFalse((self.out / 'evidence-index.json').exists())
        self.assertTrue((self.scratch / 'tmp/benign.log').exists())

    def test_no_lease_still_saves_failed_diagnostic_and_index(self):
        a.save_diagnostics(self.out, {'primary_status': 'failed'}, None)
        value = json.loads((self.out / 'diagnostic.json').read_bytes())
        self.assertEqual(value['primary_status'], 'failed')
        self.assertTrue((self.out / 'evidence-index.json').exists())


class ConditionNotesChecks(TemporaryWorkspace):
    def setUp(self):
        super().setUp()
        self.notes_path = self.home / 'synthetic-native-expectation-notes.json'
        self.notes = [
            {'id': 'python-conditional-driver-try-lambda-format',
             'required_gaps': ['initialization_unproven', 'independent_conditions_not_exclusive', 'try_success_required'],
             'not_a_comparator_change': True},
            {'id': 'python-try-unbound-path',
             'required_gaps': ['initialization_unproven', 'try_success_required'], 'not_a_comparator_change': True}]
        self.checks = [{'id': note['id'], 'source_gaps': [{'reason': code} for code in note['required_gaps']],
                        'evidence': [{'pointer': '/project_analysis/gaps/0'}]} for note in self.notes]
        self.model = self.stack.enter_context(patch.object(a, 'model_expectations', return_value=self.checks))

    def invoke(self, notes=None):
        write(self.notes_path, self.notes if notes is None else notes)
        return a.phase_checks('targeted-models', {}, {}, self.home,
                              {'model_condition_notes_ref': r.ref(self.notes_path)})

    def test_two_actual_case_conditions_and_original_reference_preserved(self):
        result = self.invoke()
        self.assertTrue(result['passed']); self.assertEqual(len(result['conditions']), 2)
        for row in result['conditions']:
            self.assertEqual(row['required_gaps'], row['observed_required_gaps'])
            self.assertEqual(row['notes_ref'], r.ref(self.notes_path))
            self.assertEqual(row['evidence'], [{'pointer': '/project_analysis/gaps/0'}])

    def test_exact_code_allows_only_known_call_not_in_map_suffix(self):
        for case in self.checks:
            for gap in case['source_gaps']:
                gap['reason'] += ';call_not_in_map:benign.reference'
        self.assertTrue(self.invoke()['passed'])

    def test_candidate_presence_cannot_replace_missing_source_condition(self):
        self.checks[0]['candidate_observed'] = True
        self.checks[0]['source_gaps'] = []
        with self.assertRaisesRegex(ValueError, 'MODEL_REQUIRED_CONDITION_MISSING'):
            self.invoke()

    def test_global_or_another_case_gap_cannot_fill_case_condition(self):
        missing = self.checks[0]['source_gaps'].pop(1)
        self.checks[0]['global_gaps'] = [missing]
        self.checks[1]['source_gaps'].append(missing)
        with self.assertRaisesRegex(ValueError, 'MODEL_REQUIRED_CONDITION_MISSING'):
            self.invoke()

    def test_nonexact_reason_prefix_is_not_required_code(self):
        self.checks[0]['source_gaps'][0]['reason'] = 'initialization_unproven_extra'
        with self.assertRaisesRegex(ValueError, 'MODEL_REQUIRED_CONDITION_MISSING'):
            self.invoke()

    def test_invalid_notes_contract_and_nonunique_correspondence_rejected(self):
        bad = []
        changed = deepcopy(self.notes); changed[0]['not_a_comparator_change'] = 1; bad.append(changed)
        changed = deepcopy(self.notes); changed[0]['required_gaps'] = []; bad.append(changed)
        changed = deepcopy(self.notes); changed[0]['required_gaps'] = ['same', 'same']; bad.append(changed)
        changed = deepcopy(self.notes); changed[0]['required_gaps'] = [' ']; bad.append(changed)
        changed = deepcopy(self.notes); changed[1]['id'] = changed[0]['id']; bad.append(changed)
        for notes in bad:
            with self.subTest(notes=notes), self.assertRaises(ValueError):
                self.invoke(notes)
        self.checks.append(deepcopy(self.checks[0]))
        with self.assertRaisesRegex(ValueError, 'MODEL_CONDITION_CASE_IDENTITY'):
            self.invoke()

    def test_notes_digest_mismatch_is_rejected(self):
        write(self.notes_path, self.notes); reference = r.ref(self.notes_path)
        write(self.notes_path, [])
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            a.phase_checks('targeted-models', {}, {}, self.home, {'model_condition_notes_ref': reference})

    def test_full_original_twenty_models_do_not_consume_new_notes(self):
        self.model.return_value = [{'id': str(i)} for i in range(20)]
        with patch.object(r, 'read_ref', side_effect=AssertionError('notes must not be read')):
            result = a.phase_checks('models', {}, {}, self.home, {})
        self.assertTrue(result['passed']); self.assertNotIn('conditions', result)


if __name__ == '__main__':
    unittest.main()
