"""D140协调层纯工程用例；全部Docker/Scratch/运行原件使用替身，不执行源码检查。"""
from contextlib import ExitStack, nullcontext, redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))

from verification.d140 import acceptance as a, runner as r
from verification.d126 import native
from product_console.security import task_records


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = value if type(value) is bytes else encoded(value)
    path.write_bytes(raw)


class TemporaryHome(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d140-coordination-unit-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / 'runtime/d140'
        self.home.mkdir(parents=True)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(r, 'HOME', self.home))

    def intent(self, relative):
        path = self.home / relative
        write(path, {'synthetic': True})
        return path


class BudgetAndScopeChecks(TemporaryHome):
    def setUp(self):
        super().setUp()
        self.scope = {'budget': deepcopy(r.BUDGET), 'data_use': 'development_regression',
                      'projects': [{'name': 'one'}, {'name': 'two'}]}
        self.scope_path = self.home / 'evaluation-scope.json'
        write(self.scope_path, self.scope)
        write(self.home / 'models/evaluation-scope.json', {**self.scope, 'data_use': 'independent_engine_models'})

    def mocked_core(self, path=None):
        module = SimpleNamespace(validate_scope=Mock(), project_signature=Mock(return_value={'original': True}))
        loader = SimpleNamespace(exec_module=Mock())
        with patch.object(r.importlib.util, 'spec_from_file_location', return_value=SimpleNamespace(loader=loader)), \
                patch.object(r.importlib.util, 'module_from_spec', return_value=module):
            result, scope = r.core(path or self.scope_path)
        return result, scope, loader

    def test_original_memory_and_disk_minima_unchanged(self):
        self.assertEqual(r.BUDGET['host_minimum_bytes'], 4 * 1024**3)
        self.assertEqual(r.BUDGET['C_reserve_bytes'], 2 * 1024**3)
        self.assertEqual(r.BUDGET['D_reserve_bytes'], 2 * 1024**3)

    def test_original_file_deadline_unchanged(self):
        self.assertEqual(r.BUDGET['file_deadline_ms'], 5000)

    def test_new_batch_budget_and_reserve_explicit(self):
        self.assertEqual(r.BUDGET['docker_commands_maximum'], 120)
        self.assertEqual(r.BUDGET['cleanup_reserve'], 40)
        self.assertEqual(r.BUDGET['wall_seconds_maximum'], 7200)

    def test_counter_combines_models_regression_and_prior_attempts(self):
        for relative in ('models/run-native-first/projects/a/management/1.intent.json',
                         'run-native-second/projects/b/management/2.intent.json',
                         'run-older/health/management/3.intent.json'):
            self.intent(relative)
        self.assertEqual(r.count(), 3)

    def test_counter_does_not_reset_unknown_location(self):
        self.intent('unclassified/management/orphan.intent.json')
        self.assertEqual(r.count(), 1)

    def test_counter_excludes_original_D134_audit_only(self):
        for index in range(20):
            write(self.root / ('runtime/d134/run-old/management/%02d.intent.json' % index), {})
        self.intent('run-new/health/management/1.intent.json')
        self.assertEqual(r.count(), 1)

    def test_core_retains_original_validator(self):
        module, scope, loader = self.mocked_core()
        self.assertEqual(module.validate_scope(scope), scope)
        self.assertTrue(loader.exec_module.called)

    def test_core_uses_private_module_and_current_revision(self):
        module, _, _ = self.mocked_core()
        self.assertEqual(module.HOME, self.home)
        self.assertEqual(module.REVISION, 'e0013-i3')
        self.assertIs(module.docker_count, r.count)
        self.assertIs(module.BUDGET, r.BUDGET)

    def test_models_core_uses_models_home_same_counter(self):
        module, _, _ = self.mocked_core(self.home / 'models/evaluation-scope.json')
        self.assertEqual(module.HOME, self.home / 'models')
        self.assertIs(module.docker_count, r.count)

    def test_canonical_key_order_not_a_scope_change(self):
        module, scope, _ = self.mocked_core()
        reordered = dict(reversed(list(scope.items())))
        self.assertEqual(module.validate_scope(reordered), scope)

    def test_changed_frozen_project_refused(self):
        module, scope, _ = self.mocked_core()
        scope['projects'][0]['name'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'SCOPE_CHANGED'):
            module.validate_scope(scope)

    def test_changed_memory_budget_refused(self):
        module, scope, _ = self.mocked_core()
        scope['budget']['host_minimum_bytes'] -= 1
        with self.assertRaisesRegex(ValueError, 'SCOPE_CHANGED'):
            module.validate_scope(scope)

    def test_changed_time_budget_refused(self):
        module, scope, _ = self.mocked_core()
        scope['budget']['file_deadline_ms'] = 5001
        with self.assertRaisesRegex(ValueError, 'SCOPE_CHANGED'):
            module.validate_scope(scope)

    def test_unapproved_data_role_refused(self):
        scope = {**self.scope, 'data_use': 'production'}
        write(self.scope_path, scope)
        module, scope, _ = self.mocked_core()
        with self.assertRaisesRegex(ValueError, 'DATA_USE'):
            module.validate_scope(scope)

    def test_scope_outside_exact_two_locations_refused(self):
        outside = self.home / 'extra/evaluation-scope.json'
        write(outside, self.scope)
        with self.assertRaisesRegex(ValueError, 'SCOPE_LOCATION'):
            r.core(outside)

    def test_wrong_scope_filename_refused(self):
        wrong = self.home / 'other.json'
        write(wrong, self.scope)
        with self.assertRaisesRegex(ValueError, 'SCOPE_LOCATION'):
            r.core(wrong)

    def test_old_binding_identity_refused_before_import(self):
        with patch.object(r, 'sha', return_value='0' * 64), \
                patch.object(r.importlib.util, 'spec_from_file_location') as imported:
            with self.assertRaisesRegex(ValueError, 'ORIGINAL_BINDING_CHANGED'):
                r.core(self.scope_path)
            imported.assert_not_called()

    def test_original_supervisor_identity_refused_before_import(self):
        original_sha = r.sha
        def wrong(path):
            return '0' * 64 if Path(path).name == 'runner.py' else original_sha(path)
        with patch.object(r, 'sha', side_effect=wrong), patch.object(r.importlib.util, 'spec_from_file_location') as imported:
            with self.assertRaisesRegex(ValueError, 'ORIGINAL_SUPERVISOR_CHANGED'):
                r.core(self.scope_path)
            imported.assert_not_called()

    def test_project_signature_binds_coordinator_and_scope(self):
        module, scope, _ = self.mocked_core()
        signature = module.project_signature({}, scope, {})
        self.assertTrue(signature['original'])
        self.assertEqual(signature['coordinator_sha256'], r.sha(Path(r.__file__)))
        self.assertEqual(signature['approved_scope_sha256'], hashlib.sha256(r.encoded(scope)).hexdigest())

    def test_signature_scope_digest_cannot_follow_returned_dict_mutation(self):
        module, scope, _ = self.mocked_core()
        frozen = hashlib.sha256(r.encoded(scope)).hexdigest()
        scope['projects'][0]['name'] = 'changed after freeze'
        # 返回字典供调用方读取，不能借别名把已批准摘要一并改掉。
        self.assertEqual(module.project_signature({}, scope, {})['approved_scope_sha256'], frozen)

    def test_batch_deadline_caps_original_meter(self):
        module, scope = r.core(self.scope_path, deadline=150)
        with patch.object(module.time, 'monotonic', return_value=100):
            self.assertEqual(module.Meter(scope).deadline, 150)

    def test_batch_deadline_cannot_extend_original_meter_deadline(self):
        module, scope = r.core(self.scope_path, deadline=10000)
        with patch.object(module.time, 'monotonic', return_value=100):
            self.assertEqual(module.Meter(scope).deadline, 7300)

    def test_expired_batch_deadline_allows_only_cleanup(self):
        module, scope = r.core(self.scope_path, deadline=150)
        with patch.object(module.time, 'monotonic', return_value=200), \
                patch.object(module, 'docker_count', return_value=0):
            meter = module.Meter(scope)
            with self.assertRaisesRegex(ValueError, 'WALL_DEADLINE'):
                meter.check(['info'])
            meter.check(['container', 'rm', 'a' * 64])

    def test_original_meter_uses_shared_120_and_40_budget(self):
        module, scope = r.core(self.scope_path)
        with patch.object(module, 'docker_count', return_value=80):
            meter = module.Meter(scope)
            with self.assertRaisesRegex(ValueError, 'CLEANUP_RESERVE'):
                meter.check(['info'])
            meter.check(['container', 'rm', 'a' * 64])

    def test_cleanup_ends_at_same_hard_120_cap(self):
        module, scope = r.core(self.scope_path)
        meter = module.Meter(scope)
        with patch.object(module, 'docker_count', return_value=120):
            with self.assertRaisesRegex(ValueError, 'HARD_LIMIT'):
                meter.check(['container', 'rm', 'a' * 64])

    def test_original_meter_rejects_build(self):
        module, scope = r.core(self.scope_path)
        with patch.object(module, 'docker_count', return_value=0):
            with self.assertRaisesRegex(ValueError, 'OPERATION_NOT_ALLOWED'):
                module.Meter(scope).check(['build', '.'])


class ResourceAndBindingChecks(TemporaryHome):
    def setUp(self):
        super().setUp()
        self.stack.enter_context(patch.object(a, 'ROOT', self.root))
        self.stack.enter_context(patch.object(a, 'HOME', self.home))

    def gate(self, *, memory=4 * 1024**3, c=2 * 1024**3, d=2 * 1024**3):
        def disk(path):
            return SimpleNamespace(free=d if path == 'D:/' else c)
        with patch.object(a.psutil, 'disk_usage', side_effect=disk), \
                patch.object(a.psutil, 'virtual_memory', return_value=SimpleNamespace(available=memory)):
            return a.resource_gate()

    def test_exact_original_resource_limits_are_accepted(self):
        gate = self.gate()
        self.assertEqual(gate['blockers'], [])
        self.assertEqual(gate['required']['available_memory_bytes'], 4294967296)

    def test_memory_one_byte_below_is_blocked(self):
        self.assertEqual(self.gate(memory=4 * 1024**3 - 1)['blockers'], ['available_memory_bytes'])

    def test_c_disk_one_byte_below_is_blocked(self):
        self.assertEqual(self.gate(c=2 * 1024**3 - 1)['blockers'], ['C_free_bytes'])

    def test_d_disk_one_byte_below_is_blocked(self):
        self.assertEqual(self.gate(d=2 * 1024**3 - 1)['blockers'], ['D_free_bytes'])

    def binding(self):
        write(self.root / 'member.py', b'benign = 1\n')
        raw = (self.root / 'member.py').read_bytes()
        value = {'version': r.VERSION, 'files': [{'path': 'member.py', 'bytes': len(raw),
                                                 'sha256': hashlib.sha256(raw).hexdigest()}], 'inputs': []}
        write(self.home / 'actual-binding.json', value)
        return value

    def test_actual_binding_exact_members_accepted(self):
        value = self.binding()
        self.assertEqual(a.verify_binding(), value)

    def test_actual_binding_wrong_version_refused(self):
        value = self.binding(); value['version'] = 'wrong'
        write(self.home / 'actual-binding.json', value)
        with self.assertRaisesRegex(ValueError, 'VERSION'):
            a.verify_binding()

    def test_actual_binding_changed_digest_refused(self):
        self.binding(); write(self.root / 'member.py', b'changed= 1\n')
        with self.assertRaisesRegex(ValueError, 'FROZEN_MEMBER_CHANGED'):
            a.verify_binding()

    def test_actual_binding_changed_size_refused(self):
        self.binding(); write(self.root / 'member.py', b'changed size = 11\n')
        with self.assertRaisesRegex(ValueError, 'FROZEN_MEMBER_CHANGED'):
            a.verify_binding()

    def test_actual_binding_missing_member_refused(self):
        self.binding(); (self.root / 'member.py').unlink()
        with self.assertRaises(FileNotFoundError):
            a.verify_binding()

    def test_only_one_existing_daily_cmd_name(self):
        names = {path.name for path in ROOT.glob('*.cmd') if path.name.startswith(('Run-Semantic', 'Run-D90'))}
        self.assertEqual(names, {'Run-Semantic-Acceptance.cmd'})


class ReleaseChecks(TemporaryHome):
    def setUp(self):
        super().setUp()
        self.stack.enter_context(patch.object(native, 'assert_native_resources_released'))
        self.stack.enter_context(patch.object(task_records, 'has_retained_responsibility', return_value=False))
        self.module = SimpleNamespace(release_proof=Mock(return_value={'released': True}), validate_helpers=Mock())
        self.stack.enter_context(patch.object(r, 'core', return_value=(self.module, {})))

    def project(self, home='run-old'):
        directory = self.home / home / 'projects/sample'
        write(directory / 'launch-intent.json', {'synthetic': True})
        write(directory / 'request.json', {'id': 'synthetic'})
        write(directory / 'management/one.intent.json', {'synthetic': True})
        return directory

    def test_no_intents_and_no_old_responsibility_released(self):
        self.assertTrue(r.released())

    def test_project_complete_release_proof_is_required(self):
        self.project()
        self.assertTrue(r.released())
        self.module.release_proof.assert_called_once()

    def test_model_layer_release_proof_is_also_required(self):
        self.project('models/run-model')
        self.assertTrue(r.released())
        self.module.release_proof.assert_called_once()

    def test_project_reported_unreleased_is_not_true(self):
        self.project(); self.module.release_proof.return_value = {'released': False}
        self.assertFalse(r.released())

    def test_project_release_exception_is_not_true(self):
        self.project(); self.module.release_proof.side_effect = ValueError('synthetic unknown')
        self.assertFalse(r.released())

    def test_missing_request_is_not_true(self):
        directory = self.project(); (directory / 'request.json').unlink()
        self.assertFalse(r.released())

    def test_project_orphan_management_intent_is_not_true(self):
        self.intent('run-a/projects/orphan/management/one.intent.json')
        self.assertFalse(r.released())

    def test_unclassified_management_intent_is_not_true(self):
        self.intent('run-a/unclassified/management/one.intent.json')
        self.assertFalse(r.released())

    def test_unclassified_outside_run_management_intent_is_not_true(self):
        self.intent('unclassified/management/one.intent.json')
        self.assertFalse(r.released())

    def test_health_intents_require_helper_validation(self):
        self.intent('models/run-a/health/management/one.intent.json')
        self.assertTrue(r.released())
        self.module.validate_helpers.assert_called_once()

    def test_health_exception_is_not_true(self):
        self.intent('run-a/health/management/one.intent.json')
        self.module.validate_helpers.side_effect = ValueError('synthetic unknown')
        self.assertFalse(r.released())

    def test_retained_platform_responsibility_blocks_release(self):
        with patch.object(task_records, 'has_retained_responsibility', return_value=True):
            self.assertFalse(r.released())

    def test_old_native_exception_never_returns_true(self):
        with patch.object(native, 'assert_native_resources_released', side_effect=ValueError('old responsibility')):
            with self.assertRaises(ValueError):
                r.released()


class AcceptanceHarness(TemporaryHome):
    def setUp(self):
        super().setUp()
        self.stack.enter_context(patch.object(a, 'ROOT', self.root))
        self.stack.enter_context(patch.object(a, 'HOME', self.home))
        self.stack.enter_context(patch.object(a, 'verify_binding', return_value={}))
        self.stack.enter_context(patch.object(a.msvcrt, 'locking'))
        self.stack.enter_context(patch.object(a.psutil, 'pids', return_value=[]))
        self.stack.enter_context(patch.object(a, 'process_observer', return_value=object()))
        self.stack.enter_context(patch.object(a.time, 'strftime', return_value='synthetic-'))
        self.stack.enter_context(patch.object(a.uuid, 'uuid4', return_value=SimpleNamespace(hex='a' * 32)))
        self.put_calls = []
        def put(path, value):
            path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
            self.put_calls.append(path.name)
            with path.open('xb') as stream:
                stream.write(encoded(value))
        self.stack.enter_context(patch.object(a, 'put', side_effect=put))
        self.stack.enter_context(patch.object(a, 'ref', side_effect=self.reference))
        self.release = self.stack.enter_context(patch.object(r, 'released', return_value=True))
        self.counter = self.stack.enter_context(patch.object(r, 'count', return_value=17))
        self.ready = {'actual': {'available_memory_bytes': 4 * 1024**3}, 'required': {}, 'blockers': []}
        self.gate = self.stack.enter_context(patch.object(a, 'resource_gate', return_value=self.ready))
        self.lease = SimpleNamespace(run_id='synthetic-lease', path=self.root / 'scratch')
        self.lease.environment = lambda: nullcontext()
        self.cleanup_calls = []
        def cleanup(**kwargs):
            self.cleanup_calls.append(kwargs)
            self.assertIn('execution.json', self.put_calls)
            return {'deleted': bool(kwargs['resources_released'] and kwargs['evidence_saved']),
                    'resources_released': kwargs['resources_released']}
        self.lease.cleanup = Mock(side_effect=cleanup)
        self.lease_factory = self.stack.enter_context(patch.object(a, 'ScratchLease', return_value=self.lease))
        self.model_scope = {'budget': deepcopy(r.BUDGET), 'expected_case_count': 4,
                            'projects': [self.model_project('model-a'), self.model_project('model-b')]}
        self.regression_scope = {'budget': deepcopy(r.BUDGET), 'workspace': 'synthetic',
                                 'projects': [{'name': 'one'}, {'name': 'two'}]}
        self.modules = {}
        for phase, directory, scope in (('models', self.home / 'models', self.model_scope),
                                         ('regression', self.home, self.regression_scope)):
            module = SimpleNamespace(HOME=directory, run=Mock(side_effect=lambda out, value, phase=phase: self.execution(phase, out, value)))
            self.modules[phase] = module
        def core(path, **kwargs):
            phase = 'models' if Path(path).parent.name == 'models' else 'regression'
            return self.modules[phase], self.model_scope if phase == 'models' else self.regression_scope
        self.core = self.stack.enter_context(patch.object(r, 'core', side_effect=core))
        self.after_reports = {name: self.report(name) for name in ('one', 'two')}
        self.stack.enter_context(patch.object(a.report, 'compare_project', side_effect=lambda directory, project, workspace: deepcopy(self.after_reports[project['name']])))
        self.compare = self.stack.enter_context(patch.object(a, 'compare_report_refs', return_value={
            'schema': 'synthetic-comparison', 'metrics': {'eligible': False, 'precision': None, 'recall': None}}))
        write(self.root / 'runtime/d134/run-20261107-002654-8c9663/result.json',
              {'projects': [{'name': name, 'report': {'path': 'synthetic/' + name, 'bytes': 1, 'sha256': '0' * 64}}
                            for name in ('one', 'two')]})

    @staticmethod
    def model_project(name):
        return {'name': name, 'files': [{'path': 'sample.py', 'sha256': '1' * 64}],
                'model_cases': [{'id': name + '-positive', 'path': 'sample.py', 'rule_id': 'native.sql',
                                 'mechanism': 'synthetic query binding', 'purpose': 'positive',
                                 'case_files': ['sample.py'], 'start_line': 1, 'end_line': 1, 'candidate_expected': True},
                                {'id': name + '-normal', 'path': 'sample.py', 'rule_id': 'native.sql',
                                 'mechanism': 'synthetic query binding', 'purpose': 'normal',
                                 'case_files': ['sample.py'], 'start_line': 2, 'end_line': 2, 'candidate_expected': False}]}

    @staticmethod
    def report(name):
        return {'cases': [{'case_id': name + '-' + str(index), 'expected': 'positive' if index < 2 else 'normal',
                           'candidate_observed': index < 2, 'outcome': 'unknown'} for index in range(4)],
                'metrics': {'eligible': False, 'precision': None, 'recall': None},
                'independent_accuracy_accepted': False}

    def reference(self, path):
        raw = Path(path).read_bytes()
        return {'path': Path(path).relative_to(self.root).as_posix(), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def execution(self, phase, out, scope):
        projects = []
        for project in scope['projects']:
            directory = Path(out) / 'projects' / project['name']
            if phase == 'models':
                write(directory / 'normalized.json', {'observations': [
                    {'id': 'candidate.' + case['id'], 'source': {'path': case['path']},
                     'rule_id': case['rule_id'], 'start': {'line': case['start_line']}}
                    for case in project['model_cases'] if case['candidate_expected'] is True],
                    'file_coverage': [{'path': entry['path'], 'state': 'partial', 'reasons': ['synthetic partial']}
                                      for entry in project['files']],
                    'gaps': ['synthetic global gap'], 'project_analysis': {'gaps': [], 'calls': []}})
            projects.append({'name': project['name'], 'directory': str(directory)})
        return {'passed': True, 'status': 'execution_completed_not_accuracy_verdict',
                'resources_released': True, 'projects': projects}

    def invoke(self):
        with redirect_stdout(io.StringIO()):
            code = a.main()
        path = self.home / 'run-synthetic-aaaaaa/result.json'
        return code, json.loads(path.read_bytes())

    def model_execution(self):
        return self.execution('models', self.home / 'synthetic-model-output', self.model_scope)

    def test_all_eight_observations_match_but_formal_unknown_stays_separate(self):
        code, result = self.invoke()
        self.assertEqual(code, 0)
        self.assertTrue(result['passed'])
        self.assertEqual(result['candidate_observation_matches'], 8)
        self.assertEqual(result['original_reference_units'], 8)
        self.assertFalse(result['independent_accuracy_accepted'])
        original = json.loads((self.home / 'run-synthetic-aaaaaa/original-expectation-observations.json').read_bytes())
        self.assertEqual({row['formal_outcome'] for row in original}, {'unknown'})
        self.assertEqual(result['status'], 'candidate_expectations_matched_formal_verdict_separate')

    def test_stage_order_and_both_scopes_preserved(self):
        _, result = self.invoke()
        self.assertEqual([row['phase'] for row in result['stages']], ['models', 'regression'])
        paths = [call.args[0] for call in self.core.call_args_list]
        self.assertEqual(paths, [self.home / 'models/evaluation-scope.json', self.home / 'evaluation-scope.json'])

    def test_two_phases_share_one_wall_deadline_not_two_budgets(self):
        with patch.object(a.time, 'monotonic', return_value=100):
            code, _ = self.invoke()
        self.assertEqual(code, 0)
        deadlines = [call.kwargs['deadline'] for call in self.core.call_args_list]
        self.assertEqual(deadlines, [7300, 7300])

    def test_old_D134_twenty_is_audit_only(self):
        _, result = self.invoke()
        self.assertEqual(result['Docker_commands_D140_cumulative'], 17)
        self.assertEqual(result['D134_prior_Docker_audit_only_not_reset'], 20)

    def test_no_target_or_model_or_production_admission(self):
        _, result = self.invoke()
        self.assertEqual(result['target_starts'], 0)
        self.assertEqual(result['model_calls'], 0)
        self.assertFalse(result['production_admission'])

    def test_resource_blocked_never_dispatches_core_or_scratch(self):
        self.gate.return_value = {'blockers': ['C_free_bytes']}
        code, result = self.invoke()
        self.assertEqual(code, 2)
        self.assertEqual(result['status'], 'blocked_resource')
        self.core.assert_not_called(); self.lease_factory.assert_not_called()

    def test_memory_wait_is_bounded_and_never_dispatches_when_still_low(self):
        self.gate.return_value = {'actual': {'available_memory_bytes': 3 * 1024**3}, 'blockers': ['available_memory_bytes']}
        with patch.object(a.time, 'monotonic', side_effect=[0, 301]), patch.object(a.time, 'sleep') as sleep:
            code, result = self.invoke()
        self.assertEqual(code, 2); self.assertFalse(result['passed'])
        self.core.assert_not_called(); sleep.assert_not_called()

    def test_only_memory_waits_then_continues_at_original_gate(self):
        self.gate.side_effect = [{'actual': {'available_memory_bytes': 3 * 1024**3}, 'blockers': ['available_memory_bytes']}, self.ready]
        with patch.object(a.time, 'monotonic', side_effect=[0, 1, 2]), patch.object(a.time, 'sleep') as sleep:
            code, _ = self.invoke()
        self.assertEqual(code, 0); sleep.assert_called_once_with(5)

    def test_memory_and_disk_block_together_do_not_wait_or_dispatch(self):
        self.gate.return_value = {'blockers': ['C_free_bytes', 'available_memory_bytes']}
        with patch.object(a.time, 'sleep') as sleep:
            code, _ = self.invoke()
        self.assertEqual(code, 2); sleep.assert_not_called(); self.core.assert_not_called()

    def test_actual_binding_failure_prevents_dispatch(self):
        with patch.object(a, 'verify_binding', side_effect=ValueError('synthetic binding changed')):
            code, result = self.invoke()
        self.assertEqual(code, 1); self.assertFalse(result['passed']); self.core.assert_not_called()

    def test_retained_responsibility_prevents_dispatch(self):
        self.release.side_effect = [False, False]
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertFalse(result['resources_released'])
        self.core.assert_not_called()

    def test_model_stage_failure_stops_before_regression(self):
        self.modules['models'].run.return_value = None
        self.modules['models'].run.side_effect = lambda *_: {'passed': False, 'status': 'failed', 'resources_released': True, 'projects': []}
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertFalse(result['passed'])
        self.modules['regression'].run.assert_not_called()

    def test_model_positive_missing_stops_before_regression(self):
        original = self.execution
        def missing(phase, out, scope):
            execution = original(phase, out, scope)
            if phase == 'models':
                path = Path(execution['projects'][0]['directory']) / 'normalized.json'
                normalized = json.loads(path.read_bytes()); normalized['observations'] = []; write(path, normalized)
            return execution
        self.execution = missing
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertIn('MODEL_EXPECTATION', result['error'])
        self.modules['regression'].run.assert_not_called()

    def test_eight_count_cannot_hide_one_observation_mismatch(self):
        self.after_reports['one']['cases'][0]['candidate_observed'] = False
        code, result = self.invoke()
        self.assertEqual(code, 1); self.assertFalse(result['passed'])
        self.assertEqual(result['candidate_observation_matches'], 7)

    def test_model_projects_must_be_complete_and_unique(self):
        execution = self.model_execution(); execution['projects'][1] = execution['projects'][0]
        with self.assertRaisesRegex(ValueError, 'MODEL_PROJECT_SET'):
            a.model_expectations(execution, self.model_scope)

    def test_model_project_cannot_be_omitted(self):
        execution = self.model_execution(); execution['projects'].pop()
        with self.assertRaisesRegex(ValueError, 'MODEL_PROJECT_SET'):
            a.model_expectations(execution, self.model_scope)

    def test_empty_model_group_is_not_vacuous_success(self):
        execution = self.model_execution(); self.model_scope['projects'][0]['model_cases'] = []
        with self.assertRaisesRegex(ValueError, 'EMPTY_MODEL_GROUP'):
            a.model_expectations(execution, self.model_scope)

    def test_model_case_identity_must_be_unique(self):
        execution = self.model_execution()
        self.model_scope['projects'][1]['model_cases'][0]['id'] = self.model_scope['projects'][0]['model_cases'][0]['id']
        with self.assertRaisesRegex(ValueError, 'MODEL_CASE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_model_candidate_expected_requires_bool(self):
        execution = self.model_execution(); self.model_scope['projects'][0]['model_cases'][0]['candidate_expected'] = 1
        with self.assertRaisesRegex(ValueError, 'MODEL_CASE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_model_case_source_must_be_in_exact_project(self):
        execution = self.model_execution(); self.model_scope['projects'][0]['model_cases'][0]['path'] = 'outside.py'
        with self.assertRaisesRegex(ValueError, 'MODEL_CASE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_model_failed_file_is_not_negative_success(self):
        execution = self.model_execution(); path = Path(execution['projects'][0]['directory']) / 'normalized.json'
        normalized = json.loads(path.read_bytes()); normalized['file_coverage'][0]['state'] = 'failed'; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'MODEL_NOT_ANALYZED'):
            a.model_expectations(execution, self.model_scope)

    def test_model_partial_coverage_is_retained_as_partial(self):
        checked = a.model_expectations(self.model_execution(), self.model_scope)
        self.assertEqual({row['coverage_state'] for row in checked}, {'partial'})

    def normalized(self, execution, index=0):
        path = Path(execution['projects'][index]['directory']) / 'normalized.json'
        return path, json.loads(path.read_bytes())

    def guard_execution(self):
        # “guard”只检查不发布及有来源的未知；不带任何可执行攻击材料。
        self.model_scope['projects'][0]['model_cases'][1]['purpose'] = 'unsupported_guard'
        execution = self.model_execution()
        path, normalized = self.normalized(execution)
        gap = {'id': 'gap.synthetic', 'path': 'sample.py', 'kind': 'synthetic binding unknown',
               'span': {'path': 'sample.py', 'file_sha256': '1' * 64, 'start_line': 1, 'end_line': 1}}
        normalized['project_analysis']['gaps'] = [gap]
        write(path, normalized)
        return execution

    def binding_execution(self, *, forbidden=False):
        self.model_scope['projects'][0]['model_cases'][0][
            'forbidden_model_target' if forbidden else 'requires_model_target'] = 'benign.library.api'
        execution = self.model_execution()
        path, normalized = self.normalized(execution)
        normalized['project_analysis']['calls'] = [{'id': 'call.synthetic', 'path': 'sample.py',
            'resolution': 'model_bound', 'target_api': 'benign.library.api', 'model_id': 'model.synthetic',
            'model_role': 'sink', 'span': {'path': 'sample.py', 'start_line': 1, 'end_line': 1}}]
        write(path, normalized)
        return execution

    def test_twenty_models_retain_three_purposes_without_accuracy_grant(self):
        for project in self.model_scope['projects']:
            cases = []
            for index in range(10):
                purpose = ('positive', 'normal', 'unsupported_guard')[index % 3]
                cases.append({'id': project['name'] + '-' + str(index), 'path': 'sample.py',
                    'case_files': ['sample.py'], 'purpose': purpose, 'rule_id': 'native.sql',
                    'mechanism': '纯工程机制说明', 'start_line': index + 1, 'end_line': index + 1,
                    'candidate_expected': purpose == 'positive'})
            project['model_cases'] = cases
        self.model_scope['expected_case_count'] = 20
        execution = self.model_execution()
        for index in range(2):
            path, normalized = self.normalized(execution, index)
            normalized['project_analysis']['gaps'] = [{'id': 'gap.' + str(index), 'path': 'sample.py',
                                                       'kind': 'synthetic unknown', 'span': None}]
            write(path, normalized)
        checked = a.model_expectations(execution, self.model_scope)
        self.assertEqual(len(checked), 20)
        self.assertEqual({row['purpose'] for row in checked}, {'positive', 'normal', 'unsupported_guard'})
        self.assertEqual(sum(row['purpose'] == 'positive' for row in checked), 8)
        self.assertEqual(sum(row['purpose'] == 'normal' for row in checked), 6)
        self.assertEqual(sum(row['purpose'] == 'unsupported_guard' for row in checked), 6)
        self.assertTrue(all(row['formal_outcome'] == 'unknown' and row['security_confirmation'] is False
                            and row['independent_accuracy_accepted'] is False for row in checked))

    def test_natural_language_mechanism_is_not_compared_to_candidate_rule_id(self):
        checked = a.model_expectations(self.model_execution(), self.model_scope)
        self.assertEqual(checked[0]['rule_id'], 'native.sql')
        self.assertNotEqual(checked[0]['mechanism'], checked[0]['rule_id'])
        self.assertTrue(checked[0]['candidate_observed'])

    def test_guard_accepts_real_same_file_upstream_gap_and_preserves_position(self):
        checked = a.model_expectations(self.guard_execution(), self.model_scope)
        row = next(row for row in checked if row['purpose'] == 'unsupported_guard')
        self.assertEqual(row['start_line'], 2)
        self.assertEqual(row['source_gaps'][0]['span']['start_line'], 1)
        self.assertTrue(any(ref['pointer'] == '/project_analysis/gaps/0' for ref in row['evidence']))
        self.assertEqual(row['formal_outcome'], 'unknown')

    def test_guard_missing_source_gap_is_not_normal_negative_success(self):
        execution = self.guard_execution(); path, normalized = self.normalized(execution)
        normalized['project_analysis']['gaps'] = []; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'UNSUPPORTED_GAP_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_global_gap_cannot_satisfy_source_guard(self):
        execution = self.guard_execution(); path, normalized = self.normalized(execution)
        normalized['project_analysis']['gaps'][0]['path'] = None; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'UNSUPPORTED_GAP_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_other_source_gap_cannot_satisfy_guard(self):
        execution = self.guard_execution(); path, normalized = self.normalized(execution)
        normalized['project_analysis']['gaps'][0]['path'] = 'other.py'; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'UNSUPPORTED_GAP_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_changed_source_digest_cannot_satisfy_guard(self):
        execution = self.guard_execution(); path, normalized = self.normalized(execution)
        normalized['project_analysis']['gaps'][0]['span']['file_sha256'] = '2' * 64; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'UNSUPPORTED_GAP_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_guard_does_not_permit_target_rule_candidate(self):
        execution = self.guard_execution(); path, normalized = self.normalized(execution)
        normalized['observations'].append({'id': 'candidate.guard', 'source': {'path': 'sample.py'},
                                           'rule_id': 'native.sql', 'start': {'line': 2}})
        write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'MODEL_EXPECTATION'):
            a.model_expectations(execution, self.model_scope)

    def test_normal_retains_global_and_source_partial_reasons(self):
        checked = a.model_expectations(self.model_execution(), self.model_scope)
        row = next(row for row in checked if row['purpose'] == 'normal')
        self.assertEqual(row['coverage_reasons'], ['synthetic partial'])
        self.assertEqual(row['global_gaps'], ['synthetic global gap'])
        self.assertFalse(row['candidate_observed']); self.assertEqual(row['formal_outcome'], 'unknown')

    def test_required_model_target_is_backed_by_actual_call_reference(self):
        checked = a.model_expectations(self.binding_execution(), self.model_scope)
        self.assertEqual(checked[0]['model_binding_observations'][0]['id'], 'call.synthetic')
        self.assertTrue(any(ref['pointer'] == '/project_analysis/calls/0' for ref in checked[0]['evidence']))

    def test_required_target_missing_is_not_inferred_from_candidate(self):
        execution = self.binding_execution(); path, normalized = self.normalized(execution)
        normalized['project_analysis']['calls'] = []; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'REQUIRED_TARGET_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_unknown_call_resolution_cannot_supply_model_binding(self):
        execution = self.binding_execution(); path, normalized = self.normalized(execution)
        normalized['project_analysis']['calls'][0]['resolution'] = 'unknown'; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'REQUIRED_TARGET_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_empty_model_id_cannot_supply_model_binding(self):
        execution = self.binding_execution(); path, normalized = self.normalized(execution)
        normalized['project_analysis']['calls'][0]['model_id'] = ''; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'REQUIRED_TARGET_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_model_binding_outside_case_files_cannot_supply_required_target(self):
        execution = self.binding_execution(); path, normalized = self.normalized(execution)
        self.model_scope['projects'][0]['files'].append({'path': 'other.py', 'sha256': '2' * 64})
        normalized['file_coverage'].append({'path': 'other.py', 'state': 'partial', 'reasons': ['synthetic']})
        normalized['project_analysis']['calls'][0]['path'] = 'other.py'; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'REQUIRED_TARGET_MISSING'):
            a.model_expectations(execution, self.model_scope)

    def test_forbidden_target_actual_binding_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'FORBIDDEN_TARGET_BOUND'):
            a.model_expectations(self.binding_execution(forbidden=True), self.model_scope)

    def test_forbidden_target_without_model_binding_keeps_unknown(self):
        execution = self.binding_execution(forbidden=True); path, normalized = self.normalized(execution)
        normalized['project_analysis']['calls'][0]['resolution'] = 'unknown'; write(path, normalized)
        checked = a.model_expectations(execution, self.model_scope)
        self.assertEqual(checked[0]['model_binding_observations'], [])
        self.assertEqual(checked[0]['formal_outcome'], 'unknown')
        self.assertTrue(any(ref['pointer'] == '/project_analysis/calls' for ref in checked[0]['evidence']))

    def test_global_project_gaps_are_not_removed_by_model_observation(self):
        execution = self.model_execution(); path, normalized = self.normalized(execution)
        gap = {'id': 'gap.global', 'path': None, 'span': None, 'kind': 'synthetic global unknown'}
        normalized['project_analysis']['gaps'] = [gap]; write(path, normalized)
        checked = a.model_expectations(execution, self.model_scope)
        self.assertEqual(checked[0]['global_project_gaps'], [gap])
        self.assertTrue(any(ref['pointer'] == '/project_analysis/gaps' for ref in checked[0]['evidence']))

    def test_required_and_forbidden_target_cannot_both_be_set(self):
        execution = self.binding_execution()
        self.model_scope['projects'][0]['model_cases'][0]['forbidden_model_target'] = 'other.api'
        with self.assertRaisesRegex(ValueError, 'TARGET_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_model_target_must_be_one_nonempty_string(self):
        execution = self.binding_execution()
        for value in ('', '   ', ['benign.library.api'], 1):
            with self.subTest(value=value):
                self.model_scope['projects'][0]['model_cases'][0]['requires_model_target'] = value
                with self.assertRaisesRegex(ValueError, 'TARGET_IDENTITY'):
                    a.model_expectations(execution, self.model_scope)

    def test_model_case_count_cannot_be_omitted_or_bool_or_changed(self):
        execution = self.model_execution()
        for value in (None, True, 0, 3, 5):
            with self.subTest(value=value):
                self.model_scope['expected_case_count'] = value
                with self.assertRaisesRegex(ValueError, 'MODEL_CASE_COUNT'):
                    a.model_expectations(execution, self.model_scope)

    def test_unknown_rule_identity_is_rejected_not_treated_as_normal(self):
        execution = self.model_execution()
        self.model_scope['projects'][0]['model_cases'][1]['rule_id'] = 'native.unknown'
        with self.assertRaisesRegex(ValueError, 'RULE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_rule_id_does_not_fall_back_to_mechanism(self):
        execution = self.model_execution()
        del self.model_scope['projects'][0]['model_cases'][0]['rule_id']
        with self.assertRaisesRegex(ValueError, 'RULE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_case_wrong_but_known_rule_cannot_match_other_rule_candidate(self):
        execution = self.model_execution()
        self.model_scope['projects'][0]['model_cases'][0]['rule_id'] = 'native.path'
        with self.assertRaisesRegex(ValueError, 'MODEL_EXPECTATION'):
            a.model_expectations(execution, self.model_scope)

    def test_empty_or_nonstring_mechanism_is_rejected(self):
        execution = self.model_execution()
        for value in ('', ' ', None, 1):
            with self.subTest(value=value):
                self.model_scope['projects'][0]['model_cases'][0]['mechanism'] = value
                with self.assertRaisesRegex(ValueError, 'RULE_IDENTITY'):
                    a.model_expectations(execution, self.model_scope)

    def test_empty_case_id_is_rejected(self):
        execution = self.model_execution()
        self.model_scope['projects'][0]['model_cases'][0]['id'] = ''
        with self.assertRaisesRegex(ValueError, 'CASE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_purpose_must_be_known_and_agree_with_explicit_bool(self):
        execution = self.model_execution()
        for value in ('unknown', '', 'normal', 'unsupported_guard'):
            with self.subTest(value=value):
                self.model_scope['projects'][0]['model_cases'][0]['purpose'] = value
                with self.assertRaisesRegex(ValueError, 'MODEL_PURPOSE'):
                    a.model_expectations(execution, self.model_scope)

    def test_case_line_range_requires_positive_ordered_integers(self):
        execution = self.model_execution()
        for start, end in ((0, 1), (2, 1), (True, 1), (1, False), (1, '2')):
            with self.subTest(start=start, end=end):
                self.model_scope['projects'][0]['model_cases'][0].update(start_line=start, end_line=end)
                with self.assertRaisesRegex(ValueError, 'MODEL_CASE_RANGE'):
                    a.model_expectations(execution, self.model_scope)

    def test_case_files_cannot_be_empty_duplicate_outside_or_omit_focus(self):
        execution = self.model_execution()
        for value in ([], ['sample.py', 'sample.py'], ['sample.py', 'outside.py'], ['outside.py']):
            with self.subTest(value=value):
                self.model_scope['projects'][0]['model_cases'][0]['case_files'] = value
                with self.assertRaisesRegex(ValueError, 'MODEL_CASE_FILES'):
                    a.model_expectations(execution, self.model_scope)

    def test_duplicate_case_insensitive_source_path_is_rejected(self):
        execution = self.model_execution()
        self.model_scope['projects'][0]['files'].append({'path': 'Sample.py'})
        with self.assertRaisesRegex(ValueError, 'MODEL_SOURCE_SET'):
            a.model_expectations(execution, self.model_scope)

    def test_duplicate_coverage_rows_are_rejected(self):
        execution = self.model_execution(); path, normalized = self.normalized(execution)
        normalized['file_coverage'].append(normalized['file_coverage'][0]); write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'MODEL_COVERAGE_SET'):
            a.model_expectations(execution, self.model_scope)

    def test_unknown_coverage_state_is_rejected(self):
        execution = self.model_execution(); path, normalized = self.normalized(execution)
        normalized['file_coverage'][0]['state'] = 'success'; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'MODEL_COVERAGE_STATE'):
            a.model_expectations(execution, self.model_scope)

    def test_unknown_candidate_rule_cannot_be_silently_discarded(self):
        execution = self.model_execution(); path, normalized = self.normalized(execution)
        normalized['observations'][0]['rule_id'] = 'native.unknown'; write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'MODEL_CANDIDATE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_duplicate_candidate_ids_are_rejected(self):
        execution = self.model_execution(); path, normalized = self.normalized(execution)
        normalized['observations'].append(normalized['observations'][0]); write(path, normalized)
        with self.assertRaisesRegex(ValueError, 'MODEL_CANDIDATE_IDENTITY'):
            a.model_expectations(execution, self.model_scope)

    def test_fresh_release_readback_is_used_not_initial_true(self):
        self.release.side_effect = [True, False]
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertFalse(result['resources_released']); self.assertFalse(result['passed'])
        self.assertFalse(self.cleanup_calls[-1]['resources_released'])

    def test_release_exception_is_durably_unknown_and_not_passed(self):
        self.release.side_effect = [True, ValueError('synthetic release unknown')]
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertFalse(result['resources_released']); self.assertFalse(result['passed'])
        self.assertIn('resource_readback_error', result)

    def test_counter_exception_still_writes_failed_final_result(self):
        self.counter.side_effect = OSError('synthetic ledger unreadable')
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertFalse(result['passed'])
        self.assertIn('budget_readback_error', result)
        self.assertFalse(result['scratch_cleanup']['deleted'])

    def test_cleanup_exception_still_writes_failed_final_result(self):
        self.lease.cleanup.side_effect = OSError('synthetic cleanup unknown')
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertFalse(result['passed'])
        self.assertEqual(result['scratch_cleanup']['state'], 'cleanup_readback_unknown')
        self.assertFalse(result['scratch_cleanup']['deleted'])

    def test_stage_exception_does_not_preserve_default_released_true(self):
        self.modules['models'].run.side_effect = ValueError('synthetic stage error')
        self.release.side_effect = [True, False]
        code, result = self.invoke()
        self.assertNotEqual(code, 0); self.assertFalse(result['resources_released']); self.assertFalse(result['passed'])

    def test_evidence_is_written_before_scratch_cleanup(self):
        code, _ = self.invoke()
        self.assertEqual(code, 0)
        self.assertTrue(self.cleanup_calls[-1]['evidence_saved'])


if __name__ == '__main__':
    unittest.main()
