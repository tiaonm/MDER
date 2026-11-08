"""D142薄入口必要纯契约；不lower、不运行引擎、Docker、服务或模型。"""
from contextlib import ExitStack, nullcontext
from copy import deepcopy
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
from verification.d142 import entry as e


class EntryChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner, cls.acceptance = e.runtime()

    def test_frozen_instances_are_independent_and_current_identity_explicit(self):
        from verification.d141 import runner as old
        self.assertIsNot(self.runner, old)
        self.assertEqual(old.REVISION, 'e0014-i3')
        self.assertEqual(self.runner.REVISION, 'e0015-i3')
        self.assertEqual(self.runner.VERSION, '0.35.0rc4')
        self.assertEqual(self.runner.PACK, 'e-development-mechanisms/0.2.3-rc1')

    def test_budget_and_original_resource_criteria(self):
        self.assertEqual(e.BUDGET['docker_commands_maximum'], 720)
        self.assertEqual(e.BUDGET['cleanup_reserve'], 60)
        self.assertEqual(e.BUDGET['wall_seconds_maximum'], 10800)
        self.assertEqual(e.BUDGET['host_minimum_bytes'], 4 * 1024**3)
        self.assertEqual(e.BUDGET['file_deadline_ms'], 5000)
        self.assertEqual(e.BUDGET['C_reserve_bytes'], 2 * 1024**3)
        self.assertEqual(e.BUDGET['D_reserve_bytes'], 2 * 1024**3)

    def test_changed_old_implementation_is_rejected_before_compilation(self):
        with tempfile.TemporaryDirectory(prefix='d142-frozen-pure-') as name:
            root = Path(name); relative = e.FROZEN['runner'][0]
            path = root / relative; path.parent.mkdir(parents=True)
            path.write_text('raise AssertionError("must not execute")', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'FROZEN_IMPLEMENTATION_CHANGED'):
                e.load_frozen(root, 'runner')

    def test_full_order_starts_with_real_three_not_models(self):
        a = SimpleNamespace(phase=Mock(return_value={'passed': True}))
        e.execute_mode(a, 'all', {}, 'a' * 64, deadline=1)
        self.assertEqual([c.args[0] for c in a.phase.call_args_list], list(e.PHASES))

    def test_real_targeted_failure_prevents_every_model_and_full_group(self):
        a = SimpleNamespace(phase=Mock(side_effect=ValueError('original three still missing')))
        progress = []
        with self.assertRaisesRegex(ValueError, 'original three'):
            e.execute_mode(a, 'all', {}, 'a' * 64, deadline=1, progress=progress)
        self.assertEqual([c.args[0] for c in a.phase.call_args_list], ['targeted'])
        self.assertEqual(progress, [])

    def test_targeted_mode_only_runs_real_targeted(self):
        a = SimpleNamespace(phase=Mock(return_value={}))
        e.execute_mode(a, 'targeted', {}, 'a' * 64, deadline=1)
        self.assertEqual([c.args[0] for c in a.phase.call_args_list], ['targeted'])

    def test_regression_requires_exact_completed_targeted(self):
        with tempfile.TemporaryDirectory(prefix='d142-seal-pure-') as name:
            a = SimpleNamespace(phase=Mock(), phase_state=lambda *_: Path(name) / 'absent')
            with self.assertRaisesRegex(ValueError, 'TARGETED_PREREQUISITE'):
                e.execute_mode(a, 'regression', {}, 'a' * 64, deadline=1)
            a.phase.assert_not_called()

    def test_targeted_regression_share_canonical_home(self):
        self.assertEqual(self.runner.canonical_phase('targeted'), 'targeted')
        self.assertEqual(self.runner.canonical_phase('regression'), 'targeted')
        self.assertEqual(self.runner.canonical_phase('compatibility'), 'compatibility')

    def test_compatibility_packages_are_explicit_and_primary_restored_after_failure(self):
        for phase in ('compatibility', 'models'):
            with self.subTest(phase=phase):
                def failing(name):
                    self.assertEqual((self.runner.REVISION, self.runner.PACK), e.PHASE_METHODS[name])
                    raise ValueError('synthetic phase failure')
                with self.assertRaisesRegex(ValueError, 'synthetic phase failure'):
                    e.with_phase_identity(self.runner, phase, failing)
                self.assertEqual((self.runner.REVISION, self.runner.PACK), (e.REVISION, e.PACK))

    def test_mechanisms_delegate_existing_model_assertions(self):
        a = SimpleNamespace(model_expectations=Mock(return_value=[{'id': 'benign'}]))
        old = Mock()
        value = e.phase_checks(a, old, 'mechanisms', {}, {}, Path('.'), {})
        self.assertEqual(value['kind'], 'new_realistic_mechanisms')
        a.model_expectations.assert_called_once(); old.assert_not_called()

    def test_original_28_preserve_old_condition_checker_and_notes(self):
        old = Mock(return_value={'passed': True, 'cases': [None] * 28})
        notes = {'path': 'notes.json', 'bytes': 0, 'sha256': 'a' * 64}
        value = e.phase_checks(SimpleNamespace(), old, 'compatibility', {}, {'expected_case_count': 28},
                               Path('.'), {'compatibility_condition_notes_ref': notes})
        self.assertEqual(value['kind'], 'compatibility_original_28')
        self.assertEqual(old.call_args.args[0], 'targeted-models')
        self.assertEqual(old.call_args.args[4]['model_condition_notes_ref'], notes)

    def test_original_28_cannot_silently_shrink(self):
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_TWENTYEIGHT_REQUIRED'):
            e.phase_checks(SimpleNamespace(), Mock(), 'compatibility', {}, {'expected_case_count': 27}, Path('.'), {})

    def test_original_20_use_original_layer_not_new_compatibility(self):
        old = Mock(return_value={'passed': True, 'cases': [None] * 20})
        e.phase_checks(SimpleNamespace(), old, 'models', {}, {}, Path('.'), {})
        self.assertEqual(old.call_args.args[0], 'models')


class TemporaryChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d142-entry-pure-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.r, self.a = e.runtime()
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        for module in (self.r, self.a):
            self.stack.enter_context(patch.object(module, 'ROOT', self.root))
            self.stack.enter_context(patch.object(module, 'HOME', self.root / 'runtime/d142'))
        self.r.HOME.mkdir(parents=True)

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else self.r.encoded(value))

    def plan(self):
        old_refs, scopes = {}, {}
        projects = [{'name': name, 'files': [{'path': name + '.py'}],
                     'model_cases': [{'id': name, 'path': name + '.py', 'case_files': [name + '.py']}]}
                    for name in ('benign-one', 'benign-two')]
        for phase in ('targeted', 'compatibility', 'models', 'regression'):
            value = {'project_identity': 'same-actual-project', 'cases': [{'id': 'original', 'expected': 'positive'}],
                     'budget': {}, 'primary_revision': 'e0014-i3', 'method_ref': {'old': True},
                     'projects': deepcopy(projects), 'expected_case_count': 2}
            path = self.root / ('runtime/d141/' + phase + '/evaluation-scope.json')
            self.write(path, value); old_refs[phase] = self.r.ref(path)
        for phase in e.PHASES:
            revision, pack = e.PHASE_METHODS[phase]
            method = self.r.HOME / ('method-' + revision + '.json')
            self.write(method, {'revision': revision, 'rule_pack': pack})
            value = {'project_identity': 'same-actual-project', 'cases': [{'id': 'original', 'expected': 'positive'}],
                     'budget': deepcopy(e.BUDGET), 'primary_revision': revision, 'method_ref': self.r.ref(method),
                     'projects': deepcopy(projects), 'expected_case_count': 2}
            path = self.r.scope_path(phase); self.write(path, value); scopes[phase] = self.r.ref(path)
        notes = self.r.HOME / 'benign-notes.json'; self.write(notes, [])
        self.stack.enter_context(patch.object(e, 'ORIGINAL_SCOPES', old_refs))
        isolation, staged = e.isolation_documents(self.r,
            {phase: json.loads(self.r.read_ref(identity)) for phase, identity in scopes.items()}, scopes)
        for path, raw in staged:
            self.write(path, raw)
        isolation_path = self.r.HOME / 'case-isolation-plan.json'; self.write(isolation_path, isolation)
        return {'schema': 'd142-targeted-regression-plan/1', 'version': e.VERSION, 'revision': e.REVISION,
                'rule_pack': e.PACK, 'budget': deepcopy(e.BUDGET), 'scopes': scopes, 'original_scopes': old_refs,
                'target_case_ids': list(self.r.TARGET_CASE_IDS), 'compatibility_condition_notes_ref': self.r.ref(notes),
                'case_isolation_ref': self.r.ref(isolation_path)}

    def test_five_scopes_preserve_old_sources_and_expected_contract(self):
        value = self.plan()
        self.assertEqual(e.validate_plan(self.r, value), value)

    def test_changed_old_label_refused_even_with_updated_new_scope_sha(self):
        value = self.plan(); path = self.r.scope_path('compatibility')
        changed = json.loads(path.read_bytes()); changed['cases'][0]['expected'] = 'normal'
        self.write(path, changed); value['scopes']['compatibility'] = self.r.ref(path)
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_SCOPE_CHANGED'):
            e.validate_plan(self.r, value)

    def test_no_double_real_execution_when_scopes_differ(self):
        value = self.plan(); path = self.r.scope_path('regression')
        # 相同JSON但不同原字节也不能赋予同一精确复用身份。
        path.write_bytes(path.read_bytes() + b' '); value['scopes']['regression'] = self.r.ref(path)
        with self.assertRaisesRegex(ValueError, 'REAL_SCOPE_NOT_IDENTICAL'):
            e.validate_plan(self.r, value)

    def test_case_files_are_exact_job_boundary_and_source_or_expected_is_unchanged(self):
        self.plan()
        scope = json.loads(self.r.scope_path('models').read_bytes())
        scope['projects'][0]['files'].append({'path': 'prototype-mutation.py'})
        before = deepcopy(scope)
        definitions = e.case_definitions(scope)
        self.assertEqual(scope, before)
        self.assertEqual(definitions[0]['project']['model_cases'], scope['projects'][0]['model_cases'])
        self.assertEqual([f['path'] for f in definitions[0]['project']['files']], ['benign-one.py'])
        self.assertNotIn('prototype-mutation.py', str(definitions[0]['project']))
        scope['projects'][0]['model_cases'][0]['case_files'].append('absent.py')
        with self.assertRaisesRegex(ValueError, 'CASE_ISOLATION_INPUT'):
            e.case_definitions(scope)

    def test_case_scope_changed_is_rejected_even_if_plan_summary_kept(self):
        value = self.plan()
        isolation = json.loads(self.r.read_ref(value['case_isolation_ref']))
        path = self.root / isolation['worlds']['models'][0]['scope_ref']['path']
        path.write_bytes(path.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'CASE_ISOLATION_SCOPE_CHANGED'):
            e.validate_plan(self.r, value)

    def test_isolated_checker_reads_each_actual_case_directory_not_a_virtual_language_group(self):
        self.plan(); scope = json.loads(self.r.scope_path('models').read_bytes())
        definitions = e.case_definitions(scope)
        actual = [{'name': row['project']['name'], 'case_id': row['case_id'],
                   'original_group': row['original_group'], 'directory': str(self.r.HOME / row['tag'])}
                  for row in definitions]
        old = Mock(side_effect=lambda execution, value: [
            {'id': value['projects'][0]['model_cases'][0]['id'], 'actual': execution['projects'][0]['directory']}])
        checked = e.isolated_checks(old, {'case_isolated': True, 'projects': actual}, scope)
        self.assertEqual([r['actual'] for r in checked], [r['directory'] for r in actual])
        self.assertEqual(old.call_count, 2)
        self.assertTrue(all(len(c.args[0]['projects']) == 1 and c.args[1]['expected_case_count'] == 1
                            for c in old.call_args_list))
        actual[1]['case_id'] = actual[0]['case_id']
        with self.assertRaisesRegex(ValueError, 'CASE_RESULTS_INCOMPLETE'):
            e.isolated_checks(old, {'case_isolated': True, 'projects': actual}, scope)

    def test_single_case_dispatches_only_selected_and_preserves_actual_directory(self):
        self.plan(); scope = json.loads(self.r.scope_path('models').read_bytes())
        definition = e.case_definitions(scope)[0]
        scope['projects'] = [definition['project'], {'name': 'context-never-dispatched'}]
        scope['isolated_case'] = {'case_id': definition['case_id']}
        meter = SimpleNamespace(deadline=100.0, cli_class=Mock(return_value=Mock()))
        request = {'id': 'st-benign'}
        module = SimpleNamespace(HOME=self.r.HOME / 'selected-only',
            ordinary=lambda value: value,
            validate_scope=Mock(), checked_method=Mock(return_value=({}, {}, {}, {})),
            prior_project=Mock(return_value=None), gate=Mock(return_value={'state': 'ready'}),
            Meter=Mock(return_value=meter), execution_lock=nullcontext,
            native_container=SimpleNamespace(DockerCommands=object(), execute=Mock()),
            prepare_job=Mock(return_value=(request, {})), validate_project=Mock(),
            digest=Mock(return_value='a' * 64), ref=Mock(return_value={'path': 'actual-request'}), put=Mock())
        expected = {'name': definition['project']['name'], 'directory': 'actual-path'}
        module.validate_project.return_value = expected
        health = {'phase': 'models', 'checked': True}
        observed = e.single_case(self.r, module, scope, definition['project'], deadline=90, health_state=health)
        self.assertIs(observed, expected)
        module.native_container.execute.assert_called_once()
        directory = module.native_container.execute.call_args.args[1]
        self.assertEqual(directory.name, definition['project']['name'])
        self.assertEqual(directory.parent.name, 'projects')
        self.assertEqual(module.prepare_job.call_args.args[1], definition['project'])
        self.assertEqual(health['dispatched'][0][1], directory)

    def test_isolated_reuse_requires_every_actual_success_without_new_dispatch(self):
        value = self.plan(); self.write(self.r.HOME / 'phase-plan.json', value)
        scope = json.loads(self.r.scope_path('models').read_bytes())
        child = SimpleNamespace(checked_method=Mock(return_value=({}, {}, {}, {})),
            prior_project=Mock(return_value={'passed': True, 'completed': True, 'reused': True,
                'resource_proof': {'released': True}, 'name': 'actual', 'directory': 'real'}))
        with patch.object(e, 'case_module', return_value=(child, {})), patch.object(e, 'single_case') as dispatch:
            actual = e.isolated_execution(self.r, 'models', scope, None, deadline=1, reuse_only=True)
            dispatch.assert_not_called(); self.assertEqual(len(actual['projects']), 2)
            child.prior_project.return_value = None
            with self.assertRaisesRegex(ValueError, 'CASE_SUCCESS_REQUIRED'):
                e.isolated_execution(self.r, 'models', scope, None, deadline=1, reuse_only=True)

    def test_failed_actual_case_keeps_primary_failure_and_true_release_separate(self):
        value = self.plan(); self.write(self.r.HOME / 'phase-plan.json', value)
        scope = json.loads(self.r.scope_path('models').read_bytes())
        child = SimpleNamespace(PriorProjectHeld=type('SyntheticHeld', (ValueError,), {}))
        with patch.object(e, 'case_module', return_value=(child, {})), \
             patch.object(e, 'single_case', side_effect=ValueError('actual failure')):
            observed = e.isolated_execution(self.r, 'models', scope, self.r.HOME / 'models/run-failure', deadline=1)
        self.assertFalse(observed['passed']); self.assertEqual(observed['error'], 'actual failure')
        self.assertTrue(observed['resources_released'])

    def test_nested_actual_case_stderr_is_retained_on_phase_failure(self):
        path = self.r.HOME / 'models/ci/hash/j/run-native-models-case/projects/actual-case'
        self.diagnostic_fixture(path)
        state = self.a.phase_state('models', 'a' * 64); state.mkdir(parents=True)
        with patch.object(self.a, 'verify_binding', side_effect=ValueError('original case failure')):
            with self.assertRaisesRegex(ValueError, 'original case failure'):
                self.a.phase('models', {}, 'a' * 64, deadline=1)
        observed = json.loads((state / 'failure-evaluation-diagnostics.json').read_bytes())
        self.assertEqual(observed['projects'][0]['project'], 'actual-case')
        self.assertEqual(observed['projects'][0]['state'], 'complete')

    def compatibility_isolated_fixture(self, *, omit=False):
        ids = ['python-conditional-driver-try-lambda-format', 'python-try-unbound-path']
        ids += ['synthetic-' + str(i) for i in range(26)]
        scope = {'expected_case_count': 28, 'projects': [{'name': 'original-group',
            'files': [{'path': 'benign.py'}], 'model_cases': [
                {'id': identity, 'path': 'benign.py', 'case_files': ['benign.py']} for identity in ids]}]}
        definitions = e.case_definitions(scope)
        execution = {'case_isolated': True, 'projects': [
            {'name': d['project']['name'], 'case_id': d['case_id'], 'original_group': d['original_group'],
             'directory': str(self.r.HOME / ('actual-' + d['tag']))} for d in definitions]}
        notes = [{'id': identity, 'required_gaps': ['condition-' + str(i)], 'not_a_comparator_change': True}
                 for i, identity in enumerate(ids[:2])]
        path = self.r.HOME / 'old-condition-notes.json'; self.write(path, notes)
        old = e.load_frozen(ROOT, 'acceptance'); old.r = self.r
        def per_case(observed, value):
            case = value['projects'][0]['model_cases'][0]
            index = ids.index(case['id'])
            gaps = [] if index > 1 or (omit and index == 1) else [
                {'reason': 'condition-' + str(index) + ';call_not_in_map:synthetic'}]
            return [{'id': case['id'], 'source_gaps': gaps,
                     'evidence': [{'actual_directory': observed['projects'][0]['directory']}]}]
        old.model_expectations = lambda observed, value: e.isolated_checks(per_case, observed, value)
        out = self.r.HOME / ('conditions-missing' if omit else 'conditions-complete'); out.mkdir()
        return old, execution, scope, out, {'compatibility_condition_notes_ref': self.r.ref(path)}

    def test_original_two_condition_notes_use_each_actual_case_evidence_after_isolation(self):
        old, execution, scope, out, plan = self.compatibility_isolated_fixture()
        result = e.phase_checks(old, old.phase_checks, 'compatibility', execution, scope, out, plan)
        self.assertTrue(all(row['conditions_met'] for row in result['conditions']))
        self.assertNotEqual(result['conditions'][0]['evidence'], result['conditions'][1]['evidence'])
        self.assertTrue((out / 'model-condition-observations.json').is_file())

    def test_missing_one_case_condition_is_not_filled_by_another_case_gap(self):
        old, execution, scope, out, plan = self.compatibility_isolated_fixture(omit=True)
        with self.assertRaisesRegex(ValueError, 'MODEL_REQUIRED_CONDITION_MISSING:python-try-unbound-path'):
            e.phase_checks(old, old.phase_checks, 'compatibility', execution, scope, out, plan)
        self.assertTrue((out / 'model-condition-observations.json').is_file())

    def test_new_public_result_authority_and_old_audit_are_separate(self):
        path = self.r.HOME / 'synthetic-result.json'
        self.r.put(path, {'schema': 'd141-targeted-regression-result/1', 'passed': False,
                          'D140_Docker_audit_only_not_reset': 53, 'Docker_commands_D141_cumulative': 7})
        value = json.loads(path.read_bytes())
        self.assertEqual(value['schema'], 'd142-targeted-regression-result/1')
        self.assertEqual(value['D141_Docker_audit_only_not_reset'], 40)
        self.assertEqual(value['authority'], 'D142')
        self.assertNotIn('D140_Docker_audit_only_not_reset', value)
        self.assertEqual(value['Docker_commands_D142_cumulative'], 7)
        self.assertNotIn('Docker_commands_D141_cumulative', value)
        self.assertFalse(value['implementation_authority']['old_results_reused_as_new_grades'])

    def test_diagnostic_document_cannot_create_missing_candidate(self):
        path = self.r.HOME / 'project'; self.write(path / 'stderr.log', b'benign-diagnostic\n')
        out = self.r.HOME / 'phase'; out.mkdir()
        original = Mock(return_value={'passed': False, 'matched': 0})
        value = e.phase_checks(self.a, original, 'targeted',
            {'projects': [{'name': 'anonymous', 'directory': str(path)}]}, {}, out, {},
            diagnostic_reader=lambda _: {'candidate_observed': True, 'arg_sources': ['not-authority']})
        self.assertFalse(value['passed'])
        derived = json.loads((out / 'evaluation-diagnostics.json').read_bytes())
        self.assertTrue(derived['auxiliary_only']); self.assertFalse(derived['candidate_evidence_substituted'])

    def test_diagnostic_parser_error_stays_unknown_without_changing_candidate_check(self):
        path = self.r.HOME / 'project'; self.write(path / 'stderr.log', b'original-log')
        out = self.r.HOME / 'phase'; out.mkdir()
        result = e.phase_checks(self.a, Mock(return_value={'passed': False}), 'targeted',
            {'projects': [{'name': 'anonymous', 'directory': str(path)}]}, {}, out, {},
            diagnostic_reader=Mock(side_effect=ValueError('synthetic parse failure')))
        value = json.loads((out / 'evaluation-diagnostics.json').read_bytes())
        self.assertFalse(result['passed']); self.assertEqual(value['projects'][0]['state'], 'unknown')
        self.assertEqual((path / 'stderr.log').read_bytes(), b'original-log')

    def diagnostic_fixture(self, directory):
        # 复用M已有的良性诊断材料，不运行E算法或重新构造目标程序。
        from verification.d142.test_diagnostics import DiagnosticTests
        fixture = DiagnosticTests(); fixture.setUp()
        job = fixture.job
        request = {'id': job['task_id'], 'workspace': job['workspace'],
                   'snapshot': {'id': job['snapshot_id']},
                   'specification': {'project_id': job['project_id'], 'inputs': job['files'],
                    **{key: job[key] for key in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')}}}
        self.write(directory / 'request.json', request)
        self.write(directory / 'job/source/benign.py', fixture.raw)
        raw = b'ORIGINAL_ABI_LINE\n' + fixture.bytes()
        self.write(directory / 'stderr.log', raw)
        return raw

    def test_actual_parser_checks_registered_source_bytes_and_real_stderr_region(self):
        path = self.r.HOME / 'diagnostic-project'
        raw = self.diagnostic_fixture(path)
        value = e.read_project_diagnostics(self.r, path)
        self.assertEqual(value['state'], 'complete')
        self.assertEqual(value['source_validation'], 'exact_bytes')
        self.assertEqual(value['events'][0]['stderr_range']['start_byte'], len(b'ORIGINAL_ABI_LINE\n'))
        self.assertIsNone(value['events'][0]['event']['args'][0]['sources'])
        self.assertEqual((path / 'stderr.log').read_bytes(), raw)

    def test_source_callback_cannot_read_unregistered_path(self):
        path = self.r.HOME / 'diagnostic-project'; self.diagnostic_fixture(path)
        def parser(_stderr, _request, *, source_reader):
            source_reader('../outside.py')
        with patch('tools.native_i3_v4.diagnostics.parse_eval_diagnostics', side_effect=parser):
            with self.assertRaisesRegex(ValueError, 'DIAGNOSTIC_UNREGISTERED_SOURCE'):
                e.read_project_diagnostics(self.r, path)

    def test_phase_failure_still_derives_stderr_without_masking_original_error(self):
        path = self.r.HOME / 'targeted/run-native-targeted-synthetic/projects/anonymous'
        raw = self.diagnostic_fixture(path)
        state = self.a.phase_state('targeted', 'a' * 64); state.mkdir(parents=True)
        with patch.object(self.a, 'verify_binding', side_effect=ValueError('original phase failure')):
            with self.assertRaisesRegex(ValueError, 'original phase failure'):
                self.a.phase('targeted', {}, 'a' * 64, deadline=1)
        value = json.loads((state / 'failure-evaluation-diagnostics.json').read_bytes())
        self.assertEqual(value['projects'][0]['state'], 'complete')
        self.assertTrue(value['auxiliary_only']); self.assertFalse(value['candidate_evidence_substituted'])
        self.assertEqual((path / 'stderr.log').read_bytes(), raw)


if __name__ == '__main__':
    unittest.main()
