"""R3协调器纯工程正负例：不执行native/lowering/容器或项目。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.r3 import runner as module


class StaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.r = module.make_coordinator()

    def plan(self, new_models=True):
        phases = []
        for name in module.PHASES:
            if name == 'new-models' and not new_models: continue
            revision, pack = module.METHODS[name]
            phases.append({'id': name, 'revision': revision, 'rule_pack': pack,
                'kind': 'reference_reuse' if name == 'full-effect' else 'reference' if name in ('targeted', 'independent') else 'model',
                'scope_ref': {'path': 'targeted.json' if name == 'full-effect' else name + '.json', 'bytes': 1, 'sha256': '1' * 64}})
        phases[0]['target_requirements_ref'] = {'path': 'requirements.json', 'bytes': 1, 'sha256': '2' * 64}
        next(row for row in phases if row['id'] == 'full-effect')['reuse_phase'] = 'targeted'
        return {'schema': 'd146-r3-phase-plan/1', 'version': module.VERSION, 'budget': deepcopy(self.r.BUDGET),
            'python_before_other_targets': True, 'carry_budget_ref': {'path': 'runtime/d146/r3/carry-budget.json', 'bytes': 1, 'sha256': '3' * 64},
            'api_mapping_contract_ref': {'path': 'tests/verification/d146/r3/api-contract.json', 'bytes': 1, 'sha256': '4' * 64}, 'phases': phases}

    def test_all_parent_layers_rebind_actual_home_version_methods_and_limits_to_r3(self):
        r = self.r
        self.assertEqual((r.HOME, r.prepare_parent.HOME, r.utility().HOME), (module.HOME,) * 3)
        self.assertEqual((r.VERSION, r.REVISION, r.prepare_parent.VERSION), ('0.36.0rc4', 'e0019-i3', '0.36.0rc4'))
        self.assertEqual(r.parent_continuation.VERSION, '0.36.0rc4')
        self.assertEqual(r.r3_parent_continuation.VERSION, '0.36.0rc4')
        self.assertEqual((r.BUDGET['host_minimum_bytes'], r.BUDGET['file_deadline_ms']), (4294967296, 5000))
        self.assertEqual((r.BUDGET['docker_commands_maximum'], r.BUDGET['cleanup_reserve'], r.BUDGET['wall_seconds_maximum']), (1600, 120, 14400))
        from verification.d146.r2 import runner as prior
        self.assertEqual((prior.VERSION, prior.REVISION, prior.HOME), ('0.36.0rc3', 'e0018-i3', ROOT / 'runtime/d146/r2'))

    def test_exact_r2_parent_is_required_before_any_dynamic_code(self):
        self.assertEqual(hashlib.sha256((ROOT / module.PARENT[0]).read_bytes()).hexdigest(), module.PARENT[1])
        with tempfile.TemporaryDirectory(prefix='r3-parent-pure-') as name:
            root = Path(name); path = root / module.PARENT[0]; path.parent.mkdir(parents=True); path.write_bytes(b'# changed')
            with self.assertRaisesRegex(ValueError, 'PARENT_COORDINATOR_CHANGED'): module.load_parent(root)

    def test_ten_or_nine_layers_keep_all_original_groups_and_exact_full_effect_scope(self):
        for new_models in (True, False):
            value = self.plan(new_models); self.assertIs(self.r.validate_plan(value), value)
            full = next(row for row in value['phases'] if row['id'] == 'full-effect'); full['scope_ref'] = {**full['scope_ref'], 'path': 'different.json'}
            with self.assertRaisesRegex(ValueError, 'FULL_EFFECT_SAME_JOB'): self.r.validate_plan(value)
        for old_group in ('e0018-models', 'e0017-models', 'e0016-models'):
            value = self.plan(); value['phases'] = [row for row in value['phases'] if row['id'] != old_group]
            with self.subTest(group=old_group), self.assertRaisesRegex(ValueError, 'PHASE_ORDER'): self.r.validate_plan(value)

    def test_old_e18_method_and_relaxed_deadline_are_not_new_acceptance(self):
        value = self.plan(); value['phases'][0]['revision'] = 'e0018-i3'
        with self.assertRaisesRegex(ValueError, 'PHASE_METHOD'): self.r.validate_plan(value)
        value = self.plan(); value['budget']['file_deadline_ms'] = 6000
        with self.assertRaisesRegex(ValueError, 'PLAN_IDENTITY'): self.r.validate_plan(value)

    def test_r3_only_top_projection_preserves_old_and_raw_documents(self):
        value = {'schema': 'd145-continuous-acceptance/1'}; r = self.r
        result = module.project_top_result(r, r.HOME / 'run-20261107-230000-abcdef/result.json', value)
        self.assertEqual(result['schema'], 'd146-r3/1'); self.assertEqual(result['Docker_commands_D145_D146_cumulative'], r.count())
        for path in (ROOT / 'runtime/d146/r2/run-20261107-230000-abcdef/result.json', r.HOME / 'run-native-targeted-x/result.json',
                     r.HOME / 'run-20261107-230000-abcdef/targeted/result.json', r.HOME / 'run-20261107-230000-abcdef/diagnostic.json'):
            self.assertIs(module.project_top_result(r, path, value), value)
        raw = {'schema': 'se.rule_result/1'}
        self.assertIs(module.project_top_result(r, r.HOME / 'run-20261107-230000-abcdef/result.json', raw), raw)

    def test_r3_signature_keeps_previous_entries_and_adds_mapping_identity_only_for_target(self):
        r = self.r; scope = {'primary_revision': module.REVISION, 'workspace': r.WORKSPACE}
        project = {'name': 'benign', 'files': [{'path': 'main.py', 'bytes': 8, 'sha256': '1' * 64, 'language': 'python'}]}
        first = r.load_core(scope).project_signature(project, scope, {})
        self.assertIn('d146_r3_coordinator_sha256', first); self.assertIn('d146_r2_coordinator_sha256', first); self.assertIn('d146_coordinator_sha256', first)
        self.assertNotIn('api_mapping_contract_ref', first)
        from verification.d146.r3 import api_mapping
        contract = api_mapping.contract_reference(ROOT)
        current = {**scope, 'api_mapping_contract_ref': contract}
        second = r.load_core(current).project_signature(project, current, {})
        self.assertEqual(second['api_mapping_contract_ref'], contract)
        self.assertEqual(second['api_mapping_implementation_ref']['path'], module.MAPPING_PATH)
        self.assertNotEqual(first, second)

    def test_contract_all_six_read_dependencies_must_be_frozen_before_native(self):
        keys = ('parent_composition_ref', 'requirements_ref', 'dataset_ref', 'rules_ref', 'models_ref', 'legacy_comparator_ref')
        contract = {key: {'path': 'old/' + key + '.json', 'bytes': 1, 'sha256': str(index) * 64} for index, key in enumerate(keys)}
        members = {row['path']: row for row in contract.values()}
        module.verify_mapping_dependencies(self.r, contract, members)
        for key in keys:
            missing = dict(members); missing.pop(contract[key]['path'])
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'API_DEPENDENCY_NOT_BOUND'):
                module.verify_mapping_dependencies(self.r, contract, missing)


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.r = module.make_coordinator(); self.temp = tempfile.TemporaryDirectory(prefix='r3-metadata-pure-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.home = self.root / 'runtime/d146/r3'; self.home.mkdir(parents=True)
        self.r.ROOT, self.r.HOME = self.root, self.home; self.r.utility()

    def write(self, name, value):
        path = self.root / name; self.r.put(path, value); return path

    def carry(self):
        intents = []
        for number in range(42):
            home = 'd145' if number < 20 else 'd146' if number < 31 else 'd146/r2'
            intents.append(self.r.ref(self.write('runtime/' + home + '/run-native-old/projects/a/management/%02d.intent.json' % number, {'intent': number})))
        walls, results = [], []
        for path, seconds, revision, version, scratch in (
            ('runtime/d145/run-20261107-190000-aaaaaa', 38.75, 'e0016-i3', '0.36.0rc1', True),
            ('runtime/d146/run-20261107-200000-bbbbbb', 7.233999999938533, 'e0017-i3', '0.36.0rc2', False),
            ('runtime/d146/run-20261107-210000-cccccc', 26.375, 'e0017-i3', '0.36.0rc2', True),
            ('runtime/d146/r2/run-20261107-220000-dddddd', 28.343000000109896, 'e0018-i3', '0.36.0rc3', True)):
            walls.append(self.r.ref(self.write(path + '/wall-accounting.json', {'seconds': seconds})))
            row = {'revision': revision, 'version': version, 'resources_released': True, 'evidence_saved': True}
            if scratch: row.update(scratch={'run_id': 'benign'}, scratch_cleanup={'deleted': True})
            results.append(self.r.ref(self.write(path + '/result.json', row)))
        value = {'schema': 'd146-r3-carry-budget/1', 'source_homes': ['runtime/d145', 'runtime/d146'], 'excluded_homes': ['runtime/d146/r3'],
            'frozen_Docker_commands': 42, 'frozen_wall_seconds': 100.70200000004843, 'intent_refs': intents, 'wall_refs': walls,
            'closed_result_refs': results, 'maximum_Docker_cumulative': 1600, 'cleanup_reserve': 120,
            'maximum_wall_cumulative_seconds': 14400, 'reset_allowed': False}
        self.write('runtime/d146/r3/carry-budget.json', value); return value

    def test_carry_includes_r2_and_four_old_wall_records_but_excludes_r3(self):
        value = self.carry(); self.assertEqual(module.validate_carry(self.r), value)
        self.write('runtime/d146/r3/run-native-new/projects/a/management/new.intent.json', {})
        self.assertEqual(module.validate_carry(self.r), value)

    def test_carry_plus_r3_wall_counts_each_attempt_exactly_once(self):
        self.carry(); current = self.home / 'run-20261107-235959-ffffff'; current.mkdir()
        self.write('runtime/d146/r3/run-20261107-230000-eeeeee/wall-accounting.json', {'seconds': 12.5})
        self.assertAlmostEqual(self.r.utility().wall_spent(current), 113.20200000004843, places=12)

    def test_missing_r2_intent_or_old_wall_cannot_be_reset(self):
        value = self.carry(); (self.root / value['intent_refs'][-1]['path']).unlink()
        with self.assertRaises(ValueError): module.validate_carry(self.r)
        self.write('runtime/d146/r2/run-native-old/projects/a/management/41.intent.json', {'intent': 41})
        self.write('runtime/d146/r2/run-20261107-221000-abcdef/result.json', {'not_closed': True})
        with self.assertRaisesRegex(ValueError, 'CARRY_RUN_SET'): module.validate_carry(self.r)

    def test_early_effect_uses_mapped_rows_and_keeps_legacy_grade_before_node(self):
        r = self.r
        contract_path = self.write('contract.json', {}); contract = r.ref(contract_path)
        req_path = self.write('requirements.json', {}); requirements = r.ref(req_path)
        scope = {'primary_revision': module.REVISION, 'target_requirements_ref': requirements, 'api_mapping_contract_ref': contract,
            'projects': [{'name': 'dsvpwa', 'files': []}, {'name': 'nodebazaar', 'files': []}]}
        install = {'revision': module.REVISION, 'rule_pack': module.PACK, 'composition_sha256': '1' * 64, 'rule_pack_sha256': '2' * 64, 'model_pack_sha256': '3' * 64}
        request = {'specification': {'engine_revision': module.REVISION, **{key: value for key, value in install.items() if key != 'revision'},
            'project_inventory': [], 'project_source_sha256': r.c.digest(r.c.encoded([]))}}
        class Meter:
            def __init__(self, scope): self.deadline = 10000
        original = SimpleNamespace(project_signature=lambda *args: {}, validate_project=Mock(return_value={
            'name': 'dsvpwa', 'passed': True, 'task_id': 'new-task', 'snapshot_id': 'same-source'}), prior_project=Mock(return_value=None), Meter=Meter)
        rows = [{'case_id': 'ref-' + str(i), 'expected': 'positive' if i < 6 else 'normal' if i < 9 else 'gap',
            'observation_matches': True, 'legacy_observation_matches': i >= 2} for i in range(10)]
        mapper = SimpleNamespace(target_observations=Mock(return_value=rows))
        report = {'source_identity': 'same-source', 'method': {'engine_revision': module.REVISION}}
        directory = self.home / 'benign-python'; directory.mkdir(); r.put(directory / 'normalized.json', {})
        with patch.object(r, 'load_frozen', return_value=original), patch.object(module, 'load_mapping', return_value=mapper), patch.object(r.comparator, 'compare_project', return_value=report):
            core = r.load_core(scope)
            actual = core.validate_project(directory, scope['projects'][0], scope, request, {}, install)
            early = r.document((directory / 'early-effect.json').read_bytes())
            self.assertTrue(actual['passed']); self.assertTrue(early['passed']); self.assertFalse(early['checks'][0]['legacy_observation_matches'])
            self.assertIsNone(core.prior_project(scope['projects'][1], scope, install))
        self.assertEqual(mapper.target_observations.call_args.kwargs['phase'], 'targeted')


class PhaseMappingTests(unittest.TestCase):
    def make_fake(self, delegate):
        legacy = Mock(return_value=['legacy']); utility = SimpleNamespace(check_ref=Mock())
        fake = SimpleNamespace(ROOT=ROOT, HOME=ROOT / 'runtime/d146/r2', prepare_parent=SimpleNamespace(HOME=None),
            utility=lambda: utility, comparator=SimpleNamespace(target_observations=legacy),
            load_core=Mock(), execute_phase=delegate, document=json.loads, read_ref=lambda row: b'{"unchanged":true}')
        parent = SimpleNamespace(make_coordinator=lambda root: fake)
        with patch.object(module, 'load_parent', return_value=parent): r = module.make_coordinator(ROOT)
        return r, legacy

    def test_full_effect_supplies_original_requirements_and_mapping_only_in_approved_phases(self):
        holder = {}
        def delegate(phase, scope, out, deadline, **kwargs):
            holder['requirements'] = kwargs.get('requirements')
            return holder['r'].comparator.target_observations({}, {}, {}, {})
        r, legacy = self.make_fake(delegate); holder['r'] = r
        mapper = SimpleNamespace(target_observations=Mock(return_value=['mapped']))
        scope = {'api_mapping_contract_ref': {'path': 'contract'}, 'target_requirements_ref': {'path': 'original'}}
        with patch.object(module, 'load_mapping', return_value=mapper):
            self.assertEqual(r.execute_phase({'id': 'full-effect'}, scope, Path('unused'), 0), ['mapped'])
            self.assertEqual(holder['requirements'], {'unchanged': True}); self.assertEqual(mapper.target_observations.call_args.kwargs['phase'], 'full-effect')
            self.assertEqual(r.execute_phase({'id': 'independent'}, {}, Path('unused'), 0), ['legacy'])
            self.assertEqual(r.comparator.target_observations({}, {}, {}, {}), ['legacy'])
        self.assertEqual(mapper.target_observations.call_count, 1); self.assertEqual(legacy.call_count, 2)

    def test_target_phase_without_approved_contract_is_rejected_before_delegate(self):
        delegate = Mock(); r, _ = self.make_fake(delegate)
        with self.assertRaisesRegex(ValueError, 'TARGET_MAPPING_REQUIRED'): r.execute_phase({'id': 'targeted'}, {}, Path('unused'), 0)
        delegate.assert_not_called()


if __name__ == '__main__': unittest.main()
