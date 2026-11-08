"""R2纯工程契约：只用原件身份、良性资料和替身；不运行引擎或容器。"""
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from contextlib import nullcontext

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.r2 import runner as module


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
        return {'schema': 'd146-r2-phase-plan/1', 'version': module.VERSION, 'budget': deepcopy(self.r.BUDGET),
            'python_before_other_targets': True, 'carry_budget_ref': {'path': 'runtime/d146/r2/carry-budget.json', 'bytes': 1, 'sha256': '3' * 64}, 'phases': phases}

    def test_loaded_private_parent_home_version_and_production_limits_are_explicit(self):
        r = self.r
        self.assertEqual(module.ROOT, ROOT); self.assertEqual((r.HOME, r.prepare_parent.HOME, r.utility().HOME), (module.HOME,) * 3)
        self.assertEqual((r.VERSION, r.REVISION), ('0.36.0rc3', 'e0018-i3'))
        self.assertEqual((r.BUDGET['host_minimum_bytes'], r.BUDGET['file_deadline_ms']), (4294967296, 5000))
        self.assertEqual((r.BUDGET['docker_commands_maximum'], r.BUDGET['cleanup_reserve'], r.BUDGET['wall_seconds_maximum']), (1600, 120, 14400))
        from verification.d146 import runner as old
        self.assertEqual((old.VERSION, old.REVISION, old.HOME), ('0.36.0rc2', 'e0017-i3', ROOT / 'runtime/d146'))

    def test_exact_parent_bytes_are_checked_before_execution(self):
        self.assertEqual(hashlib.sha256((ROOT / module.PARENT[0]).read_bytes()).hexdigest(), module.PARENT[1])
        with tempfile.TemporaryDirectory(prefix='r2-parent-pure-') as name:
            root = Path(name); target = root / module.PARENT[0]; target.parent.mkdir(parents=True); target.write_bytes(b'# not the approved parent')
            with self.assertRaisesRegex(ValueError, 'PARENT_COORDINATOR_CHANGED'): module.load_parent(root)

    def test_nine_layers_or_eight_without_e18_materials_keep_e17_and_full_reuse(self):
        for new_models in (True, False):
            value = self.plan(new_models); self.assertIs(self.r.validate_plan(value), value)
            full = next(row for row in value['phases'] if row['id'] == 'full-effect')
            full['scope_ref'] = {**full['scope_ref'], 'path': 'another.json'}
            with self.assertRaisesRegex(ValueError, 'FULL_EFFECT_SAME_JOB'): self.r.validate_plan(value)
        value = self.plan(); value['phases'] = [row for row in value['phases'] if row['id'] != 'e0017-models']
        with self.assertRaisesRegex(ValueError, 'PHASE_ORDER'): self.r.validate_plan(value)

    def test_wrong_new_revision_or_relaxed_budget_is_not_compatible(self):
        for change in ('revision', 'budget', 'python'):
            value = self.plan()
            if change == 'revision': value['phases'][0]['revision'] = 'e0017-i3'
            if change == 'budget': value['budget']['file_deadline_ms'] = 6000
            if change == 'python': value['python_before_other_targets'] = False
            with self.subTest(change=change), self.assertRaises(ValueError): self.r.validate_plan(value)

    def test_new_method_cannot_borrow_e17_task_and_existing_pack_guards_remain(self):
        r = self.r; rules, models = r.parent_continuation.PRIMARY_DIGESTS
        install = {'revision': module.REVISION, 'rule_pack': module.PACK, 'composition_sha256': '1' * 64,
            'rule_pack_sha256': rules, 'model_pack_sha256': models}
        request = {'id': 'new', 'snapshot': {'id': 'source'}, 'specification': {'engine_revision': 'e0017-i3',
            **{key: value for key, value in install.items() if key != 'revision'}}}
        raw = {'task_id': 'new', 'snapshot_id': 'source', **{key: install[key] for key in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')}}
        with self.assertRaisesRegex(ValueError, 'CURRENT_METHOD'): r.comparator.require_current_identity(request, raw, raw, raw, install)
        for name in ('targeted', 'compat15', 'compat14', 'compat13'):
            revision, pack = module.METHODS[name]; a, b = r.parent_continuation.PACK_DIGESTS[pack]
            current = {'revision': revision, 'rule_pack': pack, 'rule_pack_sha256': a, 'model_pack_sha256': b}
            self.assertIs(r.parent_continuation.validate_installation(current, {'id': name, 'rule_pack': pack}), current)
            with self.assertRaisesRegex(ValueError, 'RETAINED_PACK_CHANGED'):
                r.parent_continuation.validate_installation({**current, 'rule_pack_sha256': '0' * 64}, {'id': name, 'rule_pack': pack})
        self.assertIn('COMPAT14_NOTES_REQUIRED', r.execute_phase.__code__.co_consts)

    def test_signature_keeps_parent_entry_and_adds_r2_entry_and_entire_scope(self):
        r = self.r; scope = {'primary_revision': module.REVISION, 'workspace': r.WORKSPACE}
        project = {'name': 'benign', 'files': [{'path': 'main.py', 'bytes': 8, 'sha256': '1' * 64, 'language': 'python'}]}
        core = r.load_core(scope)
        first = core.project_signature(project, scope, {})
        self.assertEqual(first['d146_r2_coordinator_sha256'], hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest())
        self.assertEqual(first['d146_coordinator_sha256'], module.PARENT[1])
        self.assertNotEqual(first, core.project_signature(project, {**scope, 'all_target_inputs': ['five-py', 'xml', 'sixteen-js']}, {}))

    def test_only_r2_final_path_and_exact_schema_receive_projection(self):
        r = self.r; value = {'schema': 'd145-continuous-acceptance/1'}
        path = r.HOME / 'run-20261107-230000-abcdef/result.json'
        result = module.project_top_result(r, path, value)
        self.assertEqual(result['schema'], 'd146-r2/1'); self.assertEqual(result['Docker_commands_D145_D146_cumulative'], r.count())
        self.assertEqual(value['schema'], 'd145-continuous-acceptance/1')
        for other in (ROOT / 'runtime/d146/run-20261107-230000-abcdef/result.json',
                      r.HOME / 'run-native-targeted-x/result.json', r.HOME / 'run-20261107-230000-abcdef/targeted/result.json',
                      r.HOME / 'run-20261107-230000-abcdef/diagnostic.json'):
            with self.subTest(path=other): self.assertIs(module.project_top_result(r, other, value), value)
        raw = {'schema': 'se.rule_result/1'}; self.assertIs(module.project_top_result(r, path, raw), raw)


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.r = module.make_coordinator(); self.temp = tempfile.TemporaryDirectory(prefix='r2-metadata-pure-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.home = self.root / 'runtime/d146/r2'; self.home.mkdir(parents=True)
        self.r.ROOT, self.r.HOME = self.root, self.home; self.r.utility()

    def write(self, name, value):
        path = self.root / name; self.r.put(path, value); return path

    def carry(self):
        intents = []
        for number in range(31):
            home = 'd145' if number < 20 else 'd146'
            intents.append(self.r.ref(self.write('runtime/' + home + '/run-native-old/projects/a/management/%02d.intent.json' % number, {'intent': number})))
        walls, results = [], []
        for path, seconds, revision, version, scratch in (
            ('runtime/d145/run-20261107-190000-aaaaaa', 38.75, 'e0016-i3', '0.36.0rc1', True),
            ('runtime/d146/run-20261107-200000-bbbbbb', 7.233999999938533, 'e0017-i3', '0.36.0rc2', False),
            ('runtime/d146/run-20261107-210000-cccccc', 26.375, 'e0017-i3', '0.36.0rc2', True)):
            walls.append(self.r.ref(self.write(path + '/wall-accounting.json', {'seconds': seconds})))
            result = {'revision': revision, 'version': version, 'resources_released': True, 'evidence_saved': True}
            if scratch: result.update(scratch={'run_id': 'benign'}, scratch_cleanup={'deleted': True})
            results.append(self.r.ref(self.write(path + '/result.json', result)))
        value = {'schema': 'd146-r2-carry-budget/1', 'source_homes': ['runtime/d145', 'runtime/d146'], 'excluded_homes': ['runtime/d146/r2'],
            'frozen_Docker_commands': 31, 'frozen_wall_seconds': 72.35899999993853, 'intent_refs': intents, 'wall_refs': walls,
            'closed_result_refs': results, 'maximum_Docker_cumulative': 1600, 'cleanup_reserve': 120,
            'maximum_wall_cumulative_seconds': 14400, 'reset_allowed': False}
        self.write('runtime/d146/r2/carry-budget.json', value); return value

    def test_carry_has_all_31_intents_and_three_old_runs_including_blocked_wall(self):
        value = self.carry(); self.assertEqual(module.validate_carry(self.r), value)
        self.write('runtime/d146/r2/run-native-new/projects/a/management/new.intent.json', {})
        self.assertEqual(module.validate_carry(self.r), value)

    def test_old_72_seconds_and_r2_attempt_wall_are_counted_once(self):
        self.carry(); current = self.home / 'run-20261107-230000-eeeeee'; current.mkdir()
        self.write('runtime/d146/r2/run-20261107-220000-dddddd/wall-accounting.json', {'seconds': 12.5})
        self.assertAlmostEqual(self.r.utility().wall_spent(current), 84.85899999993853, places=12)

    def test_missing_old_intent_unknown_old_wall_or_reset_cannot_be_zero(self):
        value = self.carry(); (self.root / value['intent_refs'][0]['path']).unlink()
        with self.assertRaises(ValueError): module.validate_carry(self.r)
        self.write('runtime/d145/run-native-old/projects/a/management/00.intent.json', {'intent': 0})
        self.write('runtime/d146/run-20261107-211000-ffffff/result.json', {'not_closed': True})
        with self.assertRaisesRegex(ValueError, 'CARRY_RUN_SET'): module.validate_carry(self.r)

    def fake_core(self):
        class Meter:
            def __init__(self, scope): self.deadline = 10000
        return SimpleNamespace(project_signature=lambda *args: {}, validate_project=Mock(return_value={
            'name': 'dsvpwa', 'passed': True, 'task_id': 'new-e18-task', 'snapshot_id': 'fixed-source'}),
            prior_project=Mock(return_value=None), Meter=Meter)

    def test_successful_python_with_mismatched_effect_still_stops_before_node(self):
        r = self.r; scope = {'primary_revision': module.REVISION, 'target_requirements_ref': {},
            'projects': [{'name': 'dsvpwa', 'files': []}, {'name': 'nodebazaar', 'files': []}]}
        install = {'revision': module.REVISION, 'rule_pack': module.PACK, 'composition_sha256': '1' * 64, 'rule_pack_sha256': '2' * 64, 'model_pack_sha256': '3' * 64}
        request = {'specification': {'engine_revision': module.REVISION, **{k: v for k, v in install.items() if k != 'revision'},
            'project_inventory': [], 'project_source_sha256': r.c.digest(r.c.encoded([]))}}
        fake = self.fake_core()
        with patch.object(r, 'load_frozen', return_value=fake), patch.object(r.parent_continuation, 'early_effect', return_value=({'passed': False}, {'path': 'early.json'})):
            core = r.load_core(scope)
            actual = core.validate_project(self.home, scope['projects'][0], scope, request, {}, install, reuse=True)
            self.assertTrue(actual['passed']); self.assertEqual(actual['task_id'], 'new-e18-task')
            with self.assertRaises(r.parent_continuation.EarlyEffectGate): core.prior_project(scope['projects'][1], scope, install)

    def test_full_effect_missing_result_has_no_dispatch_fallback(self):
        class Held(ValueError): pass
        native = SimpleNamespace(DockerCommands=object, execute=Mock())
        fake = SimpleNamespace(execution_lock=lambda: nullcontext(), checked_method=lambda scope: ({}, {}, {}, {}),
            Meter=lambda scope: SimpleNamespace(cli_class=lambda: object), native_container=native,
            prior_project=lambda *args: None, PriorProjectHeld=Held, release_proof=Mock())
        with patch.object(self.r, 'validate_scope'), patch.object(self.r, 'load_core', return_value=fake):
            result = self.r.run_projects(self.home / 'run-native-reuse-pure', {'projects': [{'name': 'benign'}]}, 10000, reuse_only=True)
        self.assertFalse(result['passed']); self.assertIn('REUSE_REQUIRED_NO_DISPATCH_FALLBACK', result['error']); native.execute.assert_not_called()


if __name__ == '__main__': unittest.main()
