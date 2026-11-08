"""D146薄接续纯契约；不调用scanner、Docker、服务或目标。"""
from contextlib import nullcontext
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146 import runner as module


def target_scope():
    return {'schema': 'd145-native-phase-scope/1', 'primary_revision': module.REVISION,
            'target_requirements_ref': {'path': 'requirements.json', 'bytes': 2, 'sha256': hashlib.sha256(b'{}').hexdigest()},
            'projects': [{'name': 'dsvpwa', 'files': []}, {'name': 'nodebazaar', 'files': []}]}


class StaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.r = module.make_coordinator()

    def plan(self, include_new=True):
        order = module.PHASES if include_new else [name for name in module.PHASES if name != 'new-models']
        phases = []
        for name in order:
            phases.append({'id': name, 'kind': 'reference_reuse' if name == 'full-effect' else 'reference' if name in ('targeted', 'independent') else 'model',
                'revision': module.METHODS[name][0], 'rule_pack': module.METHODS[name][1],
                'scope_ref': {'path': 'targeted.json' if name in ('targeted', 'full-effect') else name + '.json', 'bytes': 1, 'sha256': '1' * 64}})
        phases[0]['target_requirements_ref'] = {'path': 'requirements.json', 'bytes': 1, 'sha256': '2' * 64}
        next(row for row in phases if row['id'] == 'full-effect')['reuse_phase'] = 'targeted'
        return {'schema': 'd146-phase-plan/1', 'version': module.VERSION, 'budget': deepcopy(self.r.BUDGET),
                'carry_budget_ref': {'path': 'runtime/d146/carry-budget.json', 'bytes': 1, 'sha256': '3' * 64},
                'python_before_other_targets': True, 'phases': phases}

    def test_current_private_instance_keeps_original_d145_bytes_and_identity_separate(self):
        r = self.r
        self.assertEqual((r.VERSION, r.REVISION, r.HOME), (module.VERSION, module.REVISION, ROOT / 'runtime/d146'))
        self.assertEqual(r.prepare_parent.VERSION, module.VERSION)
        self.assertEqual(r.BUDGET['host_minimum_bytes'], 4 * 1024**3); self.assertEqual(r.BUDGET['file_deadline_ms'], 5000)
        from verification.d145 import runner as old
        self.assertEqual(old.REVISION, 'e0016-i3'); self.assertEqual(old.HOME, ROOT / 'runtime/d145')
        for name, (relative, digest) in module.FROZEN.items():
            with self.subTest(name=name): self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), digest)

    def test_both_eight_and_seven_phase_orders_use_id_not_hardcoded_index(self):
        for include in (True, False):
            value = self.plan(include); self.assertIs(self.r.validate_plan(value), value)
            reuse = next(row for row in value['phases'] if row['id'] == 'full-effect')
            reuse['scope_ref'] = {**reuse['scope_ref'], 'path': 'different.json'}
            with self.assertRaisesRegex(ValueError, 'FULL_EFFECT_SAME_JOB'): self.r.validate_plan(value)

    def test_phase_reorder_wrong_pack_and_disabled_python_gate_rejected(self):
        for change in ('order', 'pack', 'python', 'carry'):
            value = self.plan()
            if change == 'order': value['phases'][1], value['phases'][2] = value['phases'][2], value['phases'][1]
            if change == 'pack': value['phases'][2]['rule_pack'] = 'other/1'
            if change == 'python': value['python_before_other_targets'] = False
            if change == 'carry': value['carry_budget_ref']['path'] = 'reset.json'
            with self.subTest(change=change), self.assertRaises(ValueError): self.r.validate_plan(value)

    def test_original_typed_semantic_and_notes_guards_are_still_parent_functions(self):
        r = self.r
        self.assertEqual(r.comparator.FROZEN['possible'][1], '105a66eac866f0f8028111192dc5e559f410f84bb0aa31bfd066932d48144071')
        self.assertIn('COMPAT14_NOTES_REQUIRED', r.execute_phase.__code__.co_consts)
        self.assertEqual(r.comparator.model_schema.RULES, frozenset(('native.command', 'native.path', 'native.sql', 'native.ssrf')))

    def test_exact_top_level_projection_never_changes_other_paths_or_schemas(self):
        r = self.r; value = {'schema': 'd145-continuous-acceptance/1', 'status': 'targeted:early_effect_mismatch'}
        path = r.HOME / 'run-20261107-220000-aaaaaa/result.json'
        actual = module.project_top_result(r, path, value)
        self.assertEqual(actual['schema'], 'd146-continuous-acceptance/1')
        self.assertEqual(actual['Docker_commands_D145_D146_cumulative'], r.count())
        self.assertEqual(actual['Docker_commands_D145_cumulative'], actual['Docker_commands_D145_D146_cumulative'])
        self.assertEqual(actual['cumulative_shared_budget_alias'], 'Docker_commands_D145_cumulative')
        self.assertEqual(value['schema'], 'd145-continuous-acceptance/1')
        for other in (r.HOME / 'run-native-targeted-x/result.json', r.HOME / 'run-20261107-220000-aaaaaa/targeted/result.json',
                      r.HOME / 'run-20261107-220000-aaaaaa/diagnostic.json', ROOT / 'runtime/d145/run-20261107-220000-aaaaaa/result.json'):
            with self.subTest(path=other): self.assertIs(module.project_top_result(r, other, value), value)
        raw = {'schema': 'se.rule_result/1'}
        self.assertIs(module.project_top_result(r, path, raw), raw)

    def test_all_four_retained_pack_digests_are_checked_before_native(self):
        for phase_id in ('targeted', 'compat15', 'compat14', 'compat13'):
            revision, pack = module.METHODS[phase_id]; rules, models = module.PACK_DIGESTS[pack]
            install = {'revision': revision, 'rule_pack': pack, 'rule_pack_sha256': rules, 'model_pack_sha256': models}
            phase = {'id': phase_id, 'rule_pack': pack}
            self.assertIs(module.validate_installation(install, phase), install)
            with self.subTest(phase=phase_id), self.assertRaisesRegex(ValueError, 'RETAINED_PACK_CHANGED'):
                module.validate_installation({**install, 'model_pack_sha256': '0' * 64}, phase)


class InstanceTests(unittest.TestCase):
    def setUp(self):
        self.r = module.make_coordinator(); self.temp = tempfile.TemporaryDirectory(prefix='d146-coordinator-pure-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.home = self.root / 'runtime/d146'; self.home.mkdir(parents=True)
        self.r.ROOT, self.r.HOME = self.root, self.home
        self.r.utility()

    def write(self, name, value):
        path = self.root / name; self.r.put(path, value); return path

    def fake_core(self):
        class Meter:
            def __init__(self, scope): self.deadline = 10000
        return SimpleNamespace(project_signature=lambda *a: {'parent_signature': True},
            validate_project=Mock(return_value={'name': 'dsvpwa', 'task_id': 't', 'snapshot_id': 's', 'passed': True}),
            prior_project=Mock(return_value=None), Meter=Meter)

    def identity(self):
        install = {'revision': module.REVISION, 'rule_pack': module.PACK, 'composition_sha256': '1' * 64,
                   'rule_pack_sha256': '2' * 64, 'model_pack_sha256': '3' * 64}
        request = {'specification': {'engine_revision': module.REVISION,
            **{key: value for key, value in install.items() if key != 'revision'},
            'project_inventory': [], 'project_source_sha256': self.r.c.digest(self.r.c.encoded([]))}}
        return request, install

    def test_python_effect_failure_keeps_successful_native_job_and_blocks_node_admission(self):
        core = self.fake_core(); scope = target_scope()
        request, install = self.identity()
        with patch.object(self.r, 'load_frozen', return_value=core), patch.object(module, 'early_effect', return_value=({'passed': False}, {'path': 'early.json'})):
            current = self.r.load_core(scope)
            actual = current.validate_project(self.home, scope['projects'][0], scope, request, {}, install)
            self.assertTrue(actual['passed']); self.assertEqual(actual['early_effect_ref'], {'path': 'early.json'})
            with self.assertRaisesRegex(module.EarlyEffectGate, 'NO_NODE_DISPATCH'): current.prior_project(scope['projects'][1], scope, {})

    def test_python_effect_success_admits_node_and_reuse_rechecks_same_effect(self):
        core = self.fake_core(); scope = target_scope()
        request, install = self.identity()
        with patch.object(self.r, 'load_frozen', return_value=core), patch.object(module, 'early_effect', return_value=({'passed': True}, {})) as effect:
            current = self.r.load_core(scope)
            current.validate_project(self.home, scope['projects'][0], scope, request, {}, install, reuse=True)
            self.assertIsNone(current.prior_project(scope['projects'][1], scope, {})); effect.assert_called_once()

    def test_targeted_scope_order_cannot_be_reversed_to_bypass_python_gate(self):
        core = self.fake_core(); scope = target_scope(); scope['projects'].reverse()
        with patch.object(self.r, 'load_frozen', return_value=core), self.assertRaisesRegex(ValueError, 'EARLY_PROJECT_ORDER'): self.r.load_core(scope)

    def test_new_signature_binds_d146_entry_and_entire_project_scope(self):
        core = self.fake_core(); scope = {'primary_revision': module.REVISION}
        with patch.object(self.r, 'load_frozen', return_value=core):
            current = self.r.load_core(scope)
            first = current.project_signature({}, scope, {})
            second = current.project_signature({}, {**scope, 'complete_input': ['five-python', 'sixteen-js', 'xml']}, {})
        self.assertIn('d146_coordinator_sha256', first); self.assertNotEqual(first, second)

    def carry(self):
        intents = []
        for number in range(20):
            intents.append(self.r.ref(self.write('runtime/d145/run-native-prior/projects/a/management/%02d.intent.json' % number, {'id': number})))
        wall = self.r.ref(self.write('runtime/d145/run-20261107-190000-aaaaaa/wall-accounting.json', {'seconds': 38.75}))
        closed = self.r.ref(self.write('runtime/d145/closed.json', {'Docker_commands_D145_cumulative': 20, 'resources_released': True,
            'evidence_saved': True, 'scratch_cleanup': {'deleted': True}, 'version': '0.36.0rc1', 'revision': 'e0016-i3',
            'binding_sha256': 'e2825821093776a6ffcea7fb2cdd6e70075919337c3f7f4f85f53e3f9761511c'}))
        value = {'schema': 'd146-carry-budget/1', 'source_home': 'runtime/d145', 'frozen_Docker_commands': 20,
            'frozen_wall_seconds': 38.75, 'intent_refs': intents, 'wall_refs': [wall], 'closed_result_ref': closed,
            'maximum_Docker_cumulative': 1600, 'maximum_wall_cumulative_seconds': 14400, 'cleanup_reserve': 120, 'reset_allowed': False}
        self.write('runtime/d146/carry-budget.json', value); return value

    def test_carry_budget_verifies_twenty_original_intents_and_full_wall(self):
        value = self.carry(); self.assertEqual(module.validate_carry(self.r), value)
        self.write('runtime/d145/run-native-extra/health/management/extra.intent.json', {})
        with self.assertRaisesRegex(ValueError, 'CARRY_INTENT_SET_CHANGED'): module.validate_carry(self.r)

    def test_missing_prior_intent_or_changed_wall_original_is_not_zero(self):
        value = self.carry()
        (self.root / value['intent_refs'][0]['path']).unlink()
        with self.assertRaises(ValueError): module.validate_carry(self.r)

    def test_carry_wall_is_added_once_to_new_attempts_and_not_reset(self):
        self.carry(); current = self.home / 'run-20261107-220000-bbbbbb'; current.mkdir()
        self.write('runtime/d146/run-20261107-210000-aaaaaa/wall-accounting.json', {'seconds': 12.5})
        self.assertEqual(self.r.utility().wall_spent(current), 51.25)

    def test_early_effect_gate_projection_is_not_a_native_failure_or_node_dispatch(self):
        class Held(ValueError): pass
        prior = {'name': 'dsvpwa', 'task_id': 'same-python', 'snapshot_id': 'same-source', 'directory': 'same-original',
                 'passed': True, 'reused': True, 'resource_proof': {'released': True}}
        native = SimpleNamespace(DockerCommands=object, execute=Mock())
        fake = SimpleNamespace(execution_lock=lambda: nullcontext(), checked_method=lambda scope: ({}, {}, {}, {}),
            Meter=lambda scope: SimpleNamespace(cli_class=lambda: object), native_container=native,
            prior_project=Mock(side_effect=[prior, module.EarlyEffectGate('D146_PYTHON_EFFECT_INCOMPLETE_NO_NODE_DISPATCH')]),
            PriorProjectHeld=Held, release_proof=Mock())
        directory = self.home / 'run-native-targeted-pure'
        with patch.object(self.r, 'validate_scope'), patch.object(self.r, 'load_core', return_value=fake):
            actual = self.r.run_projects(directory, target_scope(), 10000)
        self.assertEqual(actual['status'], 'early_effect_mismatch'); self.assertFalse(actual['execution_failure'])
        self.assertTrue(actual['native_jobs_passed']); self.assertFalse(actual['node_dispatched']); native.execute.assert_not_called()
        self.assertEqual(self.r.document((directory / 'result.json').read_bytes())['status'], 'failed')
        self.assertEqual(self.r.document((directory / 'd146-execution-projection.json').read_bytes())['status'], 'early_effect_mismatch')

    def test_early_readback_requires_ten_cases_preserves_unknown_and_refuses_changed_result(self):
        directory = self.home / 'benign-python'; directory.mkdir()
        self.r.put(directory / 'normalized.json', {})
        rows = [{'case_id': 'ref-' + str(i), 'expected': 'positive' if i < 6 else 'normal' if i < 9 else 'gap', 'observation_matches': i != 0} for i in range(10)]
        actual = {'task_id': 't', 'snapshot_id': 's'}; report = {'source_identity': 'source', 'method': {'engine_revision': module.REVISION}}
        with patch.object(self.r.comparator, 'compare_project', return_value=report), patch.object(self.r.comparator, 'target_observations', return_value=rows), patch.object(self.r, 'read_ref', return_value=b'{}'):
            effect, reference = module.early_effect(self.r, directory, {'name': 'dsvpwa'}, target_scope(), actual)
            self.assertFalse(effect['passed']); self.assertTrue(effect['native_execution_passed']); self.assertEqual(effect['formal_verdict'], 'unknown')
            self.assertIsNone(effect['precision']); self.assertEqual(reference, self.r.ref(directory / 'early-effect.json'))
            same, _ = module.early_effect(self.r, directory, {'name': 'dsvpwa'}, target_scope(), actual); self.assertEqual(effect, same)
            rows[0]['observation_matches'] = True
            with self.assertRaisesRegex(ValueError, 'EARLY_READBACK_CHANGED'): module.early_effect(self.r, directory, {'name': 'dsvpwa'}, target_scope(), actual)


if __name__ == '__main__': unittest.main()
