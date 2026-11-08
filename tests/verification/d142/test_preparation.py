"""准备/封存的少量纯契约例；只用临时良性元数据和模拟版本库/组合，不运行实际入口。"""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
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
from verification.d142 import entry as e, prepare as p, freeze as f


class PreparationChecks(unittest.TestCase):
    def setUp(self):
        self.real_loader = p.helper
        self.material_helper = p.helper('prepare')
        self.freeze_helper = p.helper('freeze')
        self.temp = tempfile.TemporaryDirectory(prefix='d142-prepare-pure-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.home = self.root / 'runtime/d142'; self.home.mkdir(parents=True)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        for module in (p, f, p.r, f.r, self.material_helper):
            self.stack.enter_context(patch.object(module, 'ROOT', self.root))
            self.stack.enter_context(patch.object(module, 'HOME', self.home))
        self.material_helper.r = p.r
        self.stack.enter_context(patch.object(p, 'helper', return_value=self.material_helper))
        self.original_refs = {}
        real = {'workspace': 'synthetic-workspace', 'projects': [{'name': 'breakableflask'}, {'name': 'dvna'}],
                'budget': {}, 'primary_revision': 'old', 'method_ref': {'old': True}, 'original_eight_labels': ['positive', 'normal']}
        for phase in ('targeted', 'regression', 'compatibility', 'models'):
            value = deepcopy(real)
            if phase in ('compatibility', 'models'):
                value.update(expected_case_count=28 if phase == 'compatibility' else 20,
                             original_case_identity='unchanged-' + phase)
                value['projects'] = []
                for language in ('python', 'javascript'):
                    filename = 'benign.py' if language == 'python' else 'benign.js'
                    source = self.root / ('old-source/' + phase + '/' + filename)
                    self.write(source, b'# benign\n' if language == 'python' else b'// benign\n')
                    identity = p.r.ref(source)
                    value['projects'].append({'name': language, 'files': [
                        {'path': filename, 'language': language, 'bytes': identity['bytes'],
                         'sha256': identity['sha256'], 'source_ref': identity}], 'model_cases': [
                        {'id': phase + '-' + language + '-' + str(index), 'path': filename,
                         'case_files': [filename]} for index in range(value['expected_case_count'] // 2)]})
            path = self.root / ('runtime/d141/' + phase + '/evaluation-scope.json')
            self.write(path, value); self.original_refs[phase] = p.r.ref(path)
        self.stack.enter_context(patch.object(e, 'ORIGINAL_SCOPES', self.original_refs))
        self.old_notes = self.root / 'old-e14-notes.json'; self.write(self.old_notes, [])
        old_plan = self.root / 'runtime/d141/phase-plan.json'
        self.write(old_plan, {'model_condition_notes_ref': p.r.ref(self.old_notes)})
        self.write(self.root / 'current.py', b'# benign current source\n')
        parent = self.root / 'runtime/d141/actual-binding.json'
        self.parent_value = {'files': [p.r.ref(self.root / 'current.py')], 'inputs': [p.r.ref(old_plan)],
                             'version_store': {'version': 'synthetic-parent'},
                             'roles': {'stable': 'stable-preserved', 'rollback': 'rollback-preserved'}}
        self.write(parent, self.parent_value)
        self.parent_ref = p.r.ref(parent)
        self.stack.enter_context(patch.object(e, 'PARENT_BINDING', self.parent_ref))
        for name in ('breakableflask', 'dvna'):
            self.write(self.root / 'runtime/d141/phase-state' / self.parent_ref['sha256'] / 'targeted' /
                       ('reference-' + name + '.json'), {'synthetic_reference': name})
        self.method_refs = {}
        for role, phase in (('primary', 'targeted'), ('compat14', 'compatibility'), ('compat13', 'models')):
            revision, pack = e.PHASE_METHODS[phase]
            path = self.home / role / 'candidate-install.json'
            self.write(path, {'revision': revision, 'rule_pack': pack, 'admission': 'engineering_only',
                              'production_admission': False, 'engineering_workspaces': ['synthetic-workspace']})
            self.method_refs[role] = p.r.ref(path)
        groups = []
        for language, name, body in (('python', 'benign.py', 'value = 1\n'), ('javascript', 'benign.js', 'var value = 1;\n')):
            groups.append({'name': language, 'files': [{'path': name, 'language': language, 'content': body}],
                'cases': [{'id': language + '-normal', 'path': name, 'rule_id': 'native.command',
                    'mechanism': 'benign_literal', 'candidate_expected': False, 'purpose': 'normal',
                    'start_line': 1, 'end_line': 1, 'case_files': [name]}]})
        self.materials = {'schema': 'e0013-native-materials/1', 'author_owned': True,
                          'source_execution': False, 'native_executed': False, 'not_independent_holdout': True,
                          'groups': groups}
        self.path = self.root / '交付文档/引擎窗口/synthetic/native-materials.json'
        self.write(self.path, self.materials)

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else p.r.encoded(value))

    def documents(self, notes_ref=None):
        return p.documents(self.path, p.r.ref(self.path), self.method_refs, notes_ref=notes_ref)

    def commit_fixture(self):
        plan, staged = self.documents()
        for path, raw in staged:
            self.write(path, raw)
        return plan

    def freezer_fixture(self):
        plan = self.commit_fixture()
        self.write(self.root / 'config/security-native-candidates.json', {})
        self.write(self.root / 'apps/frontend/build-meta.json', {'outputs': {}})
        self.write(self.home / 'approved-e-increment.json', {})
        budget = {'schema': 'd142-current-task-budget/1', 'Docker_maximum': 720, 'cleanup_reserve': 60,
                  'wall_seconds_maximum': 10800, 'host_minimum_bytes': 4294967296, 'file_deadline_ms': 5000,
                  'C_D_reserve_bytes_each': 2147483648, 'prior_D141_consumed_audit_only': 40,
                  'image_builds': 0, 'image_pulls': 0, 'model_calls': 0, 'target_starts': 0,
                  'actual_three_before_models': True, 'no_unchanged_auto_retry': True, 'authority': 'synthetic authorization'}
        self.write(self.home / 'approved-budget.json', budget)
        self.composition_refs = []
        for role, _ in f.ROLES:
            path = self.home / role / 'synthetic-member.txt'; self.write(path, b'benign composition member')
            self.composition_refs.append(p.r.ref(path))
        self.compositions = self.stack.enter_context(patch.object(f, 'composition_inputs',
                    side_effect=lambda role, *_: [self.composition_refs[['primary', 'compat14', 'compat13'].index(role)]]))
        self.vault = Mock(capture=Mock(return_value={'version': f.VERSION_LABEL}),
                          roles=Mock(return_value={'current': f.VERSION_LABEL, 'stable': 'stable-preserved', 'rollback': 'rollback-preserved'}))
        self.vault_type = Mock(return_value=self.vault)
        self.stack.enter_context(patch.object(f, 'frozen_helper', return_value=SimpleNamespace(
            references=self.freeze_helper.references, VersionStore=self.vault_type)))
        return plan

    def test_prepare_is_zero_write_and_remaps_new_sources_only(self):
        with patch.object(p.r, 'put') as put:
            plan, staged = self.documents()
        put.assert_not_called()
        self.assertEqual(len(staged), 8 + 50 + 1)  # 两新例+原28/20独立scope；原五scope不改case。
        self.assertTrue(all('/mechanisms/sources/' in path.as_posix() for path, _ in staged[:2]))
        self.assertEqual(plan['compatibility_condition_notes_ref'], p.r.ref(self.old_notes))
        self.assertFalse((self.home / 'mechanisms/sources').exists())

    def test_old_28_20_and_original_eight_metadata_are_not_rewritten(self):
        plan = self.commit_fixture()
        self.assertEqual(p.r.scope_path('targeted').read_bytes(), p.r.scope_path('regression').read_bytes())
        for phase in ('targeted', 'regression', 'compatibility', 'models'):
            before = json.loads(p.r.read_ref(self.original_refs[phase])); after = json.loads(p.r.read_ref(plan['scopes'][phase]))
            for key in ('budget', 'method_ref', 'primary_revision'):
                before.pop(key); after.pop(key)
            self.assertEqual(before, after)
        e.validate_plan(p.r, plan)

    def test_invalid_final_material_case_rejects_before_any_source_write(self):
        self.materials['groups'][1]['cases'][0]['case_files'] = ['not-registered.js']
        self.write(self.path, self.materials)
        with patch.object(p.r, 'put') as put, self.assertRaises(ValueError):
            self.documents()
        put.assert_not_called(); self.assertFalse((self.home / 'mechanisms/sources').exists())

    def test_wrong_explicit_legacy_pack_rejects_without_write(self):
        path = self.home / 'compat14/candidate-install.json'
        value = json.loads(path.read_bytes()); value['rule_pack'] = e.PACK; self.write(path, value)
        self.method_refs['compat14'] = p.r.ref(path)
        with patch.object(p.r, 'put') as put, self.assertRaisesRegex(ValueError, 'METHOD_IDENTITY'):
            self.documents()
        put.assert_not_called()

    def test_changed_old_scope_rejected_before_put(self):
        self.write(self.root / self.original_refs['models']['path'], {})
        with patch.object(p.r, 'put') as put, self.assertRaises(ValueError):
            self.documents()
        put.assert_not_called()

    def test_existing_future_output_never_overwritten(self):
        path = self.home / 'mechanisms/evaluation-scope.json'; self.write(path, b'old retained bytes')
        with self.assertRaisesRegex(ValueError, 'PREPARATION_OUTPUT_EXISTS'):
            self.documents()
        self.assertEqual(path.read_bytes(), b'old retained bytes')
        self.assertFalse((self.home / 'mechanisms/sources').exists())

    def test_optional_new_notes_are_separate_from_old_compatibility_notes(self):
        notes = self.path.parent / 'native-expectation-notes.json'
        self.write(notes, [{'id': 'python-normal', 'required_gaps': ['synthetic_unproven'], 'not_a_comparator_change': True}])
        plan, _ = self.documents(p.r.ref(notes))
        self.assertEqual(plan['mechanism_condition_notes_ref'], p.r.ref(notes))
        self.assertEqual(plan['compatibility_condition_notes_ref'], p.r.ref(self.old_notes))

    def test_old_helper_digest_is_checked_before_compilation(self):
        path = self.root / p.HELPERS['prepare'][0]; self.write(path, b'raise AssertionError("must not execute")')
        with self.assertRaisesRegex(ValueError, 'FROZEN_HELPER_CHANGED'):
            self.real_loader('prepare')

    def test_inventory_includes_three_compositions_and_excludes_active_cmd(self):
        plan = self.freezer_fixture()
        _, files, inputs = f.inventories(plan)
        self.assertEqual([call.args[0] for call in self.compositions.call_args_list], ['primary', 'compat14', 'compat13'])
        names = {row['path'] for row in inputs}
        self.assertTrue({row['path'] for row in self.composition_refs} <= names)
        self.assertIn(e.PARENT_BINDING['path'], names)
        isolation = json.loads(p.r.read_ref(plan['case_isolation_ref']))
        self.assertIn(plan['case_isolation_ref']['path'], names)
        self.assertTrue({case['scope_ref']['path'] for cases in isolation['worlds'].values()
                         for case in cases} <= names)
        self.assertEqual(isolation['model_job_count'], 50)
        self.assertEqual(isolation['normal_Docker_estimate'], 476)
        self.assertNotIn('Run-Semantic-Acceptance.cmd', names | {row['path'] for row in files})

    def test_budget_policy_mismatch_rejects_before_version_store_or_binding(self):
        self.freezer_fixture(); path = self.home / 'approved-budget.json'
        value = json.loads(path.read_bytes()); value['file_deadline_ms'] = 6000; self.write(path, value)
        with self.assertRaisesRegex(ValueError, 'APPROVED_BUDGET_POLICY'):
            f.freeze_binding('a' * 64)
        self.vault_type.assert_not_called(); self.assertFalse((self.home / 'actual-binding.json').exists())

    def test_pure_freeze_keeps_parent_roles_and_uses_blob_store_without_real_capture(self):
        self.freezer_fixture()
        value = f.freeze_binding('a' * 64)
        self.assertEqual(value['parent_binding'], e.PARENT_BINDING)
        self.assertEqual(value['schema'], 'd142-targeted-regression-binding/1')
        self.assertEqual(value['roles']['stable'], 'stable-preserved')
        self.assertEqual(value['roles']['rollback'], 'rollback-preserved')
        self.vault.capture.assert_called_once()
        self.assertTrue((self.root / 'releases/platform-engine-pipeline-0.35.0rc4/manifest.json').exists())

    def test_existing_binding_never_overwritten_or_recaptured(self):
        self.freezer_fixture(); self.write(self.home / 'actual-binding.json', b'old binding')
        with self.assertRaisesRegex(ValueError, 'BINDING_ALREADY_EXISTS'):
            f.freeze_binding('a' * 64)
        self.assertEqual((self.home / 'actual-binding.json').read_bytes(), b'old binding')
        self.vault_type.assert_not_called()


if __name__ == '__main__':
    unittest.main()
