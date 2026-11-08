"""D141作者材料/范围/冻结槽纯契约；仅良性合成字节与临时目录，不运行引擎。"""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d141 import prepare as p, freeze as f, runner as r
from product_console.store import StoreError


class PreparationContracts(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d141-preparation-unit-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.home = self.root / 'runtime/d141'
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        for module in (p, f, r):
            self.stack.enter_context(patch.object(module, 'ROOT', self.root))
            self.stack.enter_context(patch.object(module, 'HOME', self.home))
        self.path = self.root / '交付文档/引擎窗口/E0014/materials.json'
        self.material = {'schema': 'e0013-native-materials/1', 'author_owned': True,
                         'source_execution': False, 'native_executed': False,
                         'not_independent_holdout': True, 'groups': []}
        for language, count in (('python', 3), ('javascript', 4)):
            name = 'constant.py' if language == 'python' else 'constant.js'
            content = '# 中文良性元数据\nvalue = 1\n' if language == 'python' else '// benign metadata\nconst value = 1;\n'
            cases = []
            for index in range(count):
                purpose = ('positive', 'normal', 'unsupported_guard')[index % 3]
                cases.append({'id': language + '-' + str(index), 'path': name, 'case_files': [name],
                    'rule_id': 'native.sql', 'mechanism': 'benign_metadata', 'start_line': 2, 'end_line': 2,
                    'purpose': purpose, 'candidate_expected': purpose == 'positive'})
            self.material['groups'].append({'name': language, 'files': [self.source(name, language, content)], 'cases': cases})
        self.old_method = self.save('runtime/d140/candidate-install.json', {'synthetic_old': True})
        self.old_scope = {'schema': 'd134-independent-scope/1', 'workspace': 'fixture',
            'primary_revision': 'e0013-i3', 'budget': {'old': 'unchanged'}, 'method_ref': self.old_method,
            'data_use': 'development_regression', 'projects': [{'name': 'breakableflask'}, {'name': 'dvna'}],
            'original_expected_eight': ['positive'] * 4 + ['normal'] * 4}
        self.old_models = {**deepcopy(self.old_scope), 'data_use': 'independent_engine_models',
                           'expected_case_count': 20, 'original_twenty': list(range(20))}
        self.old_real_ref = self.save('runtime/d140/evaluation-scope.json', self.old_scope)
        self.old_model_ref = self.save('runtime/d140/models/evaluation-scope.json', self.old_models)
        self.stack.enter_context(patch.object(r, 'ORIGINAL_SCOPES', {
            'original_model_scope': self.old_model_ref, 'original_regression_scope': self.old_real_ref}))
        for name in ('breakableflask', 'dvna'):
            self.save(p.BASELINE_HOME + '/reference-' + name + '.json', {'project': name, 'formal': 'unknown'})
        self.install = {'revision': r.REVISION, 'rule_pack': r.PACK, 'admission': 'engineering_only',
                        'production_admission': False, 'engineering_workspaces': ['fixture']}

    @staticmethod
    def source(name, language, content):
        body = content.encode('utf-8')
        return {'path': name, 'language': language, 'content': content, 'bytes': len(body),
                'sha256': hashlib.sha256(body).hexdigest()}

    def save(self, relative, value):
        path = self.root / relative; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else r.encoded(value))
        return r.ref(path)

    def reference(self):
        return self.save(self.path.relative_to(self.root).as_posix(), self.material)

    def inspect(self):
        return p.inspect_materials(self.path, self.reference())

    def documents(self):
        return p.documents(self.path, self.reference(), self.install)

    def emit(self):
        plan, staged = self.documents()
        for path, body in staged:
            path.parent.mkdir(parents=True, exist_ok=True); r.put(path, body)
        return plan

    def reject_without_output(self):
        with patch.object(r, 'put') as put:
            with self.assertRaises((ValueError, TypeError, KeyError, StoreError)):
                self.documents()
            put.assert_not_called()
        self.assertFalse(self.home.exists())

    def test_variable_cases_two_languages_are_staged_not_run_or_written(self):
        groups, staged = self.inspect()
        self.assertEqual([len(g['model_cases']) for g in groups], [3, 4])
        self.assertEqual([g['name'] for g in groups], ['e0014-python-models', 'e0014-javascript-models'])
        self.assertEqual(len(staged), 2); self.assertFalse(self.home.exists())

    def test_actual_utf8_source_refs_match_staged_bytes(self):
        groups, staged = self.inspect()
        by_path = {path: body for path, body in staged}
        for group in groups:
            for item in group['files']:
                body = by_path[self.root / item['source_ref']['path']]
                self.assertEqual(item['bytes'], len(body))
                self.assertEqual(item['sha256'], hashlib.sha256(body).hexdigest())

    def test_material_outer_digest_change_is_refused(self):
        reference = self.reference(); self.path.write_bytes(self.path.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            p.inspect_materials(self.path, reference)
        self.assertFalse(self.home.exists())

    def test_wrong_schema_and_boolean_identity_are_refused(self):
        original = deepcopy(self.material)
        for key, value in (('schema', 'wrong'), ('author_owned', 1), ('source_execution', 0),
                           ('native_executed', True), ('not_independent_holdout', False)):
            with self.subTest(key=key):
                self.material = deepcopy(original); self.material[key] = value; self.reject_without_output()

    def test_missing_duplicate_or_unknown_language_is_refused(self):
        original = deepcopy(self.material)
        for groups in (original['groups'][:1], [original['groups'][0], original['groups'][0]],
                       [original['groups'][0], {**original['groups'][1], 'name': 'other'}]):
            self.material = {**deepcopy(original), 'groups': deepcopy(groups)}; self.reject_without_output()

    def test_later_bad_language_writes_no_first_language(self):
        self.material['groups'][1]['files'][0]['language'] = 'python'; self.reject_without_output()

    def test_wrong_extension_is_not_supported_source(self):
        self.material['groups'][1]['files'][0]['path'] = 'fixture.txt'; self.reject_without_output()

    def test_duplicate_casefold_path_is_refused(self):
        group = self.material['groups'][0]
        group['files'].append(self.source('CONSTANT.py', 'python', 'value = 2\n'))
        self.reject_without_output()

    def test_file_directory_collision_is_refused(self):
        self.material['groups'][0]['files'].append(self.source('constant.py/nested.py', 'python', 'value = 2\n'))
        self.reject_without_output()

    def test_path_escape_is_refused(self):
        self.material['groups'][1]['files'][0]['path'] = '../escape.js'; self.reject_without_output()

    def test_missing_or_more_than_32_files_is_refused(self):
        original = deepcopy(self.material)
        for files in ([], [self.source('f' + str(i) + '.py', 'python', 'v=1\n') for i in range(33)]):
            self.material = deepcopy(original); self.material['groups'][0]['files'] = files; self.reject_without_output()

    def test_changed_source_bytes_sha_or_bool_length_is_refused(self):
        original = deepcopy(self.material)
        for key, value in (('bytes', True), ('bytes', 1), ('sha256', 'a' * 64), ('content', ['not text'])):
            with self.subTest(key=key):
                self.material = deepcopy(original); self.material['groups'][1]['files'][0][key] = value
                self.reject_without_output()

    def test_empty_or_duplicate_global_case_id_is_refused(self):
        original = deepcopy(self.material)
        for value in ('', '   ', original['groups'][0]['cases'][0]['id']):
            self.material = deepcopy(original); self.material['groups'][1]['cases'][0]['id'] = value
            self.reject_without_output()

    def test_empty_group_cases_is_refused(self):
        self.material['groups'][1]['cases'] = []; self.reject_without_output()

    def test_case_wrong_rule_path_or_empty_mechanism_is_refused(self):
        original = deepcopy(self.material)
        for key, value in (('path', 'other.js'), ('rule_id', 'native.unknown'), ('mechanism', '')):
            self.material = deepcopy(original); self.material['groups'][1]['cases'][0][key] = value
            self.reject_without_output()

    def test_positive_normal_guard_must_agree_with_explicit_bool(self):
        original = deepcopy(self.material)
        for index, expected in ((0, False), (1, True), (2, True), (0, 1)):
            self.material = deepcopy(original)
            self.material['groups'][1]['cases'][index]['candidate_expected'] = expected
            self.reject_without_output()

    def test_line_range_is_positive_ordered_and_within_source(self):
        original = deepcopy(self.material)
        for start, end in ((0, 1), (2, 1), (1, 3), (True, 2), (1, '2')):
            self.material = deepcopy(original)
            self.material['groups'][1]['cases'][0].update(start_line=start, end_line=end)
            self.reject_without_output()

    def test_case_files_must_include_focus_without_duplicates_or_outside(self):
        original = deepcopy(self.material)
        for files in ([], ['constant.js', 'constant.js'], ['constant.js', 'other.js'], ['other.js']):
            self.material = deepcopy(original); self.material['groups'][1]['cases'][0]['case_files'] = files
            self.reject_without_output()

    def test_model_target_is_single_nonempty_description(self):
        original = deepcopy(self.material)
        for value in ('', ' ', [], None):
            self.material = deepcopy(original)
            self.material['groups'][0]['cases'][0]['requires_model_target'] = value; self.reject_without_output()
        self.material = deepcopy(original)
        self.material['groups'][0]['cases'][0].update(requires_model_target='benign.a', forbidden_model_target='benign.b')
        self.reject_without_output()

    def test_old_scope_only_three_method_fields_change(self):
        plan, staged = self.documents(); by_path = dict(staged)
        allowed = {'budget', 'method_ref', 'primary_revision'}
        for phase, original in (('models', self.old_models), ('regression', self.old_scope)):
            new = r.document(by_path[self.home / phase / 'evaluation-scope.json'])
            self.assertEqual({k: v for k, v in original.items() if k not in allowed},
                             {k: v for k, v in new.items() if k not in allowed})
            self.assertEqual(new['budget'], r.BUDGET)
        self.assertEqual(self.old_real_ref, r.ref(self.root / self.old_real_ref['path']))
        self.assertEqual(self.old_model_ref, r.ref(self.root / self.old_model_ref['path']))

    def test_targeted_and_full_real_scopes_are_exact_same_bytes(self):
        _, staged = self.documents(); by_path = dict(staged)
        self.assertEqual(by_path[self.home / 'targeted/evaluation-scope.json'],
                         by_path[self.home / 'regression/evaluation-scope.json'])

    def test_plan_uses_latest_two_baselines_and_actual_target_count(self):
        plan, staged = self.documents(); by_path = dict(staged)
        self.assertEqual(set(plan['baseline_reports']), {'breakableflask', 'dvna'})
        for value in plan['baseline_reports'].values():
            self.assertTrue(value['path'].startswith(p.BASELINE_HOME + '/reference-'))
            r.read_ref(value)
        targeted = r.document(by_path[self.home / 'targeted-models/evaluation-scope.json'])
        self.assertEqual(targeted['expected_case_count'], 7)
        self.assertEqual(plan['target_case_ids'], list(r.TARGET_CASE_IDS))

    def test_prepared_plan_matches_actual_runner_contract(self):
        plan = self.emit()
        self.assertEqual(r.validate_plan(plan), plan)

    def test_existing_metadata_output_is_refused_before_any_source_write(self):
        self.save('runtime/d141/phase-plan.json', {'existing': True})
        with patch.object(r, 'put') as put:
            with self.assertRaisesRegex(ValueError, 'OUTPUT_EXISTS'):
                self.documents()
            put.assert_not_called()
        self.assertFalse((self.home / 'targeted-models/sources').exists())

    def test_wrong_new_method_or_workspace_is_refused_without_outputs(self):
        original = deepcopy(self.install)
        for key, value in (('revision', 'old'), ('rule_pack', 'wrong'), ('production_admission', True),
                           ('engineering_workspaces', ['other'])):
            self.install = {**original, key: value}; self.reject_without_output()

    def test_generic_reference_walk_does_not_treat_metadata_paths_as_refs(self):
        reference = self.old_method
        self.assertEqual(list(f.references({'path': 'metadata.py', 'nested': [reference], 'bytes': 2})), [reference])

    def model_notes(self):
        return [{'id': 'python-0', 'required_gaps': ['initialization_unproven', 'try_success_required'],
                 'not_a_comparator_change': True},
                {'id': 'python-2', 'required_gaps': ['try_success_required'], 'not_a_comparator_change': True}]

    def test_original_model_condition_notes_are_bound_without_changing_cases(self):
        notes_ref = self.save(self.path.parent.relative_to(self.root).as_posix() + '/native-expectation-notes.json',
                              self.model_notes())
        plan, staged = p.documents(self.path, self.reference(), self.install, notes_ref=notes_ref)
        self.assertEqual(plan['model_condition_notes_ref'], notes_ref)
        self.assertIn(notes_ref, list(f.references(plan)))
        targeted = r.document(dict(staged)[self.home / 'targeted-models/evaluation-scope.json'])
        self.assertEqual(targeted['projects'][0]['model_cases'], self.material['groups'][0]['cases'])
        self.assertFalse(self.home.exists())

    def test_bad_condition_notes_fail_all_identity_and_gap_requirements_before_write(self):
        original = self.model_notes()
        variants = []
        for key, value in (('id', 'python-0'), ('id', 'outside'), ('not_a_comparator_change', 1),
                           ('required_gaps', []), ('required_gaps', ['x', 'x']), ('required_gaps', ['']),
                           ('required_gaps', [1])):
            notes = deepcopy(original); notes[1][key] = value; variants.append(notes)
        variants += [[], original[:1], original + [deepcopy(original[0])]]
        material_ref = self.reference()
        for notes in variants:
            with self.subTest(notes=notes), patch.object(r, 'put') as put:
                notes_ref = self.save(self.path.parent.relative_to(self.root).as_posix() + '/native-expectation-notes.json', notes)
                with self.assertRaises(ValueError):
                    p.documents(self.path, material_ref, self.install, notes_ref=notes_ref)
                put.assert_not_called()
        self.assertFalse(self.home.exists())

    def test_missing_or_changed_notes_cannot_materialize_actual_main(self):
        material_ref = self.reference()
        with patch.object(sys, 'argv', ['prepare.py', '--materials', str(self.path),
                                      '--materials-sha256', material_ref['sha256']]), \
                patch.object(r, 'put') as put, patch.object(p, 'load') as load:
            with self.assertRaises(FileNotFoundError):
                p.main()
            put.assert_not_called(); load.assert_not_called()
        notes_path = self.path.parent.relative_to(self.root).as_posix() + '/native-expectation-notes.json'
        notes_ref = self.save(notes_path, self.model_notes())
        self.save(notes_path, [])
        with patch.object(r, 'put') as put:
            with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
                p.documents(self.path, material_ref, self.install, notes_ref=notes_ref)
            put.assert_not_called()
        self.assertFalse(self.home.exists())

    def freeze_fixture(self):
        plan = self.emit()
        member = self.save('synthetic/production.py', b'constant = 1\n')
        old = {'files': [{'path': 'Run-Semantic-Acceptance.cmd', 'bytes': 1, 'sha256': 'a' * 64}, member],
               'inputs': [self.old_method], 'version_store': {'version': 'old-version'},
               'roles': {'stable': 'stable-version', 'rollback': 'rollback-version'}}
        parent = self.save('runtime/d140/actual-binding.json', old)
        self.stack.enter_context(patch.object(f, 'ORIGINAL_BINDING', parent))
        for name in ('apps/frontend/src/security/NativeTasks.jsx', 'apps/frontend/src/security/native-selection-state.mjs',
                     'src/product_console/security/native_candidate.py', 'src/product_console/security/native_tool.py',
                     'src/product_console/security/native_adapter.py', 'config/security-native-candidates.json'):
            self.save(name, b'benign production fixture\n')
        self.save('apps/frontend/build-meta.json', {'outputs': []})
        source = self.save('runtime/security/native-engine/v1/compositions/new-fixed/member.py', b'constant = 2\n')
        manifest = self.save('runtime/security/native-engine/v1/compositions/new-fixed/composition-manifest.json',
                             {'files': [{**source, 'path': 'member.py'}]})
        archive = self.save('synthetic/approved.zip', b'archive identity fixture')
        approved = self.save('synthetic/approved-manifest.json', {'original': True})
        self.save('runtime/d141/composition-receipt.json', {'candidate': {'revision': r.REVISION, 'rule_pack': r.PACK,
            'composition_path': 'runtime/security/native-engine/v1/compositions/new-fixed',
            'composition_sha256': manifest['sha256']}, 'approved': {'manifest': approved, 'archive': archive}})
        self.save('runtime/d141/approved-e-increment.json', {'manifest': approved, 'archive': archive})
        self.save('runtime/d141/approved-budget.json', r.BUDGET)
        return plan, old

    def test_inventory_excludes_active_cmd_and_binds_scopes_plan_composition_e_materials(self):
        plan, _ = self.freeze_fixture()
        old, files, inputs = f.inventories(plan)
        names = {row['path'] for row in files + inputs}
        self.assertNotIn('Run-Semantic-Acceptance.cmd', names)
        self.assertNotIn('runtime/d141/actual-binding.json', names)
        self.assertIn('runtime/d141/phase-plan.json', names)
        self.assertIn('synthetic/approved.zip', names)
        self.assertIn('runtime/security/native-engine/v1/compositions/new-fixed/member.py', names)
        self.assertIn(self.path.relative_to(self.root).as_posix(), names)
        for value in files + inputs:
            r.read_ref(value)

    def test_changed_old_input_is_not_rebound_or_silently_ignored(self):
        plan, _ = self.freeze_fixture(); self.save(self.old_method['path'], b'changed')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            f.inventories(plan)

    def test_changed_original_binding_is_not_accepted_as_new_parent(self):
        plan, _ = self.freeze_fixture()
        self.save('runtime/d140/actual-binding.json', {'changed': True})
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            f.inventories(plan)

    def test_changed_composition_member_is_rejected(self):
        plan, _ = self.freeze_fixture()
        self.save('runtime/security/native-engine/v1/compositions/new-fixed/member.py', b'changed')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            f.inventories(plan)

    def test_new_binding_uses_version_store_and_mask_without_cmd_raw_self_reference(self):
        _, _ = self.freeze_fixture()
        vault = Mock(); vault.capture.return_value = {'version': f.VERSION_LABEL}
        vault.roles.return_value = {'current': f.VERSION_LABEL, 'stable': 'stable-version', 'rollback': 'rollback-version'}
        with patch.object(f, 'VersionStore', return_value=vault):
            binding = f.freeze_binding('b' * 64)
        self.assertEqual(binding['schema'], 'd141-targeted-regression-binding/1')
        self.assertEqual(binding['version'], '0.35.0rc3')
        self.assertEqual(binding['launcher_masked_sha256'], 'b' * 64)
        self.assertNotIn('Run-Semantic-Acceptance.cmd', {row['path'] for row in binding['files'] + binding['inputs']})
        self.assertEqual(vault.capture.call_args.kwargs['parent'], 'old-version')
        self.assertEqual(vault.roles.call_args.args[-2:], ('stable-version', 'rollback-version'))
        self.assertEqual((self.home / 'actual-binding.json').read_bytes(),
                         (self.root / 'releases/platform-engine-pipeline-0.35.0rc3/manifest.json').read_bytes())

    def test_binding_cannot_overwrite_existing_actual_output(self):
        self.save('runtime/d141/actual-binding.json', {'old': True})
        with patch.object(f, 'VersionStore') as vault:
            with self.assertRaisesRegex(ValueError, 'ALREADY_EXISTS'):
                f.freeze_binding('b' * 64)
            vault.assert_not_called()

    def test_invalid_launcher_hash_is_rejected_without_vault_or_write(self):
        for value in ('', None, '0' * 63, 'G' * 64):
            with self.subTest(value=value), patch.object(f, 'VersionStore') as vault:
                with self.assertRaisesRegex(ValueError, 'LAUNCHER_MASK_SHA'):
                    f.freeze_binding(value)
                vault.assert_not_called()


if __name__ == '__main__':
    unittest.main()
