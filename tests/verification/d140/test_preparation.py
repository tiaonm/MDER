"""作者资料的全量预检/写入契约；合成20个元数据用例，不读取项目保留集。"""
from copy import deepcopy
from pathlib import Path
import hashlib
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for name in (ROOT, ROOT / 'src', ROOT / 'tests'):
    sys.path.insert(0, str(name))
from verification.d140 import prepare as preparation
from product_console.store import StoreError


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d140-preparation-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.home = self.root / 'runtime/d140'
        self.path = self.root / 'author-materials.json'
        self.document = {'schema': 'e0013-native-materials/1', 'author_owned': True,
                         'source_execution': False, 'native_executed': False,
                         'not_independent_holdout': True, 'groups': []}
        rules = ['native.command', 'native.path', 'native.sql', 'native.ssrf']
        for language in ('python', 'javascript'):
            name = 'normal.py' if language == 'python' else 'normal.js'
            content = '# 良性元数据资料\nvalue = 1\n' if language == 'python' else '// benign metadata\nconst value = 1;\n'
            item = self.source(name, language, content)
            cases = []
            for index in range(10):
                purpose = ('positive', 'normal', 'unsupported_guard')[index % 3]
                cases.append({'id': language + '-' + str(index), 'path': name,
                              'rule_id': rules[index % len(rules)],
                              'mechanism': 'benign_metadata_relationship',
                              'start_line': 2, 'end_line': 2,
                              'candidate_expected': purpose == 'positive',
                              'purpose': purpose, 'case_files': [name]})
            self.document['groups'].append({'name': language, 'files': [item], 'cases': cases})

    @staticmethod
    def source(name, language, content):
        raw = content.encode('utf-8')
        return {'path': name, 'language': language, 'content': content,
                'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def reference(self, path):
        raw = path.read_bytes()
        return {'path': path.relative_to(self.root).as_posix(), 'bytes': len(raw),
                'sha256': hashlib.sha256(raw).hexdigest()}

    def source_state(self):
        return {p.relative_to(self.home).as_posix(): p.read_bytes()
                for p in self.home.rglob('*') if p.is_file()} if self.home.exists() else {}

    def call(self, *, expected=None):
        # 外层材料摘要随合成负例更新，避免所有负例偶然只被摘要门挡住。
        self.path.write_text(json.dumps(self.document, ensure_ascii=False), encoding='utf-8')
        supplied = self.reference(self.path) if expected is None else expected
        with patch.object(preparation, 'ROOT', self.root), patch.object(preparation, 'HOME', self.home), \
                patch.object(preparation, 'ref', side_effect=self.reference):
            return preparation.material_groups(self.path, supplied)

    def reject_without_write(self, *, expected=None):
        before = self.source_state()
        with patch.object(preparation, 'put', wraps=preparation.put) as put:
            # 路径校验沿现有平台StoreError契约，不为用例改写生产错误类型。
            with self.assertRaises((ValueError, KeyError, TypeError, StoreError)):
                self.call(expected=expected)
            put.assert_not_called()
        self.assertEqual(self.source_state(), before)

    def test_two_strata_twenty_cases_do_not_require_fixed_file_counts(self):
        result = self.call()
        self.assertEqual([r['name'] for r in result], ['e0013-python-models', 'e0013-javascript-models'])
        self.assertEqual([len(r['model_cases']) for r in result], [10, 10])
        self.assertEqual([len(r['files']) for r in result], [1, 1])

    def test_source_refs_match_actual_put_ref_contract(self):
        result = self.call()
        for group in result:
            for item in group['files']:
                path = self.root / item['source_ref']['path']
                self.assertEqual(item['source_ref'], self.reference(path))
                self.assertEqual((item['bytes'], item['sha256']),
                                 (path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest()))

    def test_utf8_byte_lengths_are_not_unicode_character_counts(self):
        result = self.call(); item = result[0]['files'][0]
        content = self.document['groups'][0]['files'][0]['content']
        self.assertGreater(item['bytes'], len(content))
        self.assertEqual(item['bytes'], len(content.encode('utf-8')))

    def test_case_metadata_and_descriptive_mechanism_are_preserved(self):
        self.document['groups'][0]['cases'][0]['requires_model_target'] = 'fixture.identity'
        self.document['groups'][0]['cases'][1]['forbidden_model_target'] = 'fixture.shadowed'
        result = self.call()
        self.assertEqual(result[0]['model_cases'], self.document['groups'][0]['cases'])
        self.assertEqual(result[0]['model_cases'][0]['rule_id'], 'native.command')
        self.assertEqual(result[0]['model_cases'][0]['mechanism'], 'benign_metadata_relationship')

    def test_changed_material_reference_rejected_before_put(self):
        self.reject_without_write(expected={'path': self.path.name, 'bytes': 1, 'sha256': '0' * 64})

    def test_wrong_schema_rejected(self):
        self.document['schema'] = 'e0012-native-materials/1'; self.reject_without_write()

    def test_unowned_or_previously_executed_material_rejected(self):
        original = deepcopy(self.document)
        for field, value in (('author_owned', False), ('native_executed', True),
                             ('not_independent_holdout', False), ('source_execution', True)):
            with self.subTest(field=field):
                self.document = deepcopy(original); self.document[field] = value; self.reject_without_write()

    def test_boolean_declarations_must_be_booleans_not_numbers(self):
        original = deepcopy(self.document)
        for field, value in (('author_owned', 1), ('native_executed', 0),
                             ('not_independent_holdout', 1), ('source_execution', 0)):
            with self.subTest(field=field):
                self.document = deepcopy(original); self.document[field] = value; self.reject_without_write()

    def test_missing_or_duplicate_language_stratum_rejected(self):
        original = deepcopy(self.document)
        for groups in ([deepcopy(original['groups'][0])],
                       [deepcopy(original['groups'][0]), deepcopy(original['groups'][0])]):
            self.document = deepcopy(original); self.document['groups'] = groups; self.reject_without_write()

    def test_wrong_language_in_second_group_does_not_write_first_group(self):
        self.document['groups'][1]['files'][0]['language'] = 'python'; self.reject_without_write()

    def test_non_string_source_content_rejected(self):
        self.document['groups'][1]['files'][0]['content'] = ['not source bytes']; self.reject_without_write()

    def test_source_digest_mismatch_rejected(self):
        self.document['groups'][1]['files'][0]['sha256'] = '0' * 64; self.reject_without_write()

    def test_source_byte_length_mismatch_rejected(self):
        self.document['groups'][1]['files'][0]['bytes'] += 1; self.reject_without_write()

    def test_duplicate_path_in_second_group_is_atomic_rejection(self):
        group = self.document['groups'][1]; group['files'].append(deepcopy(group['files'][0])); self.reject_without_write()

    def test_casefold_colliding_paths_rejected_before_first_put(self):
        group = self.document['groups'][1]; second = deepcopy(group['files'][0]); second['path'] = second['path'].upper()
        group['files'].append(second); self.reject_without_write()

    def test_same_batch_file_parent_collision_rejected_before_put(self):
        group = self.document['groups'][0]
        group['files'].append(self.source('normal.py/child.py', 'python', '# benign\nvalue = 2\n'))
        self.reject_without_write()

    def test_existing_non_directory_parent_prevents_all_new_writes(self):
        target = self.home / 'models/sources/javascript/blocked'
        target.parent.mkdir(parents=True); target.write_bytes(b'existing ordinary file')
        group = self.document['groups'][1]
        group['files'].append(self.source('blocked/child.js', 'javascript', '// benign\nconst value = 2;\n'))
        self.reject_without_write()

    def test_existing_source_is_not_overwritten_or_partially_rebuilt(self):
        target = self.home / 'models/sources/javascript/normal.js'
        target.parent.mkdir(parents=True); target.write_bytes(b'existing old source')
        self.reject_without_write(); self.assertEqual(target.read_bytes(), b'existing old source')

    def test_unsafe_relative_path_is_rejected(self):
        original = deepcopy(self.document)
        for path in ('../outside.py', '/absolute.py', 'C:/outside.py', 'folder\\outside.py'):
            with self.subTest(path=path):
                self.document = deepcopy(original); self.document['groups'][0]['files'][0]['path'] = path
                self.reject_without_write()

    def test_empty_source_group_rejected(self):
        self.document['groups'][1]['files'] = []; self.reject_without_write()

    def test_more_than_thirty_two_files_rejected_before_materialization(self):
        group = self.document['groups'][1]
        group['files'] += [self.source(f'extra-{n}.js', 'javascript', '// benign\nconst value = 2;\n') for n in range(32)]
        self.reject_without_write()

    def test_total_source_bytes_over_limit_rejected_before_materialization(self):
        group = self.document['groups'][1]
        group['files'][0] = self.source('normal.js', 'javascript', '//' + 'x' * 1048576 + '\nconst value = 2;\n')
        self.reject_without_write()

    def test_each_group_must_have_exactly_ten_cases(self):
        original = deepcopy(self.document)
        for count in (0, 9, 11):
            with self.subTest(count=count):
                self.document = deepcopy(original); cases = self.document['groups'][1]['cases']
                self.document['groups'][1]['cases'] = cases[:count] if count <= 10 else cases + [deepcopy(cases[0])]
                self.reject_without_write()

    def test_duplicate_case_id_across_languages_is_rejected(self):
        self.document['groups'][1]['cases'][0]['id'] = self.document['groups'][0]['cases'][0]['id']; self.reject_without_write()

    def test_empty_case_id_rejected(self):
        self.document['groups'][1]['cases'][0]['id'] = '  '; self.reject_without_write()

    def test_only_four_explicit_rule_ids_are_accepted(self):
        self.document['groups'][1]['cases'][0]['rule_id'] = 'native.unregistered'; self.reject_without_write()

    def test_missing_or_empty_mechanism_description_rejected(self):
        original = deepcopy(self.document)
        for value in ('', '  ', None, ['not description']):
            self.document = deepcopy(original); self.document['groups'][1]['cases'][0]['mechanism'] = value
            self.reject_without_write()

    def test_candidate_expected_must_be_boolean_and_match_purpose(self):
        original = deepcopy(self.document)
        for purpose, expected in (('positive', False), ('normal', True), ('unsupported_guard', True),
                                  ('positive', 1), ('normal', 0), ('unregistered', False)):
            with self.subTest(purpose=purpose, expected=expected):
                self.document = deepcopy(original); case = self.document['groups'][1]['cases'][0]
                case.update(purpose=purpose, candidate_expected=expected); self.reject_without_write()

    def test_case_source_must_be_in_the_same_language_group(self):
        self.document['groups'][1]['cases'][0]['path'] = 'normal.py'; self.reject_without_write()

    def test_invalid_or_boolean_line_range_rejected(self):
        original = deepcopy(self.document)
        for start, end in ((0, 1), (2, 1), (True, 2), (1, False), (1, 3)):
            with self.subTest(start=start, end=end):
                self.document = deepcopy(original); case = self.document['groups'][1]['cases'][0]
                case.update(start_line=start, end_line=end); self.reject_without_write()

    def test_case_files_must_include_case_source_and_only_admitted_paths(self):
        original = deepcopy(self.document)
        for names in ([], ['unknown.js'], ['normal.js', 'unknown.js'], ['normal.js', 'normal.js'], 'normal.js'):
            with self.subTest(names=names):
                self.document = deepcopy(original); self.document['groups'][1]['cases'][0]['case_files'] = names
                self.reject_without_write()

    def test_model_target_assertions_must_be_nonempty_strings(self):
        original = deepcopy(self.document)
        for field in ('requires_model_target', 'forbidden_model_target'):
            for value in ('', '  ', [], ['fixture.target'], 1, False):
                with self.subTest(field=field, value=value):
                    self.document = deepcopy(original); self.document['groups'][1]['cases'][0][field] = value
                    self.reject_without_write()


if __name__ == '__main__':
    unittest.main()
