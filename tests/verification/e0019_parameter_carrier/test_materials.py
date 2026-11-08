"""十个原创独立Job的静态材料约束，不执行资料或生产解析/模型。"""
import ast
from hashlib import sha256
import unittest

from verification.e0019_parameter_carrier.prepare_carrier_materials import build, SOURCE_PATHS, XML_PATH


class OriginalCarrierMaterialChecks(unittest.TestCase):
    def test_ten_independent_jobs_have_explicit_languages_and_five_two_three_cases(self):
        material = build()
        self.assertEqual(material['schema'], 'e0016-native-materials/1')
        self.assertFalse(material['native_executed'])
        self.assertFalse(material['source_execution'])
        self.assertTrue(material['not_independent_holdout'])
        groups = material['groups']
        self.assertEqual(len(groups), 10)
        self.assertEqual(len({g['name'] for g in groups}), 10)
        purposes = [case['purpose'] for g in groups for case in g['cases']]
        self.assertEqual([purposes.count(p) for p in ('positive', 'normal', 'unsupported_guard')], [5, 2, 3])
        for group in groups:
            self.assertEqual(group['language'], 'python')
            self.assertTrue(group['one_group_per_job'])
            self.assertTrue(group['paths_are_job_relative'])
            self.assertEqual(len(group['cases']), 1)

    def test_case_files_are_local_canonical_and_sha_bound_to_exact_original_utf8(self):
        for group in build()['groups']:
            self.assertEqual(tuple(row['path'] for row in group['files']), SOURCE_PATHS)
            self.assertEqual([row['path'] for row in group['context_files']], [XML_PATH])
            for row in group['files'] + group['context_files']:
                raw = row['content'].encode('utf-8')
                self.assertEqual((row['bytes'], row['sha256']), (len(raw), sha256(raw).hexdigest()))
                self.assertFalse(row['path'].startswith(('/', 'C:', '../')))
            case = group['cases'][0]
            self.assertEqual(case['case_files'], list(SOURCE_PATHS))
            self.assertEqual(case['case_context_files'], [XML_PATH])
            body = next(row['content'] for row in group['files'] if row['path'] == case['path'])
            ast.parse(body)  # 只核原创文本的安全AST；不import/执行该项目。
            self.assertTrue(1 <= case['start_line'] <= case['end_line'] <= len(body.splitlines()))

    def test_defaults_remain_string_list_none_and_direct_index_without_silent_rewrite(self):
        groups = {group['name']: group for group in build()['groups']}
        for suffix, exact in (('file-string-default', 'envelope.params.get("note", "/")[0]'),
                              ('shell-list', 'envelope.params.get("note", ["/"])[0]'),
                              ('url-optional-none', 'envelope.params.get("note")[0]'),
                              ('sql-direct-index-control', 'envelope.params["note"][0]')):
            group = groups['python-e0019-carrier-' + suffix]
            body = next(row['content'] for row in group['files'] if row['path'] == 'journal/entries.py')
            self.assertIn(exact, body)
            self.assertTrue(group['cases'][0]['candidate_expected'])


if __name__ == '__main__':
    unittest.main()
