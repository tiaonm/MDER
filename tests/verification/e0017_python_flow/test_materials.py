"""原创资料身份/预期和未执行声明；不是原生分析或独立泛化验收。"""
import ast
from hashlib import sha256
import json
from pathlib import Path
import unittest
from security_engine.development.catalogue_i3 import catalogue, VERSION

BASE = Path(__file__).resolve().parent


class OriginalMaterialChecks(unittest.TestCase):
    def setUp(self):
        self.material = json.loads((BASE / 'native-materials.json').read_bytes())

    def test_exact_existing_data_pack_identity_is_inherited_not_revved(self):
        cat = catalogue()
        self.assertEqual(VERSION, 'e-development-mechanisms/0.2.4-rc1')
        self.assertEqual((len(cat.rules), len(cat.models)), (4, 68))
        self.assertEqual(cat.rule_sha, 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec')
        self.assertEqual(cat.model_sha, '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190')

    def test_author_only_not_independent_or_executed(self):
        self.assertEqual(self.material['schema'], 'e0016-native-materials/1')
        self.assertTrue(self.material['author_owned'])
        self.assertTrue(self.material['not_independent_holdout'])
        self.assertIs(self.material['source_execution'], False)
        self.assertIs(self.material['native_executed'], False)

    def test_distinct_jobs_keep_exact_bare_package_paths_and_explicit_language(self):
        self.assertEqual(len(self.material['groups']), 6)
        self.assertEqual(len({g['name'] for g in self.material['groups']}), 6)
        for group in self.material['groups']:
            self.assertEqual(group['language'], 'python')
            self.assertIs(group['one_group_per_job'], True)
            self.assertIs(group['paths_are_job_relative'], True)
            self.assertEqual({r['path'] for r in group['files']}, {
                'reviewkit.py', 'reviewkit/__init__.py', 'reviewkit/activities.py', 'reviewkit/render.py'})

    def test_source_and_auxiliary_identities_match_utf8_original_bytes(self):
        for group in self.material['groups']:
            self.assertLessEqual(len(group['files']), 32)
            self.assertLessEqual(sum(row['bytes'] for row in group['files']), 1048576)
            for row in (*group['files'], *group['context_files']):
                raw = row['content'].encode('utf-8')
                self.assertEqual((row['bytes'], row['sha256']), (len(raw), sha256(raw).hexdigest()))
            self.assertEqual(group['context_files'][0]['logical_path'], 'settings/catalogue.xml')

    def test_each_case_maps_own_group_and_unique_case_ids(self):
        ids = set()
        for group in self.material['groups']:
            files = {row['path'] for row in group['files']}
            contexts = {row['path'] for row in group['context_files']}
            for case in group['cases']:
                self.assertNotIn(case['id'], ids)
                ids.add(case['id'])
                self.assertEqual(set(case['case_files']), files)
                self.assertEqual(set(case['case_context_files']), contexts)
        self.assertEqual(len(ids), 12)

    def test_locations_and_positive_normal_guard_denominators_are_separate(self):
        counts = {purpose: 0 for purpose in ('positive', 'normal', 'unsupported_guard')}
        for group in self.material['groups']:
            sources = {row['path']: row['content'] for row in group['files']}
            for case in group['cases']:
                counts[case['purpose']] += 1
                self.assertIs(case['candidate_expected'], case['purpose'] == 'positive')
                tree = ast.parse(sources[case['path']])
                self.assertTrue(any(isinstance(node, ast.Return) and node.lineno == case['start_line']
                                    and node.end_lineno == case['end_line'] for node in ast.walk(tree)))
        self.assertEqual(counts, {'positive': 4, 'normal': 4, 'unsupported_guard': 4})


if __name__ == '__main__':
    unittest.main()
