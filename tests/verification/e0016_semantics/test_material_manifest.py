"""原创资料的源码/辅助配置身份与分母分列，不运行资料，不冒充独立评价。"""
from hashlib import sha256
import json
from pathlib import Path
import unittest
from .prepare_native_materials import build

ROOT = Path(__file__).resolve().parent


class AuthorMaterialTests(unittest.TestCase):
    def test_current_source_bytes_equal_material_snapshot_and_have_no_execution_claim(self):
        material = json.loads((ROOT / 'native-materials.json').read_text('utf-8'))
        self.assertEqual(build(ROOT), material)
        self.assertEqual(material['schema'], 'e0016-native-materials/1')
        self.assertTrue(material['author_owned'] and material['not_independent_holdout'])
        self.assertFalse(material['native_executed'] or material['source_execution'])

    def test_each_case_uses_only_exact_sources_and_separately_declared_context(self):
        material = build(ROOT)
        for group in material['groups']:
            files = {f['path']: f for f in group['files']}
            contexts = {f['path']: f for f in group['context_files']}
            for case in group['cases']:
                self.assertIn(case['path'], case['case_files'])
                self.assertTrue(set(case['case_files']) <= files.keys())
                self.assertTrue(set(case['case_context_files']) <= contexts.keys())
                self.assertFalse(set(case['case_files']) & contexts.keys())
                selected = [contexts[p] for p in case['case_context_files']]
                self.assertEqual(len({r['logical_path'] for r in selected}), len(selected))
                self.assertLessEqual(case['end_line'], len(files[case['path']]['content'].splitlines()))
                self.assertLessEqual(case['start_line'], case['end_line'])

    def test_original_source_caps_context_digest_and_language_roles_hold(self):
        for group in build(ROOT)['groups']:
            self.assertLessEqual(len(group['files']), 32)
            self.assertLessEqual(sum(f['bytes'] for f in group['files']), 1048576)
            for row in group['files'] + group['context_files']:
                raw = row['content'].encode('utf-8')
                self.assertEqual((len(raw), sha256(raw).hexdigest()), (row['bytes'], row['sha256']))
            for row in group['context_files']:
                self.assertEqual(row['role'], 'xml_static_context')
                self.assertNotIn('language', row)

    def test_positive_normal_and_guard_are_not_one_combined_effect_denominator(self):
        cases = [case for group in build(ROOT)['groups'] for case in group['cases']]
        self.assertEqual(len(cases), 25)
        self.assertEqual(len({c['id'] for c in cases}), len(cases))
        self.assertEqual(sum(c['purpose'] == 'positive' for c in cases), 8)
        self.assertEqual(sum(c['purpose'] == 'normal' for c in cases), 9)
        self.assertEqual(sum(c['purpose'] == 'unsupported_guard' for c in cases), 8)
        self.assertTrue(all(c['candidate_expected'] == (c['purpose'] == 'positive') for c in cases))
