"""原创资料只核字节、范围、预算与分母，不将guard或未运行计作泛化效果。"""
from hashlib import sha256
import json
from pathlib import Path
import unittest


class MaterialManifestTests(unittest.TestCase):
    def read(self):
        root = Path(__file__).resolve().parent
        return root, json.loads((root / 'native-materials.json').read_text('utf-8'))

    def test_original_native_schema_and_zero_execution_claims(self):
        _, document = self.read()
        self.assertEqual(document['schema'], 'e0013-native-materials/1')
        self.assertFalse(document['native_executed'])
        self.assertFalse(document['source_execution'])
        self.assertTrue(document['author_owned'])
        self.assertTrue(document['not_independent_holdout'])

    def test_two_languages_and_original_file_byte_budget(self):
        _, document = self.read()
        self.assertEqual({g['name'] for g in document['groups']}, {'python', 'javascript'})
        for group in document['groups']:
            self.assertLessEqual(len(group['files']), 32)
            self.assertLessEqual(sum(f['bytes'] for f in group['files']), 1048576)
            self.assertTrue(all(f['language'] == group['name'] for f in group['files']))

    def test_actual_source_bytes_match_embedded_content_and_hash(self):
        root, document = self.read()
        for group in document['groups']:
            for source in group['files']:
                raw = (root / 'materials' / group['name'] / source['path']).read_bytes()
                self.assertEqual(raw, source['content'].encode('utf-8'))
                self.assertEqual((len(raw), sha256(raw).hexdigest()), (source['bytes'], source['sha256']))

    def test_case_references_ranges_and_denominators_are_honest(self):
        _, document = self.read()
        seen = set()
        for group in document['groups']:
            files = {f['path']: f for f in group['files']}
            for case in group['cases']:
                self.assertNotIn(case['id'], seen)
                seen.add(case['id'])
                self.assertTrue(set(case['case_files']) <= files.keys())
                self.assertIn(case['path'], case['case_files'])
                self.assertLessEqual(1, case['start_line'])
                self.assertLessEqual(case['start_line'], case['end_line'])
                self.assertLessEqual(case['end_line'], len(files[case['path']]['content'].splitlines()))
                self.assertIn(case['purpose'], ('positive', 'normal', 'unsupported_guard'))
                self.assertEqual(case['candidate_expected'], case['purpose'] == 'positive')
