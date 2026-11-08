"""仅核原创资料目录/字节/分母，不执行源码或宣称原生效果。"""
from hashlib import sha256
import json
from pathlib import Path
import unittest


class MaterialManifestTests(unittest.TestCase):
    def manifest(self):
        root = Path(__file__).resolve().parent
        return root, json.loads((root/'native-materials.json').read_text('utf-8'))

    def test_two_language_layers_stay_within_original_file_and_byte_limits(self):
        _, m = self.manifest()
        self.assertEqual({g['name'] for g in m['groups']}, {'python', 'javascript'})
        for group in m['groups']:
            self.assertLessEqual(len(group['files']), 32)
            self.assertLessEqual(sum(len(f['content'].encode('utf-8')) for f in group['files']), 1048576)
            self.assertTrue(all(f['language'] == group['name'] for f in group['files']))

    def test_embedded_source_matches_author_original_sha_without_reading_external_projects(self):
        root, m = self.manifest()
        for group in m['groups']:
            for f in group['files']:
                raw = (root/'materials'/group['name']/f['path']).read_bytes()
                self.assertEqual(raw, f['content'].encode('utf-8'))
                self.assertEqual((len(raw), sha256(raw).hexdigest()), (f['bytes'], f['sha256']))

    def test_case_ranges_and_module_references_are_closed(self):
        _, m = self.manifest(); ids = set()
        for group in m['groups']:
            files = {f['path']: f for f in group['files']}
            self.assertEqual(len(files), len(group['files']))
            for c in group['cases']:
                self.assertNotIn(c['id'], ids); ids.add(c['id'])
                self.assertTrue(set(c['case_files']) <= files.keys())
                self.assertIn(c['path'], c['case_files'])
                self.assertLessEqual(1, c['start_line'])
                self.assertLessEqual(c['start_line'], c['end_line'])
                self.assertLessEqual(c['end_line'], len(files[c['path']]['content'].splitlines()))

    def test_unsupported_guards_are_not_normal_negative_or_independent_evidence(self):
        _, m = self.manifest()
        self.assertFalse(m['native_executed']); self.assertTrue(m['not_independent_holdout'])
        self.assertFalse(m['source_execution'])
        for group in m['groups']:
            for c in group['cases']:
                self.assertEqual(c['candidate_expected'], c['purpose'] == 'positive')
                self.assertIn(c['purpose'], ('positive', 'normal', 'unsupported_guard'))
