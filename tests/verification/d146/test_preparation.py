"""只核接续输入与历史隔离，不执行作者源码、引擎、Docker或目标。"""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests'), str(ROOT / 'src')]
from verification.d146 import prepare as p, freeze as f


class PreparationTests(unittest.TestCase):
    def test_explicit_group_language_keeps_bare_paths_and_old_author_bytes(self):
        material = {'schema': 'e0016-native-materials/1', 'groups': [
            {'name': 'one', 'language': 'python', 'files': [{'path': 'app.py', 'content': 'x=1'}]},
            {'name': 'two', 'language': 'python', 'files': [{'path': 'app.py', 'language': 'python', 'content': 'x=2'}]}]}
        mapped = p.map_explicit_group_language(material)
        self.assertNotIn('language', material['groups'][0]['files'][0])
        self.assertEqual([g['files'][0]['path'] for g in mapped['groups']], ['app.py', 'app.py'])
        self.assertEqual([g['files'][0]['language'] for g in mapped['groups']], ['python', 'python'])

    def test_missing_or_conflicting_language_is_not_guessed(self):
        for group in ({'files': [{'path': 'app.py'}]},
                      {'language': 'python', 'files': [{'path': 'app.py', 'language': 'javascript'}]}):
            with self.subTest(group=group), self.assertRaises(ValueError):
                p.map_explicit_group_language({'schema': 'e0016-native-materials/1', 'groups': [group]})

    def test_exact_old_producer_is_loaded_but_method_identity_is_new(self):
        base = p.load_base()
        self.assertEqual(base.HOME, ROOT / 'runtime/d146')
        self.assertEqual(base.VERSION, '0.36.0rc2')
        self.assertEqual(base.ROLES['primary'], ('e0017-i3', 'e-development-mechanisms/0.2.4-rc1'))
        self.assertEqual(base.BUDGET['host_minimum_bytes'], 4294967296)
        self.assertEqual(base.BUDGET['file_deadline_ms'], 5000)

    def test_old_target_cases_and_auxiliary_bytes_are_not_rewritten(self):
        base = p.load_base(); path = ROOT / 'runtime/d145/targeted/evaluation-scope.json'
        original = base.document(path); before = path.read_bytes()
        methods = {'primary': {'path': 'benign-new-method.json', 'bytes': 1, 'sha256': 'a' * 64}}
        value = p.rebind_scope(base, path, 'primary', methods)
        self.assertEqual(value['projects'], original['projects'])
        self.assertEqual(value['expected_case_count'], 20)
        self.assertEqual(value['primary_revision'], 'e0017-i3')
        self.assertEqual(path.read_bytes(), before)

    def write(self, root, name, value):
        path = root / name; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f.encoded(value)); return f.ref(path)

    def test_historical_bindings_are_leaf_evidence_not_live_code_requirements(self):
        with tempfile.TemporaryDirectory(prefix='d146-freeze-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                old = self.write(root, 'runtime/d145/old.json', {'files': [
                    {'path': 'src/changed.py', 'bytes': 10, 'sha256': 'a' * 64}]})
                current = self.write(root, 'runtime/d146/scope.json', {'old_ref': old})
                result = f.current_inputs([{'scope_ref': current}], {})
                self.assertIn(old['path'], result)
                self.assertNotIn('src/changed.py', result)

    def test_new_scope_source_change_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix='d146-freeze-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                source = self.write(root, 'runtime/d146/source.json', {'value': 1})
                scope = self.write(root, 'runtime/d146/scope.json', {'source_ref': source})
                (root / source['path']).write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'INPUT_CHANGED'):
                    f.current_inputs([{'scope_ref': scope}], {})

    def test_mixed_identity_and_outside_root_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix='d146-freeze-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                source = self.write(root, 'runtime/d146/source.json', {'value': 1})
                with self.assertRaisesRegex(ValueError, 'MIXED_IDENTITY'):
                    f.current_inputs([{'items': [source, dict(source, sha256='b' * 64)]}], {})
                with self.assertRaisesRegex(ValueError, 'PATH_ESCAPE'):
                    f.ref(root.parent / 'outside.json')


if __name__ == '__main__':
    unittest.main()
