"""区分旧历史身份与本轮执行身份，避免借历史路径偷换当前输入。"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tests'))
from verification.d145 import freeze as f


class FreezeTests(unittest.TestCase):
    def write(self, root, name, value):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f.encoded(value))
        return f.ref(path)

    def test_historical_binding_is_preserved_not_reinterpreted_as_live_code(self):
        with tempfile.TemporaryDirectory(prefix='d145-freeze-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                old = self.write(root, 'runtime/old/binding.json', {'files': [
                    {'path': 'src/active.py', 'bytes': 8, 'sha256': '0' * 64}]})
                current = self.write(root, 'runtime/d145/scope.json', {'old_binding_ref': old})
                result = f.current_inputs([{'scope_ref': current}], {})
                self.assertEqual(result[old['path']], old)
                self.assertNotIn('src/active.py', result)

    def test_current_source_is_recursively_bound(self):
        with tempfile.TemporaryDirectory(prefix='d145-freeze-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                source = self.write(root, 'runtime/d145/source.json', {'content': 'benign'})
                scope = self.write(root, 'runtime/d145/scope.json', {'source_ref': source})
                result = f.current_inputs([{'scope_ref': scope}], {})
                self.assertEqual(result[source['path']], source)

    def test_changed_current_input_does_not_borrow_old_success(self):
        with tempfile.TemporaryDirectory(prefix='d145-freeze-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                source = self.write(root, 'runtime/d145/source.json', {'content': 'first'})
                scope = self.write(root, 'runtime/d145/scope.json', {'source_ref': source})
                (root / source['path']).write_text('changed', encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'INPUT_CHANGED'):
                    f.current_inputs([{'scope_ref': scope}], {})

    def test_two_different_identities_for_one_input_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix='d145-freeze-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                source = self.write(root, 'runtime/d145/source.json', {'content': 'first'})
                other = dict(source, sha256='0' * 64)
                with self.assertRaisesRegex(ValueError, 'MIXED_INPUT_IDENTITY'):
                    f.current_inputs([{'items': [source, other]}], {})


if __name__ == '__main__':
    unittest.main()
