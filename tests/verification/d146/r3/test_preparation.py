"""第三批材料生产与冻结的纯工程正负例；不执行引擎、目标或容器。"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.r3 import prepare as p, freeze as f


class PreparationTests(unittest.TestCase):
    def test_frozen_producer_reused_in_private_instance(self):
        previous, producer, base = p.load_base()
        self.assertEqual((producer.HOME, base.HOME), (ROOT / 'runtime/d146/r3',) * 2)
        self.assertEqual(base.VERSION, '0.36.0rc4')
        self.assertEqual(base.ROLES['primary'][0], 'e0019-i3')
        self.assertEqual(base.BUDGET['file_deadline_ms'], 5000)

    def test_rebind_preserves_actual_sources_xml_cases_and_notes(self):
        previous, _producer, base = p.load_base()
        path = ROOT / 'runtime/d146/new-models/evaluation-scope.json'
        before = path.read_bytes()
        method = {'primary': {'path': 'benign.json', 'bytes': 2, 'sha256': 'a' * 64}}
        actual = previous.rebind(base, path, method)
        old = json.loads(before)
        self.assertEqual(actual['projects'], old['projects'])
        self.assertEqual(actual['notes_ref'], old['notes_ref'])
        self.assertEqual(actual['expected_case_count'], 12)
        self.assertEqual(actual['primary_revision'], 'e0019-i3')
        self.assertEqual(path.read_bytes(), before)

    def test_carry_has_exact_forty_two_intents_and_four_closed_runs(self):
        _previous, producer, base = p.load_base()
        value = p.carry(base)
        self.assertEqual(value['frozen_Docker_commands'], 42)
        self.assertEqual(len(value['intent_refs']), 42)
        self.assertEqual(len(value['wall_refs']), 4)
        self.assertEqual(len(value['closed_result_refs']), 4)
        self.assertEqual(value['frozen_wall_seconds'], 100.70200000004843)
        self.assertFalse(value['reset_allowed'])
        self.assertEqual(value['maximum_Docker_cumulative'], 1600)

    def test_carry_is_not_satisfied_by_changing_only_the_counter(self):
        _previous, producer, base = p.load_base()
        original = base.document
        def wrong(path):
            value = original(path)
            if Path(path).name == 'wall-accounting.json':
                value = dict(value, seconds=0)
            return value
        with patch.object(base, 'document', wrong), self.assertRaisesRegex(ValueError, 'PRIOR_SPENT_CHANGED'):
            p.carry(base)

    def write(self, root, relative, value):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f.encoded(value))
        return f.ref(path)

    def test_historical_binding_is_leaf_not_current_host_demand(self):
        with tempfile.TemporaryDirectory(prefix='d146-r3-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                old = self.write(root, 'runtime/d146/actual-binding.json', {'files': [
                    {'path': 'src/old.py', 'bytes': 10, 'sha256': 'a' * 64}]})
                scope = self.write(root, 'runtime/d146/r3/scope.json', {'old_ref': old})
                actual = f.current_inputs([{'scope_ref': scope}], {})
                self.assertIn(old['path'], actual)
                self.assertNotIn('src/old.py', actual)

    def test_new_input_change_or_two_identities_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix='d146-r3-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                source = self.write(root, 'runtime/d146/r3/source.json', {'x': 1})
                with self.assertRaisesRegex(ValueError, 'MIXED_IDENTITY'):
                    f.current_inputs([{'both': [source, dict(source, bytes=source['bytes'] + 1)]}], {})
                (root / source['path']).write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'INPUT_CHANGED'):
                    f.current_inputs([{'source': source}], {})

    def test_frozen_input_seed_cannot_mask_conflicting_current_reference(self):
        with tempfile.TemporaryDirectory(prefix='d146-r3-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root):
                row = self.write(root, 'runtime/d146/r3/one.json', {'x': 1})
                with self.assertRaisesRegex(ValueError, 'MIXED_IDENTITY'):
                    f.current_inputs([row], {row['path']: dict(row, sha256='b' * 64)})

    def test_launcher_uses_one_existing_entry_and_original_resource_requirements(self):
        raw = f.launcher_template()
        self.assertEqual(raw.count(b'0' * 64), 1)
        self.assertIn(b'tests\\verification\\d146\\r3\\runner.py', raw)
        self.assertIn(b'4 GiB / 5000 ms', raw)
        self.assertIn(b'1600 Docker', raw)
        self.assertIn(b'CLOSE ALL CODEX', raw)
        self.assertNotIn(b'taskkill', raw.lower())
        self.assertNotIn(b'--build', raw)

    def test_outside_root_is_not_a_freeze_reference(self):
        with tempfile.TemporaryDirectory(prefix='d146-r3-pure-') as directory:
            root = Path(directory)
            with patch.object(f, 'ROOT', root), self.assertRaisesRegex(ValueError, 'PATH_ESCAPE'):
                f.ref(root.parent / 'outside.json')


if __name__ == '__main__':
    unittest.main()
