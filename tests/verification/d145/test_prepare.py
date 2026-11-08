"""计划生产者的纯字段/身份负例；不读取保留集正文或运行目标。"""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tests'))
from verification.d145 import prepare as p


class PrepareTests(unittest.TestCase):
    def test_same_preparation_bytes_can_be_reused_without_rewrite(self):
        with tempfile.TemporaryDirectory(prefix='d145-prepare-pure-') as name:
            path = Path(name) / 'item.json'; p.put(path, {'label': 'frozen'})
            before = path.stat().st_mtime_ns
            p.put(path, {'label': 'frozen'})
            self.assertEqual(path.stat().st_mtime_ns, before)

    def test_changed_partial_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory(prefix='d145-prepare-pure-') as name:
            path = Path(name) / 'item.json'; p.put(path, {'label': 'first'})
            with self.assertRaisesRegex(ValueError, 'EXISTING_OUTPUT_CHANGED'):
                p.put(path, {'label': 'second'})
            self.assertEqual(p.document(path), {'label': 'first'})

    def test_relative_paths_cannot_escape_or_alias(self):
        for bad in ('../x', '/absolute', 'C:/x', 'x\\y', 'x/../y', 'x//y'):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                p.relative(bad)
        self.assertEqual(p.relative('db/context.xml'), 'db/context.xml')

    def test_new_budget_preserves_original_resource_thresholds(self):
        self.assertEqual(p.BUDGET['host_minimum_bytes'], 4294967296)
        self.assertEqual(p.BUDGET['file_deadline_ms'], 5000)
        self.assertEqual((p.BUDGET['docker_commands_maximum'], p.BUDGET['cleanup_reserve']), (1600, 120))
        self.assertEqual(len(p.ROLES), 4)
        self.assertEqual(p.ROLES['compat15'][1], 'e-development-mechanisms/0.2.3-rc1')


if __name__ == '__main__':
    unittest.main()
