"""来源类别适配的工程回归；不读取或执行任何目标源码。"""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tests'))
from verification.d144.prepare import contract_case


class PrepareTests(unittest.TestCase):
    def sample(self, kind='independent_static_source_review', expected='positive'):
        return {'id': 'benign-shape', 'project': 'benign', 'path': 'module.py',
                'mechanism': 'native.path', 'start_line': 1, 'end_line': 1,
                'expected': expected, 'oracle': {'kind': kind, 'reference': 'fixed-source',
                                                'explanation': '只检查字段映射，不执行资料。'}}

    def test_source_review_stays_pending_and_does_not_mutate_proposal(self):
        value = self.sample(); before = deepcopy(value); adapted = contract_case(value)
        self.assertEqual(value, before)
        self.assertEqual(adapted['oracle']['kind'], 'operator_review_required')
        self.assertNotIn('project', adapted)
        self.assertEqual(adapted['oracle']['reference'], before['oracle']['reference'])

    def test_positive_normal_gap_and_locations_are_preserved(self):
        for expected in ('positive', 'normal', 'gap'):
            value = self.sample('independent_source_gap_review', expected)
            adapted = contract_case(value)
            self.assertEqual(adapted['expected'], expected)
            self.assertEqual((adapted['path'], adapted['start_line'], adapted['end_line']),
                             ('module.py', 1, 1))

    def test_unrecognized_oracle_kind_is_not_silently_trusted(self):
        with self.assertRaisesRegex(ValueError, 'ORACLE_KIND_UNRECOGNIZED'):
            contract_case(self.sample('trusted_human_approved'))


if __name__ == '__main__':
    unittest.main()
