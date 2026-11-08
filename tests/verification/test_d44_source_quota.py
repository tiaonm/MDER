# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Capacity contracts authored only; no database/source-module execution or engine."""
from pathlib import Path
from unittest.mock import patch
import unittest
from product_console.security import intake_capacity as capacity,contracts as c
from product_console.store import StoreError

ROOT=Path(__file__).resolve().parents[2]

class CapacityBoundaryContracts(unittest.TestCase):
    def test_only_upload_limit_changes_in_current_workspace_policy(self):
        default=c.policy();actual=c.policy(ROOT,capacity.WORKSPACE)
        self.assertEqual(default['limits']['uploads'],10)
        self.assertEqual(actual['limits']['uploads'],11)
        for key in default['limits']:
            if key!='uploads':self.assertEqual(default['limits'][key],actual['limits'][key])

    def test_other_workspace_retains_default_ten(self):
        self.assertEqual(capacity.effective(ROOT,'0'*64)['upload_limit'],10)
        with self.assertRaises(StoreError):capacity.require_room(ROOT,'0'*64,10,{'calibration':capacity.CALIBRATION})

    def test_tenth_existing_source_allows_only_fixed_A2_as_eleventh(self):
        self.assertEqual(capacity.require_room(ROOT,capacity.WORKSPACE,10,{'calibration':dict(capacity.CALIBRATION)}),11)
        for value in ({},{'calibration':{'dataset_id':'other','dataset_sha256':'0'*64}},
                      {'calibration':{'dataset_id':capacity.CALIBRATION['dataset_id'],'dataset_sha256':'0'*64}}):
            with self.assertRaises(StoreError):capacity.require_room(ROOT,capacity.WORKSPACE,10,value)

    def test_twelfth_is_rejected_without_deleting_existing_sources(self):
        originals=[{'id':i} for i in range(11)]
        with self.assertRaises(StoreError) as caught:
            capacity.require_room(ROOT,capacity.WORKSPACE,len(originals),{'calibration':dict(capacity.CALIBRATION)})
        self.assertIn('11',caught.exception.message)
        self.assertEqual(originals,[{'id':i} for i in range(11)])

    def test_regular_sources_before_default_limit_are_unchanged(self):
        self.assertEqual(capacity.require_room(ROOT,capacity.WORKSPACE,9,{}),11)

    def test_negative_boolean_or_non_integer_counts_are_rejected(self):
        for value in (-1,True,'10',None):
            with self.assertRaises(StoreError):capacity.require_room(ROOT,capacity.WORKSPACE,value,{})

    def test_wrong_root_or_profile_hash_is_rejected(self):
        with self.assertRaises(StoreError):capacity.effective(ROOT/'other-root',capacity.WORKSPACE)
        with patch.object(capacity,'SHA256','0'*64):
            with self.assertRaises(StoreError):capacity.effective(ROOT,capacity.WORKSPACE)

    def test_quota_scope_does_not_mutate_input_or_global_limits(self):
        source={'calibration':dict(capacity.CALIBRATION)}
        before=dict(c.LIMITS)
        with patch('subprocess.Popen',side_effect=AssertionError('capacity must not launch')):
            capacity.require_room(ROOT,capacity.WORKSPACE,10,source)
        self.assertEqual(source,{'calibration':dict(capacity.CALIBRATION)})
        self.assertEqual(c.LIMITS,before)

if __name__=='__main__':unittest.main()
