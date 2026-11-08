"""D146 r2组合门纯工程例：复用准确旧fixture，不执行真实E包或原生分析。"""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[4]
for part in ('', 'src', 'tests'):
    sys.path.insert(0, str(ROOT / part))
from tools.native_i3_followup_v2 import compose as q


# 仅复用良性材料和原负例源码到独立实例；既有测试文件不覆盖、不改预期。
FIXTURE = ROOT / 'tests/verification/d146/test_compose.py'
FIXTURE_SHA = '969b6754ea172e3e8c7d8735e7378b1989a2be815ee527f8d1d891c4933876cb'
_raw = FIXTURE.read_bytes()
if len(_raw) != 18532 or hashlib.sha256(_raw).hexdigest() != FIXTURE_SHA:
    raise ValueError('D146_R2_COMPOSE_FIXTURE_CHANGED')
_spec = importlib.util.spec_from_file_location('_d146_r2_compose_fixture', FIXTURE)
_fixture = importlib.util.module_from_spec(_spec)
exec(compile(_raw, str(FIXTURE), 'exec'), _fixture.__dict__)
_fixture.q = q


class RetainedComposeChecks(_fixture.ComposeTests):
    """原21个mapping/前像/硬链接/输出保护负例在r2薄入口上实际执行。"""


class FollowupV2Checks(unittest.TestCase):
    def test_exact_D146_parent_four_roles_and_immutable_contract_copies(self):
        contract = q.parent_contract()
        self.assertEqual((contract['manifest_ref']['bytes'], contract['member_count']), (62103, 414))
        self.assertEqual(contract['manifest_ref']['sha256'],
            '92966d1a13f51184916a5f084b22aaaffc42be1223f19c165c7c03c68f1f2576')
        self.assertEqual(contract['parent_revision'], 'e0017-i3')
        self.assertEqual(set(contract['revisions']),
            {'e0018-i3', 'e0018-i3-compat15', 'e0018-i3-compat14', 'e0018-i3-compat13'})
        self.assertEqual(set(contract['packs']), set(q.PACKS))
        self.assertEqual(len(contract['worker_members']), 3)
        contract['manifest_ref']['sha256'] = '0' * 64
        contract['revisions'].clear()
        self.assertEqual(q.parent_contract()['manifest_ref'], q.PARENT_REF)
        self.assertEqual(len(q.parent_contract()['revisions']), 4)

    def test_real_parent_metadata_worker_and_all_pack_identities_are_exact(self):
        # 只读已有封存父414成员，不生成新组成、不读未曝光评价材料。
        receipts = q.base._json((ROOT / 'runtime/d146/integration-receipts.json').read_bytes())
        descriptor = receipts['primary']['candidate']
        _, manifest, members = q._impl._parent(ROOT, descriptor, q.parent_contract())
        self.assertEqual(len(members), 414)
        self.assertEqual(manifest['rule_pack'], q.PACK)
        for row in q.WORKER_MEMBERS:
            self.assertEqual(members[row['path']], row)

    def test_new_default_namespace_is_explicit_and_never_v1_default(self):
        with patch.object(q._impl, 'compose_roles', return_value={}) as operation:
            self.assertEqual(q.compose_roles(ROOT, parent={}, approved_path='unused', out_home='unused'), {})
        self.assertEqual(operation.call_args.kwargs['name_prefix'], 'd146-r2')
        self.assertEqual(operation.call_args.kwargs['roles'], tuple(q.ROLES))
        with self.assertRaises(TypeError):
            q.compose(ROOT, parent={}, approved_path='unused', out_home='unused', name='unused', parent_contract={})

    def test_profile_proposals_bind_new_lineage_without_changing_old_module(self):
        receipt = {'candidate': {'revision': 'e0018-i3', 'rule_pack': q.PACK, 'worker_path': q.WORKER},
                   'parent_manifest_ref': deepcopy(q.PARENT_REF),
                   'approved': {'manifest': {'sha256': 'a' * 64}, 'archive': {'sha256': 'b' * 64}}}
        proposal = q.profile_proposals({'primary': receipt})[0]
        self.assertEqual(proposal['parent'], q.PARENT_SHA)
        self.assertEqual(proposal['revision'], 'e0018-i3')
        self.assertIn('D146 r2', proposal['label'])
        from tools.native_i3_followup_v1 import compose as old
        self.assertEqual(old.PARENT_SHA, '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c')
        self.assertEqual(old.ROLES['primary'][0], 'e0017-i3')
        receipt['candidate']['revision'] = 'e0019-i3'
        with self.assertRaisesRegex(ValueError, 'PROFILE_PROPOSAL_IDENTITY'):
            q.profile_proposals({'primary': receipt})

    def test_changed_frozen_helper_is_rejected_before_any_output(self):
        with patch.object(q.SOURCE.__class__, 'read_bytes', return_value=b'changed helper'):
            with self.assertRaisesRegex(ValueError, 'V2_HELPER_CHANGED'):
                q.compose_roles(ROOT, parent={}, approved_path='unused', out_home='unused')


if __name__ == '__main__':
    unittest.main()
