"""D146 r3组合门纯工程例：复用准确旧fixture，不执行真实E包或原生分析。"""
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
from tools.native_i3_followup_v3 import compose as q


# 仅复用良性材料和原负例源码到独立实例；既有测试文件不覆盖、不改预期。
FIXTURE = ROOT / 'tests/verification/d146/test_compose.py'
FIXTURE_SHA = '969b6754ea172e3e8c7d8735e7378b1989a2be815ee527f8d1d891c4933876cb'
_raw = FIXTURE.read_bytes()
if len(_raw) != 18532 or hashlib.sha256(_raw).hexdigest() != FIXTURE_SHA:
    raise ValueError('D146_R3_COMPOSE_FIXTURE_CHANGED')
_spec = importlib.util.spec_from_file_location('_d146_r3_compose_fixture', FIXTURE)
_fixture = importlib.util.module_from_spec(_spec)
exec(compile(_raw, str(FIXTURE), 'exec'), _fixture.__dict__)
_fixture.q = q


class RetainedComposeChecks(_fixture.ComposeTests):
    """原21个mapping/前像/硬链接/输出保护负例在r2薄入口上实际执行。"""


class FollowupV3Checks(unittest.TestCase):
    def test_exact_D146_parent_four_roles_and_immutable_contract_copies(self):
        contract = q.parent_contract()
        self.assertEqual((contract['manifest_ref']['bytes'], contract['member_count']), (62106, 414))
        self.assertEqual(contract['manifest_ref']['sha256'],
            '8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b')
        self.assertEqual(contract['parent_revision'], 'e0018-i3')
        self.assertEqual(set(contract['revisions']),
            {'e0019-i3', 'e0019-i3-compat15', 'e0019-i3-compat14', 'e0019-i3-compat13'})
        self.assertEqual(set(contract['packs']), set(q.PACKS))
        self.assertEqual(len(contract['worker_members']), 3)
        contract['manifest_ref']['sha256'] = '0' * 64
        contract['revisions'].clear()
        self.assertEqual(q.parent_contract()['manifest_ref'], q.PARENT_REF)
        self.assertEqual(len(q.parent_contract()['revisions']), 4)

    def test_real_parent_metadata_worker_and_all_pack_identities_are_exact(self):
        # 只读已有封存父414成员，不生成新组成、不读未曝光评价材料。
        receipts = q.base._json((ROOT / 'runtime/d146/r2/integration-receipts.json').read_bytes())
        descriptor = receipts['primary']['candidate']
        _, manifest, members = q._impl._parent(ROOT, descriptor, q.parent_contract())
        self.assertEqual(len(members), 414)
        self.assertEqual(manifest['rule_pack'], q.PACK)
        for row in q.WORKER_MEMBERS:
            self.assertEqual(members[row['path']], row)

    def test_new_default_namespace_is_explicit_and_never_v1_default(self):
        with patch.object(q._impl, 'compose_roles', return_value={}) as operation:
            self.assertEqual(q.compose_roles(ROOT, parent={}, approved_path='unused', out_home='unused'), {})
        self.assertEqual(operation.call_args.kwargs['name_prefix'], 'd146-r3')
        self.assertEqual(operation.call_args.kwargs['roles'], tuple(q.ROLES))
        with self.assertRaises(TypeError):
            q.compose(ROOT, parent={}, approved_path='unused', out_home='unused', name='unused', parent_contract={})

    def test_profile_proposals_bind_new_lineage_without_changing_old_module(self):
        receipt = {'candidate': {'revision': 'e0019-i3', 'rule_pack': q.PACK, 'worker_path': q.WORKER},
                   'parent_manifest_ref': deepcopy(q.PARENT_REF),
                   'approved': {'manifest': {'sha256': 'a' * 64}, 'archive': {'sha256': 'b' * 64}}}
        proposal = q.profile_proposals({'primary': receipt})[0]
        self.assertEqual(proposal['parent'], q.PARENT_SHA)
        self.assertEqual(proposal['revision'], 'e0019-i3')
        self.assertIn('D146 r3', proposal['label'])
        from tools.native_i3_followup_v1 import compose as old
        self.assertEqual(old.PARENT_SHA, '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c')
        self.assertEqual(old.ROLES['primary'][0], 'e0017-i3')
        receipt['candidate']['revision'] = 'e0020-i3'
        with self.assertRaisesRegex(ValueError, 'PROFILE_PROPOSAL_IDENTITY'):
            q.profile_proposals({'primary': receipt})

    def test_changed_frozen_helper_is_rejected_before_any_output(self):
        with patch.object(q.SOURCE.__class__, 'read_bytes', return_value=b'changed helper'):
            with self.assertRaisesRegex(ValueError, 'V3_HELPER_CHANGED'):
                q.compose_roles(ROOT, parent={}, approved_path='unused', out_home='unused')


class E19ParentBytesChecks(unittest.TestCase):
    """同原良性fixture走E19真实5/8字段；继承旧负例也核新增门不会吞掉原条件。"""
    write = _fixture.ComposeTests.write
    member = _fixture.ComposeTests.member
    refresh = _fixture.ComposeTests.refresh
    compose = _fixture.ComposeTests.compose
    def setUp(self):
        _fixture.ComposeTests.setUp(self)
        self.increment['members'][0]['parent_bytes'] = len(self.old_body)
        self.increment['production_mapping'][0]['parent_bytes'] = len(self.old_body)
        self.refresh()

    def test_exact5_mapping_and_exact8_member_keep_real_hardlink_safety(self):
        receipt = self.compose(); destination = self.root / receipt['candidate']['composition_path']
        self.assertEqual((self.base / 'security_engine/flow.py').read_bytes(), self.old_body)
        self.assertEqual((destination / 'security_engine/flow.py').read_bytes(), self.new_body)
        self.assertFalse((self.base / 'security_engine/flow.py').samefile(destination / 'security_engine/flow.py'))
        self.assertTrue((self.base / 'keep.txt').samefile(destination / 'keep.txt'))

    def test_modified_parent_bytes_wrong_bool_missing_pair_or_extra_field_rejected(self):
        original = deepcopy(self.increment)
        for mode in ('wrong', 'bool', 'missing', 'extra'):
            self.increment = deepcopy(original)
            if mode == 'wrong':
                self.increment['members'][0]['parent_bytes'] = self.increment['production_mapping'][0]['parent_bytes'] = len(self.old_body) + 1
            if mode == 'bool':
                self.increment['members'][0]['parent_bytes'] = self.increment['production_mapping'][0]['parent_bytes'] = True
            if mode == 'missing': self.increment['production_mapping'][0].pop('parent_bytes')
            if mode == 'extra': self.increment['members'][0]['unapproved_control'] = 'must-not-run'
            self.refresh()
            with self.subTest(mode=mode), self.assertRaises(ValueError): self.compose()
            self.assertFalse((self.root / q.base.COMPOSITIONS / 'benign-next').exists())

    def test_new_member_parent_bytes_must_be_null_not_zero_or_bool(self):
        member, row = self.increment['members'][0], self.increment['production_mapping'][0]
        target = 'security_engine/new_flow.py'
        member.update(change='new', parent_member=target, parent_sha256=None, parent_bytes=None)
        row.update(composition_path=target, parent_sha256=None, parent_bytes=None)
        self.approval['production_mapping'][self.staged] = target
        original = deepcopy(self.increment)
        for bad in (0, False, len(self.old_body)):
            self.increment = deepcopy(original)
            self.increment['members'][0]['parent_bytes'] = self.increment['production_mapping'][0]['parent_bytes'] = bad
            self.refresh()
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'PRODUCER_PARENT_BYTES'): self.compose()
        self.increment = deepcopy(original); self.refresh()
        receipt = self.compose()
        self.assertEqual((self.root / receipt['candidate']['composition_path'] / target).read_bytes(), self.new_body)

    def test_parent_sha_and_parent_member_guards_still_apply_with_valid_bytes(self):
        self.increment['members'][0]['parent_sha256'] = self.increment['production_mapping'][0]['parent_sha256'] = '0' * 64; self.refresh()
        with self.assertRaisesRegex(ValueError, 'INCREMENT_PREIMAGE'): self.compose()
        self.increment['members'][0]['parent_sha256'] = self.increment['production_mapping'][0]['parent_sha256'] = q.base._sha(self.old_body)
        self.increment['members'][0]['parent_member'] = 'security_engine/not-the-parent.py'; self.refresh()
        with self.assertRaisesRegex(ValueError, 'PRODUCER_PARENT_MEMBER'): self.compose()


class ActualE19MetadataChecks(unittest.TestCase):
    def test_actual_e19_manifest_mapping_and_parent_bytes_are_exact_without_composing(self):
        # 只读真实62成员ZIP/元数据；不执行E源码，也不新增任何真实组成。
        path = ROOT / '交付文档/引擎窗口/E0019_参数返回与索引/manifest.json'
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), 'ff09b9984738e2f7aa28e75963fb41ccba54683a45493f0750d4f380abb79783')
        manifest = q.base._json(raw); approval_path = ROOT / 'runtime/d146/r3/approved-increment.json'
        approval = q.base._json(approval_path.read_bytes())
        parent = q.base._json(q.base._identity(ROOT, q.PARENT_REF).read_bytes())
        approved, actual, production = q._impl._increment(ROOT, approval_path, q.parent_contract(), q.base._rows(parent['files']))
        self.assertEqual(len(production), 4); self.assertEqual(actual, manifest)
        self.assertEqual(sum(row['change'] == 'new' for _, row in production.values()), 2)
        self.assertEqual(sum(row['change'] == 'modified' for _, row in production.values()), 2)
        self.assertEqual(approved['production_mapping'], approval['production_mapping'])
        from tools.native_i3_followup_v1 import compose as old
        fields = {'archive_path', 'composition_path', 'role', 'parent_sha256'}
        self.assertTrue(all(set(row) == fields | {'parent_bytes'} for row in manifest['production_mapping']))
        with self.assertRaisesRegex(ValueError, 'PRODUCER_MAPPING_FIELDS'):
            old._mapping_rows(manifest, approval['production_mapping'], q.base._rows(manifest['members']), q.parent_contract(), q.base._rows(parent['files']))


if __name__ == '__main__':
    unittest.main()
