"""E21组合工程例：旧良性真实硬链/ZIP负例保持，只改变本轮准确父和作者范围。"""
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from tools.native_i3_followup_v5 import compose as q

FIXTURE = ('tests/verification/d146/r3/test_compose.py', '897459662d3f8caa6d35bfa98a0ca3c90e98d81d496b8487aa953ae1b5bd5e75')
path = ROOT / FIXTURE[0]; body = path.read_bytes()
if len(body) != 10301 or hashlib.sha256(body).hexdigest() != FIXTURE[1]:
    raise ValueError('E21_FROZEN_COMPOSE_FIXTURE_CHANGED')
spec = importlib.util.spec_from_file_location('_e21_compose_fixture', path)
reference = importlib.util.module_from_spec(spec)
exec(compile(body, str(path), 'exec'), reference.__dict__)
reference.q = q; reference._fixture.q = q


class RetainedChecks(reference.E19ParentBytesChecks):
    """真实硬链接、原ZIP/前像/碰撞/输出占用判据沿旧原方法，不拿Mock替实际文件。"""
    test_extended_parent_not_silently_projected = reference._fixture.ComposeTests.test_extended_installation_parent_is_not_silently_projected
    test_wrong_parent_manifest_rejected_before_output = reference._fixture.ComposeTests.test_wrong_parent_manifest_is_rejected_before_output
    test_changed_zip_payload_original_identity_rejected = reference._fixture.ComposeTests.test_changed_archive_payload_is_rejected_not_refreshed
    test_output_original_not_overwritten = reference._fixture.ComposeTests.test_existing_output_is_never_overwritten
    test_rule_pack_worker_targets_forbidden = reference._fixture.ComposeTests.test_rule_pack_or_worker_cannot_be_modified_through_production_mapping
    test_unknown_host_profile_never_writes_registry = reference._fixture.ComposeTests.test_unknown_profile_cannot_write_registry

    def public_names(self):
        source = q.AUTHOR_PREFIX + 'security_engine/flow.py'
        self.approval['allowed_production_paths'] = [source]
        self.approval['production_mapping'] = {source: 'security_engine/flow.py'}
        self.refresh()

    def test_old_author_prefix_rejected_before_compose(self):
        with patch.object(q, '_compose', side_effect=AssertionError('must not compose')) as call:
            with self.assertRaisesRegex(ValueError, 'V5_AUTHOR_PREFIX'):
                q.compose(self.root, parent={}, approved_path=self.approval_path, out_home='unused', name='unused')
        call.assert_not_called()

    def test_explicit_author_prefix_passes_only_fixed_parent_contract(self):
        self.public_names()
        with patch.object(q, '_compose', return_value={'fixture_only': True}) as call:
            self.assertEqual(q.compose(self.root, parent={}, approved_path=self.approval_path,
                out_home='unused', name='unused'), {'fixture_only': True})
        self.assertEqual(call.call_args.kwargs['revision'], 'e0021-i3')
        self.assertEqual(call.call_args.kwargs['parent_contract'], q.parent_contract())

    def test_old_parent_revision_never_creates_output(self):
        self.public_names()
        with self.assertRaisesRegex(ValueError, 'PARENT_IDENTITY'):
            q.compose(self.root, parent={**self.parent, 'revision': 'e0019-i3'},
                approved_path=self.approval_path, out_home='unused', name='unused')
        self.assertFalse((self.root / q.base.COMPOSITIONS / 'unused').exists())


class PublicChecks(unittest.TestCase):
    def test_actual_parent_422_and_four_role_identities(self):
        contract = q.parent_contract()
        self.assertEqual((contract['manifest_ref']['bytes'], contract['member_count']), (63239, 422))
        self.assertEqual(contract['manifest_ref']['sha256'], '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61')
        self.assertEqual(contract['parent_revision'], 'e0020-i3')
        self.assertEqual(set(contract['revisions']), {'e0021-i3', 'e0021-i3-compat15', 'e0021-i3-compat14', 'e0021-i3-compat13'})
        self.assertEqual(len(contract['packs']), 4); self.assertEqual(len(contract['worker_members']), 3)

    def test_every_private_layer_binds_same_parent_roles(self):
        for module in q._chain:
            self.assertEqual(module.PARENT_SHA, q.PARENT_SHA)
            self.assertEqual(module.ROLES, q.ROLES)
            self.assertEqual(module.parent_contract(), q.parent_contract())

    def test_public_old_module_cache_is_not_mutated(self):
        from tools.native_i3_followup_v4 import compose as old
        self.assertEqual(old.PARENT_SHA, '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151')
        self.assertEqual(old.ROLES['primary'][0], 'e0020-i3')

    def test_contract_is_a_copy_and_public_override_forbidden(self):
        value = q.parent_contract(); value['packs'].clear(); value['manifest_ref']['sha256'] = '0' * 64
        self.assertEqual(len(q.parent_contract()['packs']), 4)
        self.assertEqual(q.parent_contract()['manifest_ref']['sha256'], q.PARENT_SHA)
        with self.assertRaises(TypeError):
            q.compose(ROOT, parent={}, approved_path='unused', out_home='unused', name='unused', parent_contract={})

    def test_future_approval_is_not_fabricated(self):
        path = ROOT / 'runtime/d146/r3/engine-continuation-e0021/checks/not-created-approved.json'
        self.assertFalse(path.exists())
        with self.assertRaises(FileNotFoundError):
            q.compose(ROOT, parent={}, approved_path=path, out_home='unused', name='unused')


if __name__ == '__main__': unittest.main()
